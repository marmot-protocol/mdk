//! Per-admission invitation decisions and work, independent of chat presentation.

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};

/// A retained account decision for exactly one authenticated admission generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationDecision {
    pub group_id_hex: String,
    pub generation: [u8; 32],
    pub version: u64,
    pub declined: bool,
}

impl InvitationDecision {
    pub fn is_valid(&self) -> bool {
        !self.group_id_hex.is_empty()
            && self.group_id_hex.len() <= 512
            && self.group_id_hex.len().is_multiple_of(2)
            && self
                .group_id_hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && (1..=crate::MAX_SMALL_STATE_NUMBER).contains(&self.version)
    }

    /// D34: higher version, then equal-version decline. Sender and clock do not decide.
    pub fn wins_over(&self, held: &Self) -> bool {
        self.version > held.version
            || (self.version == held.version && self.declined && !held.declined)
    }
}

/// Pending presentation and ordinary Leave handoff for a retained decision.
#[derive(Clone, Debug)]
pub struct InvitationDecisionWork {
    pub decision: InvitationDecision,
    pub apply_owed: bool,
    pub decline_owed: bool,
}

impl SqliteAppStorage {
    /// Remember a decline before clearing its pending flag. Local deletion
    /// keeps the route restriction, but a replacement Welcome decides afresh.
    pub fn restrict_declined_invitation(
        &self,
        chat: &str,
        welcome: Option<&str>,
    ) -> StorageResult<()> {
        self.lock()?
            .execute(
                "INSERT INTO declined_invitation_routes (group_id_hex, welcome) VALUES (?1, ?2)
             ON CONFLICT(group_id_hex) DO UPDATE SET welcome = excluded.welcome",
                params![canonical_group_id_hex(chat).as_ref(), welcome],
            )
            .storage()?;
        Ok(())
    }

    pub fn invitation_route_declined(
        &self,
        chat: &str,
        welcome: Option<&str>,
    ) -> StorageResult<bool> {
        self.lock()?.query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM declined_invitation_routes WHERE group_id_hex = ?1 AND welcome IS ?2)",
            params![canonical_group_id_hex(chat).as_ref(), welcome],
            |row| row.get(0),
        ).storage()
    }

    pub fn invitation_decision(
        &self,
        chat: &str,
        generation: &[u8; 32],
    ) -> StorageResult<Option<InvitationDecision>> {
        let chat = canonical_group_id_hex(chat);
        held(&*self.lock()?, chat.as_ref(), generation)
    }

    /// A user's explicit change: value, broadcast and required Leave work commit together.
    pub fn record_invitation_decision(
        &self,
        chat: &str,
        generation: [u8; 32],
        declined: bool,
    ) -> StorageResult<InvitationDecision> {
        let chat = canonical_group_id_hex(chat);
        let chat = chat.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let prior = held(&conn, chat, &generation)?;
            if let Some(prior) = &prior
                && prior.version == crate::MAX_SMALL_STATE_NUMBER
                && prior.declined == declined
            {
                // An explicit local action may apply the already winning
                // value, but cannot create a version or rebroadcast at MAX.
                return Ok(prior.clone());
            }
            let version = prior.map_or(0, |item| item.version);
            let decision = InvitationDecision {
                group_id_hex: chat.to_owned(),
                generation,
                version: version + 1,
                declined,
            };
            if !decision.is_valid() {
                return Err(StorageError::Backend(
                    "invalid or exhausted invitation decision".into(),
                ));
            }
            put(&conn, &decision, true)?;
            Ok(decision)
        })
    }

    /// A founded copy, or a confirmed one holding no decision, is implicitly
    /// accepted once at version 1, never a fresh action on replay/restart.
    pub fn ensure_founding_invitation_decision(
        &self,
        chat: &str,
        generation: [u8; 32],
    ) -> StorageResult<()> {
        let chat = canonical_group_id_hex(chat);
        let chat = chat.as_ref();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if held(&conn, chat, &generation)?.is_none() {
                let decision = InvitationDecision {
                    group_id_hex: chat.to_owned(),
                    generation,
                    version: 1,
                    declined: false,
                };
                if decision.is_valid() {
                    put(&conn, &decision, true)?;
                }
            }
            Ok(())
        })
    }

    /// A remote winner is durable before presentation or Leave effects. It is not a local action.
    /// With `owe_winners`, each winner is also owed to the siblings, as a
    /// value this device must send itself. Returns whether any value won,
    /// and so owes application work.
    pub fn merge_invitation_decisions(
        &self,
        decisions: &[InvitationDecision],
        owe_winners: bool,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut won = false;
            for decision in decisions.iter().filter(|item| item.is_valid()) {
                let prior = held(&conn, &decision.group_id_hex, &decision.generation)?;
                if prior.as_ref().is_none_or(|prior| decision.wins_over(prior)) {
                    put(&conn, decision, owe_winners)?;
                    won = true;
                }
            }
            Ok(won)
        })
    }

    /// Whether the decision held for `chat` and `generation` is still owed
    /// to the siblings; `None` when none is held.
    pub fn invitation_decision_unsent(
        &self,
        chat: &str,
        generation: &[u8; 32],
    ) -> StorageResult<Option<bool>> {
        let chat = canonical_group_id_hex(chat);
        self.lock()?
            .query_row_cached(
                "SELECT unsent FROM invitation_decisions WHERE group_id_hex = ?1 AND generation = ?2",
                params![chat.as_ref(), generation.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .storage()
    }

    pub fn unsent_invitation_decisions(&self) -> StorageResult<Vec<InvitationDecision>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare_cached("SELECT group_id_hex, generation, version, declined FROM invitation_decisions WHERE unsent = 1 ORDER BY group_id_hex, generation").storage()?;
        statement
            .query_map([], row_decision)
            .storage()?
            .map(|row| row.storage())
            .collect()
    }

    pub fn mark_invitation_decisions_sent(
        &self,
        decisions: &[InvitationDecision],
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for decision in decisions {
                let group_id_hex = canonical_group_id_hex(&decision.group_id_hex);
                conn.execute_cached("UPDATE invitation_decisions SET unsent = 0 WHERE group_id_hex = ?1 AND generation = ?2 AND version = ?3 AND declined = ?4", params![group_id_hex.as_ref(), decision.generation.as_slice(), decision.version as i64, decision.declined]).storage()?;
            }
            Ok(())
        })
    }

    pub fn invitation_decision_work(&self) -> StorageResult<Vec<InvitationDecisionWork>> {
        let conn = self.lock()?;
        let mut statement = conn.prepare_cached("SELECT group_id_hex, generation, version, declined, apply_owed, decline_owed FROM invitation_decisions WHERE apply_owed = 1 OR decline_owed = 1 ORDER BY group_id_hex, generation").storage()?;
        statement
            .query_map([], |row| {
                Ok(InvitationDecisionWork {
                    decision: row_decision(row)?,
                    apply_owed: row.get(4)?,
                    decline_owed: row.get(5)?,
                })
            })
            .storage()?
            .map(|row| row.storage())
            .collect()
    }

    pub fn mark_invitation_decision_applied(
        &self,
        decision: &InvitationDecision,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&decision.group_id_hex);
        self.lock()?.execute_cached("UPDATE invitation_decisions SET apply_owed = 0 WHERE group_id_hex = ?1 AND generation = ?2 AND version = ?3 AND declined = ?4", params![group_id_hex.as_ref(), decision.generation.as_slice(), decision.version as i64, decision.declined]).storage()?;
        Ok(())
    }

    /// A successful native admission makes its exact retained decision actionable.
    pub fn owe_installed_invitation_decision(
        &self,
        chat: &str,
        generation: &[u8; 32],
    ) -> StorageResult<()> {
        let chat = canonical_group_id_hex(chat);
        self.lock()?.execute_cached("UPDATE invitation_decisions SET apply_owed = 1, decline_owed = declined WHERE group_id_hex = ?1 AND generation = ?2", params![chat.as_ref(), generation.as_slice()]).storage()?;
        Ok(())
    }

    /// No matching installed copy exists. Retain its value; only a later
    /// exact native admission re-arms application work.
    pub fn defer_uninstalled_invitation_decision(
        &self,
        decision: &InvitationDecision,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&decision.group_id_hex);
        self.lock()?.execute_cached("UPDATE invitation_decisions SET apply_owed = 0, decline_owed = 0 WHERE group_id_hex = ?1 AND generation = ?2 AND version = ?3 AND declined = ?4", params![group_id_hex.as_ref(), decision.generation.as_slice(), decision.version as i64, decision.declined]).storage()?;
        Ok(())
    }

    /// The ordinary Leave owner now holds the request, or membership is already terminal.
    pub fn invitation_decline_handed_off(
        &self,
        chat: &str,
        generation: &[u8; 32],
    ) -> StorageResult<()> {
        let chat = canonical_group_id_hex(chat);
        self.lock()?.execute_cached("UPDATE invitation_decisions SET decline_owed = 0 WHERE group_id_hex = ?1 AND generation = ?2", params![chat.as_ref(), generation.as_slice()]).storage()?;
        Ok(())
    }
}

fn held(
    conn: &Connection,
    chat: &str,
    generation: &[u8; 32],
) -> StorageResult<Option<InvitationDecision>> {
    conn.query_row_cached("SELECT group_id_hex, generation, version, declined FROM invitation_decisions WHERE group_id_hex = ?1 AND generation = ?2", params![chat, generation.as_slice()], row_decision).optional().storage()
}

fn row_decision(row: &rusqlite::Row<'_>) -> rusqlite::Result<InvitationDecision> {
    let generation: Vec<u8> = row.get(1)?;
    Ok(InvitationDecision {
        group_id_hex: row.get(0)?,
        generation: generation
            .try_into()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        version: row.get::<_, i64>(2)? as u64,
        declined: row.get(3)?,
    })
}

fn put(conn: &Connection, decision: &InvitationDecision, unsent: bool) -> StorageResult<()> {
    conn.execute_cached("INSERT INTO invitation_decisions(group_id_hex, generation, version, declined, unsent, apply_owed, decline_owed)
        VALUES (?1, ?2, ?3, ?4, ?5, 1, ?4) ON CONFLICT(group_id_hex, generation) DO UPDATE SET
        version = excluded.version, declined = excluded.declined, unsent = excluded.unsent,
        apply_owed = 1, decline_owed = excluded.decline_owed",
        params![decision.group_id_hex, decision.generation.as_slice(), decision.version as i64, decision.declined, unsent]).storage()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    #[test]
    fn invitation_decisions_atomically_keep_work_and_clear_only_exact_sent_values() {
        let account = SqliteAccountStorage::in_memory_for_test().unwrap();
        let storage = account.app_storage();
        let first = storage
            .record_invitation_decision("0102", [1; 32], false)
            .unwrap();
        let decline = storage
            .record_invitation_decision("0102", [1; 32], true)
            .unwrap();
        assert_eq!(decline.version, 2);
        storage.mark_invitation_decisions_sent(&[first]).unwrap();
        assert_eq!(
            storage.unsent_invitation_decisions().unwrap().as_slice(),
            std::slice::from_ref(&decline)
        );
        let accepted = InvitationDecision {
            version: 3,
            declined: false,
            ..decline.clone()
        };
        storage
            .merge_invitation_decisions(std::slice::from_ref(&accepted), false)
            .unwrap();
        assert!(
            !storage.invitation_decision_work().unwrap()[0].decline_owed,
            "a newer accept replaces unrequested decline intent"
        );
        let tied_decline = InvitationDecision {
            declined: true,
            ..accepted.clone()
        };
        storage
            .merge_invitation_decisions(&[tied_decline.clone(), accepted], false)
            .unwrap();
        assert_eq!(
            storage.invitation_decision("0102", &[1; 32]).unwrap(),
            Some(tied_decline.clone())
        );
        assert!(storage.invitation_decision_work().unwrap()[0].decline_owed);
        storage.lock().unwrap().execute_batch("CREATE TRIGGER refuse_invite_decision BEFORE UPDATE ON invitation_decisions BEGIN SELECT RAISE(ABORT, 'invitation intent rollback'); END").unwrap();
        let failure = storage
            .record_invitation_decision("0102", [1; 32], false)
            .unwrap_err();
        assert!(
            failure.to_string().contains("invitation intent rollback"),
            "{failure}"
        );
        assert_eq!(
            storage.invitation_decision("0102", &[1; 32]).unwrap(),
            Some(tied_decline)
        );
        assert!(storage.invitation_decision_work().unwrap()[0].decline_owed);
        assert!(storage.unsent_invitation_decisions().unwrap().is_empty());

        storage
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER refuse_invite_decision")
            .unwrap();
        let maximum = InvitationDecision {
            version: crate::MAX_SMALL_STATE_NUMBER,
            declined: false,
            ..decline
        };
        storage
            .merge_invitation_decisions(std::slice::from_ref(&maximum), false)
            .unwrap();
        storage.mark_invitation_decision_applied(&maximum).unwrap();
        storage.lock().unwrap().execute_batch("CREATE TRIGGER refuse_max_write BEFORE UPDATE ON invitation_decisions BEGIN SELECT RAISE(ABORT, 'maximum must stay unchanged'); END").unwrap();
        assert_eq!(
            storage
                .record_invitation_decision("0102", [1; 32], false)
                .unwrap(),
            maximum
        );
        assert!(
            storage
                .record_invitation_decision("0102", [1; 32], true)
                .is_err()
        );
        assert_eq!(
            storage.invitation_decision("0102", &[1; 32]).unwrap(),
            Some(maximum.clone())
        );
        assert!(storage.unsent_invitation_decisions().unwrap().is_empty());
        assert!(storage.invitation_decision_work().unwrap().is_empty());
        storage
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER refuse_max_write")
            .unwrap();
        let maximum_decline = InvitationDecision {
            declined: true,
            ..maximum
        };
        storage
            .merge_invitation_decisions(std::slice::from_ref(&maximum_decline), false)
            .unwrap();
        storage
            .invitation_decline_handed_off("0102", &[1; 32])
            .unwrap();
        storage
            .mark_invitation_decision_applied(&maximum_decline)
            .unwrap();
        assert!(
            storage
                .record_invitation_decision("0102", [1; 32], false)
                .is_err()
        );
        assert_eq!(
            storage
                .record_invitation_decision("0102", [1; 32], true)
                .unwrap(),
            maximum_decline
        );
        assert_eq!(
            storage.invitation_decision("0102", &[1; 32]).unwrap(),
            Some(maximum_decline)
        );
        assert!(storage.unsent_invitation_decisions().unwrap().is_empty());
        assert!(storage.invitation_decision_work().unwrap().is_empty());
    }
}
