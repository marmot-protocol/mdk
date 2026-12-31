//! Durable authenticated group-recovery jobs. The runtime owns expiry and retries;
//! storage never discards a pending job to admit another one.

use crate::base::connection::CachedSql;
use crate::{SqliteAccountStorage, SqliteResultExt, deserialize, serialize};
use cgka_traits::group_recovery::GroupRecoveryMessage;
use cgka_traits::storage::{StorageError, StorageResult};
use cgka_traits::transport::TransportMessage;
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use rusqlite::params;
use serde::{Deserialize, Serialize};

/// Maximum retained coordinator jobs in one account-device database.
pub const MAX_GROUP_RECOVERY_COORDINATOR_JOBS: usize = 256;
/// Maximum retained coordinator jobs for one group.
pub const MAX_GROUP_RECOVERY_COORDINATOR_JOBS_PER_GROUP: usize = 16;

/// The local account's role in an authenticated recovery handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRecoveryRole {
    /// The unusable group copy requesting a replacement Welcome.
    Recipient,
    /// The healthy administrator replacing one authenticated member leaf.
    Coordinator,
}

impl GroupRecoveryRole {
    fn as_sql(self) -> i64 {
        match self {
            Self::Recipient => 0,
            Self::Coordinator => 1,
        }
    }
}

/// Durable position in the recovery workflow, interpreted by the runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRecoveryPhase {
    /// A recipient request is pending.
    Request,
    /// A coordinator's source-bound challenge is pending.
    Challenge,
    /// A recipient's fresh KeyPackage grant is pending.
    Grant,
    /// The coordinator is publishing the replacement commit.
    Publishing,
    /// The recipient is waiting for its replacement Welcome.
    AwaitWelcome,
    /// Automatic recipient work exhausted its episode budget; retain until rearmed.
    Parked,
    /// The workflow has completed; the runtime may explicitly remove it.
    Complete,
}

/// Account-private recovery state, including the exact outbound signed artifact.
///
/// Timestamps are Unix seconds. All retained jobs count toward admission limits,
/// including expired and complete jobs, until the runtime explicitly deletes them.
/// A retained nonce binds its peer and, for recipients, its local state token.
/// Source evidence, including the leaf index, can refresh within that job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRecoveryRecord {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub role: GroupRecoveryRole,
    pub peer: MemberId,
    pub leaf_index: u32,
    /// The recipient's durable unusable-copy identity, not a wire value.
    pub local_state_token: Option<[u8; 32]>,
    pub expires_at: u64,
    pub retry_at: u64,
    pub attempts: u32,
    /// Recipient reservations across phase changes and request nonce replacement.
    pub total_attempts: u32,
    /// Canonical candidate/admin-set fingerprint last observed by the recipient.
    pub candidate_set_hash: Option<[u8; 32]>,
    /// Native epoch baseline for new local evidence, never a remote source floor.
    pub native_epoch: Option<EpochId>,
    /// Highest authenticated selected-coordinator epoch observed for this request.
    pub observed_epoch: Option<EpochId>,
    /// Remote epoch evidence has spent its one refill until local evidence or retry.
    #[serde(default)]
    pub remote_rearmed: bool,
    /// Durable reservation of a coordinator Commit, independent of request expiry.
    pub commit_started_at: Option<u64>,
    pub phase: GroupRecoveryPhase,
    /// The latest request, challenge, or source-bound grant for this job.
    pub message: GroupRecoveryMessage,
    /// Reuse these bytes until acknowledged; never regenerate a retry's wrap.
    pub outbound: Option<TransportMessage>,
    /// Links publication recovery to the existing durable evolution/fanout.
    pub commit_id: Option<MessageId>,
}

#[derive(Serialize)]
struct StoredRecoveryRef<'a> {
    version: u8,
    record: &'a GroupRecoveryRecord,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRecovery {
    version: u8,
    record: GroupRecoveryRecord,
}

fn decode(bytes: &[u8]) -> StorageResult<GroupRecoveryRecord> {
    let stored: StoredRecovery = deserialize(bytes)?;
    if stored.version != 1 {
        return Err(StorageError::Serialization(
            "unsupported group recovery record version".into(),
        ));
    }
    Ok(stored.record)
}

fn read_recovery(
    conn: &rusqlite::Connection,
    group_id: &GroupId,
    role: GroupRecoveryRole,
    request_id: &[u8; 32],
) -> StorageResult<Option<GroupRecoveryRecord>> {
    super::read_record(
        conn,
        "SELECT record FROM cgka_group_rejoin
             WHERE group_id = ?1 AND role = ?2 AND request_id = ?3",
        params![group_id.as_slice(), role.as_sql(), request_id.as_slice()],
        decode,
    )
}

impl SqliteAccountStorage {
    /// Insert or replace one recovery job atomically with capacity admission.
    ///
    /// Same-job updates remain possible at capacity. Rebinding a retained nonce's
    /// peer or recipient local state token, or inserting a different recipient
    /// nonce for the same group, returns [`StorageError::AlreadyExists`]. Coordinator
    /// capacity exhaustion returns [`StorageError::Capacity`]. Neither refusal
    /// changes existing jobs. This joins the caller's transaction when present.
    pub fn put_group_recovery(&self, record: &GroupRecoveryRecord) -> StorageResult<()> {
        if record.message.group_id != record.group_id
            || record.message.request_id != record.request_id
            || record.message.expires_at != record.expires_at
        {
            return Err(StorageError::Serialization(
                "group recovery message does not match journal identity".into(),
            ));
        }
        let bytes = serialize(&StoredRecoveryRef { version: 1, record })?;
        self.connection.with_transaction(|| {
            let connection = self.lock()?;
            if let Some(existing) = read_recovery(
                &connection,
                &record.group_id,
                record.role,
                &record.request_id,
            )? {
                if existing.peer != record.peer
                    || (record.role == GroupRecoveryRole::Recipient
                        && existing.local_state_token != record.local_state_token)
                {
                    return Err(StorageError::AlreadyExists);
                }
            } else {
                match record.role {
                    GroupRecoveryRole::Recipient => {
                        let occupied: bool = connection
                            .query_row_cached(
                                "SELECT EXISTS(SELECT 1 FROM cgka_group_rejoin
                             WHERE group_id = ?1 AND role = 0)",
                                params![record.group_id.as_slice()],
                                |row| row.get(0),
                            )
                            .storage()?;
                        if occupied {
                            return Err(StorageError::AlreadyExists);
                        }
                    }
                    GroupRecoveryRole::Coordinator => {
                        let (account, group): (i64, i64) = connection
                            .query_row_cached(
                                "SELECT COUNT(*), COALESCE(SUM(group_id = ?1), 0)
                             FROM cgka_group_rejoin WHERE role = 1",
                                params![record.group_id.as_slice()],
                                |row| Ok((row.get(0)?, row.get(1)?)),
                            )
                            .storage()?;
                        if crate::i64_to_usize(account)? >= MAX_GROUP_RECOVERY_COORDINATOR_JOBS
                            || crate::i64_to_usize(group)?
                                >= MAX_GROUP_RECOVERY_COORDINATOR_JOBS_PER_GROUP
                        {
                            return Err(StorageError::Capacity(
                                "group recovery coordinator journal is full".into(),
                            ));
                        }
                    }
                }
            }
            connection
                .execute_cached(
                    "INSERT INTO cgka_group_rejoin (group_id, role, request_id, record)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(group_id, role, request_id) DO UPDATE SET record = excluded.record",
                    params![
                        record.group_id.as_slice(),
                        record.role.as_sql(),
                        record.request_id.as_slice(),
                        bytes
                    ],
                )
                .storage()?;
            Ok(())
        })
    }

    /// Read a job by its full group, role, and nonce identity.
    pub fn group_recovery(
        &self,
        group_id: &GroupId,
        role: GroupRecoveryRole,
        request_id: &[u8; 32],
    ) -> StorageResult<Option<GroupRecoveryRecord>> {
        read_recovery(&*self.lock()?, group_id, role, request_id)
    }

    /// Read the unique recipient job (`role = 0`) for `group_id` via
    /// `cgka_group_rejoin_recipient_idx`.
    #[doc(hidden)]
    pub fn recipient_group_recovery(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<GroupRecoveryRecord>> {
        super::read_record(
            &*self.lock()?,
            "SELECT record FROM cgka_group_rejoin
             WHERE group_id = ?1 AND role = 0",
            params![group_id.as_slice()],
            decode,
        )
    }

    /// List retained recipient jobs (`role = 0`) deterministically, without
    /// loading or decoding coordinator rows.
    #[doc(hidden)]
    pub fn list_recipient_group_recoveries(&self) -> StorageResult<Vec<GroupRecoveryRecord>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare_cached(
                "SELECT record FROM cgka_group_rejoin
                 WHERE role = 0
                 ORDER BY group_id, request_id",
            )
            .storage()?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?;
        rows.map(|row| decode(&row.storage()?)).collect()
    }

    /// Count retained recipient jobs (`role = 0`).
    #[doc(hidden)]
    pub fn count_recipient_group_recoveries(&self) -> StorageResult<usize> {
        let count: i64 = self
            .lock()?
            .query_row_cached(
                "SELECT COUNT(*) FROM cgka_group_rejoin WHERE role = 0",
                [],
                |row| row.get(0),
            )
            .storage()?;
        crate::i64_to_usize(count)
    }

    /// List retained jobs deterministically, without expiring or rescheduling them.
    pub fn list_group_recoveries(&self) -> StorageResult<Vec<GroupRecoveryRecord>> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare_cached(
                "SELECT record FROM cgka_group_rejoin ORDER BY group_id, role, request_id",
            )
            .storage()?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .storage()?;
        rows.map(|row| decode(&row.storage()?)).collect()
    }

    /// Explicitly remove a job. Group deletion also cascades to all its jobs.
    pub fn delete_group_recovery(
        &self,
        group_id: &GroupId,
        role: GroupRecoveryRole,
        request_id: &[u8; 32],
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            self.lock()?
                .execute_cached(
                    "DELETE FROM cgka_group_rejoin
                 WHERE group_id = ?1 AND role = ?2 AND request_id = ?3",
                    params![group_id.as_slice(), role.as_sql(), request_id.as_slice()],
                )
                .storage()?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqlCipherKey;
    use crate::base::test_support::{gid, member_id, mid, sample_group};
    use cgka_traits::engine::KeyPackage;
    use cgka_traits::group_recovery::{GroupRecoveryBody, GroupRecoverySource};
    use cgka_traits::storage::{GroupStorage, StorageProvider};
    use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportSource};
    use cgka_traits::types::EpochId;

    fn record(group: u8, nonce: u8, role: GroupRecoveryRole) -> GroupRecoveryRecord {
        GroupRecoveryRecord {
            group_id: gid(group),
            request_id: [nonce; 32],
            role,
            peer: member_id(7),
            leaf_index: 9,
            local_state_token: Some([3; 32]),
            expires_at: u64::MAX,
            retry_at: 1_800_000_123,
            attempts: 4,
            total_attempts: 19,
            candidate_set_hash: Some([41; 32]),
            native_epoch: Some(EpochId(17)),
            observed_epoch: Some(EpochId(23)),
            remote_rearmed: true,
            commit_started_at: Some(1_800_000_000),
            phase: GroupRecoveryPhase::Request,
            message: GroupRecoveryMessage {
                group_id: gid(group),
                request_id: [nonce; 32],
                expires_at: u64::MAX,
                body: GroupRecoveryBody::Request {
                    device_key_hash: [23; 32],
                },
            },
            outbound: Some(TransportMessage {
                id: mid(11),
                payload: (0..=255).collect(),
                timestamp: Timestamp(1_800_000_000),
                causal_deps: vec![mid(10)],
                source: TransportSource("opaque-transport".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: member_id(7),
                },
            }),
            commit_id: Some(mid(12)),
        }
    }

    #[test]
    fn group_recovery_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recovery.sqlite");
        let key = SqlCipherKey::raw([0x81; 32]);
        let mut expected = record(1, 1, GroupRecoveryRole::Recipient);
        let source = GroupRecoverySource {
            epoch: EpochId(23),
            epoch_authenticator_hash: [21; 32],
            leaf_index: 9,
            leaf_hash: [22; 32],
            device_key_hash: [23; 32],
            coordinator_key_hash: [24; 32],
        };
        let phases = [
            (
                GroupRecoveryPhase::Request,
                GroupRecoveryBody::Request {
                    device_key_hash: [23; 32],
                },
            ),
            (
                GroupRecoveryPhase::Challenge,
                GroupRecoveryBody::Challenge {
                    source: source.clone(),
                },
            ),
            (
                GroupRecoveryPhase::Grant,
                GroupRecoveryBody::Grant {
                    source: source.clone(),
                    key_package: KeyPackage::with_source_event_id(vec![31, 0, 255], mid(32)),
                    device_signature: vec![33; 64],
                },
            ),
            (
                GroupRecoveryPhase::Parked,
                GroupRecoveryBody::Challenge { source },
            ),
        ];
        for (phase, mut body) in phases {
            let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
            if let GroupRecoveryBody::Challenge { source }
            | GroupRecoveryBody::Grant { source, .. } = &mut body
            {
                source.epoch = EpochId(24);
                source.leaf_index = 10;
                expected.leaf_index = source.leaf_index;
            }
            expected.phase = phase;
            expected.message.body = body;
            expected.retry_at += 27;
            expected.attempts += 1;
            store.put_group_recovery(&expected).unwrap();
            store.close().unwrap();
            let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
            let stored = reopened
                .group_recovery(&gid(1), GroupRecoveryRole::Recipient, &[1; 32])
                .unwrap()
                .unwrap();
            assert_eq!(stored, expected);
            // KeyPackage equality intentionally ignores transport provenance;
            // persistence must retain it too, including the Welcome routing link.
            assert_eq!(serialize(&stored).unwrap(), serialize(&expected).unwrap());
            assert_eq!(
                stored.outbound.as_ref().unwrap().payload,
                (0..=255).collect::<Vec<u8>>()
            );
            assert_eq!(
                reopened.list_group_recoveries().unwrap(),
                vec![expected.clone()]
            );
            reopened.close().unwrap();
        }
    }

    #[test]
    fn group_recovery_identity() {
        for (role, peer, token) in [
            (GroupRecoveryRole::Recipient, member_id(8), Some([3; 32])),
            (GroupRecoveryRole::Coordinator, member_id(8), None),
            (GroupRecoveryRole::Recipient, member_id(7), Some([4; 32])),
            (GroupRecoveryRole::Recipient, member_id(7), None),
        ] {
            let store = SqliteAccountStorage::in_memory().unwrap();
            store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
            let mut initial = record(1, 1, role);
            if role == GroupRecoveryRole::Coordinator {
                initial.local_state_token = None;
            }
            store.put_group_recovery(&initial).unwrap();
            let mut rebound = initial.clone();
            rebound.peer = peer;
            rebound.local_state_token = token;
            rebound.phase = GroupRecoveryPhase::Complete;
            rebound.retry_at = 0;
            rebound.attempts = 0;
            rebound.total_attempts = 0;
            rebound.outbound = None;
            rebound.commit_id = None;
            assert!(matches!(
                store.put_group_recovery(&rebound),
                Err(StorageError::AlreadyExists)
            ));
            let retained = store
                .group_recovery(&initial.group_id, role, &initial.request_id)
                .unwrap()
                .unwrap();
            // Compare the complete durable record, including exact carrier bytes
            // and retry evidence, rather than only the conflicting identity.
            assert_eq!(serialize(&retained).unwrap(), serialize(&initial).unwrap());
        }
    }

    #[test]
    fn group_recovery_isolation() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        for group in 1..=2 {
            store.put_group(&sample_group(gid(group), 0, 0)).unwrap();
            for role in [GroupRecoveryRole::Recipient, GroupRecoveryRole::Coordinator] {
                let mut job = record(group, 1, role);
                store.put_group_recovery(&job).unwrap();
                job.attempts = 10;
                job.expires_at = 0;
                job.message.expires_at = 0;
                store.put_group_recovery(&job).unwrap();
                assert_eq!(
                    store.group_recovery(&gid(group), role, &[1; 32]).unwrap(),
                    Some(job)
                );
            }
        }
        assert_eq!(store.list_group_recoveries().unwrap().len(), 4);
        let before = store.list_group_recoveries().unwrap();
        assert!(matches!(
            store.put_group_recovery(&record(1, 2, GroupRecoveryRole::Recipient)),
            Err(StorageError::AlreadyExists)
        ));
        assert_eq!(store.list_group_recoveries().unwrap(), before);
        store
            .delete_group_recovery(&gid(1), GroupRecoveryRole::Recipient, &[1; 32])
            .unwrap();
        assert!(
            store
                .group_recovery(&gid(1), GroupRecoveryRole::Coordinator, &[1; 32])
                .unwrap()
                .is_some()
        );
        store.delete_group(&gid(1)).unwrap();
        assert_eq!(store.list_group_recoveries().unwrap().len(), 2);
        assert!(
            store
                .list_group_recoveries()
                .unwrap()
                .iter()
                .all(|job| job.group_id == gid(2))
        );
        assert!(
            store
                .put_group_recovery(&record(3, 1, GroupRecoveryRole::Recipient))
                .is_err()
        );
        assert_eq!(store.list_group_recoveries().unwrap().len(), 2);
    }

    #[test]
    fn group_recovery_capacity() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        for group in 1..=17 {
            store.put_group(&sample_group(gid(group), 0, 0)).unwrap();
        }
        for group in 1..=16 {
            for nonce in 0..16 {
                store
                    .put_group_recovery(&record(group, nonce, GroupRecoveryRole::Coordinator))
                    .unwrap();
            }
            let before = store.list_group_recoveries().unwrap();
            assert!(matches!(
                store.put_group_recovery(&record(group, 16, GroupRecoveryRole::Coordinator)),
                Err(StorageError::Capacity(_))
            ));
            assert_eq!(store.list_group_recoveries().unwrap(), before);
        }
        let mut existing = record(1, 0, GroupRecoveryRole::Coordinator);
        existing.phase = GroupRecoveryPhase::Challenge;
        existing.retry_at += 55;
        existing.leaf_index = 10;
        existing.message.body = GroupRecoveryBody::Challenge {
            source: GroupRecoverySource {
                epoch: EpochId(24),
                epoch_authenticator_hash: [31; 32],
                leaf_index: existing.leaf_index,
                leaf_hash: [32; 32],
                device_key_hash: [23; 32],
                coordinator_key_hash: [24; 32],
            },
        };
        store.put_group_recovery(&existing).unwrap();
        assert_eq!(
            store
                .group_recovery(&gid(1), existing.role, &existing.request_id)
                .unwrap(),
            Some(existing)
        );
        let before = store.list_group_recoveries().unwrap();
        assert!(matches!(
            store.put_group_recovery(&record(17, 1, GroupRecoveryRole::Coordinator)),
            Err(StorageError::Capacity(_))
        ));
        assert_eq!(store.list_group_recoveries().unwrap(), before);
        store
            .put_group_recovery(&record(17, 1, GroupRecoveryRole::Recipient))
            .unwrap();
        store
            .delete_group_recovery(&gid(1), GroupRecoveryRole::Coordinator, &[0; 32])
            .unwrap();
        store
            .put_group_recovery(&record(17, 1, GroupRecoveryRole::Coordinator))
            .unwrap();
        assert_eq!(store.list_group_recoveries().unwrap().len(), 257);
    }

    #[test]
    fn group_recovery_race_capacity() {
        use std::sync::{Arc, Barrier};

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("concurrent-recovery.sqlite");
        let key = SqlCipherKey::raw([0x82; 32]);
        let first = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let second = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        first.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        for nonce in 0..12 {
            first
                .put_group_recovery(&record(1, nonce, GroupRecoveryRole::Coordinator))
                .unwrap();
        }
        let barrier = Arc::new(Barrier::new(8));
        let writers: Vec<_> = (12..20)
            .map(|nonce| {
                let store = if nonce % 2 == 0 {
                    first.clone()
                } else {
                    second.clone()
                };
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    match store.put_group_recovery(&record(
                        1,
                        nonce,
                        GroupRecoveryRole::Coordinator,
                    )) {
                        Ok(()) => true,
                        Err(StorageError::Capacity(_)) => false,
                        Err(error) => panic!("unexpected journal admission error: {error}"),
                    }
                })
            })
            .collect();
        let accepted = writers
            .into_iter()
            .map(|writer| usize::from(writer.join().unwrap()))
            .sum::<usize>();
        assert_eq!(accepted, 4);
        assert_eq!(first.list_group_recoveries().unwrap().len(), 16);
        assert_eq!(second.list_group_recoveries().unwrap().len(), 16);
        first.close().unwrap();
        second.close().unwrap();
    }

    #[test]
    fn group_recovery_rollback() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let initial = record(1, 1, GroupRecoveryRole::Recipient);
        store.put_group_recovery(&initial).unwrap();
        let result: StorageResult<()> = store.with_transaction(|storage| {
            let mut updated = initial.clone();
            updated.phase = GroupRecoveryPhase::AwaitWelcome;
            updated.outbound = None;
            storage.put_group_recovery(&updated)?;
            let coordinator = record(1, 1, GroupRecoveryRole::Coordinator);
            storage.put_group_recovery(&coordinator)?;
            assert_eq!(storage.list_group_recoveries()?, vec![updated, coordinator]);
            storage.delete_group(&gid(1))?;
            assert!(matches!(
                storage.get_group(&gid(1)),
                Err(StorageError::NotFound)
            ));
            assert!(storage.list_group_recoveries()?.is_empty());
            Err(StorageError::Backend(
                "intentional transaction abort".into(),
            ))
        });
        assert!(
            matches!(&result, Err(StorageError::Backend(detail)) if detail == "intentional transaction abort"),
            "{result:?}"
        );
        assert_eq!(store.get_group(&gid(1)).unwrap().epoch, EpochId(0));
        assert_eq!(store.list_group_recoveries().unwrap(), vec![initial]);
    }

    #[test]
    fn group_recovery_bad_row() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
        let mut job = record(1, 1, GroupRecoveryRole::Recipient);
        job.message.request_id = [2; 32];
        assert!(matches!(
            store.put_group_recovery(&job),
            Err(StorageError::Serialization(_))
        ));
        assert!(store.list_group_recoveries().unwrap().is_empty());
        job.message.request_id = job.request_id;
        store.put_group_recovery(&job).unwrap();
        let unknown = serialize(&StoredRecoveryRef {
            version: 2,
            record: &job,
        })
        .unwrap();
        store
            .lock()
            .unwrap()
            .execute("UPDATE cgka_group_rejoin SET record = ?1", params![unknown])
            .unwrap();
        assert!(matches!(
            store.group_recovery(&gid(1), job.role, &job.request_id),
            Err(StorageError::Serialization(_))
        ));
        assert!(matches!(
            store.list_group_recoveries(),
            Err(StorageError::Serialization(_))
        ));
    }

    #[test]
    fn recipient_group_recovery_queries_ignore_coordinator_rows() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        for group in 1..=3 {
            store.put_group(&sample_group(gid(group), 0, 0)).unwrap();
        }
        let recipient_1 = record(1, 10, GroupRecoveryRole::Recipient);
        let coordinator_1 = record(1, 11, GroupRecoveryRole::Coordinator);
        let coordinator_2 = record(2, 20, GroupRecoveryRole::Coordinator);
        let recipient_3 = record(3, 30, GroupRecoveryRole::Recipient);
        for row in [&recipient_1, &coordinator_1, &coordinator_2, &recipient_3] {
            store.put_group_recovery(row).unwrap();
        }
        assert_eq!(
            store.recipient_group_recovery(&gid(1)).unwrap(),
            Some(recipient_1.clone())
        );
        assert_eq!(store.recipient_group_recovery(&gid(2)).unwrap(), None);
        assert_eq!(
            store.recipient_group_recovery(&gid(3)).unwrap(),
            Some(recipient_3.clone())
        );
        assert_eq!(store.count_recipient_group_recoveries().unwrap(), 2);
        assert_eq!(
            store.list_recipient_group_recoveries().unwrap(),
            vec![recipient_1, recipient_3]
        );
    }
}
