//! Which messages may notify: the account's switches, and each chat's mute and
//! mode. Turning native push on or off also moves this device's registration,
//! so `push::registration` does that.
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, bool_i64, unix_now_ms};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, TransactionBehavior, params, types::Type};

/// Whether a stored per-chat mute row is effective at `now_ms`.
///
/// Missing rows are unmuted, `NULL` means an indefinite mute, and finite
/// mutes expire exactly at their stored boundary.
pub(crate) fn chat_mute_is_effective(
    row_exists: bool,
    muted_until_ms: Option<i64>,
    now_ms: i64,
) -> bool {
    row_exists && muted_until_ms.is_none_or(|until| until > now_ms)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountNotificationSettings {
    pub account_label: String,
    pub account_id_hex: String,
    pub local_notifications_enabled: bool,
    pub native_push_enabled: bool,
}

/// Which messages in a chat may notify (mdk#4318). Independent of mute: a
/// mute silences the chat whatever its mode, and changing the mode never
/// touches the mute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccountChatNotificationMode {
    /// Every message may notify. A chat with no stored mode has this one.
    #[default]
    All,
    /// Only messages that mention this account directly may notify, plus a
    /// `RemovedFromGroup` notice when this account is removed from the
    /// group. A mute still silences it.
    DirectMentionsOnly,
}

impl AccountChatNotificationMode {
    fn to_db(self) -> i64 {
        match self {
            Self::All => 0,
            Self::DirectMentionsOnly => 1,
        }
    }

    /// Fails closed: an unknown value (corruption, or a downgrade after a
    /// newer mode) is a read error, not a silent widening to `All`.
    fn from_db(value: i64, column: usize) -> rusqlite::Result<Self> {
        match value {
            0 => Ok(Self::All),
            1 => Ok(Self::DirectMentionsOnly),
            other => Err(rusqlite::Error::FromSqlConversionFailure(
                column,
                Type::Integer,
                format!("unknown chat notification mode {other}").into(),
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountChatNotificationSettings {
    pub group_id_hex: String,
    pub muted: bool,
    pub muted_until_ms: Option<i64>,
    /// When the mute last changed; the mode's changes do not move it.
    pub updated_at_ms: i64,
    pub mode: AccountChatNotificationMode,
}

impl SqliteAppStorage {
    pub fn notification_settings(
        &self,
        account_label: &str,
        account_id_hex: &str,
    ) -> StorageResult<AccountNotificationSettings> {
        let conn = self.lock()?;
        ensure_notice_settings(&conn, account_label, account_id_hex)?;
        read_notice_settings(&conn, account_label)
    }

    /// Read committed settings and their matching database revision.
    /// Initializes defaults when missing. Caller-owned transactions are rejected
    /// so uncommitted settings cannot enter a notification cache.
    pub fn notification_policy_snapshot(
        &self,
        account_label: &str,
        account_id_hex: &str,
    ) -> StorageResult<(AccountNotificationSettings, u64)> {
        let mut conn = self.lock()?;
        if !conn.is_autocommit() {
            return Err(StorageError::Backend(
                "notification snapshot requires no caller-owned transaction".into(),
            ));
        }
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .storage()?;
        ensure_notice_settings(&tx, account_label, account_id_hex)?;
        let settings = read_notice_settings(&tx, account_label)?;
        // COMMIT lets other connections write, so capture the revision first.
        let revision = self.notification_revision();
        tx.commit().storage()?;
        Ok((settings, revision))
    }

    pub fn set_local_notifications_enabled(
        &self,
        account_label: &str,
        account_id_hex: &str,
        enabled: bool,
    ) -> StorageResult<AccountNotificationSettings> {
        self.ensure_notification_settings(account_label, account_id_hex)?;
        self.lock()?
            .execute_cached(
                "UPDATE notification_settings
                 SET local_notifications_enabled = ?2, updated_at_ms = ?3
                 WHERE account_label = ?1",
                params![account_label, bool_i64(enabled), unix_now_ms()],
            )
            .storage()?;
        self.notification_settings(account_label, account_id_hex)
    }

    /// Read a chat's mute and mode by any id of its `ReInit` chain. Both come
    /// from the chain's head, where the setters write, and `group_id_hex` in
    /// the result is that head.
    pub fn chat_notification_settings(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.chat_notification_settings_at(group_id_hex, unix_now_ms())
    }

    pub fn chat_notification_settings_at(
        &self,
        group_id_hex: &str,
        now_ms: i64,
    ) -> StorageResult<AccountChatNotificationSettings> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        // One statement, so the `ReInit` head, the mute and the mode come from
        // one snapshot. The setters write to the head of the chat's lineage, so
        // a predecessor id reads the head's rows too.
        let (head, row, mode) = self
            .lock()?
            .query_row_cached(
                "WITH RECURSIVE walk(g) AS (
                     SELECT ?1
                     UNION SELECT c.successor_group_id_hex
                     FROM app_group_reinit_continuity AS c
                     JOIN walk ON c.predecessor_group_id_hex = walk.g
                 )
                 SELECT chat.id, mute.group_id_hex IS NOT NULL, mute.muted_until_ms,
                        mute.updated_at_ms,
                        (SELECT mode FROM chat_notification_modes WHERE group_id_hex = chat.id)
                 FROM (SELECT coalesce(
                     (SELECT g FROM walk WHERE NOT EXISTS (
                         SELECT 1 FROM app_group_reinit_continuity AS next
                         WHERE next.predecessor_group_id_hex = walk.g
                     ) LIMIT 1),
                     ?1
                 ) AS id) AS chat
                 LEFT JOIN chat_notification_settings AS mute ON mute.group_id_hex = chat.id",
                params![group_id_hex.as_ref()],
                |row| {
                    let head = row.get::<_, String>(0)?;
                    let mute = row
                        .get::<_, bool>(1)?
                        .then(|| -> rusqlite::Result<_> {
                            Ok((row.get::<_, Option<i64>>(2)?, row.get::<_, i64>(3)?))
                        })
                        .transpose()?;
                    let mode = row
                        .get::<_, Option<i64>>(4)?
                        .map(|mode| AccountChatNotificationMode::from_db(mode, 4))
                        .transpose()?
                        .unwrap_or_default();
                    Ok((head, mute, mode))
                },
            )
            .storage()?;
        // Missing rows are unmuted. `None` means "muted forever", so the
        // absent-row default must be a timestamp that is already expired.
        let row_exists = row.is_some();
        let (muted_until_ms, updated_at_ms) = row.unwrap_or((Some(0), 0));
        Ok(AccountChatNotificationSettings {
            group_id_hex: head,
            muted: chat_mute_is_effective(row_exists, muted_until_ms, now_ms),
            muted_until_ms,
            updated_at_ms,
            mode,
        })
    }

    fn update_chat_notification_setting(
        &self,
        group_id_hex: &str,
        write: impl FnOnce(&Connection, &str) -> StorageResult<()>,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.connection.with_transaction(|| {
            let head = {
                let conn = self.lock()?;
                let head =
                    crate::app::reinit_lineage::resolve_reinit_head_hex_tx(&conn, group_id_hex)?;
                write(&conn, &head)?;
                head
            };
            self.chat_notification_settings(&head)
        })
    }

    /// Mute a chat, by any id of its `ReInit` chain: the head is resolved in
    /// the write's transaction, so a stitch cannot leave the mute on a hidden
    /// predecessor.
    pub fn set_chat_muted(
        &self,
        group_id_hex: &str,
        muted_until_ms: Option<i64>,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.update_chat_notification_setting(group_id_hex, |conn, head| {
            conn.execute_cached(
                "INSERT INTO chat_notification_settings (
                    group_id_hex, muted_until_ms, updated_at_ms
                 )
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(group_id_hex) DO UPDATE SET
                    muted_until_ms = excluded.muted_until_ms,
                    updated_at_ms = excluded.updated_at_ms",
                params![head, muted_until_ms, unix_now_ms()],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Unmute a chat, by any id of its `ReInit` chain, as [`Self::set_chat_muted`].
    pub fn clear_chat_muted(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.update_chat_notification_setting(group_id_hex, |conn, head| {
            conn.execute_cached(
                "DELETE FROM chat_notification_settings WHERE group_id_hex = ?1",
                params![head],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Set a chat's notification mode, by any id of its `ReInit` chain, as
    /// [`Self::set_chat_muted`]. `All` is stored as mode 0 rather than deleted,
    /// so it wins a later upstream `ReInit` stitch; a chat with no row also
    /// reads as `All`. The mute is left as it is.
    pub fn set_chat_notification_mode(
        &self,
        group_id_hex: &str,
        mode: AccountChatNotificationMode,
    ) -> StorageResult<AccountChatNotificationSettings> {
        self.update_chat_notification_setting(group_id_hex, |conn, head| {
            // An explicit `All` keeps its row so a later upstream `ReInit`
            // stitch cannot replace it with a predecessor's mode.
            conn.execute_cached(
                "INSERT INTO chat_notification_modes (group_id_hex, mode)
                 VALUES (?1, ?2)
                 ON CONFLICT(group_id_hex) DO UPDATE SET mode = excluded.mode",
                params![head, mode.to_db()],
            )
            .storage()?;
            Ok(())
        })
    }

    pub(super) fn ensure_notification_settings(
        &self,
        account_label: &str,
        account_id_hex: &str,
    ) -> StorageResult<()> {
        let conn = self.lock()?;
        ensure_notice_settings(&conn, account_label, account_id_hex)
    }
}

fn ensure_notice_settings(
    conn: &Connection,
    account_label: &str,
    account_id_hex: &str,
) -> StorageResult<()> {
    conn.execute_cached(
        "INSERT INTO notification_settings (
            account_label, account_id_hex, local_notifications_enabled,
            native_push_enabled, updated_at_ms
         )
         VALUES (?1, ?2, 1, 0, ?3)
         ON CONFLICT(account_label) DO UPDATE SET
            account_id_hex = excluded.account_id_hex",
        params![account_label, account_id_hex, unix_now_ms()],
    )
    .storage()?;
    Ok(())
}

fn read_notice_settings(
    conn: &Connection,
    account_label: &str,
) -> StorageResult<AccountNotificationSettings> {
    conn.query_row_cached(
        "SELECT account_label, account_id_hex, local_notifications_enabled,
                native_push_enabled
         FROM notification_settings
         WHERE account_label = ?1",
        params![account_label],
        |row| {
            Ok(AccountNotificationSettings {
                account_label: row.get(0)?,
                account_id_hex: row.get(1)?,
                local_notifications_enabled: row.get::<_, i64>(2)? != 0,
                native_push_enabled: row.get::<_, i64>(3)? != 0,
            })
        },
    )
    .storage()
}
