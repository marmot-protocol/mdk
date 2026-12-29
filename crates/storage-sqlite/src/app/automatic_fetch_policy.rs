//! Durable, account-scoped automatic fetch policy and explicit trusted-sender
//! allowlist (mdk#4225, mdk#2512). Strictly private to the local account DB.

use crate::{SqliteAppStorage, SqliteResultExt, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, params};

fn invalid(msg: &str) -> StorageError {
    StorageError::Serialization(msg.to_owned())
}

/// Per-category network rule for automatic fetches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum AutoFetchNetworkRule {
    Never = 0,
    UnmeteredOnly = 1,
    Always = 2,
}

impl AutoFetchNetworkRule {
    pub fn allows(self, network: RuntimeNetworkClass) -> bool {
        match network {
            RuntimeNetworkClass::Unknown
            | RuntimeNetworkClass::Offline
            | RuntimeNetworkClass::Restricted => false,
            RuntimeNetworkClass::Metered => matches!(self, Self::Always),
            RuntimeNetworkClass::Unmetered => {
                matches!(self, Self::UnmeteredOnly | Self::Always)
            }
        }
    }

    fn from_sql(value: i64) -> StorageResult<Self> {
        match value {
            0 => Ok(Self::Never),
            1 => Ok(Self::UnmeteredOnly),
            2 => Ok(Self::Always),
            _ => Err(invalid("invalid automatic fetch network rule")),
        }
    }
}

/// Which group members' attachments/avatars may be fetched automatically.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum AutoFetchSenderAudience {
    #[default]
    AllMembers = 0,
    TrustedOnly = 1,
}

impl AutoFetchSenderAudience {
    fn from_sql(value: i64) -> StorageResult<Self> {
        match value {
            0 => Ok(Self::AllMembers),
            1 => Ok(Self::TrustedOnly),
            _ => Err(invalid("invalid automatic fetch sender audience")),
        }
    }
}

/// Which hosts automatic fetches may contact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum AutoFetchHostPolicy {
    /// Automatic encrypted-attachment fetches dial only deployment-trusted media
    /// servers; sender-chosen attachment locators are tried only on explicit tap.
    /// For `RemoteImage` avatars under `AllMembers`, arbitrary HTTPS hosts are
    /// allowed by default for accepted chats, members of accepted chats, Nostr
    /// follows, the account's own picture, trusted senders and explicitly tapped
    /// owners. For other owners, the initial URL must match a deployment-trusted
    /// origin. Each redirect must reach a trusted origin or keep the current
    /// host's registrable domain, scheme and port.
    #[default]
    TrustedServersOnly = 0,
    /// Legacy/interop opt-in: automatic fetches may fall back to sender-chosen locators.
    AllowSenderLocators = 1,
}

impl AutoFetchHostPolicy {
    fn from_sql(value: i64) -> StorageResult<Self> {
        match value {
            0 => Ok(Self::TrustedServersOnly),
            1 => Ok(Self::AllowSenderLocators),
            _ => Err(invalid("invalid automatic fetch host policy")),
        }
    }
}

/// Runtime-only OS network classification reported by the host.
/// Never persisted to disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum RuntimeNetworkClass {
    #[default]
    Unknown = 0,
    Offline = 1,
    Metered = 2,
    Unmetered = 3,
    /// OS high-security mode (e.g., iOS/macOS Lockdown Mode, R9): denies all automatic fetches.
    Restricted = 4,
}

/// Typed reason an attachment transfer is in `AttachmentTransferState::PolicyBlocked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum PolicyBlockReason {
    NetworkOrCategory = 0,
    UntrustedSender = 1,
    UntrustedHost = 2,
    SizeLimit = 3,
    Disabled = 4,
}

/// Durable, account-scoped automatic fetch policy persisted in SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AutomaticFetchPolicy {
    pub images: AutoFetchNetworkRule,
    pub videos: AutoFetchNetworkRule,
    pub audio: AutoFetchNetworkRule,
    pub files: AutoFetchNetworkRule,
    pub remote_avatars: AutoFetchNetworkRule,
    pub sender_audience: AutoFetchSenderAudience,
    pub host_policy: AutoFetchHostPolicy,
}

impl Default for AutomaticFetchPolicy {
    fn default() -> Self {
        Self {
            images: AutoFetchNetworkRule::Always,
            videos: AutoFetchNetworkRule::UnmeteredOnly,
            audio: AutoFetchNetworkRule::Always,
            files: AutoFetchNetworkRule::Never,
            remote_avatars: AutoFetchNetworkRule::Always,
            sender_audience: AutoFetchSenderAudience::AllMembers,
            host_policy: AutoFetchHostPolicy::TrustedServersOnly,
        }
    }
}

impl AutomaticFetchPolicy {
    /// Category mask `[images, videos, audio, files]` for the given runtime network class.
    pub fn allowed_categories(self, network: RuntimeNetworkClass) -> [bool; 4] {
        [
            self.images.allows(network),
            self.videos.allows(network),
            self.audio.allows(network),
            self.files.allows(network),
        ]
    }
}

/// Canonicalize a 32-byte hex public key (lowercase 64 hex chars).
pub fn canonical_fetch_sender_pubkey(public_key: &str) -> StorageResult<String> {
    let trimmed = public_key.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid trusted fetch sender public key"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

impl SqliteAppStorage {
    /// Read the account's durable automatic fetch policy, falling back to
    /// [`AutomaticFetchPolicy::default`] when no override has been saved.
    pub fn automatic_fetch_policy(&self) -> StorageResult<AutomaticFetchPolicy> {
        let row = self.connection.with_read_only(|conn| {
            conn.query_row(
                "SELECT images, videos, audio, files, remote_avatars, sender_audience, host_policy
                     FROM automatic_fetch_policy WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .storage()
        })?;
        match row {
            Some((images, videos, audio, files, remote_avatars, sender_audience, host_policy)) => {
                Ok(AutomaticFetchPolicy {
                    images: AutoFetchNetworkRule::from_sql(images)?,
                    videos: AutoFetchNetworkRule::from_sql(videos)?,
                    audio: AutoFetchNetworkRule::from_sql(audio)?,
                    files: AutoFetchNetworkRule::from_sql(files)?,
                    remote_avatars: AutoFetchNetworkRule::from_sql(remote_avatars)?,
                    sender_audience: AutoFetchSenderAudience::from_sql(sender_audience)?,
                    host_policy: AutoFetchHostPolicy::from_sql(host_policy)?,
                })
            }
            None => Ok(AutomaticFetchPolicy::default()),
        }
    }

    /// Persist the account's durable automatic fetch policy, pause active
    /// automatic attachment work, and re-admit eligible `UntrustedHost`-parked
    /// rows when `host_policy == AllowSenderLocators` in one transaction so
    /// concurrent attempt settlement cannot observe the new policy before
    /// in-flight rows are marked `permission_paused = 1`.
    pub fn set_automatic_fetch_policy(
        &self,
        policy: &AutomaticFetchPolicy,
        now: u64,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute(
                "INSERT INTO automatic_fetch_policy(
                     id, images, videos, audio, files, remote_avatars, sender_audience, host_policy, updated_at
                 ) VALUES(1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                     images = excluded.images,
                     videos = excluded.videos,
                     audio = excluded.audio,
                     files = excluded.files,
                     remote_avatars = excluded.remote_avatars,
                     sender_audience = excluded.sender_audience,
                     host_policy = excluded.host_policy,
                     updated_at = excluded.updated_at",
                params![
                    policy.images as i64,
                    policy.videos as i64,
                    policy.audio as i64,
                    policy.files as i64,
                    policy.remote_avatars as i64,
                    policy.sender_audience as i64,
                    policy.host_policy as i64,
                    u64_to_i64(now)?,
                ],
            )
            .storage()?;
            drop(conn);
            if policy.host_policy == AutoFetchHostPolicy::AllowSenderLocators {
                self.park_attachments_awaiting_copy()?;
            }
            self.pause_automatic_attachments(now)?;
            if policy.host_policy == AutoFetchHostPolicy::AllowSenderLocators {
                self.resume_untrusted_host_attachments(now)?;
            }
            Ok(())
        })
    }

    /// List all explicitly trusted sender pubkeys for this account, sorted ascending.
    pub fn trusted_fetch_senders(&self) -> StorageResult<Vec<String>> {
        self.connection.with_read_only(|conn| {
            let mut stmt = conn
                .prepare_cached("SELECT public_key FROM trusted_fetch_senders ORDER BY public_key")
                .storage()?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .storage()?
                .collect::<Result<Vec<_>, _>>()
                .storage()?;
            Ok(rows)
        })
    }

    /// Check whether `public_key` is in this account's explicit trusted-sender allowlist.
    /// Malformed or empty keys fail closed (`false`).
    pub fn is_trusted_fetch_sender(&self, public_key: &str) -> StorageResult<bool> {
        let Ok(canonical) = canonical_fetch_sender_pubkey(public_key) else {
            return Ok(false);
        };
        self.connection.with_read_only(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM trusted_fetch_senders WHERE public_key = ?1)",
                [canonical],
                |r| r.get(0),
            )
            .storage()
        })
    }

    /// Add (`trusted = true`) or remove (`trusted = false`) a sender pubkey.
    /// Returns whether membership changed.
    pub fn set_trusted_fetch_sender(
        &self,
        public_key: &str,
        trusted: bool,
        now: u64,
    ) -> StorageResult<bool> {
        let canonical = canonical_fetch_sender_pubkey(public_key)?;
        let changed = if trusted {
            self.lock()?
                .execute(
                    "INSERT OR IGNORE INTO trusted_fetch_senders(public_key, created_at) VALUES(?1, ?2)",
                    params![canonical, u64_to_i64(now)?],
                )
                .storage()?
        } else {
            self.lock()?
                .execute(
                    "DELETE FROM trusted_fetch_senders WHERE public_key = ?1",
                    [canonical],
                )
                .storage()?
        };
        Ok(changed > 0)
    }

    /// Clear all explicitly trusted sender pubkeys for this account.
    /// Returns whether any entries were removed.
    pub fn clear_trusted_fetch_senders(&self) -> StorageResult<bool> {
        let deleted = self
            .lock()?
            .execute("DELETE FROM trusted_fetch_senders", [])
            .storage()?;
        Ok(deleted > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    #[test]
    fn automatic_fetch_policy_defaults_and_round_trip() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();

        let default_policy = app.automatic_fetch_policy().unwrap();
        assert_eq!(default_policy, AutomaticFetchPolicy::default());
        assert_eq!(default_policy.images, AutoFetchNetworkRule::Always);
        assert_eq!(default_policy.videos, AutoFetchNetworkRule::UnmeteredOnly);
        assert_eq!(default_policy.audio, AutoFetchNetworkRule::Always);
        assert_eq!(default_policy.files, AutoFetchNetworkRule::Never);
        assert_eq!(default_policy.remote_avatars, AutoFetchNetworkRule::Always);
        assert_eq!(
            default_policy.sender_audience,
            AutoFetchSenderAudience::AllMembers
        );
        assert_eq!(
            default_policy.host_policy,
            AutoFetchHostPolicy::TrustedServersOnly
        );

        let custom = AutomaticFetchPolicy {
            images: AutoFetchNetworkRule::UnmeteredOnly,
            videos: AutoFetchNetworkRule::Never,
            audio: AutoFetchNetworkRule::UnmeteredOnly,
            files: AutoFetchNetworkRule::Always,
            remote_avatars: AutoFetchNetworkRule::Never,
            sender_audience: AutoFetchSenderAudience::TrustedOnly,
            host_policy: AutoFetchHostPolicy::AllowSenderLocators,
        };
        app.set_automatic_fetch_policy(&custom, 1234).unwrap();
        assert_eq!(app.automatic_fetch_policy().unwrap(), custom);
    }

    #[test]
    fn network_rule_matrix_respects_all_runtime_classes() {
        for class in [
            RuntimeNetworkClass::Unknown,
            RuntimeNetworkClass::Offline,
            RuntimeNetworkClass::Restricted,
        ] {
            assert!(!AutoFetchNetworkRule::Never.allows(class));
            assert!(!AutoFetchNetworkRule::UnmeteredOnly.allows(class));
            assert!(!AutoFetchNetworkRule::Always.allows(class));
        }

        assert!(!AutoFetchNetworkRule::Never.allows(RuntimeNetworkClass::Metered));
        assert!(!AutoFetchNetworkRule::UnmeteredOnly.allows(RuntimeNetworkClass::Metered));
        assert!(AutoFetchNetworkRule::Always.allows(RuntimeNetworkClass::Metered));

        assert!(!AutoFetchNetworkRule::Never.allows(RuntimeNetworkClass::Unmetered));
        assert!(AutoFetchNetworkRule::UnmeteredOnly.allows(RuntimeNetworkClass::Unmetered));
        assert!(AutoFetchNetworkRule::Always.allows(RuntimeNetworkClass::Unmetered));
    }

    #[test]
    fn trusted_fetch_senders_crud_and_validation() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();

        assert!(app.trusted_fetch_senders().unwrap().is_empty());

        let alice_upper = "AA".repeat(32);
        let alice = "aa".repeat(32);
        let bob = "bb".repeat(32);

        assert!(
            app.set_trusted_fetch_sender(&alice_upper, true, 10)
                .unwrap()
        );
        let nonhex = format!("{}g", &alice[..63]);
        for malformed in ["", "not-hex", &alice[..63], &nonhex] {
            assert!(
                matches!(app.set_trusted_fetch_sender(malformed, true, 11), Err(StorageError::Serialization(reason)) if reason == "invalid trusted fetch sender public key")
            );
            assert!(!app.is_trusted_fetch_sender(malformed).unwrap());
            assert_eq!(
                app.trusted_fetch_senders().unwrap(),
                std::slice::from_ref(&alice)
            );
        }
        assert!(!app.set_trusted_fetch_sender(&alice, true, 11).unwrap());
        assert!(app.is_trusted_fetch_sender(&alice).unwrap());
        assert!(app.is_trusted_fetch_sender(&alice_upper).unwrap());
        assert!(!app.is_trusted_fetch_sender(&bob).unwrap());

        assert!(app.set_trusted_fetch_sender(&bob, true, 12).unwrap());
        assert_eq!(
            app.trusted_fetch_senders().unwrap(),
            vec![alice.clone(), bob.clone()]
        );

        assert!(app.set_trusted_fetch_sender(&alice, false, 13).unwrap());
        assert!(!app.set_trusted_fetch_sender(&alice, false, 14).unwrap());
        assert!(!app.is_trusted_fetch_sender(&alice).unwrap());
        assert_eq!(app.trusted_fetch_senders().unwrap(), vec![bob]);

        assert!(app.clear_trusted_fetch_senders().unwrap());
        assert!(!app.clear_trusted_fetch_senders().unwrap());
        assert!(app.trusted_fetch_senders().unwrap().is_empty());
    }
}
