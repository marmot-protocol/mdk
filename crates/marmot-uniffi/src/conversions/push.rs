//! Push-platform, push-registration, and group-push debug FFI conversions.

use marmot_app::{
    GroupPushDebugInfo, GroupPushTokenDebugEntry, LocalPushRegistrationDebug, PushPlatform,
    PushRegistration, PushRegistrationShareOutcome, PushRegistrationShareStatus,
    PushRegistrationSyncResult, PushServerKemConfig,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::discriminant;

    #[test]
    fn push_platforms_keep_both_host_and_native_choices() {
        for (host, expected) in [
            (PushPlatformFfi::Apns, PushPlatform::Apns),
            (PushPlatformFfi::Fcm, PushPlatform::Fcm),
        ] {
            assert_eq!(PushPlatform::from(host), expected);
        }
        for (native, expected) in [
            (PushPlatform::Apns, PushPlatformFfi::Apns),
            (PushPlatform::Fcm, PushPlatformFfi::Fcm),
        ] {
            assert_eq!(
                discriminant(&PushPlatformFfi::from(native)),
                discriminant(&expected)
            );
        }
    }

    #[test]
    fn pending_push_share_is_distinct_from_complete() {
        for (native, expected) in [
            (
                PushRegistrationShareStatus::Complete,
                PushRegistrationShareStatusFfi::Complete,
            ),
            (
                PushRegistrationShareStatus::Pending,
                PushRegistrationShareStatusFfi::Pending,
            ),
        ] {
            assert_eq!(
                discriminant(&PushRegistrationShareStatusFfi::from(native)),
                discriminant(&expected)
            );
        }
    }

    #[test]
    fn push_server_kem_config_converts_cleanly() {
        let native = PushServerKemConfig {
            server_pubkey_hex: "aa".repeat(32),
            server_kem_pk: vec![0x42; 1216],
            server_key_id_hex: "0123456789abcdef".to_owned(),
            updated_at_ms: 1_735_680_000_000,
        };
        let ffi = PushServerKemConfigFfi::from(native.clone());
        assert_eq!(ffi.server_pubkey_hex, native.server_pubkey_hex);
        assert_eq!(ffi.server_kem_pk, native.server_kem_pk);
        assert_eq!(ffi.server_key_id_hex, native.server_key_id_hex);
        assert_eq!(ffi.updated_at_ms, native.updated_at_ms);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PushServerKemConfigFfi {
    pub server_pubkey_hex: String,
    pub server_kem_pk: Vec<u8>,
    pub server_key_id_hex: String,
    pub updated_at_ms: i64,
}

impl From<PushServerKemConfig> for PushServerKemConfigFfi {
    fn from(value: PushServerKemConfig) -> Self {
        Self {
            server_pubkey_hex: value.server_pubkey_hex,
            server_kem_pk: value.server_kem_pk,
            server_key_id_hex: value.server_key_id_hex,
            updated_at_ms: value.updated_at_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum PushPlatformFfi {
    Apns,
    Fcm,
}

impl From<PushPlatform> for PushPlatformFfi {
    fn from(value: PushPlatform) -> Self {
        match value {
            PushPlatform::Apns => Self::Apns,
            PushPlatform::Fcm => Self::Fcm,
        }
    }
}

impl From<PushPlatformFfi> for PushPlatform {
    fn from(value: PushPlatformFfi) -> Self {
        match value {
            PushPlatformFfi::Apns => Self::Apns,
            PushPlatformFfi::Fcm => Self::Fcm,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PushRegistrationFfi {
    pub account_ref: String,
    pub account_id_hex: String,
    pub platform: PushPlatformFfi,
    pub token_fingerprint: String,
    pub server_pubkey_hex: String,
    pub relay_hint: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub last_shared_at_ms: Option<i64>,
}

impl From<PushRegistration> for PushRegistrationFfi {
    fn from(value: PushRegistration) -> Self {
        Self {
            account_ref: value.account_ref,
            account_id_hex: value.account_id_hex,
            platform: value.platform.into(),
            token_fingerprint: value.token_fingerprint,
            server_pubkey_hex: value.server_pubkey_hex,
            relay_hint: value.relay_hint,
            created_at_ms: value.created_at_ms,
            updated_at_ms: value.updated_at_ms,
            last_shared_at_ms: value.last_shared_at_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum PushRegistrationShareStatusFfi {
    Complete,
    Pending,
}

impl From<PushRegistrationShareStatus> for PushRegistrationShareStatusFfi {
    fn from(value: PushRegistrationShareStatus) -> Self {
        match value {
            PushRegistrationShareStatus::Complete => Self::Complete,
            PushRegistrationShareStatus::Pending => Self::Pending,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PushRegistrationShareOutcomeFfi {
    pub status: PushRegistrationShareStatusFfi,
    pub attempted_groups: u32,
    pub succeeded_groups: u32,
    pub failed_groups: u32,
    pub pending_groups: u32,
}

impl From<PushRegistrationShareOutcome> for PushRegistrationShareOutcomeFfi {
    fn from(value: PushRegistrationShareOutcome) -> Self {
        Self {
            status: value.status.into(),
            attempted_groups: value.attempted_groups,
            succeeded_groups: value.succeeded_groups,
            failed_groups: value.failed_groups,
            pending_groups: value.pending_groups,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PushRegistrationSyncResultFfi {
    pub registration: PushRegistrationFfi,
    pub share: PushRegistrationShareOutcomeFfi,
}

impl From<PushRegistrationSyncResult> for PushRegistrationSyncResultFfi {
    fn from(value: PushRegistrationSyncResult) -> Self {
        Self {
            registration: value.registration.into(),
            share: value.share.into(),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct LocalPushRegistrationDebugFfi {
    pub registered: bool,
    pub shareable: bool,
    pub local_notifications_enabled: bool,
    pub native_push_enabled: bool,
    pub local_leaf_index: Option<u32>,
    pub local_token_cached: bool,
}

impl From<LocalPushRegistrationDebug> for LocalPushRegistrationDebugFfi {
    fn from(value: LocalPushRegistrationDebug) -> Self {
        Self {
            registered: value.registered,
            shareable: value.shareable,
            local_notifications_enabled: value.local_notifications_enabled,
            native_push_enabled: value.native_push_enabled,
            local_leaf_index: value.local_leaf_index,
            local_token_cached: value.local_token_cached,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupPushTokenDebugEntryFfi {
    pub member_id_hex: String,
    pub leaf_index: u32,
    pub platform: PushPlatformFfi,
    pub token_fingerprint: String,
    pub server_pubkey_hex: String,
    pub has_relay_hint: bool,
    pub active_leaf: bool,
    pub member_matches_active_leaf: bool,
    pub is_local_member: bool,
    pub updated_at_ms: i64,
}

impl From<GroupPushTokenDebugEntry> for GroupPushTokenDebugEntryFfi {
    fn from(value: GroupPushTokenDebugEntry) -> Self {
        Self {
            member_id_hex: value.member_id_hex,
            leaf_index: value.leaf_index,
            platform: value.platform.into(),
            token_fingerprint: value.token_fingerprint,
            server_pubkey_hex: value.server_pubkey_hex,
            has_relay_hint: value.has_relay_hint,
            active_leaf: value.active_leaf,
            member_matches_active_leaf: value.member_matches_active_leaf,
            is_local_member: value.is_local_member,
            updated_at_ms: value.updated_at_ms,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupPushDebugInfoFfi {
    pub total_token_count: u32,
    pub active_token_count: u32,
    pub stale_token_count: u32,
    pub missing_relay_hint_count: u32,
    pub last_token_list_updated_at_ms: Option<i64>,
    pub local_registration: LocalPushRegistrationDebugFfi,
    pub tokens: Vec<GroupPushTokenDebugEntryFfi>,
}

impl From<GroupPushDebugInfo> for GroupPushDebugInfoFfi {
    fn from(value: GroupPushDebugInfo) -> Self {
        Self {
            total_token_count: value.total_token_count,
            active_token_count: value.active_token_count,
            stale_token_count: value.stale_token_count,
            missing_relay_hint_count: value.missing_relay_hint_count,
            last_token_list_updated_at_ms: value.last_token_list_updated_at_ms,
            local_registration: value.local_registration.into(),
            tokens: value.tokens.into_iter().map(Into::into).collect(),
        }
    }
}
