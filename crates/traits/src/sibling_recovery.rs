//! Shared domain types and canonical grant TBS encoding for trusted
//! device-group sibling chat recovery (`kind 479`, `marmot-protocol/marmot#574`,
//! `marmot-protocol/mdk#5252`).
//!
//! Sibling recovery uses its own canonical `SiblingRecoveryGrantTBS` binary
//! preimage (distinct from `#2672`'s `group_recovery_grant_bytes`), isolating
//! usable-copy self-requested replacement from ordinary `kind 461` sibling
//! Welcomes (D72).

use crate::app_components::{DeviceSlotId, encode_quic_varint};
use crate::engine::SendResult;
use crate::error::PeelerError;
use crate::types::{EpochId, GroupId, MessageId};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Marmot device-group app-payload kind for sibling chat recovery
/// (`marmot-protocol/marmot#574`, `marmot-protocol/mdk#5252`).
pub const KIND_SIBLING_RECOVERY: u64 = 479;

/// Normative wire version (`"v": 1`) for `kind 479` sibling recovery messages.
pub const SIBLING_RECOVERY_WIRE_VERSION: u64 = 1;

/// Maximum UTF-8 JSON byte length accepted for `probe`, `offer`, and `grant`
/// (`128 KiB`).
pub const MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES: usize = 128 * 1024;

/// Maximum UTF-8 JSON byte length accepted for a `kind 479` `recovery_welcome`
/// envelope.
pub const MAX_SIBLING_RECOVERY_BODY_BYTES: usize = 256 * 1024;

/// Maximum raw MLS `group_id` byte length (`1..=1,024`).
pub const MAX_SIBLING_RECOVERY_GROUP_ID_BYTES: usize = 1024;

/// Maximum decoded `grant.key_package` TLS byte length (`1..=32,768`).
pub const MAX_SIBLING_RECOVERY_KEY_PACKAGE_BYTES: usize = 32 * 1024;

/// Maximum canonical JSON integer accepted by `kind 479` (`2^53 - 1`).
pub const MAX_SIBLING_RECOVERY_JSON_INTEGER: u64 = (1_u64 << 53) - 1;

/// Maximum `expires_at - now` a sender may set on `probe`, `offer`, or `grant`
/// (seconds).
pub const SIBLING_RECOVERY_MAX_SEND_TTL_SECS: u64 = 600;

/// Maximum `expires_at - now` a receiver may accept on `probe`, `offer`, or
/// `grant` (`600` s + `60` s clock skew).
pub const SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS: u64 = 660;

/// Minimum required margin between `grant.expires_at` and
/// `grant.key_package`'s `Lifetime.not_after` (`24` hours).
pub const SIBLING_RECOVERY_KEY_PACKAGE_MIN_MARGIN_SECS: u64 = 86_400;

/// Maximum published KeyPackage `Lifetime` span (`not_after - not_before`,
/// 84 days + 1 hour = `7,261,200` seconds).
pub const MAX_SIBLING_RECOVERY_KEY_PACKAGE_LIFETIME_SECS: u64 = 7_261_200;

/// NUL-terminated 33-byte domain separation prefix for
/// `SiblingRecoveryGrantTBS` (`features/sibling-recovery.md`).
pub const SIBLING_RECOVERY_GRANT_TBS_DOMAIN: &[u8; 33] = b"marmot/sibling-recovery/grant/v1\0";

/// Maximum public `(coordinator_key_hash, key_package_ref)` pairs carried
/// forward across timeout supersessions of grants that retained the same chat
/// leaf signing key (`marmot#574`).
pub const MAX_RETAINED_SIBLING_RECOVERY_SUPERSEDED_PAIRS: usize = 32;

/// Encode canonical `SiblingRecoveryGrantTBS` using the Marmot binary profile
/// (QUIC varint length prefixes):
///
/// ```text
/// domain[33] || group_id<1..1024> || request_id[32] || expires_at (u64 BE)
/// || coordinator_slot[32] || old_device_key_hash[32] || coordinator_key_hash[32]
/// || key_package_tls<1..32768>
/// ```
pub fn sibling_recovery_grant_tbs(
    group_id: &GroupId,
    request_id: &[u8; 32],
    expires_at: u64,
    coordinator_slot: &DeviceSlotId,
    old_device_key_hash: &[u8; 32],
    coordinator_key_hash: &[u8; 32],
    key_package_tls: &[u8],
) -> Result<Vec<u8>, PeelerError> {
    let gid = group_id.as_slice();
    if gid.is_empty() || gid.len() > MAX_SIBLING_RECOVERY_GROUP_ID_BYTES {
        return Err(PeelerError::Malformed(
            "invalid sibling recovery group_id length".into(),
        ));
    }
    if expires_at > MAX_SIBLING_RECOVERY_JSON_INTEGER {
        return Err(PeelerError::Malformed(
            "sibling recovery expires_at exceeds canonical JSON integer bound".into(),
        ));
    }
    if key_package_tls.is_empty() || key_package_tls.len() > MAX_SIBLING_RECOVERY_KEY_PACKAGE_BYTES
    {
        return Err(PeelerError::Malformed(
            "invalid sibling recovery key_package length".into(),
        ));
    }
    let mut out = Vec::with_capacity(
        SIBLING_RECOVERY_GRANT_TBS_DOMAIN.len()
            + 2
            + gid.len()
            + 32
            + 8
            + 32
            + 32
            + 32
            + 4
            + key_package_tls.len(),
    );
    out.extend_from_slice(SIBLING_RECOVERY_GRANT_TBS_DOMAIN);
    encode_quic_varint(gid.len() as u64, &mut out)
        .map_err(|_| PeelerError::Malformed("sibling recovery group_id varint".into()))?;
    out.extend_from_slice(gid);
    out.extend_from_slice(request_id);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.extend_from_slice(coordinator_slot);
    out.extend_from_slice(old_device_key_hash);
    out.extend_from_slice(coordinator_key_hash);
    encode_quic_varint(key_package_tls.len() as u64, &mut out)
        .map_err(|_| PeelerError::Malformed("sibling recovery key_package varint".into()))?;
    out.extend_from_slice(key_package_tls);
    Ok(out)
}

/// Why a coordinating sibling cannot serve a sibling recovery probe or grant now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryIneligibleReason {
    /// Device groups never heal themselves through sibling recovery.
    DeviceGroupForbidden,
    /// This coordinator's copy is terminal (removed, disbanded, or reinitialized).
    GroupTerminal,
    /// This coordinator's copy is halted `Unrecoverable`.
    GroupUnrecoverable,
    /// This coordinator's copy is not `Stable`, has pending commits/proposals,
    /// unresolved convergence inputs, or a terminal transition in flight.
    GroupUnsettled,
    /// Legacy-profile group cannot be healed under strict current-profile cutover.
    LegacyProfile,
    /// The chat does not require `marmot.group.account-devices.v1` and this
    /// coordinator is not an active group admin.
    RequiresAdminAuthority,
    /// The requesting sibling self-removed from this chat and has not rejoined.
    SelfRemovedSibling,
    /// The requesting sibling's slot is not an active/inactive roster device
    /// or its exact leaf signing key is not a unique active non-self leaf in
    /// the settled tree.
    NotActiveLeaf,
    /// This coordinator is not a live member of the chat.
    NotMember,
}

impl SiblingRecoveryIneligibleReason {
    /// Stable, privacy-safe snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceGroupForbidden => "device_group_forbidden",
            Self::GroupTerminal => "group_terminal",
            Self::GroupUnrecoverable => "group_unrecoverable",
            Self::GroupUnsettled => "group_unsettled",
            Self::LegacyProfile => "legacy_profile",
            Self::RequiresAdminAuthority => "requires_admin_authority",
            Self::SelfRemovedSibling => "self_removed_sibling",
            Self::NotActiveLeaf => "not_active_leaf",
            Self::NotMember => "not_member",
        }
    }
}

impl fmt::Display for SiblingRecoveryIneligibleReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of a coordinating sibling evaluating a `kind 479` `probe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SiblingRecoveryProbeEvaluation {
    /// Coordinator is settled, authorized, and observes the requester's exact
    /// unique active leaf signing key in its settled MLS tree.
    Eligible {
        /// Coordinator's settled canonical MLS epoch (informational; not pinned in `grant`).
        epoch: EpochId,
        /// `SHA-256` of coordinator's `epoch_authenticator` at `epoch`.
        epoch_authenticator_hash: [u8; 32],
        /// `SHA-256` of coordinator's own active chat `LeafNode.signature_key`.
        coordinator_key_hash: [u8; 32],
        /// True iff the probe carried a non-null `(epoch, epoch_authenticator_hash)`
        /// equal to this coordinator's settled tip (no commit needed).
        already_converged: bool,
        /// True iff authenticated non-self-account activity exists on this
        /// coordinator's settled canonical branch strictly above `probe.epoch`
        /// (or anywhere on its settled canonical branch when `probe.epoch` is `None`).
        corroborated_by_other_account: bool,
    },
    /// Coordinator cannot serve this probe.
    Ineligible {
        reason: SiblingRecoveryIneligibleReason,
    },
}

/// Outcome of a coordinator staging a sibling recovery `grant` commit.
#[derive(Debug)]
pub enum SiblingRecoveryStageOutcome {
    /// Atomic `RecoverMembers` commit staged and ready to publish.
    Staged(Box<SendResult>),
    /// Requester's probed `(epoch, epoch_authenticator_hash)` already matches
    /// the coordinator's settled state; zero Commit and zero Welcome produced.
    AlreadyConverged,
    /// Usable-copy offer reported `corroborated_by_other_account == true`, but
    /// recomputing corroboration against the actual Commit parent yielded
    /// `false`; refused without staging or publishing any Commit (`marmot#574`).
    CorroborationLost,
    /// Coordinator is no longer eligible to serve this grant.
    Ineligible(SiblingRecoveryIneligibleReason),
}

/// Caller options when signing and persisting a requester-side `kind 479`
/// sibling recovery `grant` (`marmot#574`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SiblingRecoveryGrantOptions {
    /// `offer.corroborated_by_other_account` from the chosen offer.
    pub offer_corroborated: bool,
    /// Whether the user explicitly confirmed this grant before signing
    /// (pre-confirmed usable-copy grant).
    pub user_confirmed: bool,
    /// Explicit caller confirmation to supersede an expired active grant that
    /// retained the same chat leaf signing key (`retained_signer == true`).
    pub confirm_supersede_retained_signer: bool,
    /// Whether the caller's probe-time durable baseline was already dirtied
    /// before grant signing (for example by an intervening same-epoch local
    /// chat send). Never reset on grant signing: when `true`, automatic
    /// (non-confirmed) grant signing is refused and a user-confirmed grant
    /// records `baseline_intact = false` so installation still requires fresh
    /// explicit confirmation (`marmot#574`).
    pub probe_baseline_broken: bool,
}

/// Public `(coordinator_key_hash, key_package_ref)` pair carried forward from
/// a superseded sibling recovery grant that retained the same
/// `old_device_key_hash` for this chat (`marmot#574`).
///
/// Identifies a late Commit-first replacement for that superseded grant so the
/// requester does not mistake it for an unrelated removal, while never
/// authorizing installation of the superseded Welcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedSiblingRecoveryPair {
    pub coordinator_key_hash: [u8; 32],
    pub key_package_ref: Vec<u8>,
}

/// Durable requester-side active `kind 479` sibling recovery grant for one
/// `group_id` (`marmot#574`, `mdk#5252`).
///
/// Persisted outside snapshots in `cgka_sibling_recovery_grants` (at most one
/// row per `group_id`) until installation, `kp_not_after`, explicit local
/// discard, explicit Welcome refusal, timeout supersession, or unrelated
/// removal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSiblingRecoveryGrant {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub requester_slot: DeviceSlotId,
    pub coordinator_slot: DeviceSlotId,
    pub coordinator_key_hash: [u8; 32],
    pub old_device_key_hash: [u8; 32],
    pub key_package_ref: Vec<u8>,
    /// `Some(epoch)` for a usable (`Stable`) copy probe; `None` for an
    /// `Unrecoverable` copy probe.
    pub probe_epoch: Option<EpochId>,
    /// SHA-256 of the requester's `epoch_authenticator` at probe time.
    pub probe_local_state_token: [u8; 32],
    /// Whether the copy was `Unrecoverable` at probe time.
    pub probe_unrecoverable: bool,
    /// `grant.expires_at` (coordinator staging deadline and timeout
    /// supersession threshold; never rejects a valid late Welcome).
    pub grant_expires_at: u64,
    /// `grant.key_package`'s `Lifetime.not_after` (authoritative Welcome
    /// install and private-key retention deadline).
    pub kp_not_after: u64,
    /// Whether `grant.key_package` retained `old_device_key_hash`'s signing key.
    pub retained_signer: bool,
    /// `offer.corroborated_by_other_account` from the chosen offer.
    pub offer_corroborated: bool,
    /// Whether the user explicitly confirmed this grant before signing.
    pub user_confirmed: bool,
    /// Whether the user cancelled this grant without discarding the chat copy.
    /// Private keys stay intact until `kp_not_after` and fresh confirmation is
    /// required if `recovery_welcome` arrives.
    pub cancelled: bool,
    /// True once Commit-first delivery applied the selected atomic replacement
    /// Commit matching this active grant's `(coordinator_key_hash, key_package_ref)`.
    pub covered_by_active_commit: bool,
    /// True once Commit-first delivery applied a selected atomic replacement
    /// Commit matching one of `retained_superseded_pairs`.
    pub covered_by_retained_pair: bool,
    /// True once a matching `recovery_welcome` for this active grant was
    /// observed and held (`PendingSettlement`) while the local copy was
    /// unsettled, so timeout supersession remains refused across settlement
    /// and restart (`marmot#574`).
    #[serde(default)]
    pub matching_welcome_observed: bool,
    /// True while no intervening change broke the probe baseline outside the
    /// Commit-first active-grant exception.
    pub baseline_intact: bool,
    /// Carried-forward public pairs from superseded grants that retained the
    /// same `old_device_key_hash` for this chat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retained_superseded_pairs: Vec<RetainedSiblingRecoveryPair>,
}

/// Requester-side expectation for an outstanding self-signed sibling recovery
/// `grant`, checked before admitting a `recovery_welcome`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedSiblingRecoveryGrant {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    /// Requester's own roster `SlotId` (must match `recovery_welcome.to`).
    pub requester_slot: DeviceSlotId,
    /// SHA-256 of the requester's `epoch_authenticator` when the grant was signed.
    pub local_state_token: [u8; 32],
    /// SHA-256 of the requester's old chat `LeafNode.signature_key`.
    pub old_device_key_hash: [u8; 32],
    pub coordinator_slot: DeviceSlotId,
    /// SHA-256 of the chosen coordinator's active chat `LeafNode.signature_key`.
    pub coordinator_key_hash: [u8; 32],
    pub key_package_ref: Vec<u8>,
    pub expires_at: u64,
    /// Whether the chosen coordinator's `offer` established non-self-account
    /// corroboration above the requester's probed epoch.
    pub corroborated_by_other_account: bool,
    /// True only when local requester checks allow automatic installation
    /// (subject to `recovery_welcome.corroborated_by_other_account` and engine
    /// `group_authored_mutation == Some(false)` checks).
    pub allow_auto_install: bool,
}

/// Outcome of admitting a `kind 479` `recovery_welcome` on the requester.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiblingRecoveryJoinOutcome {
    /// Replacement Welcome installed atomically (consuming the private
    /// KeyPackage, retiring superseded commits/proposals, preserving history,
    /// admission metadata, and sibling `SelfRemove` records, resetting
    /// `join_epoch = 0`, and updating `local_copy_install_epoch`).
    Installed { group_id: GroupId },
    /// Usable copy required explicit user confirmation: stored as a
    /// `PendingWelcome` rejoin offer without consuming the active copy or
    /// private KeyPackage, ready for `confirm_group_rejoin`.
    AwaitingConfirmation {
        group_id: GroupId,
        welcome_id: MessageId,
        local_state_token: [u8; 32],
    },
    /// Copy is currently `PendingPublish`, `Merging`, or `Recovering`: held
    /// without mutating state, consuming `grant.key_package`, or discarding
    /// `active_grant`, ready to retry once settled (`marmot#574`).
    PendingSettlement { group_id: GroupId },
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn ineligible_reasons_have_stable_snake_case_names_and_round_trip() {
        let all = [
            (
                SiblingRecoveryIneligibleReason::DeviceGroupForbidden,
                "device_group_forbidden",
            ),
            (
                SiblingRecoveryIneligibleReason::GroupTerminal,
                "group_terminal",
            ),
            (
                SiblingRecoveryIneligibleReason::GroupUnrecoverable,
                "group_unrecoverable",
            ),
            (
                SiblingRecoveryIneligibleReason::GroupUnsettled,
                "group_unsettled",
            ),
            (
                SiblingRecoveryIneligibleReason::LegacyProfile,
                "legacy_profile",
            ),
            (
                SiblingRecoveryIneligibleReason::RequiresAdminAuthority,
                "requires_admin_authority",
            ),
            (
                SiblingRecoveryIneligibleReason::SelfRemovedSibling,
                "self_removed_sibling",
            ),
            (
                SiblingRecoveryIneligibleReason::NotActiveLeaf,
                "not_active_leaf",
            ),
            (SiblingRecoveryIneligibleReason::NotMember, "not_member"),
        ];
        for (reason, expected) in all {
            assert_eq!(reason.as_str(), expected);
            assert_eq!(reason.to_string(), expected);
            let encoded = serde_json::to_string(&reason).unwrap();
            assert_eq!(encoded, format!("\"{expected}\""));
            assert_eq!(
                serde_json::from_str::<SiblingRecoveryIneligibleReason>(&encoded).unwrap(),
                reason
            );
        }
    }

    #[test]
    fn sibling_recovery_grant_tbs_matches_normative_spec_vectors() {
        let group_id = GroupId::new(hex::decode("000102030405060708090a0b0c0d0e0f").unwrap());
        let request_id = [0x11_u8; 32];
        let expires_at = 1_798_560_000_u64;
        let coordinator_slot = [0xaa_u8; 32];
        let coordinator_key_hash = [0x55_u8; 32];
        let key_package_tls = hex::decode("deadbeef").unwrap();

        // 0x0001 (Ed25519) vector from features/sibling-recovery.md#test-vectors
        let ed25519_old_key_hash: [u8; 32] =
            hex::decode("f7b7676c94df7e8fd9998e38f9fff04d8588b00d1801764e3f1877a3feae4477")
                .unwrap()
                .try_into()
                .unwrap();
        let tbs_0001 = sibling_recovery_grant_tbs(
            &group_id,
            &request_id,
            expires_at,
            &coordinator_slot,
            &ed25519_old_key_hash,
            &coordinator_key_hash,
            &key_package_tls,
        )
        .unwrap();
        assert_eq!(tbs_0001.len(), 191);
        assert_eq!(
            hex::encode(Sha256::digest(&tbs_0001)),
            "a06e6dc7abaa3edd1e3a4b589f1b45153b07be0dceed6f682ce394a9d895cbf8"
        );

        // 0x0020 (Pure FIPS 204 ML-DSA-44) vector from features/sibling-recovery.md#test-vectors
        let mldsa44_old_key_hash: [u8; 32] =
            hex::decode("40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee")
                .unwrap()
                .try_into()
                .unwrap();
        let tbs_0020 = sibling_recovery_grant_tbs(
            &group_id,
            &request_id,
            expires_at,
            &coordinator_slot,
            &mldsa44_old_key_hash,
            &coordinator_key_hash,
            &key_package_tls,
        )
        .unwrap();
        assert_eq!(tbs_0020.len(), 191);
        assert_eq!(
            hex::encode(Sha256::digest(&tbs_0020)),
            "a759581f8bdb1ea664b9380fd9e9f1ecbc10ad6a9d3ad2bf6520b9001f1b49e6"
        );

        // Bounds enforcement
        assert!(
            sibling_recovery_grant_tbs(
                &GroupId::new(Vec::new()),
                &request_id,
                expires_at,
                &coordinator_slot,
                &ed25519_old_key_hash,
                &coordinator_key_hash,
                &key_package_tls,
            )
            .is_err()
        );
        assert!(
            sibling_recovery_grant_tbs(
                &GroupId::new(vec![0xab; MAX_SIBLING_RECOVERY_GROUP_ID_BYTES + 1]),
                &request_id,
                expires_at,
                &coordinator_slot,
                &ed25519_old_key_hash,
                &coordinator_key_hash,
                &key_package_tls,
            )
            .is_err()
        );
        assert!(
            sibling_recovery_grant_tbs(
                &group_id,
                &request_id,
                MAX_SIBLING_RECOVERY_JSON_INTEGER + 1,
                &coordinator_slot,
                &ed25519_old_key_hash,
                &coordinator_key_hash,
                &key_package_tls,
            )
            .is_err()
        );
        assert!(
            sibling_recovery_grant_tbs(
                &group_id,
                &request_id,
                expires_at,
                &coordinator_slot,
                &ed25519_old_key_hash,
                &coordinator_key_hash,
                &[],
            )
            .is_err()
        );
        assert!(
            sibling_recovery_grant_tbs(
                &group_id,
                &request_id,
                expires_at,
                &coordinator_slot,
                &ed25519_old_key_hash,
                &coordinator_key_hash,
                &vec![0xcd; MAX_SIBLING_RECOVERY_KEY_PACKAGE_BYTES + 1],
            )
            .is_err()
        );
    }
}
