//! Pre-compromise peer post-quantum key pinning (mdk#4157;
//! `account-identity-proof-v3.md`, "Pre-compromise peer pinning").
//!
//! A `0x8011` proof protects an account against a live `secp256k1` forger
//! only if peers remember the account's `ML-DSA-44` key from before. An
//! account's devices share one key only once the seed reaches them over a
//! post-quantum device group (mdk#4174); until then each shows its own, and
//! nothing a peer sees tells a sibling's key from a substituted one. So this
//! device pins each peer account to a set of keys (marmot#562): every key it
//! verifies for the account in its first observation of it (one KeyPackage
//! selection or one group's leaves), then:
//!
//! - **KeyPackages.** A selected KeyPackage whose key is outside the set, or
//!   that has no `0x8011` while pinned, is not used and raises an alert. An
//!   account left with none reports `MemberResolutionStatus::InvalidKeyPackage`,
//!   or, under the atomic policy, fails the call with
//!   `AppError::PeerPqKeyUnconfirmed`.
//! - **Invites.** Accepting an invite whose group holds such a leaf is
//!   refused with `AppError::PeerPqKeyUnconfirmed` until the user confirms
//!   the key. The invite stays pending, and is judged on the group's leaves
//!   as they stand.
//! - **Commits.** A Commit is applied as always; a leaf it adds or replaces
//!   with a key outside the set, or without the `0x8011` it carried, raises
//!   an alert naming the group and leaf, until the leaf goes.
//!
//! Confirming adds the key seen to the set; dismissing hides the alert and
//! keeps the set. A key a leaf moves off to another key of the set, as a
//! device does when it takes the account's seed, leaves the set once no
//! scanned leaf carries it. A group that is no longer live here (left,
//! removed, disbanded or replaced by a ReInit) drops its alerts and scanned
//! leaves. This account's own leaves are never pinned. The pins, alerts and
//! scanned leaves live in storage-sqlite (`app::peer_pq_keys`).

use cgka_traits::GroupId;
use cgka_traits::app_components::{ML_DSA_44_PUBLIC_KEY_LEN, pq_pubkey_hash};
use cgka_traits::engine::{GroupEvent, KeyPackage};
use sha2::{Digest, Sha256};
use storage_sqlite::{GroupPqKeyScan, PeerPqKeyLeaf, PqKeyHash};

use super::AppClient;
use crate::{AppError, MemberResolutionOutcome, MemberResolutionStatus, unix_now_seconds};

const TRACE_TARGET: &str = "marmot_app::client::peer_pq_keys";

/// Where a [`PeerPqKeyAlert`]'s key was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerPqKeyAlertSource {
    /// A KeyPackage selected to invite the account. It was not used.
    KeyPackage,
    /// A leaf of a group this device was invited to. Accepting the invite
    /// is refused until the key is confirmed.
    Welcome,
    /// A leaf a Commit added or replaced in a group this device is in.
    Commit,
}

/// A peer account seen with a post-quantum key outside those this device
/// pinned for it, or without `0x8011` while pinned: a possible key
/// substitution or downgrade, a contact who lost their key, or another of
/// the contact's devices that does not hold its account's key yet.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerPqKeyAlert {
    pub account_id_hex: String,
    /// SHA-256 of the key seen, lowercase hex; `None` when the KeyPackage or
    /// leaf carried no `0x8011`.
    pub observed_pq_key_hash_hex: Option<String>,
    /// SHA-256 of the key most recently pinned for the account, lowercase
    /// hex. The account may have other pinned keys: one per device seen at
    /// first contact, and each the user confirmed. `None` once no key is
    /// pinned.
    pub pinned_pq_key_hash_hex: Option<String>,
    /// The group the leaf is in; `None` for a KeyPackage.
    pub group_id_hex: Option<String>,
    pub leaf_index: Option<u32>,
    pub source: PeerPqKeyAlertSource,
    pub first_seen_at: u64,
}

/// The key of `pq_pubkey`, if it is one.
pub(super) fn key_hash(pq_pubkey: Option<&[u8]>) -> Option<PqKeyHash> {
    let key: &[u8; ML_DSA_44_PUBLIC_KEY_LEN] = pq_pubkey?.try_into().ok()?;
    Some(pq_pubkey_hash(key))
}

fn parse_key_hash(hex_hash: Option<&str>) -> Result<Option<PqKeyHash>, AppError> {
    hex_hash
        .map(|value| {
            let bytes = hex::decode(value.trim())?;
            PqKeyHash::try_from(bytes.as_slice())
                .map_err(|_| AppError::Hex(hex::FromHexError::InvalidStringLength))
        })
        .transpose()
}

impl AppClient {
    /// `group_id`'s leaves of accounts other than this one. Fails when the
    /// group is not live here.
    fn peer_pq_leaves(&self, group_id: &GroupId) -> Result<Vec<PeerPqKeyLeaf>, AppError> {
        let own = self.runtime.self_id();
        Ok(self
            .runtime
            .group_member_pq_keys(group_id, None)?
            .into_iter()
            .filter(|leaf| leaf.member_id != own)
            .map(|leaf| PeerPqKeyLeaf {
                leaf_index: leaf.leaf_index,
                account_id_hex: hex::encode(leaf.member_id.as_slice()),
                pq_key_hash: key_hash(leaf.pq_pubkey.as_deref()),
                incarnation_epoch: leaf.incarnation_epoch,
                signature_key_hash: Sha256::digest(&leaf.signature_key).into(),
            })
            .collect())
    }

    /// Scan the groups a batch the engine applied joined, created or
    /// changed, and forget those it ended here. A failure is logged: the
    /// next change rescans.
    pub(crate) fn note_peer_pq_keys(&mut self, effects: &marmot_session::AccountDeviceEffects) {
        let mut scans: Vec<(GroupId, GroupPqKeyScan)> = Vec::new();
        for event in &effects.events {
            let (group_id, scan) = match event {
                // A copy restored after it ended was forgotten then, so
                // every leaf in it is checked as new, like a join.
                GroupEvent::GroupJoined { group_id, .. }
                | GroupEvent::LocalGroupCopyRestored { group_id, .. } => {
                    (group_id, GroupPqKeyScan::Join)
                }
                GroupEvent::GroupCreated { group_id }
                | GroupEvent::EpochChanged { group_id, .. }
                | GroupEvent::CommitRolledBack { group_id, .. }
                | GroupEvent::GroupStateInvalidated { group_id, .. }
                | GroupEvent::GroupStateRevalidated { group_id, .. }
                | GroupEvent::GroupStateChanged { group_id, .. }
                | GroupEvent::LocalGroupCopyTerminated { group_id, .. } => {
                    (group_id, GroupPqKeyScan::Commit)
                }
                _ => continue,
            };
            match scans.iter_mut().find(|(seen, _)| seen == group_id) {
                Some((_, earlier)) if scan == GroupPqKeyScan::Join => *earlier = scan,
                Some(_) => {}
                None => scans.push((group_id.clone(), scan)),
            }
        }
        for (group_id, scan) in scans {
            if let Err(error) = self.scan_group_pq_keys(&group_id, scan) {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "note_peer_pq_keys",
                    error_kind = error.privacy_safe_kind(),
                    "could not check a group's post-quantum keys against the pins"
                );
            }
        }
    }

    fn scan_group_pq_keys(
        &mut self,
        group_id: &GroupId,
        scan: GroupPqKeyScan,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        // A copy that ended here keeps no conflicts: its leaves never change
        // again, and an invite to it can no longer be accepted.
        if self.pq_key_group_ended(group_id) {
            if storage.forget_group_pq_keys(&hex::encode(group_id.as_slice()))? {
                self.peer_pq_key_alerts_changed = true;
            }
            return Ok(());
        }
        // A group the batch wiped has nothing to scan.
        let Ok(leaves) = self.peer_pq_leaves(group_id) else {
            return Ok(());
        };
        if storage.record_group_pq_keys(
            &hex::encode(group_id.as_slice()),
            &leaves,
            scan,
            unix_now_seconds(),
        )? {
            self.peer_pq_key_alerts_changed = true;
        }
        Ok(())
    }

    /// Whether this device's copy of `group_id` ended: it left or was
    /// removed, or the group was disbanded or replaced by a ReInit. A group
    /// it cannot read is not taken for ended.
    fn pq_key_group_ended(&self, group_id: &GroupId) -> bool {
        self.runtime
            .group_record(group_id)
            .is_ok_and(|group| group.is_terminal())
    }

    /// Forget every scanned group whose copy here ended, once per client:
    /// groups that ended before this build forgot them on the change that
    /// ended them (marmot#562).
    pub(crate) fn forget_ended_pq_key_groups(&mut self) {
        if std::mem::replace(&mut self.ended_pq_key_groups_swept, true) {
            return;
        }
        let result = (|| -> Result<bool, AppError> {
            let storage = self.app.account_storage(&self.state.label)?.app_storage();
            let mut changed = false;
            for group_hex in storage.pq_key_scanned_groups()? {
                let Ok(bytes) = hex::decode(&group_hex) else {
                    continue;
                };
                if self.pq_key_group_ended(&GroupId::new(bytes)) {
                    changed |= storage.forget_group_pq_keys(&group_hex)?;
                }
            }
            Ok(changed)
        })();
        match result {
            Ok(changed) => self.peer_pq_key_alerts_changed |= changed,
            Err(error) => {
                self.ended_pq_key_groups_swept = false;
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "forget_ended_pq_key_groups",
                    error_kind = error.privacy_safe_kind(),
                    "could not forget the post-quantum keys of ended groups"
                );
            }
        }
    }

    /// Drop the selected KeyPackages whose key is outside their account's
    /// pinned set, pinning accounts seen for the first time. An account left with
    /// none is reported as `InvalidKeyPackage`. Returns whether any account
    /// was left with none.
    pub(crate) fn check_selected_pq_keys(
        &mut self,
        key_packages: &mut Vec<KeyPackage>,
        member_outcomes: &mut [MemberResolutionOutcome],
    ) -> Result<bool, AppError> {
        let own = hex::encode(self.runtime.self_id().as_slice());
        let mut checked = Vec::with_capacity(key_packages.len());
        for package in key_packages.iter() {
            let metadata = self
                .runtime
                .key_package_metadata(package)
                .map_err(marmot_session::SessionError::from)?;
            let account = metadata.credential_identity_hex.to_ascii_lowercase();
            checked.push((account, key_hash(metadata.pq_pubkey.as_deref())));
        }
        let peers: Vec<_> = checked
            .iter()
            .filter(|(account, _)| *account != own)
            .cloned()
            .collect();
        if peers.is_empty() {
            return Ok(false);
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let (accepted, changed) = storage.check_key_package_pq_keys(&peers, unix_now_seconds())?;
        self.peer_pq_key_alerts_changed |= changed;
        let mut verdicts = accepted.into_iter();
        let keep: Vec<bool> = checked
            .iter()
            .map(|(account, _)| *account == own || verdicts.next().unwrap_or(false))
            .collect();
        let mut refused = std::collections::BTreeMap::<&str, (u32, u32)>::new();
        for ((account, _), keep) in checked.iter().zip(&keep) {
            let counts = refused.entry(account.as_str()).or_default();
            if *keep {
                counts.0 += 1;
            } else {
                counts.1 += 1;
            }
        }
        let mut emptied = false;
        for outcome in member_outcomes.iter_mut() {
            let Some((kept, dropped)) =
                refused.get(outcome.account_id_hex.to_ascii_lowercase().as_str())
            else {
                continue;
            };
            if *dropped == 0 {
                continue;
            }
            outcome.selected_device_count = *kept;
            if *kept == 0 {
                outcome.status = MemberResolutionStatus::InvalidKeyPackage;
                emptied = true;
            }
        }
        let mut keep = keep.into_iter();
        key_packages.retain(|_| keep.next().unwrap_or(false));
        Ok(emptied)
    }

    /// Refuse to accept an invite to `group_id` while a peer leaf in it
    /// conflicts with its account's pins, raising the alerts if a scan has
    /// not yet. Accepting is served before startup hydration finishes, so
    /// the group is hydrated here; one whose leaves cannot be read is
    /// refused, never accepted unchecked.
    pub(crate) fn refuse_invite_with_pq_key_conflicts(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        self.runtime
            .ensure_group_hydrated(group_id)
            .map_err(AppError::from)?;
        let leaves = self.peer_pq_leaves(group_id)?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if storage.pq_key_conflicts(&leaves)?.is_empty() {
            return Ok(());
        }
        self.scan_group_pq_keys(group_id, GroupPqKeyScan::Join)?;
        Err(AppError::PeerPqKeyUnconfirmed)
    }

    /// Whether a peer leaf in `group_id` conflicts with its account's pins.
    /// Fails when the leaves cannot be read, so nothing accepts unchecked.
    pub(crate) fn has_peer_pq_key_conflicts(&self, group_id: &GroupId) -> Result<bool, AppError> {
        let leaves = self.peer_pq_leaves(group_id)?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        Ok(!storage.pq_key_conflicts(&leaves)?.is_empty())
    }

    /// The peer key alerts the user has not dismissed, the earliest first.
    pub(crate) fn peer_pq_key_alerts(&self) -> Result<Vec<PeerPqKeyAlert>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        Ok(storage
            .peer_pq_key_alerts()?
            .into_iter()
            .map(|alert| PeerPqKeyAlert {
                account_id_hex: alert.account_id_hex,
                observed_pq_key_hash_hex: alert.observed_pq_key_hash.map(hex::encode),
                pinned_pq_key_hash_hex: alert.pinned_pq_key_hash.map(hex::encode),
                group_id_hex: alert.group_id_hex,
                leaf_index: alert.leaf_index,
                source: match alert.source {
                    storage_sqlite::PeerPqKeyAlertSource::KeyPackage => {
                        PeerPqKeyAlertSource::KeyPackage
                    }
                    storage_sqlite::PeerPqKeyAlertSource::Welcome => PeerPqKeyAlertSource::Welcome,
                    storage_sqlite::PeerPqKeyAlertSource::Commit => PeerPqKeyAlertSource::Commit,
                },
                first_seen_at: alert.first_seen_at,
            })
            .collect())
    }

    /// Accept the key `observed_pq_key_hash_hex` for `account_id_hex`,
    /// adding it to the account's pinned set (or, for `None`, accept its
    /// having no `0x8011`, clearing the set), and drop its alerts.
    pub(crate) fn confirm_peer_pq_key(
        &mut self,
        account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        let observed = parse_key_hash(observed_pq_key_hash_hex)?;
        let account = crate::ids::account_id_hex_from_ref(account_id_hex)?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if storage.confirm_peer_pq_key(&account, observed, unix_now_seconds())? {
            self.peer_pq_key_alerts_changed = true;
        }
        // An acceptance from another device held on this key may apply now.
        self.invitation_decisions_changed = true;
        Ok(())
    }

    /// Hide the alerts for `observed_pq_key_hash_hex` on `account_id_hex`,
    /// keeping the pinned set.
    pub(crate) fn dismiss_peer_pq_key_alert(
        &mut self,
        account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        let observed = parse_key_hash(observed_pq_key_hash_hex)?;
        let account = crate::ids::account_id_hex_from_ref(account_id_hex)?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if storage.dismiss_peer_pq_key_alert(&account, observed, unix_now_seconds())? {
            self.peer_pq_key_alerts_changed = true;
        }
        Ok(())
    }

    pub(crate) fn take_peer_pq_key_alerts_changed(&mut self) -> bool {
        std::mem::take(&mut self.peer_pq_key_alerts_changed)
    }
}
