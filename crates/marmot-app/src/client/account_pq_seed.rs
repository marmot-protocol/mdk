//! The account's post-quantum seed, shared across its devices (kind `478`,
//! mdk#4174; marmot `account-identity-proof-v3.md`, "Account seed transfer").
//!
//! An account has one `ML-DSA-44` keypair, so peers that pin one `pq_pubkey`
//! per account see one key for all of its devices. Each device starts with a
//! seed of its own (`AccountHome::ensure_pq_identity_seed`); a linked device
//! then takes the seed of the device that linked it, the roster's `linked_by`,
//! so every device ends up on the device-group founder's key.
//!
//! - The seed travels only in the trusted device group, and only while its
//!   ciphersuite signs and encrypts with post-quantum primitives
//!   ([`marmot_session::is_post_quantum_ciphersuite_id`]). A classical device group never sends one
//!   and refuses one it reads.
//! - Each maintenance pass sends the seed to every active device this device
//!   linked whose device-group leaf carries another `0x8011` key, before chat
//!   adds, and repeats it an hour later, backing off to a day, until that leaf
//!   carries this device's key. A device sends only once its own leaf carries
//!   its key and it holds the account's key itself, so it never passes on a
//!   key it is about to give up. The repeats live in memory: a restart sends
//!   again at once.
//! - A device takes a seed only from its own `linked_by` device, only when
//!   the seed derives the `pq_pubkey` that device's leaf carries now. It
//!   stores the seed in the account's secret store first, then has the engine
//!   sign its `0x8011` proofs again; maintenance then replaces the KeyPackages
//!   and refreshes the leaves that carry the old key. A failure after the
//!   store leaves the next open on the new key, and the next repeat finishes
//!   the switch. The founder takes none.
//! - Until a newly linked device holds its linker's key, it issues no private
//!   KeyPackage, so its linker does not add it to chats under a key that
//!   pinning peers would see change; the hold lasts at most
//!   [`SEED_HOLD_SECS`] after the roster's `linked_at`.
//! - The seed never reaches a log, trace, audit record or error. Backups do
//!   not carry it: a device that loses it gets it again from its linker, or
//!   the account's key changes.

use std::collections::HashMap;
use std::sync::Arc;

use cgka_traits::app_components::{
    DeviceSlotId, DeviceStatusV1, ML_DSA_44_PUBLIC_KEY_LEN, pq_pubkey_hash,
};
use cgka_traits::{EpochId, GroupId};
use marmot_session::MlDsa44ProofKeyPair;
use serde::Deserialize;
use storage_sqlite::PqKeyHash;
use zeroize::Zeroizing;

use super::AppClient;
use super::device_group::Exchange;
use crate::{AppError, unix_now_seconds};

const TRACE_TARGET: &str = "marmot_app::client::account_pq_seed";

/// The account post-quantum seed transfer (marmot#556).
pub(crate) const KIND_ACCOUNT_PQ_SEED: u64 = 478;

/// The first repeat of a seed a linked device has not taken up.
const REPEAT_SECS: u64 = 60 * 60;
/// The longest wait between repeats.
const MAX_REPEAT_SECS: u64 = 24 * 60 * 60;
/// How long after its `linked_at` a linked device waits for its linker's
/// seed before it issues private KeyPackages under its own key.
pub(crate) const SEED_HOLD_SECS: u64 = 60 * 60;

/// The repeats of seeds this device sent and that their recipients have not
/// taken up, and how long a hold on this device's private KeyPackages lasts.
#[derive(Default)]
pub(crate) struct AccountPqSeedState {
    sends: HashMap<(GroupId, DeviceSlotId), Repeat>,
    hold_until: Option<u64>,
}

struct Repeat {
    due: u64,
    repeat_after: u64,
}

impl AccountPqSeedState {
    /// The earliest second a repeat is due or a hold ends.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.sends
            .values()
            .map(|repeat| repeat.due)
            .chain(self.hold_until)
            .min()
    }
}

/// A decoded kind `478`.
pub struct SeedMessage {
    pub to: DeviceSlotId,
    pub seed: Zeroizing<[u8; 32]>,
}

/// Decode a kind `478` content: exactly `v` (1), `to` and `seed`, each hex
/// field 32 bytes of lowercase hex. Anything else is malformed.
pub fn decode(content: &str) -> Option<SeedMessage> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        v: u8,
        to: String,
        seed: String,
    }
    let wire: Wire = serde_json::from_str(content).ok()?;
    let seed_hex = Zeroizing::new(wire.seed);
    if wire.v != 1 {
        return None;
    }
    let to = lowercase_hex_32(&wire.to)?;
    let seed = lowercase_hex_32(&seed_hex)?;
    Some(SeedMessage { to: *to, seed })
}

fn lowercase_hex_32(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut bytes = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(text, &mut *bytes).ok()?;
    Some(bytes)
}

pub fn encode(to: &DeviceSlotId, seed: &[u8; 32]) -> Zeroizing<String> {
    let seed_hex = Zeroizing::new(hex::encode(seed));
    Zeroizing::new(format!(
        r#"{{"v":1,"to":"{}","seed":"{}"}}"#,
        hex::encode(to),
        seed_hex.as_str()
    ))
}

/// The `0x8011` key each of the account's tagged leaves in the device group
/// carries, by slot, or `None` for a leaf without one.
type LeafKeys = HashMap<DeviceSlotId, Option<Vec<u8>>>;

/// Whether this device holds the account's key `own_key`: its own leaf
/// carries it, and its linker, while that has a leaf with a key, carries the
/// same one. Only such a device passes its key on.
fn holds_account_key(exchange: &Exchange, leaves: &LeafKeys, own_key: &[u8]) -> bool {
    let carries_own_key =
        |slot: &DeviceSlotId| leaves.get(slot).and_then(Option::as_deref) == Some(own_key);
    let linker = exchange
        .roster
        .devices
        .get(&exchange.own_slot)
        .and_then(|entry| entry.linked_by);
    carries_own_key(&exchange.own_slot)
        && linker.is_none_or(|linker| {
            leaves.get(&linker).and_then(Option::as_deref).is_none() || carries_own_key(&linker)
        })
}

impl AppClient {
    fn device_group_leaf_keys(&self, exchange: &Exchange) -> Result<LeafKeys, AppError> {
        Ok(self
            .runtime
            .group_member_pq_keys(&exchange.group_id, Some(&exchange.roster))?
            .into_iter()
            .filter_map(|leaf| leaf.device_slot.map(|slot| (slot, leaf.pq_pubkey)))
            .collect())
    }

    /// The device group's ciphersuite and this device's `0x8011` key in it,
    /// when the group is post-quantum and this device holds one.
    fn post_quantum_device_group_key(
        &self,
        exchange: &Exchange,
    ) -> Result<Option<[u8; ML_DSA_44_PUBLIC_KEY_LEN]>, AppError> {
        let ciphersuite = self.runtime.group_ciphersuite_id(&exchange.group_id)?;
        if !marmot_session::is_post_quantum_ciphersuite_id(ciphersuite) {
            return Ok(None);
        }
        Ok(self.runtime.own_account_pq_pubkey(ciphersuite)?)
    }

    /// The hash of the account's key, when this device holds it and would
    /// hand it to a device it links: its device group is post-quantum and
    /// tagged, and [`holds_account_key`]. Otherwise linking would not give
    /// another device this key, so a sign-in under another key says nothing
    /// the user can fix by linking (mdk#4241).
    pub(super) fn account_pq_key_to_hand_over(&mut self) -> Result<Option<PqKeyHash>, AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(None);
        };
        if !exchange.tagged {
            return Ok(None);
        }
        let Some(own_key) = self.post_quantum_device_group_key(&exchange)? else {
            return Ok(None);
        };
        let leaves = self.device_group_leaf_keys(&exchange)?;
        Ok(holds_account_key(&exchange, &leaves, &own_key).then(|| pq_pubkey_hash(&own_key)))
    }

    /// Whether this device holds back private KeyPackages for want of its
    /// linker's seed: while its linker's device-group leaf carries another
    /// `0x8011` key, up to [`SEED_HOLD_SECS`] after its `linked_at`. A hold
    /// schedules the pass that ends it.
    pub(super) fn account_pq_seed_hold(&mut self, exchange: &Exchange) -> Result<bool, AppError> {
        let hold_until = self.account_pq_seed_hold_until(exchange)?;
        self.account_pq_seed.hold_until = hold_until;
        Ok(hold_until.is_some())
    }

    fn account_pq_seed_hold_until(&self, exchange: &Exchange) -> Result<Option<u64>, AppError> {
        let Some(entry) = exchange.roster.devices.get(&exchange.own_slot) else {
            return Ok(None);
        };
        let Some(linker) = entry.linked_by else {
            return Ok(None);
        };
        let until = entry.linked_at.saturating_add(SEED_HOLD_SECS);
        if unix_now_seconds() >= until {
            return Ok(None);
        }
        let Some(own_key) = self.post_quantum_device_group_key(exchange)? else {
            return Ok(None);
        };
        let held = self
            .device_group_leaf_keys(exchange)?
            .get(&linker)
            .and_then(Option::as_deref)
            .is_some_and(|linker_key| linker_key != own_key.as_slice());
        Ok(held.then_some(until))
    }

    /// One pass of sending the seed to the devices this device linked; a
    /// failure waits for the next one.
    pub(crate) async fn account_pq_seed_upkeep(&mut self, held: &[GroupId]) {
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            return;
        }
        if let Err(error) = self.try_account_pq_seed_upkeep(held).await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "account_pq_seed_upkeep",
                error_kind = error.privacy_safe_kind(),
                "account PQ seed upkeep failed"
            );
        }
    }

    async fn try_account_pq_seed_upkeep(&mut self, held: &[GroupId]) -> Result<(), AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            self.account_pq_seed.sends.clear();
            return Ok(());
        };
        if held.contains(&exchange.group_id) || !exchange.tagged {
            return Ok(());
        }
        let Some(own_key) = self.post_quantum_device_group_key(&exchange)? else {
            self.account_pq_seed.sends.clear();
            return Ok(());
        };
        let leaves = self.device_group_leaf_keys(&exchange)?;
        if !holds_account_key(&exchange, &leaves, &own_key) {
            return Ok(());
        }
        let own = exchange.own_slot;
        let carries_own_key =
            |slot: &DeviceSlotId| leaves.get(slot).and_then(Option::as_deref) == Some(&own_key[..]);
        let recipients: Vec<DeviceSlotId> = exchange
            .roster
            .devices
            .iter()
            .filter(|(slot, entry)| {
                **slot != own
                    && entry.linked_by == Some(own)
                    && entry.status == DeviceStatusV1::Active
                    && leaves.get(*slot).and_then(Option::as_deref).is_some()
                    && !carries_own_key(slot)
            })
            .map(|(slot, _)| *slot)
            .collect();
        let group = exchange.group_id.clone();
        self.account_pq_seed
            .sends
            .retain(|(sent_in, slot), _| *sent_in == group && recipients.contains(slot));
        let now = unix_now_seconds();
        let due: Vec<DeviceSlotId> = recipients
            .into_iter()
            .filter(|slot| {
                self.account_pq_seed
                    .sends
                    .get(&(group.clone(), *slot))
                    .is_none_or(|repeat| now >= repeat.due)
            })
            .collect();
        if due.is_empty() {
            return Ok(());
        }
        let Some(seed) = self
            .app
            .account_home()
            .pq_identity_seed(&self.state.label)?
        else {
            return Ok(());
        };
        // The store and the engine agree except after a failed switch, which
        // the next open finishes; send nothing until then.
        if MlDsa44ProofKeyPair::from_seed(*seed).public_key() != own_key {
            return Ok(());
        }
        for slot in due {
            let content = encode(&slot, &seed);
            let event = self.device_group_event(KIND_ACCOUNT_PQ_SEED, content.to_string())?;
            if self
                .send_device_group_event_at(&group, event, Some(exchange.pin))
                .await?
            {
                let repeat = self
                    .account_pq_seed
                    .sends
                    .entry((group.clone(), slot))
                    .or_insert(Repeat {
                        due: now,
                        repeat_after: REPEAT_SECS,
                    });
                repeat.due = now.saturating_add(repeat.repeat_after);
                repeat.repeat_after = repeat.repeat_after.saturating_mul(4).min(MAX_REPEAT_SECS);
            }
        }
        Ok(())
    }

    /// Read a kind `478`: take its seed when it comes from this device's
    /// linker, in a post-quantum trusted device group, addressed here, and
    /// derives the key on the linker's leaf. A refusal names its reason.
    pub(super) fn receive_account_pq_seed(
        &mut self,
        group_id: &GroupId,
        sender: (EpochId, Option<u32>),
        content: &str,
    ) -> Result<(), AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            return Ok(());
        };
        if &exchange.group_id != group_id {
            return Ok(());
        }
        let message =
            decode(content).ok_or(AppError::DeviceGroupRefused("malformed_account_pq_seed"))?;
        if message.to != exchange.own_slot {
            return Ok(());
        }
        let Some(own_key) = self.post_quantum_device_group_key(&exchange)? else {
            return Err(AppError::DeviceGroupRefused("classical_device_group"));
        };
        let Some(linker) = exchange
            .roster
            .devices
            .get(&exchange.own_slot)
            .and_then(|entry| entry.linked_by)
        else {
            return Err(AppError::DeviceGroupRefused("founder_takes_no_seed"));
        };
        if !exchange.is_sibling(&linker) {
            return Err(AppError::DeviceGroupRefused("unknown_sibling"));
        }
        self.ensure_sent_by(group_id, &exchange.roster, sender, &linker)?;
        let key = MlDsa44ProofKeyPair::from_seed(*message.seed).public_key();
        let linker_key = self.device_group_leaf_keys(&exchange)?.remove(&linker);
        if linker_key.flatten().as_deref() != Some(&key[..]) {
            return Err(AppError::DeviceGroupRefused("account_pq_seed_key_mismatch"));
        }
        if key == own_key {
            return Ok(());
        }
        self.adopt_account_pq_seed(&message.seed)
    }

    /// Store `seed` as the account's, then sign this device's `0x8011`
    /// proofs again under its key.
    fn adopt_account_pq_seed(&mut self, seed: &Zeroizing<[u8; 32]>) -> Result<(), AppError> {
        let home = self.app.account_home();
        let account = home.account(&self.state.label)?;
        home.replace_pq_identity_seed(&account.label, seed)?;
        let signer = self
            .app
            .account_signer_for_summary(&account)?
            .as_v3_proof_signer(**seed, Arc::new(cgka_traits::OsEntropy));
        self.runtime
            .replace_account_identity_proof_v3_signer(signer.as_ref())?;
        self.account_pq_seed.hold_until = None;
        self.device_group_work_changed = true;
        // Which sign-ins hold another key than the account's changed.
        self.unrecognized_sign_ins_changed = true;
        self.key_package_lifecycle_changed = true;
        tracing::info!(
            target: TRACE_TARGET,
            method = "adopt_account_pq_seed",
            "adopted the account PQ key from the linking device"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TO: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const SEED: &str = "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7";

    #[test]
    fn a_seed_message_round_trips_and_only_the_exact_form_decodes() {
        let decoded = decode(&encode(&[1; 32], &[0xa7; 32])).unwrap();
        assert_eq!(decoded.to, [1; 32]);
        assert_eq!(*decoded.seed, [0xa7; 32]);
        // Field order is insignificant.
        assert!(decode(&format!(r#"{{"seed":"{SEED}","to":"{TO}","v":1}}"#)).is_some());

        let upper = SEED.to_uppercase();
        for malformed in [
            format!(r#"{{"v":2,"to":"{TO}","seed":"{SEED}"}}"#),
            format!(r#"{{"v":1,"to":"{TO}","seed":"{upper}"}}"#),
            format!(r#"{{"v":1,"to":"{TO}","seed":"0x{}"}}"#, &SEED[2..]),
            format!(r#"{{"v":1,"to":"{TO}","seed":"{}"}}"#, &SEED[..62]),
            format!(r#"{{"v":1,"to":"{TO}","seed":"{SEED}00"}}"#),
            format!(r#"{{"v":1,"to":"{TO}","seed":"{SEED}","pq":"00"}}"#),
            format!(r#"{{"v":1,"to":"{TO}","to":"{TO}","seed":"{SEED}"}}"#),
            format!(r#"{{"v":1,"to":"{TO}"}}"#),
            format!(r#"{{"v":1.0,"to":"{TO}","seed":"{SEED}"}}"#),
        ] {
            assert!(decode(&malformed).is_none(), "{malformed}");
        }
    }
}
