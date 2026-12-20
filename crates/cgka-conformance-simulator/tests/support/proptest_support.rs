//! proptest strategies for generating SendIntent sequences and delivery
//! schedules. Used by the property tests in `tests/proptest_invariants.rs`.
//!
//! ## What's generated
//!
//! [`HarnessIntent`] enumerates the multi-client group operations driven by the
//! convergence property tests:
//! - `Send { sender_idx, payload }` — application message.
//! - `SelfUpdate { sender_idx }` — ordinary member key-rotation commit.
//! - `UpdateGroupProfile { sender_idx, name_suffix }` — admin-gated profile commit.
//! - `PromoteAdmin { promoter_idx, target_idx }` — admin-gated co-admin promotion.
//! - `Invite { inviter_idx, invitee_idx }` — admin-gated invitation (including
//!   standby invitees or previously departed clients).
//! - `Remove { remover_idx, target_idx }` — admin-gated member removal.
//! - `Leave { sender_idx }` — MIP-03 SelfRemove proposal, sampled across all
//!   client indices (`0..n_clients`) so admin refusal and co-admin step-down +
//!   leave are both exercised.
//!
//! ## Delivery configuration
//!
//! [`DeliveryProfile`] selects a `TransportBus` policy. The proptest
//! drives convergence under each profile so the invariant has to hold
//! independent of message ordering.
//!
//! ## Confirmation outcome
//!
//! [`ConfirmOutcome`] picks per-pending whether the harness calls
//! `confirm_published` (success) or `publish_failed` (rollback). The
//! invariant tests use this to assert convergence holds whether
//! intermittent publishes succeed or fail.

use cgka_conformance_simulator::bus::DeliveryPolicy;
use proptest::prelude::*;

/// Multi-client group intent alphabet generated for property-based
/// convergence testing.
#[derive(Clone, Debug)]
pub enum HarnessIntent {
    /// Encrypted application payload from `sender_idx`.
    Send { sender_idx: usize, payload: Vec<u8> },
    /// Ordinary member leaf key rotation commit (`SendIntent::SelfUpdate`).
    SelfUpdate { sender_idx: usize },
    /// Admin-gated group profile metadata update (`SendIntent::UpdateGroupData`).
    UpdateGroupProfile { sender_idx: usize, name_suffix: u8 },
    /// Admin-gated promotion of `target_idx` to the admin set.
    PromoteAdmin {
        promoter_idx: usize,
        target_idx: usize,
    },
    /// Admin-gated invitation of standby/departed `invitee_idx`.
    Invite {
        inviter_idx: usize,
        invitee_idx: usize,
    },
    /// Admin-gated removal of `target_idx`.
    Remove {
        remover_idx: usize,
        target_idx: usize,
    },
    /// Same-account device removal (`SendIntent::RemoveOwnAccountDevices`) in
    /// groups requiring `0x800d`.
    RemoveOwnAccountDevices {
        sender_idx: usize,
        target_idx: usize,
    },
    /// `sender_idx` issues a SelfRemove proposal (`0..n_clients`, covering
    /// both admin refusal/step-down and non-admin auto-committed leaves).
    Leave { sender_idx: usize },
}

/// Delivery profile selector. Maps cleanly onto `TransportBus` policies.
#[derive(Clone, Debug)]
pub enum DeliveryProfile {
    /// FIFO, broadcast welcomes (the canonical scenario shape).
    Ordered,
    /// LIFO — exercises late-arriving-proposal handling.
    Reverse,
    /// Deterministic shuffle from a seed.
    SeededRandom { seed: u64 },
}

impl DeliveryProfile {
    pub fn into_policy(self) -> DeliveryPolicy {
        match self {
            DeliveryProfile::Ordered => DeliveryPolicy::Ordered {
                broadcast_welcomes: true,
            },
            DeliveryProfile::Reverse => DeliveryPolicy::Reverse,
            DeliveryProfile::SeededRandom { seed } => DeliveryPolicy::SeededRandom { seed },
        }
    }
}

/// Per-pending-publish outcome the test will drive.
#[derive(Clone, Copy, Debug)]
pub enum ConfirmOutcome {
    Confirm,
    Fail,
}

// ── Strategies ──────────────────────────────────────────────────────────────

pub fn intent_seq(
    n_clients: usize,
    len: std::ops::Range<usize>,
) -> impl Strategy<Value = Vec<HarnessIntent>> {
    let max_payload = 16usize;
    let intent = prop_oneof![
        3 => (
            0..n_clients,
            prop::collection::vec(any::<u8>(), 1..=max_payload),
        )
            .prop_map(|(sender_idx, payload)| HarnessIntent::Send {
                sender_idx,
                payload,
            }),
        2 => (0..n_clients).prop_map(|sender_idx| HarnessIntent::SelfUpdate { sender_idx }),
        2 => (0..n_clients, any::<u8>()).prop_map(|(sender_idx, name_suffix)| {
            HarnessIntent::UpdateGroupProfile {
                sender_idx,
                name_suffix,
            }
        }),
        2 => (0..n_clients, 0..n_clients).prop_map(|(promoter_idx, target_idx)| {
            HarnessIntent::PromoteAdmin {
                promoter_idx,
                target_idx,
            }
        }),
        2 => (0..n_clients, 0..n_clients).prop_map(|(inviter_idx, invitee_idx)| {
            HarnessIntent::Invite {
                inviter_idx,
                invitee_idx,
            }
        }),
        1 => (0..n_clients, 0..n_clients).prop_map(|(remover_idx, target_idx)| {
            HarnessIntent::Remove {
                remover_idx,
                target_idx,
            }
        }),
        2 => (0..n_clients).prop_map(|sender_idx| HarnessIntent::Leave { sender_idx }),
    ];
    prop::collection::vec(intent, len)
}

/// Multi-device intent alphabet including same-account device removals
/// (`RemoveOwnAccountDevices`) alongside sends, self-updates, profile edits,
/// promotions, admin removes, and leaves.
pub fn multi_device_intent_seq(
    n_clients: usize,
    len: std::ops::Range<usize>,
) -> impl Strategy<Value = Vec<HarnessIntent>> {
    let max_payload = 16usize;
    let intent = prop_oneof![
        3 => (
            0..n_clients,
            prop::collection::vec(any::<u8>(), 1..=max_payload),
        )
            .prop_map(|(sender_idx, payload)| HarnessIntent::Send {
                sender_idx,
                payload,
            }),
        2 => (0..n_clients).prop_map(|sender_idx| HarnessIntent::SelfUpdate { sender_idx }),
        1 => (0..n_clients, any::<u8>()).prop_map(|(sender_idx, name_suffix)| {
            HarnessIntent::UpdateGroupProfile {
                sender_idx,
                name_suffix,
            }
        }),
        1 => (0..n_clients, 0..n_clients).prop_map(|(promoter_idx, target_idx)| {
            HarnessIntent::PromoteAdmin {
                promoter_idx,
                target_idx,
            }
        }),
        1 => (0..n_clients, 0..n_clients).prop_map(|(remover_idx, target_idx)| {
            HarnessIntent::Remove {
                remover_idx,
                target_idx,
            }
        }),
        3 => (0..n_clients, 0..n_clients).prop_map(|(sender_idx, target_idx)| {
            HarnessIntent::RemoveOwnAccountDevices {
                sender_idx,
                target_idx,
            }
        }),
        1 => (0..n_clients).prop_map(|sender_idx| HarnessIntent::Leave { sender_idx }),
    ];
    prop::collection::vec(intent, len)
}

pub fn delivery_profile() -> impl Strategy<Value = DeliveryProfile> {
    prop_oneof![
        Just(DeliveryProfile::Ordered),
        Just(DeliveryProfile::Reverse),
        any::<u64>().prop_map(|seed| DeliveryProfile::SeededRandom { seed }),
    ]
}

pub fn confirm_outcome() -> impl Strategy<Value = ConfirmOutcome> {
    // Skew toward confirm: fail is the perturbation, not the default.
    prop_oneof![
        4 => Just(ConfirmOutcome::Confirm),
        1 => Just(ConfirmOutcome::Fail),
    ]
}
