//! Durable size-driven batched invite planning and state machine (mdk#3516 PR 4).
//!
//! Normal invites whose single `Add` Commit and inline `Welcome`s fit their
//! relays' known limits take the direct single-Commit fast path without writing
//! a plan row. Invites that split into multiple sequential `Add` Commits, or
//! that need per-invitee size refusals alongside valid batches, persist the full
//! [`StoredInvitePlan`] in SQLite before staging batch 1 and advance strictly
//! one confirmed batch at a time across calls, maintenance ticks, reconnects,
//! and restarts.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use cgka_traits::engine::{KeyPackage, SendIntent};
use cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode;
use cgka_traits::storage::MessageStorage as _;
use cgka_traits::{
    EngineError, EventSizeClass, EventSizeLimits, FanoutMlsState, GroupId, MemberId, MessageId,
    MessageState, OversizedArtifact, SendAcceptDisposition, TransportAdapter as _,
    TransportEndpoint, TransportPublishTarget,
};
use marmot_forensics::AuditEventContext;
use marmot_observability::{AppPerformanceOperation, PerformanceRecorder};
use marmot_session::{
    AccountDeviceEffects, AccountError, PreparedSessionCommit, PreparedSessionSend, PublishWork,
    SessionError, TransportRoutingPolicy,
};
use nostr_directory::{
    MemberResolutionOutcome, MemberResolutionPolicy, MemberResolutionPurpose,
    MemberResolutionStatus, ResolvedMemberKeyPackages,
};
use rand::{RngCore, rngs::OsRng};
use storage_sqlite::{
    ActiveInvitePlanSchedule, StoredInvitePlan, StoredInvitePlanBatch, StoredInvitePlanHoldReason,
    StoredInvitePlanInFlight, StoredInvitePlanInFlightState, StoredInvitePlanMember,
    StoredInvitePlanMemberFailure, StoredInvitePlanMemberStatus, StoredInvitePlanSource,
    StoredInvitePlanStatus, StoredInviteTreeMode,
};
use transport_nostr::COMMIT_SIZE_FLOOR_BYTES;
use transport_nostr_peeler::group_event_json_len_bound;

use crate::groups::{
    accept_disposition_from_effects, publish_failure_error, send_summary_from_effects,
};
use crate::notifications;
use crate::performance_timer::PerformanceTimer;
use crate::{AppError, AppInviteMembersOutcome, AppInvitePlan, GroupMemberResult, SendSummary};

use super::{
    AppClient, GROUP_ADMIN_POLICY_COMPONENT_ID, UnpublishedWelcomeDelivery, UnpublishedWelcomeKind,
    group_is_terminal, record_app_performance, recover_post_canonical_result,
    unique_key_package_recipients,
};

/// NIP-59 kind-13 seal envelope JSON bytes matching `transport-nostr-peeler`.
const SEAL_JSON_OVERHEAD: usize = 343;
/// NIP-59 kind-1059 gift-wrap envelope JSON bytes matching `transport-nostr-peeler`.
const WRAP_JSON_OVERHEAD: usize = 417;

/// Maximum confirmed batches executed inline within a single `invite_members`
/// call before yielding remaining batches to background maintenance.
const MAX_BATCHES_PER_INVITE_CALL: usize = 8;

/// Maximum batch processing attempts (including skips, singleton refusals, and
/// reactive bisections) within a single `invite_members` call.
const MAX_BATCH_ATTEMPTS_PER_INVITE_CALL: usize = 16;

/// Maximum confirmed batches executed per maintenance pass so an account worker
/// remains responsive to other commands.
const MAX_BATCHES_PER_MAINTENANCE_PASS: usize = 4;

/// Maximum batch processing attempts (including skips, singleton refusals, and
/// reactive bisections) per maintenance pass.
const MAX_BATCH_ATTEMPTS_PER_MAINTENANCE_PASS: usize = 8;

/// Maximum consecutive transient `DirectoryLookupIncomplete` retries before
/// recording `DirectoryLookupIncomplete` on the stuck invitee(s).
const MAX_DIRECTORY_INCOMPLETE_RETRIES: u32 = 5;

/// Maximum consecutive transient non-typed stage, KeyPackage-lookup, or publish
/// failures on one batch before failing its pending members typed and advancing.
const MAX_STAGE_OR_PUBLISH_RETRIES: u32 = 5;

#[derive(Clone, Copy, Debug)]
struct BatchPassBudget {
    max_confirmed_batches: usize,
    max_batch_attempts: usize,
}

/// Hold / polling interval (ms) when a batch commit is still in flight or
/// yielding cleanly between maintenance passes.
const IN_FLIGHT_POLL_INTERVAL_MS: u64 = 1_000;

/// Hold interval (ms) while `ensure_group_change_admitted` gates further
/// batches behind an unresolved catch-up gap or unacknowledged commit refusal.
const ADMISSION_GATE_HOLD_MS: u64 = 15_000;

/// Retry backoff schedule (ms) after transient stage/publish failures.
const INITIAL_RETRY_BACKOFF_MS: u64 = 1_000;
const MAX_RETRY_BACKOFF_MS: u64 = 30_000;

/// Per-invitee sizing input for inline batch planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InviteeSizingInput {
    pub account_id_hex: String,
    pub kp_lens: Vec<usize>,
    pub initial_admin: bool,
    pub inbox_target_welcome_bytes: usize,
    pub inbox_known_max_welcome_bytes: Option<usize>,
}

/// Exact NIP-44 v2 payload string length for `plaintext_len` bytes, mirroring
/// `transport_nostr_peeler::inbox_sealer::nip44_payload_len`.
pub(crate) fn nip44_payload_len(plaintext_len: usize) -> usize {
    let prefix = if plaintext_len < 65_536 { 2 } else { 6 };
    let padded = if plaintext_len <= 32 {
        32
    } else {
        let next_power = plaintext_len.next_power_of_two();
        let chunk = if next_power <= 256 {
            32
        } else {
            next_power / 8
        };
        chunk * plaintext_len.div_ceil(chunk)
    };
    (1 + 32 + prefix + padded + 32).div_ceil(3) * 4
}

/// MLS bytes an `account-identity-proof-v3` (`0x8011`) entry adds to a leaf:
/// the 3,836-byte proof and its app-data dictionary framing, rounded up.
const V3_PROOF_LEAF_BYTES: usize = 3_900;

/// Which ciphersuite's wire sizes an invite estimate assumes.
///
/// Post-quantum (`0x0020`) Commits and Welcomes are several times larger than
/// classical ones and grow differently, so each has its own constants. The
/// post-quantum ones are fitted to `tests/fixtures/pq_wire_sizes.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InviteSizeModel {
    /// The default `0x0001` suite.
    Classical,
    /// Every other suite: ML-KEM/X25519 HPKE keys and ML-DSA signatures.
    PostQuantum,
}

impl InviteSizeModel {
    /// The model for a group on `ciphersuite`. A suite other than the classical
    /// default takes the post-quantum model, whose estimates are larger.
    pub(crate) fn for_ciphersuite(ciphersuite: u16) -> Self {
        if ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
            Self::Classical
        } else {
            Self::PostQuantum
        }
    }
}

/// The tree an invite adds to, as size estimates see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InviteTree {
    pub model: InviteSizeModel,
    /// Members, one per leaf.
    pub leaves: usize,
    /// Leaf slots: one past the highest leaf index.
    pub leaf_slots: usize,
    /// Leaves that will carry a `0x8011` proof in the Welcome.
    pub v3_leaves: usize,
}

/// Post-quantum Commit framing: signature, confirmation tag, the committer's
/// leaf with its `0x8011` proof, and the UpdatePath's fixed parts.
const PQ_COMMIT_BASE_BYTES: usize = 11_560;
/// One X-Wing HPKE ciphertext of a path secret in the UpdatePath.
const PQ_PATH_SECRET_BYTES: usize = 1_190;
/// One UpdatePath node: its X-Wing public key and framing.
const PQ_PATH_NODE_BYTES: usize = 1_222;
/// An Add proposal's framing around its KeyPackage.
const PQ_ADD_PROPOSAL_BYTES: usize = 8;
/// An ML-DSA-44 device tag (`0x800f`) on the committer's leaf: the
/// 2,484-byte tag and its framing.
const PQ_DEVICE_TAG_LEAF_BYTES: usize = 2_500;
/// A Welcome's GroupInfo, signature and framing.
const PQ_WELCOME_BASE_BYTES: usize = 4_000;
/// An existing leaf in a Welcome's ratchet tree: its `0x8011` proof, ML-DSA-44
/// key and signature, X-Wing key, and an allowance for a device tag.
const PQ_WELCOME_LEAF_BYTES: usize = 9_060 + PQ_DEVICE_TAG_LEAF_BYTES;
/// A ratchet-tree parent node: its X-Wing key, parent hash and framing.
const PQ_WELCOME_PARENT_BYTES: usize = 1_280;
/// What a KeyPackage carries that its leaf in the tree does not (init key,
/// KeyPackage signature, `0x8014` wrap key), less the joiner's
/// EncryptedGroupSecrets: a new leaf adds its KeyPackage's length minus this.
const PQ_WELCOME_KP_NOT_IN_TREE_BYTES: usize = 3_400;
/// A tree-free Welcome's GroupInfo, signature and framing.
const PQ_REFERENCE_WELCOME_BASE_BYTES: usize = 3_200;
/// One joiner's EncryptedGroupSecrets: an X-Wing ciphertext and its secrets.
const PQ_GROUP_SECRETS_BYTES: usize = 1_400;
/// Room for a ratchet-tree reference's hash, size, expiry and locators.
const PQ_TREE_REFERENCE_BYTES: usize = 1_024;

/// Leaf slots a tree of `leaves` members in `slots` slots (one past its
/// highest leaf index) spans once `added` leaves join: an Add fills blank
/// slots before it widens the tree.
fn leaf_slots_after(leaves: usize, slots: usize, added: usize) -> usize {
    slots.max(leaves.saturating_add(added)).max(2)
}

/// Conservative Nostr kind-445 event JSON byte bound for an MLS `Add` Commit
/// covering `batch_kp_lens` appended onto a tree with `existing_leaves`
/// members in `tree_leaf_slots` leaf slots. Removals leave blank slots, so
/// the slots, not the members, bound the UpdatePath's depth.
///
/// A post-quantum UpdatePath carries one ciphertext per node in the
/// committer's copath resolutions, which is every other existing leaf right
/// after a founding create, so the estimate assumes that blanked tree.
pub(crate) fn estimate_add_commit_json_bytes(
    model: InviteSizeModel,
    existing_leaves: usize,
    tree_leaf_slots: usize,
    batch_kp_lens: &[usize],
    has_admin_extension_update: bool,
) -> usize {
    let total_leaves = leaf_slots_after(existing_leaves, tree_leaf_slots, batch_kp_lens.len());
    let extension_bytes = if has_admin_extension_update { 512 } else { 0 };
    let mls_bytes = match model {
        InviteSizeModel::Classical => {
            let tree_depth = (total_leaves.ilog2() as usize).saturating_add(1);
            let kp_bytes: usize = batch_kp_lens
                .iter()
                .map(|len| len.saturating_add(144))
                .sum();
            640_usize
                .saturating_add(kp_bytes)
                .saturating_add(tree_depth.saturating_mul(260))
                // The committer's UpdatePath leaf carries this client's `0x8011` proof.
                .saturating_add(V3_PROOF_LEAF_BYTES)
        }
        InviteSizeModel::PostQuantum => {
            // The UpdatePath skips a level whose copath subtree is blank, so
            // it has a node only where another member or an invitee sits:
            // no more than the tree is deep, nor than there are such leaves.
            let depth = total_leaves
                .checked_next_power_of_two()
                .map_or(usize::BITS, usize::ilog2) as usize;
            let path_nodes = depth.min(
                existing_leaves
                    .saturating_sub(1)
                    .saturating_add(batch_kp_lens.len())
                    .max(1),
            );
            let kp_bytes: usize = batch_kp_lens
                .iter()
                .map(|len| len.saturating_add(PQ_ADD_PROPOSAL_BYTES))
                .sum();
            PQ_COMMIT_BASE_BYTES
                .saturating_add(PQ_DEVICE_TAG_LEAF_BYTES)
                .saturating_add(
                    existing_leaves
                        .saturating_sub(1)
                        .saturating_mul(PQ_PATH_SECRET_BYTES),
                )
                .saturating_add(path_nodes.saturating_mul(PQ_PATH_NODE_BYTES))
                .saturating_add(kp_bytes)
                .saturating_add(120)
        }
    };
    group_event_json_len_bound(mls_bytes.saturating_add(extension_bytes))
}

/// Conservative kind-1059 gift-wrap JSON byte estimate for an inline Welcome
/// accompanying a Commit that produces `existing_leaves + batch_kp_lens.len()`
/// total leaves in at least `tree_leaf_slots` slots, `existing_v3_leaves` of
/// the existing ones carrying a `0x8011` proof, calibrated against
/// `founding_welcome_sizes.json` and `pq_wire_sizes.json`. An invitee's
/// KeyPackage length already counts its own leaf's proofs. Every post-quantum
/// leaf carries `0x8011`, so that model ignores `existing_v3_leaves`.
pub(crate) fn estimate_inline_welcome_json_bytes(
    model: InviteSizeModel,
    existing_leaves: usize,
    tree_leaf_slots: usize,
    existing_v3_leaves: usize,
    batch_kp_lens: &[usize],
) -> usize {
    let batch_kp_count = batch_kp_lens.len();
    let total_leaves = existing_leaves.saturating_add(batch_kp_count);
    match model {
        InviteSizeModel::Classical => {
            let extra_kp: usize = batch_kp_lens
                .iter()
                .map(|len| len.saturating_sub(380))
                .sum();
            let mls_welcome_bytes = 750_usize
                .saturating_add(total_leaves.saturating_mul(280))
                .saturating_add(batch_kp_count.saturating_mul(120))
                .saturating_add(extra_kp)
                .saturating_add(existing_v3_leaves.saturating_mul(V3_PROOF_LEAF_BYTES));
            classical_welcome_wrap_len(320, mls_welcome_bytes)
        }
        InviteSizeModel::PostQuantum => {
            let new_leaves: usize = batch_kp_lens
                .iter()
                .map(|len| len.saturating_sub(PQ_WELCOME_KP_NOT_IN_TREE_BYTES))
                .sum();
            // A tree whose every parent node is set: one fewer than its
            // leaf slots.
            let slots = leaf_slots_after(existing_leaves, tree_leaf_slots, batch_kp_count);
            let mls_welcome_bytes = PQ_WELCOME_BASE_BYTES
                .saturating_add(existing_leaves.saturating_mul(PQ_WELCOME_LEAF_BYTES))
                .saturating_add(new_leaves)
                .saturating_add((slots - 1).saturating_mul(PQ_WELCOME_PARENT_BYTES));
            pq_welcome_wrap_len(mls_welcome_bytes)
        }
    }
}

/// Conservative kind-1059 gift-wrap JSON byte estimate for a tree-free
/// external-reference Welcome (`ratchet_tree` tag carries locators rather than
/// embedding the MLS ratchet tree in GroupInfo).
pub(crate) fn estimate_reference_welcome_json_bytes(
    model: InviteSizeModel,
    batch_kp_lens: &[usize],
) -> usize {
    let batch_kp_count = batch_kp_lens.len().max(1);
    match model {
        InviteSizeModel::Classical => {
            let extra_kp: usize = batch_kp_lens
                .iter()
                .map(|len| len.saturating_sub(380))
                .sum();
            let mls_welcome_bytes = 965_usize
                .saturating_add(batch_kp_count.saturating_mul(220))
                .saturating_add(extra_kp);
            classical_welcome_wrap_len(768, mls_welcome_bytes)
        }
        InviteSizeModel::PostQuantum => pq_welcome_wrap_len(
            PQ_REFERENCE_WELCOME_BASE_BYTES
                .saturating_add(batch_kp_count.saturating_mul(PQ_GROUP_SECRETS_BYTES))
                .saturating_add(PQ_TREE_REFERENCE_BYTES),
        ),
    }
}

/// Gift-wrap length for a kind 444 rumor carrying `mls_welcome_bytes` as
/// base64 beside `rumor_overhead` bytes of other rumor JSON.
fn classical_welcome_wrap_len(rumor_overhead: usize, mls_welcome_bytes: usize) -> usize {
    let rumor_len = rumor_overhead.saturating_add(mls_welcome_bytes.div_ceil(3).saturating_mul(4));
    let seal_len = SEAL_JSON_OVERHEAD.saturating_add(nip44_payload_len(rumor_len));
    WRAP_JSON_OVERHEAD.saturating_add(nip44_payload_len(seal_len))
}

/// Gift-wrap length for a post-quantum Welcome: a kind 442 `MarmotPqWelcomeV1`
/// when the invitee's KeyPackage carries a `0x8014` wrap key, otherwise a kind
/// 444 rumor, whichever is larger.
fn pq_welcome_wrap_len(mls_welcome_bytes: usize) -> usize {
    // Out of range for a Welcome: no relay takes it.
    match transport_nostr_peeler::pq_welcome_event_len(mls_welcome_bytes, None) {
        0 => usize::MAX,
        pq => pq.max(classical_welcome_wrap_len(320, mls_welcome_bytes)),
    }
}

/// Partition ordered selected invitees into sequential inline batches fitting
/// group and inbox relay limits. Any invitee whose estimated 1-member Commit
/// or Welcome exceeds its target upper bound is isolated into its own
/// singleton batch so actual runtime sizing decides whether it fits or is
/// refused as `EventTooLarge`, without blocking valid invitees.
pub(crate) fn plan_inline_invite_batches(
    tree: InviteTree,
    group_target_commit_bytes: usize,
    group_known_max_commit_bytes: Option<usize>,
    invitees: &[InviteeSizingInput],
) -> Vec<Vec<String>> {
    plan_invite_batches_with_welcome_check(
        tree,
        group_target_commit_bytes,
        group_known_max_commit_bytes,
        invitees,
        true,
    )
}

/// Partition ordered selected invitees into sequential external-reference
/// batches sized against both Commit relay limits and tree-free Welcome inbox
/// limits.
pub(crate) fn plan_reference_invite_batches(
    tree: InviteTree,
    group_target_commit_bytes: usize,
    group_known_max_commit_bytes: Option<usize>,
    invitees: &[InviteeSizingInput],
) -> Vec<Vec<String>> {
    plan_invite_batches_with_welcome_check(
        tree,
        group_target_commit_bytes,
        group_known_max_commit_bytes,
        invitees,
        false,
    )
}

fn plan_invite_batches_with_welcome_check(
    tree: InviteTree,
    group_target_commit_bytes: usize,
    group_known_max_commit_bytes: Option<usize>,
    invitees: &[InviteeSizingInput],
    include_inline_welcome_limits: bool,
) -> Vec<Vec<String>> {
    let mut batches: Vec<Vec<String>> = Vec::new();
    let model = tree.model;
    let mut completed_leaves = tree.leaves;
    let mut completed_slots = tree.leaf_slots;
    // Leaves an earlier batch added count as carrying `0x8011`: an estimate
    // may run high, never low.
    let mut completed_v3_leaves = tree.v3_leaves;
    let mut current: Vec<&InviteeSizingInput> = Vec::new();
    let mut current_kps: Vec<usize> = Vec::new();
    let mut current_has_admin = false;
    let group_max = group_known_max_commit_bytes
        .unwrap_or(group_target_commit_bytes)
        .max(group_target_commit_bytes);

    for invitee in invitees {
        let mut tentative_kps = current_kps.clone();
        tentative_kps.extend_from_slice(&invitee.kp_lens);
        let tentative_has_admin = current_has_admin || invitee.initial_admin;
        let tentative_commit = estimate_add_commit_json_bytes(
            model,
            completed_leaves,
            completed_slots,
            &tentative_kps,
            tentative_has_admin,
        );
        let tentative_welcome = if include_inline_welcome_limits {
            estimate_inline_welcome_json_bytes(
                model,
                completed_leaves,
                completed_slots,
                completed_v3_leaves,
                &tentative_kps,
            )
        } else {
            estimate_reference_welcome_json_bytes(model, &tentative_kps)
        };

        let tentative_count = current.len() + 1;
        let fits_group = if tentative_count == 1 {
            tentative_commit <= group_max
        } else {
            tentative_commit <= group_target_commit_bytes
        };
        let fits_inboxes = if tentative_count == 1 {
            let max_allowed = invitee
                .inbox_known_max_welcome_bytes
                .unwrap_or(invitee.inbox_target_welcome_bytes)
                .max(invitee.inbox_target_welcome_bytes);
            tentative_welcome <= max_allowed
        } else {
            current
                .iter()
                .chain(std::iter::once(&invitee))
                .all(|member| tentative_welcome <= member.inbox_target_welcome_bytes)
        };

        if fits_group && fits_inboxes {
            current.push(invitee);
            current_kps = tentative_kps;
            current_has_admin = tentative_has_admin;
            continue;
        }

        if !current.is_empty() {
            completed_slots =
                leaf_slots_after(completed_leaves, completed_slots, current_kps.len());
            completed_leaves = completed_leaves.saturating_add(current_kps.len());
            completed_v3_leaves = completed_v3_leaves.saturating_add(current_kps.len());
            batches.push(
                current
                    .iter()
                    .map(|member| member.account_id_hex.clone())
                    .collect(),
            );
            current.clear();
            current_kps.clear();
            current_has_admin = false;
        }

        let single_commit = estimate_add_commit_json_bytes(
            model,
            completed_leaves,
            completed_slots,
            &invitee.kp_lens,
            invitee.initial_admin,
        );
        let single_welcome = if include_inline_welcome_limits {
            estimate_inline_welcome_json_bytes(
                model,
                completed_leaves,
                completed_slots,
                completed_v3_leaves,
                &invitee.kp_lens,
            )
        } else {
            estimate_reference_welcome_json_bytes(model, &invitee.kp_lens)
        };
        let inbox_max = invitee
            .inbox_known_max_welcome_bytes
            .unwrap_or(invitee.inbox_target_welcome_bytes)
            .max(invitee.inbox_target_welcome_bytes);
        if single_commit > group_max || single_welcome > inbox_max {
            completed_slots =
                leaf_slots_after(completed_leaves, completed_slots, invitee.kp_lens.len());
            completed_leaves = completed_leaves.saturating_add(invitee.kp_lens.len());
            completed_v3_leaves = completed_v3_leaves.saturating_add(invitee.kp_lens.len());
            batches.push(vec![invitee.account_id_hex.clone()]);
            continue;
        }

        current.push(invitee);
        current_kps.extend_from_slice(&invitee.kp_lens);
        current_has_admin = invitee.initial_admin;
    }

    if !current.is_empty() {
        batches.push(
            current
                .iter()
                .map(|member| member.account_id_hex.clone())
                .collect(),
        );
    }
    batches
}

#[derive(Clone, Copy, Debug)]
struct TargetLimitBounds {
    target_bytes: usize,
    known_max_bytes: Option<usize>,
}

fn limit_bounds_for_endpoints(
    limits: &dyn EventSizeLimits,
    endpoints: &[TransportEndpoint],
) -> TargetLimitBounds {
    if endpoints.is_empty() {
        return TargetLimitBounds {
            target_bytes: COMMIT_SIZE_FLOOR_BYTES,
            known_max_bytes: None,
        };
    }
    let mut min_target = usize::MAX;
    let mut max_known = 0_usize;
    let mut all_known = true;
    for endpoint in endpoints {
        match limits.max_event_bytes(endpoint) {
            Some(limit) => {
                min_target = min_target.min(limit);
                max_known = max_known.max(limit);
            }
            None => {
                all_known = false;
                min_target = min_target.min(COMMIT_SIZE_FLOOR_BYTES);
            }
        }
    }
    TargetLimitBounds {
        target_bytes: if min_target == usize::MAX {
            COMMIT_SIZE_FLOOR_BYTES
        } else {
            min_target
        },
        known_max_bytes: all_known.then_some(max_known),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn new_invite_plan_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn retry_backoff_ms(retry_attempts: u32) -> u64 {
    let shift = retry_attempts.saturating_sub(1).min(5);
    INITIAL_RETRY_BACKOFF_MS
        .saturating_mul(1_u64 << shift)
        .min(MAX_RETRY_BACKOFF_MS)
}

fn is_not_group_admin_error(error: &AppError) -> bool {
    match error {
        AppError::Account(account_error) => match account_error {
            AccountError::Engine(engine_error) => {
                matches!(engine_error, EngineError::NotGroupAdmin { .. })
            }
            AccountError::Session(session_error) => {
                matches!(
                    session_error.as_engine_error(),
                    EngineError::NotGroupAdmin { .. }
                )
            }
            _ => false,
        },
        AppError::Session(session_error) => {
            matches!(
                session_error.as_engine_error(),
                EngineError::NotGroupAdmin { .. }
            )
        }
        _ => false,
    }
}

fn is_group_unavailable_error(error: &AppError) -> bool {
    match error {
        AppError::UnknownGroup(_) => true,
        AppError::Account(account_error) => match account_error {
            AccountError::Engine(engine_error) => matches!(
                engine_error,
                EngineError::UnknownGroup(_) | EngineError::NotAMember { .. }
            ),
            AccountError::Session(session_error) => matches!(
                session_error.as_engine_error(),
                EngineError::UnknownGroup(_) | EngineError::NotAMember { .. }
            ),
            _ => false,
        },
        AppError::Session(session_error) => matches!(
            session_error.as_engine_error(),
            EngineError::UnknownGroup(_) | EngineError::NotAMember { .. }
        ),
        _ => false,
    }
}

fn member_failure_from_app_error(error: &AppError) -> Option<StoredInvitePlanMemberFailure> {
    match error {
        AppError::EventTooLarge {
            artifact,
            size_class,
        } => Some(StoredInvitePlanMemberFailure::EventTooLarge {
            artifact: *artifact,
            size_class: *size_class,
        }),
        AppError::RatchetTreeBlobUploadFailed => {
            Some(StoredInvitePlanMemberFailure::BlobUploadFailed)
        }
        AppError::NoUsableRelay => Some(StoredInvitePlanMemberFailure::NoUsableRelay),
        AppError::GroupDisbanding(_) | AppError::GroupRemoved(_) => {
            Some(StoredInvitePlanMemberFailure::GroupTerminal)
        }
        other
            if matches!(
                other.as_engine_error(),
                Some(EngineError::MissingRequiredCapabilities { .. })
            ) =>
        {
            Some(StoredInvitePlanMemberFailure::MissingRequiredCapabilities)
        }
        other if is_not_group_admin_error(other) => {
            Some(StoredInvitePlanMemberFailure::NotGroupAdmin)
        }
        other if is_group_unavailable_error(other) => {
            Some(StoredInvitePlanMemberFailure::GroupUnavailable)
        }
        _ => None,
    }
}

fn app_error_from_member_failure(
    group_id: &GroupId,
    account_id_hex: &str,
    failure: StoredInvitePlanMemberFailure,
) -> AppError {
    match failure {
        StoredInvitePlanMemberFailure::EventTooLarge {
            artifact,
            size_class,
        } => AppError::EventTooLarge {
            artifact,
            size_class,
        },
        StoredInvitePlanMemberFailure::BlobUploadFailed => AppError::RatchetTreeBlobUploadFailed,
        StoredInvitePlanMemberFailure::MissingRequiredCapabilities => {
            SessionError::from(EngineError::MissingRequiredCapabilities {
                required: Box::default(),
                had: Box::default(),
            })
            .into()
        }
        StoredInvitePlanMemberFailure::NoUsableRelay => AppError::NoUsableRelay,
        StoredInvitePlanMemberFailure::NotGroupAdmin => {
            SessionError::from(EngineError::NotGroupAdmin {
                group_id: group_id.clone(),
            })
            .into()
        }
        StoredInvitePlanMemberFailure::GroupTerminal => {
            AppError::GroupDisbanding(hex::encode(group_id.as_slice()))
        }
        StoredInvitePlanMemberFailure::GroupUnavailable => {
            AppError::UnknownGroup(hex::encode(group_id.as_slice()))
        }
        StoredInvitePlanMemberFailure::MissingKeyPackage => AppError::MissingKeyPackage {
            account: account_id_hex.to_owned(),
            reason: crate::MissingKeyPackageReason::NotFound,
        },
        StoredInvitePlanMemberFailure::ObsoleteKeyPackage => AppError::MissingKeyPackage {
            account: account_id_hex.to_owned(),
            reason: crate::MissingKeyPackageReason::ObsoleteOnly,
        },
        StoredInvitePlanMemberFailure::InvalidKeyPackage
        | StoredInvitePlanMemberFailure::IncompatibleKeyPackage => SessionError::from(
            EngineError::Other("incompatible or invalid key package".into()),
        )
        .into(),
        StoredInvitePlanMemberFailure::MissingInboxRoute => {
            AppError::MissingMemberInboxRoute(account_id_hex.to_owned())
        }
        StoredInvitePlanMemberFailure::DirectoryLookupIncomplete => {
            AppError::DirectoryLookupIncomplete(account_id_hex.to_owned())
        }
        StoredInvitePlanMemberFailure::StageFailed => {
            AppError::Publish("durable invite batch failed after retries".into())
        }
    }
}

fn resolution_status_from_member_failure(
    failure: StoredInvitePlanMemberFailure,
) -> Option<MemberResolutionStatus> {
    match failure {
        StoredInvitePlanMemberFailure::MissingKeyPackage => {
            Some(MemberResolutionStatus::MissingKeyPackage)
        }
        StoredInvitePlanMemberFailure::ObsoleteKeyPackage => {
            Some(MemberResolutionStatus::ObsoleteKeyPackage)
        }
        StoredInvitePlanMemberFailure::InvalidKeyPackage => {
            Some(MemberResolutionStatus::InvalidKeyPackage)
        }
        StoredInvitePlanMemberFailure::IncompatibleKeyPackage => {
            Some(MemberResolutionStatus::IncompatibleKeyPackage)
        }
        StoredInvitePlanMemberFailure::MissingInboxRoute => {
            Some(MemberResolutionStatus::MissingInboxRoute)
        }
        StoredInvitePlanMemberFailure::DirectoryLookupIncomplete => {
            Some(MemberResolutionStatus::Incomplete)
        }
        StoredInvitePlanMemberFailure::EventTooLarge { .. }
        | StoredInvitePlanMemberFailure::BlobUploadFailed
        | StoredInvitePlanMemberFailure::MissingRequiredCapabilities
        | StoredInvitePlanMemberFailure::NoUsableRelay
        | StoredInvitePlanMemberFailure::NotGroupAdmin
        | StoredInvitePlanMemberFailure::GroupTerminal
        | StoredInvitePlanMemberFailure::GroupUnavailable
        | StoredInvitePlanMemberFailure::StageFailed => None,
    }
}

fn member_failure_from_resolution_status(
    status: MemberResolutionStatus,
) -> Option<StoredInvitePlanMemberFailure> {
    match status {
        MemberResolutionStatus::Selected => None,
        MemberResolutionStatus::MissingKeyPackage => {
            Some(StoredInvitePlanMemberFailure::MissingKeyPackage)
        }
        MemberResolutionStatus::ObsoleteKeyPackage => {
            Some(StoredInvitePlanMemberFailure::ObsoleteKeyPackage)
        }
        MemberResolutionStatus::InvalidKeyPackage => {
            Some(StoredInvitePlanMemberFailure::InvalidKeyPackage)
        }
        MemberResolutionStatus::IncompatibleKeyPackage => {
            Some(StoredInvitePlanMemberFailure::IncompatibleKeyPackage)
        }
        MemberResolutionStatus::MissingInboxRoute => {
            Some(StoredInvitePlanMemberFailure::MissingInboxRoute)
        }
        MemberResolutionStatus::Incomplete => {
            Some(StoredInvitePlanMemberFailure::DirectoryLookupIncomplete)
        }
    }
}

fn recompute_plan_status(plan: &mut StoredInvitePlan) {
    if plan.in_flight.is_some() || !plan.pending_batches.is_empty() {
        plan.status = StoredInvitePlanStatus::Active;
        return;
    }
    plan.held_reason = None;
    let any_success = plan.members.iter().any(|member| {
        matches!(
            member.status,
            StoredInvitePlanMemberStatus::Confirmed { .. }
                | StoredInvitePlanMemberStatus::AlreadyMember
        )
    });
    let any_failure = plan
        .members
        .iter()
        .any(|member| matches!(member.status, StoredInvitePlanMemberStatus::Failed(_)));
    plan.status = match (any_success, any_failure) {
        (_, false) => StoredInvitePlanStatus::Completed,
        (true, true) => StoredInvitePlanStatus::CompletedWithFailures,
        (false, true) => StoredInvitePlanStatus::Failed,
    };
}

enum InFlightResolution {
    None,
    StillPending,
    Confirmed(String),
    Resolved,
}

#[derive(Default)]
struct DrivePlanOutcome {
    confirmed_batches: usize,
    reconciled_confirmed: bool,
    confirmed_commit_ids: Vec<String>,
    held_uncertain: bool,
    held_admission: bool,
    queued_pending: bool,
    last_maintenance_disposition: cgka_traits::SendMaintenanceDisposition,
}

/// How `invite_members_with_plan` should execute an invite call.
pub(crate) enum InviteExecutionPlan {
    SingleCommit(OutboundRatchetTreeMode),
    DurablePlan {
        batches: Vec<StoredInvitePlanBatch>,
        initial_kps: HashMap<String, Vec<KeyPackage>>,
    },
}

/// Shared outcome of staging and publishing a single MLS `Add` Commit for
/// either the fast path or a durable invite plan batch.
pub(crate) enum StagedInviteCommitOutcome {
    Queued(SendSummary),
    Refused(AppError),
    PublishFailed {
        commit_id_hex: String,
        error: AppError,
    },
    HeldUnresolved {
        effects: AccountDeviceEffects,
        summary: SendSummary,
    },
    Published {
        effects: AccountDeviceEffects,
        commit_id_hex: String,
        summary: SendSummary,
    },
}

impl AppClient {
    /// Durable batched invite plans for `group_id`, or all active durable
    /// invite plans for this account when `group_id` is `None`.
    pub fn invite_plans(&self, group_id: Option<&GroupId>) -> Result<Vec<AppInvitePlan>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        match group_id {
            Some(group_id) => {
                let resolved = self.resolve_group_id(group_id)?;
                if !self.host_may_see_group(&resolved) {
                    return Ok(Vec::new());
                }
                let group_id_hex = hex::encode(resolved.as_slice());
                Ok(storage
                    .list_invite_plans_for_group(&group_id_hex)?
                    .into_iter()
                    .map(Into::into)
                    .collect())
            }
            None => Ok(storage
                .list_active_invite_plans()?
                .into_iter()
                .filter(|plan| self.host_may_see_group_hex(&plan.group_id_hex))
                .map(Into::into)
                .collect()),
        }
    }

    /// Read one durable invite plan by `plan_id`.
    pub fn invite_plan(&self, plan_id: &str) -> Result<Option<AppInvitePlan>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let Some(plan) = storage.get_invite_plan(plan_id)? else {
            return Ok(None);
        };
        if !self.host_may_see_group_hex(&plan.group_id_hex) {
            return Ok(None);
        }
        Ok(Some(plan.into()))
    }

    pub(crate) fn take_invite_plan_wake_due(&mut self) -> bool {
        std::mem::take(&mut self.invite_plan_wake_due)
    }

    /// Wake backed-off active invite plans on a connectivity-restored edge.
    pub(crate) fn wake_active_invite_plans_on_connectivity_restored(&mut self) -> usize {
        let Ok(account_storage) = self.app.account_storage(&self.state.label) else {
            return 0;
        };
        if account_storage.is_closed() {
            return 0;
        }
        let now = now_ms();
        match account_storage.app_storage().wake_active_invite_plans(now) {
            Ok(woken) => {
                if woken > 0 {
                    self.invite_plan_wake_due = true;
                    tracing::debug!(
                        target: "marmot_app::client",
                        method = "wake_active_invite_plans_on_connectivity_restored",
                        woken_plan_count = woken,
                        "woke active invite plans after connectivity restored"
                    );
                }
                woken
            }
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "wake_active_invite_plans_on_connectivity_restored",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "failed to wake active invite plans on reconnect"
                );
                0
            }
        }
    }

    /// Active invite plan schedules read by `worker_due` without loading plan
    /// member rows or batch payloads.
    pub(crate) fn due_invite_plan_schedules(
        &self,
    ) -> Result<Vec<ActiveInvitePlanSchedule>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        storage.active_invite_plan_schedules().map_err(Into::into)
    }

    /// Whether `commit_id_hex` for `group_id` is still pending confirmation in
    /// the session/engine. Used by `worker_due` to avoid busy-waiting while a
    /// staged commit is still publishing, while waking immediately once it
    /// confirms or rolls back.
    pub(crate) fn invite_plan_commit_is_still_pending(
        &self,
        group_id: &GroupId,
        commit_id_hex: &str,
    ) -> Result<bool, AppError> {
        let Ok(commit_bytes) = hex::decode(commit_id_hex) else {
            return Ok(false);
        };
        let commit_id = MessageId::new(commit_bytes);
        if self
            .runtime
            .pending_commit(group_id)?
            .is_some_and(|pending| pending.message_id == commit_id)
        {
            return Ok(true);
        }
        Ok(self
            .runtime
            .outbound_fanouts_for_group(group_id)?
            .into_iter()
            .any(|fanout| {
                (fanout.pending_origin_message_id() == Some(&commit_id)
                    || fanout.message_id() == &commit_id)
                    && matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
            }))
    }

    /// Whether any active durable invite plan currently exists for `group_id`.
    pub(crate) fn has_active_invite_plan_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        Ok(storage.has_active_invite_plan_for_group(&group_id_hex)?)
    }

    /// Whether every KeyPackage for one invitee advertises `0xF2E1`.
    pub(crate) fn account_supports_ratchet_tree_reference(
        &self,
        kps: &[KeyPackage],
    ) -> Result<bool, AppError> {
        if kps.is_empty() {
            return Ok(false);
        }
        for kp in kps {
            if !self
                .runtime
                .key_package_supports_ratchet_tree_reference(kp)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The inline-Welcome size above which an invite to `recipients` uses a
    /// referenced ratchet tree: the app's inline threshold, capped at the
    /// unknown-relay floor when any recipient's inbox relay limit is unknown,
    /// the size above which a commit there is refused.
    pub(crate) fn inline_welcome_threshold_for(&self, recipients: &[MemberId]) -> usize {
        let threshold = self.app.ratchet_tree_inline_threshold_bytes();
        let limits = self.adapter.event_size_limits();
        let any_unknown = recipients.iter().any(|recipient| {
            self.routing.inbox_target(recipient).map_or(true, |target| {
                let endpoints = limits.publish_endpoints(&target);
                limit_bounds_for_endpoints(limits.as_ref(), &endpoints)
                    .known_max_bytes
                    .is_none()
            })
        });
        if any_unknown {
            threshold.min(COMMIT_SIZE_FLOOR_BYTES)
        } else {
            threshold
        }
    }

    /// Check whether inline Welcomes for `key_packages` into `group_id` would
    /// exceed the inline threshold (see [`Self::inline_welcome_threshold_for`])
    /// or any invitee's known inbox relay limit, and whether inline delivery
    /// still fits known relay limits.
    ///
    /// Returns `(exceeds_threshold_or_limit, fits_relay_limits)`.
    pub(crate) async fn inline_invite_needs_reference_mode(
        &mut self,
        group_id: &GroupId,
        key_packages: &[KeyPackage],
        initial_admins: &[MemberId],
    ) -> Result<(bool, bool), AppError> {
        if key_packages.is_empty() {
            return Ok((false, true));
        }
        let (recipient_strs, recipients) = unique_key_package_recipients(key_packages)?;
        self.warm_limits_for_group_and_accounts(
            group_id,
            recipient_strs.iter().map(String::as_str),
        )
        .await;

        if let Ok((welcomes, _all_cap)) = self.runtime.measure_inline_invite_welcomes(
            group_id,
            key_packages.to_vec(),
            initial_admins.to_vec(),
        ) && !welcomes.is_empty()
        {
            let max_sealed_len = welcomes
                .iter()
                .map(|welcome| self.runtime.sealed_welcome_len(welcome))
                .max()
                .unwrap_or(0);
            let relay_oversized = self
                .runtime
                .welcome_oversized_for_relays(&recipients, &welcomes)
                .await
                .is_some();
            let exceeds = max_sealed_len > self.inline_welcome_threshold_for(&recipients);
            return Ok((exceeds || relay_oversized, !relay_oversized));
        }

        // Fallback estimate when the engine cannot stage a dry Add momentarily.
        let tree = self.invite_tree(group_id)?;
        let kp_lens: Vec<usize> = key_packages.iter().map(|kp| kp.bytes.len()).collect();
        let est_welcome = estimate_inline_welcome_json_bytes(
            tree.model,
            tree.leaves,
            tree.leaf_slots,
            tree.v3_leaves,
            &kp_lens,
        );
        let limits = self.adapter.event_size_limits();
        let mut relay_oversized = false;
        for recipient in &recipients {
            if let Ok(target) = self.routing.inbox_target(recipient) {
                let endpoints = limits.publish_endpoints(&target);
                let bounds = limit_bounds_for_endpoints(limits.as_ref(), &endpoints);
                let max_allowed = bounds
                    .known_max_bytes
                    .unwrap_or(bounds.target_bytes)
                    .max(bounds.target_bytes);
                if est_welcome > max_allowed {
                    relay_oversized = true;
                    break;
                }
            }
        }
        let exceeds = est_welcome > self.inline_welcome_threshold_for(&recipients);
        Ok((exceeds || relay_oversized, !relay_oversized))
    }

    /// Decide whether a validated `invite_members` call should execute as a
    /// single inline/reference Commit or persist a durable (possibly mixed or
    /// batched) invite plan (`R7`, `#3516` PR 5).
    pub(crate) async fn maybe_plan_durable_invite(
        &mut self,
        group_id: &GroupId,
        initial_admins: &[MemberId],
        key_packages: &[KeyPackage],
        member_outcomes: &[MemberResolutionOutcome],
        has_active_plan: bool,
    ) -> Result<InviteExecutionPlan, AppError> {
        let kps_by_account = self.group_key_packages_by_account(key_packages)?;
        let (exceeds_threshold, _fits_relays) = self
            .inline_invite_needs_reference_mode(group_id, key_packages, initial_admins)
            .await?;

        let mut legacy_outcomes = Vec::new();
        let mut capable_outcomes = Vec::new();
        let mut seen = HashSet::new();
        for outcome in member_outcomes {
            if outcome.status != MemberResolutionStatus::Selected {
                continue;
            }
            let acct = outcome.account_id_hex.to_ascii_lowercase();
            if !seen.insert(acct.clone()) {
                continue;
            }
            let capable = kps_by_account
                .get(&acct)
                .map(|kps| self.account_supports_ratchet_tree_reference(kps))
                .transpose()?
                .unwrap_or(false);
            if capable {
                capable_outcomes.push(outcome.clone());
            } else {
                legacy_outcomes.push(outcome.clone());
            }
        }

        let has_upload_endpoints = !self
            .ratchet_tree_upload_endpoints(Some(group_id))
            .is_empty();

        if kps_by_account.len() <= 1 && !has_active_plan {
            let mode = if has_upload_endpoints
                && !capable_outcomes.is_empty()
                && legacy_outcomes.is_empty()
                && exceeds_threshold
            {
                OutboundRatchetTreeMode::ExternalReference
            } else {
                OutboundRatchetTreeMode::Inline
            };
            return Ok(InviteExecutionPlan::SingleCommit(mode));
        }

        let inline_batches = self.build_inline_invite_batches(
            group_id,
            initial_admins,
            member_outcomes,
            &kps_by_account,
        )?;

        if has_upload_endpoints
            && legacy_outcomes.is_empty()
            && !capable_outcomes.is_empty()
            && exceeds_threshold
        {
            let ref_batches = self.build_reference_invite_batches(
                group_id,
                initial_admins,
                member_outcomes,
                &kps_by_account,
            )?;
            if ref_batches.len() <= 1 && !has_active_plan {
                return Ok(InviteExecutionPlan::SingleCommit(
                    OutboundRatchetTreeMode::ExternalReference,
                ));
            }
            let batches = ref_batches
                .into_iter()
                .map(|members| StoredInvitePlanBatch {
                    members,
                    tree_mode: StoredInviteTreeMode::Reference,
                })
                .collect();
            return Ok(InviteExecutionPlan::DurablePlan {
                batches,
                initial_kps: kps_by_account,
            });
        }

        if has_upload_endpoints
            && !legacy_outcomes.is_empty()
            && !capable_outcomes.is_empty()
            && (exceeds_threshold || inline_batches.len() > 1)
        {
            // Mixed-capability invites whose inline Welcome needs a reference
            // (`inline_invite_needs_reference_mode`), or that need several
            // inline batches, split by capability into sequential Commits,
            // inline ones first (R7).
            let mut batches = Vec::new();
            for members in self.build_inline_invite_batches(
                group_id,
                initial_admins,
                &legacy_outcomes,
                &kps_by_account,
            )? {
                batches.push(StoredInvitePlanBatch {
                    members,
                    tree_mode: StoredInviteTreeMode::Inline,
                });
            }
            for members in self.build_reference_invite_batches(
                group_id,
                initial_admins,
                &capable_outcomes,
                &kps_by_account,
            )? {
                batches.push(StoredInvitePlanBatch {
                    members,
                    tree_mode: StoredInviteTreeMode::Reference,
                });
            }
            return Ok(InviteExecutionPlan::DurablePlan {
                batches,
                initial_kps: kps_by_account,
            });
        }

        if inline_batches.len() > 1 || has_active_plan {
            let batches = inline_batches
                .into_iter()
                .map(|members| StoredInvitePlanBatch {
                    members,
                    tree_mode: StoredInviteTreeMode::Inline,
                })
                .collect();
            Ok(InviteExecutionPlan::DurablePlan {
                batches,
                initial_kps: kps_by_account,
            })
        } else {
            Ok(InviteExecutionPlan::SingleCommit(
                OutboundRatchetTreeMode::Inline,
            ))
        }
    }

    /// Persist a durable [`StoredInvitePlan`] before staging batch 1.
    pub(crate) fn persist_invite_plan(
        &self,
        group_id: &GroupId,
        source: StoredInvitePlanSource,
        initial_admins: &[MemberId],
        member_outcomes: &[MemberResolutionOutcome],
        pending_batches: Vec<StoredInvitePlanBatch>,
    ) -> Result<StoredInvitePlan, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let created_ms = now_ms();
        let admin_set: HashSet<String> = initial_admins
            .iter()
            .map(|admin| hex::encode(admin.as_slice()))
            .collect();
        let batch_mode_by_account: HashMap<&str, StoredInviteTreeMode> = pending_batches
            .iter()
            .flat_map(|batch| {
                batch
                    .members
                    .iter()
                    .map(move |acct| (acct.as_str(), batch.tree_mode))
            })
            .collect();

        let mut members = Vec::with_capacity(member_outcomes.len());
        let mut seen_accounts = HashSet::with_capacity(member_outcomes.len());
        for outcome in member_outcomes {
            let account_id_hex = outcome.account_id_hex.to_ascii_lowercase();
            if !seen_accounts.insert(account_id_hex.clone()) {
                continue;
            }
            let status = match member_failure_from_resolution_status(outcome.status) {
                Some(failure) => StoredInvitePlanMemberStatus::Failed(failure),
                None => StoredInvitePlanMemberStatus::Pending,
            };
            let tree_mode = batch_mode_by_account
                .get(account_id_hex.as_str())
                .copied()
                .unwrap_or(StoredInviteTreeMode::Inline);
            members.push(StoredInvitePlanMember {
                position: u32::try_from(members.len()).unwrap_or(u32::MAX),
                account_id_hex: account_id_hex.clone(),
                initial_admin: admin_set.contains(&account_id_hex),
                tree_mode,
                status,
                updated_at_ms: created_ms,
            });
        }

        let mut plan = StoredInvitePlan {
            plan_id: new_invite_plan_id(),
            group_id_hex,
            source,
            status: StoredInvitePlanStatus::Active,
            held_reason: None,
            created_at_ms: created_ms,
            updated_at_ms: created_ms,
            next_attempt_at_ms: created_ms,
            retry_attempts: 0,
            directory_incomplete_attempts: 0,
            next_batch_seq: 1,
            in_flight: None,
            pending_batches,
            terminal_failure_kind: None,
            members,
        };
        recompute_plan_status(&mut plan);
        storage.create_invite_plan(&plan)?;
        Ok(plan)
    }

    /// Persist a durable batched invite plan from resolved member outcomes and
    /// drive as many ready batches synchronously as `MAX_BATCHES_PER_INVITE_CALL`
    /// and relay confirmations allow.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a separate option of the invite plan it starts"
    )]
    pub(crate) async fn start_and_run_durable_invite_plan(
        &mut self,
        group_id: &GroupId,
        initial_admins: Vec<MemberId>,
        mut member_outcomes: Vec<MemberResolutionOutcome>,
        pending_batches: Vec<StoredInvitePlanBatch>,
        initial_resolved_kps: HashMap<String, Vec<KeyPackage>>,
        has_active_plan: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<AppInviteMembersOutcome, AppError> {
        let mut plan = self.persist_invite_plan(
            group_id,
            StoredInvitePlanSource::Invite,
            &initial_admins,
            &member_outcomes,
            pending_batches,
        )?;
        tracing::info!(
            target: "marmot_app::client",
            method = "start_and_run_durable_invite_plan",
            member_count = plan.members.len(),
            batch_count = plan.pending_batches.len(),
            "persisted durable invite plan"
        );

        if plan.status != StoredInvitePlanStatus::Active {
            if let Some(member) = plan
                .members
                .iter()
                .find(|member| matches!(member.status, StoredInvitePlanMemberStatus::Failed(_)))
                && let StoredInvitePlanMemberStatus::Failed(failure) = member.status
            {
                return Err(app_error_from_member_failure(
                    group_id,
                    &member.account_id_hex,
                    failure,
                ));
            }
            return Ok(AppInviteMembersOutcome {
                result: GroupMemberResult {
                    operation: None,
                    member_outcomes,
                },
                plan: Some(plan.into()),
            });
        }

        if has_active_plan {
            self.invite_plan_wake_due = true;
            return Ok(AppInviteMembersOutcome {
                result: GroupMemberResult {
                    operation: Some(SendSummary {
                        published: 0,
                        message_ids: Vec::new(),
                        accept_disposition: SendAcceptDisposition::AcceptedPending,
                        maintenance_disposition: cgka_traits::SendMaintenanceDisposition::Ready,
                    }),
                    member_outcomes,
                },
                plan: Some(plan.into()),
            });
        }

        let drive = self
            .drive_invite_plan(
                group_id,
                &mut plan,
                Some(initial_resolved_kps),
                BatchPassBudget {
                    max_confirmed_batches: MAX_BATCHES_PER_INVITE_CALL,
                    max_batch_attempts: MAX_BATCH_ATTEMPTS_PER_INVITE_CALL,
                },
                true,
                telemetry,
            )
            .await?;

        sync_member_outcomes_from_plan(&plan, &mut member_outcomes);

        if drive.confirmed_batches == 0 && plan.status == StoredInvitePlanStatus::Failed {
            let terminal = plan
                .members
                .iter()
                .find_map(|member| match member.status {
                    StoredInvitePlanMemberStatus::Failed(failure) => Some(
                        app_error_from_member_failure(group_id, &member.account_id_hex, failure),
                    ),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    AppError::Publish("durable invite plan failed before staging".into())
                });
            return Err(terminal);
        }

        if drive.confirmed_batches == 0 && plan.status == StoredInvitePlanStatus::Completed {
            return Ok(AppInviteMembersOutcome {
                result: GroupMemberResult {
                    operation: None,
                    member_outcomes,
                },
                plan: Some(plan.into()),
            });
        }

        let accept_disposition = if plan.status != StoredInvitePlanStatus::Active {
            SendAcceptDisposition::Published
        } else if drive.held_uncertain {
            SendAcceptDisposition::CompletionUnknown
        } else {
            SendAcceptDisposition::AcceptedPending
        };

        Ok(AppInviteMembersOutcome {
            result: GroupMemberResult {
                operation: Some(SendSummary {
                    published: drive.confirmed_batches,
                    message_ids: drive.confirmed_commit_ids,
                    accept_disposition,
                    maintenance_disposition: drive.last_maintenance_disposition,
                }),
                member_outcomes,
            },
            plan: Some(plan.into()),
        })
    }

    /// Reconcile a single-Commit fast-path `EventTooLarge` refusal by splitting
    /// multi-member invites into a durable batched plan, or surface the error.
    pub(crate) async fn finish_or_bisect_fast_path_refusal(
        &mut self,
        group_id: &GroupId,
        error: AppError,
        fallback_inputs: Option<(Vec<KeyPackage>, Vec<MemberId>)>,
        member_outcomes: Vec<MemberResolutionOutcome>,
        has_active_plan: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<AppInviteMembersOutcome, AppError> {
        if matches!(error, AppError::EventTooLarge { .. })
            && let Some((fallback_kps, fallback_admins)) = fallback_inputs
        {
            let mut selected_accounts = Vec::new();
            let mut seen_accounts = HashSet::new();
            for outcome in &member_outcomes {
                if outcome.status == MemberResolutionStatus::Selected {
                    let acct = outcome.account_id_hex.to_ascii_lowercase();
                    if seen_accounts.insert(acct.clone()) {
                        selected_accounts.push(acct);
                    }
                }
            }
            if selected_accounts.len() > 1 {
                let initial_kps = self.group_key_packages_by_account(&fallback_kps)?;
                let exceeds = self
                    .inline_invite_needs_reference_mode(group_id, &fallback_kps, &fallback_admins)
                    .await
                    .is_ok_and(|(exceeds, _)| exceeds);
                let all_capable = fallback_kps.iter().all(|kp| {
                    self.runtime
                        .key_package_supports_ratchet_tree_reference(kp)
                        .unwrap_or(false)
                });
                let tree_mode = if exceeds && all_capable {
                    StoredInviteTreeMode::Reference
                } else {
                    StoredInviteTreeMode::Inline
                };
                let mid = selected_accounts.len() / 2;
                let (left, right) = selected_accounts.split_at(mid);
                return self
                    .start_and_run_durable_invite_plan(
                        group_id,
                        fallback_admins,
                        member_outcomes,
                        vec![
                            StoredInvitePlanBatch {
                                members: left.to_vec(),
                                tree_mode,
                            },
                            StoredInvitePlanBatch {
                                members: right.to_vec(),
                                tree_mode,
                            },
                        ],
                        initial_kps,
                        has_active_plan,
                        telemetry,
                    )
                    .await;
            }
        }
        Err(error)
    }

    /// Reconcile any in-flight invite plan batches and advance due plans for
    /// this account. Called from recovery/maintenance seams.
    pub(crate) async fn advance_durable_invite_plans_best_effort(&mut self) {
        if let Err(error) = self.advance_durable_invite_plans().await {
            tracing::warn!(
                target: "marmot_app::client",
                method = "advance_durable_invite_plans_best_effort",
                error_kind = error.privacy_safe_kind(),
                "durable invite plan advancement deferred"
            );
        }
    }

    pub(crate) async fn advance_durable_invite_plans(&mut self) -> Result<usize, AppError> {
        if self.runtime.maintenance_is_paused()
            || self.maintenance_passes()? != super::MaintenancePasses::Run
        {
            return Ok(0);
        }
        self.app.ensure_storage_open("durable invite plans")?;
        let account_storage = self.app.account_storage(&self.state.label)?;
        let storage = account_storage.app_storage();
        let active_plans = storage.list_active_invite_plans()?;
        if active_plans.is_empty() {
            return Ok(0);
        }

        // Advance at most the oldest active plan per group so multiple calls
        // against the same group serialize cleanly and reuse roster rechecks.
        let mut seen_groups = HashSet::new();
        let mut ordered_for_groups: BTreeMap<String, Vec<StoredInvitePlan>> = BTreeMap::new();
        for plan in active_plans {
            ordered_for_groups
                .entry(plan.group_id_hex.clone())
                .or_default()
                .push(plan);
        }

        let mut total_confirmed = 0_usize;
        for (group_id_hex, mut group_plans) in ordered_for_groups {
            group_plans.sort_by(|a, b| {
                a.created_at_ms
                    .cmp(&b.created_at_ms)
                    .then_with(|| a.plan_id.cmp(&b.plan_id))
            });
            let Some(mut plan) = group_plans.into_iter().next() else {
                continue;
            };
            if !seen_groups.insert(group_id_hex.clone()) {
                continue;
            }
            let Ok(group_bytes) = hex::decode(&group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(group_bytes);
            if plan.source == StoredInvitePlanSource::FoundingCreate
                && plan.in_flight.is_none()
                && matches!(
                    cgka_traits::storage::GroupStorage::get_group(&account_storage, &group_id),
                    Err(cgka_traits::StorageError::NotFound)
                )
            {
                let _ = storage.delete_invite_plan(&plan.plan_id);
                continue;
            }
            if !self.host_may_see_group(&group_id) {
                continue;
            }

            let telemetry = self.runtime_telemetry.clone();
            match self
                .drive_invite_plan(
                    &group_id,
                    &mut plan,
                    None,
                    BatchPassBudget {
                        max_confirmed_batches: MAX_BATCHES_PER_MAINTENANCE_PASS,
                        max_batch_attempts: MAX_BATCH_ATTEMPTS_PER_MAINTENANCE_PASS,
                    },
                    false,
                    telemetry.as_ref(),
                )
                .await
            {
                Ok(outcome) => {
                    total_confirmed = total_confirmed.saturating_add(outcome.confirmed_batches);
                }
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::client",
                        method = "advance_durable_invite_plans",
                        error_kind = error.privacy_safe_kind(),
                        "durable invite plan maintenance failed for one group; continuing"
                    );
                    continue;
                }
            }

            // If that group's oldest active plan finished and a queued follow-up
            // plan exists for the same group, wake maintenance immediately.
            if plan.status != StoredInvitePlanStatus::Active
                && storage
                    .has_active_invite_plan_for_group(&group_id_hex)
                    .unwrap_or(false)
            {
                self.invite_plan_wake_due = true;
            }
        }
        Ok(total_confirmed)
    }

    async fn drive_invite_plan(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        initial_resolved_kps: Option<HashMap<String, Vec<KeyPackage>>>,
        budget: BatchPassBudget,
        is_human_call: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<DrivePlanOutcome, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let mut outcome = DrivePlanOutcome::default();

        if let Err(error) = self
            .drive_invite_plan_inner(
                group_id,
                plan,
                initial_resolved_kps,
                budget,
                is_human_call,
                telemetry,
                &mut outcome,
            )
            .await
        {
            if let Ok(Some(persisted)) = storage.get_invite_plan(&plan.plan_id) {
                *plan = persisted;
            }
            if outcome.confirmed_batches > 0
                || outcome.reconciled_confirmed
                || plan.in_flight.is_some()
                || !is_human_call
            {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "drive_invite_plan",
                    error_kind = error.privacy_safe_kind(),
                    confirmed_batches = outcome.confirmed_batches,
                    "durable invite plan stopped mid-plan; keeping plan active for retry"
                );
                if plan.status == StoredInvitePlanStatus::Active {
                    if plan.in_flight.is_some() {
                        plan.retry_attempts = plan.retry_attempts.saturating_add(1);
                        let ts = now_ms();
                        plan.next_attempt_at_ms =
                            ts.saturating_add(retry_backoff_ms(plan.retry_attempts));
                        plan.updated_at_ms = ts;
                        let _ = storage.save_invite_plan(plan);
                        outcome.held_uncertain = true;
                    } else if let Some(failure) = member_failure_from_app_error(&error)
                        && matches!(
                            failure,
                            StoredInvitePlanMemberFailure::NotGroupAdmin
                                | StoredInvitePlanMemberFailure::GroupTerminal
                                | StoredInvitePlanMemberFailure::GroupUnavailable
                        )
                    {
                        let _ = self.fail_remaining_pending_members(
                            plan,
                            failure,
                            Some(failure.kind_str()),
                        );
                    } else {
                        if self
                            .record_retryable_batch_failure(plan, None, &error, "drive_error")
                            .unwrap_or(false)
                        {
                            self.invite_plan_wake_due = true;
                        }
                    }
                }
            } else {
                // Unstarted caller-turn plan failed before staging any batch:
                // mark remaining pending members failed (typed when available,
                // otherwise `StageFailed`) rather than leaving an orphaned Active
                // plan or Pending members on a Failed plan.
                let failure = member_failure_from_app_error(&error)
                    .unwrap_or(StoredInvitePlanMemberFailure::StageFailed);
                let _ = self.fail_remaining_pending_members(
                    plan,
                    failure,
                    Some(error.privacy_safe_kind()),
                );
                return Err(error);
            }
        }

        if outcome.confirmed_batches > 0 || outcome.reconciled_confirmed {
            self.emit_group_invite_notification_with_telemetry(group_id, telemetry)
                .await;
        }
        Ok(outcome)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "plan state and per-call driving limits stay separate"
    )]
    async fn drive_invite_plan_inner(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        mut initial_resolved_kps: Option<HashMap<String, Vec<KeyPackage>>>,
        budget: BatchPassBudget,
        is_human_call: bool,
        telemetry: Option<&PerformanceRecorder>,
        outcome: &mut DrivePlanOutcome,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();

        // Step A: Reconcile any persisted in-flight batch before inspecting or
        // staging pending batches.
        match self
            .reconcile_in_flight_batch(group_id, plan, telemetry)
            .await?
        {
            InFlightResolution::StillPending => {
                outcome.held_uncertain = true;
                return Ok(());
            }
            InFlightResolution::Confirmed(commit_id_hex) => {
                outcome.reconciled_confirmed = true;
                outcome.confirmed_commit_ids.push(commit_id_hex);
            }
            InFlightResolution::None | InFlightResolution::Resolved => {}
        }

        if plan.status != StoredInvitePlanStatus::Active {
            return Ok(());
        }

        // Respect retry / hold backoff unless we are inside the initial caller turn.
        let now = now_ms();
        if !is_human_call && plan.next_attempt_at_ms > now {
            return Ok(());
        }

        // Track reactive bisections and total batch attempts so neither
        // failing singletons nor repeated bisections can spin unboundedly in
        // a single pass.
        let mut remaining_bisect_budget = plan.members.len().max(2);
        let mut batch_attempts = 0_usize;

        loop {
            if plan.status != StoredInvitePlanStatus::Active || plan.pending_batches.is_empty() {
                break;
            }
            if outcome.confirmed_batches >= budget.max_confirmed_batches
                || batch_attempts >= budget.max_batch_attempts
            {
                self.hold_invite_plan_until(plan, 0)?;
                self.invite_plan_wake_due = true;
                break;
            }

            // Pre-batch check 1: group liveness / terminal / hydration.
            let _ = self.runtime.ensure_group_hydrated(group_id);
            let group_record = match self.runtime.group_record(group_id) {
                Ok(record) => record,
                Err(error) => {
                    let app_err = AppError::from(error);
                    if is_group_unavailable_error(&app_err) {
                        self.fail_remaining_pending_members(
                            plan,
                            StoredInvitePlanMemberFailure::GroupUnavailable,
                            Some("group_unavailable"),
                        )?;
                        break;
                    }
                    return Err(app_err);
                }
            };
            if group_is_terminal(&self.runtime, group_id)
                || group_record.is_terminal()
                || group_record.unrecoverable
            {
                self.fail_remaining_pending_members(
                    plan,
                    StoredInvitePlanMemberFailure::GroupTerminal,
                    Some("group_terminal"),
                )?;
                break;
            }

            // Pre-batch check 2: engine stability (no concurrent pending
            // commit, queued intent, or local publish resolution).
            let ts = now_ms();
            let group_busy = self.runtime.pending_commit(group_id)?.is_some()
                || self.runtime.has_queued_outbound_intents(group_id)?
                || self
                    .runtime
                    .epoch_state(group_id)
                    .is_some_and(|state| state.is_resolving_local_publish());
            if group_busy {
                self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                outcome.held_uncertain = true;
                break;
            }

            // Pre-batch check 3: caller still holds admin authority.
            let authority = self
                .runtime
                .group_authority_view()
                .with_group_authority_snapshot(group_id, |_, auth| Ok::<_, AppError>(auth))?;
            if !authority.facts.is_admin {
                self.fail_remaining_pending_members(
                    plan,
                    StoredInvitePlanMemberFailure::NotGroupAdmin,
                    Some("not_group_admin"),
                )?;
                tracing::info!(
                    target: "marmot_app::client",
                    method = "drive_invite_plan",
                    "invite plan stopped: local account lost group admin authority"
                );
                break;
            }

            // Pre-batch check 4: current roster — mark invitees who already
            // joined via another path as AlreadyMember without re-adding.
            let current_members: HashSet<String> = self
                .runtime
                .members(group_id)?
                .into_iter()
                .map(|member| hex::encode(member.id.as_slice()))
                .collect();

            let next_batch = plan.pending_batches.remove(0);
            batch_attempts = batch_attempts.saturating_add(1);
            let mut candidates = Vec::with_capacity(next_batch.members.len());
            for account_id_hex in next_batch.members {
                if current_members.contains(&account_id_hex) {
                    set_member_status(
                        plan,
                        &account_id_hex,
                        StoredInvitePlanMemberStatus::AlreadyMember,
                        ts,
                    );
                } else {
                    candidates.push(account_id_hex);
                }
            }
            if candidates.is_empty() {
                recompute_plan_status(plan);
                plan.updated_at_ms = ts;
                storage.save_invite_plan(plan)?;
                continue;
            }

            // Pre-batch check 5: admission gate for catch-up / undelivered commits
            // before staging batch 2+ or any background maintenance batch (batch 1 on
            // the synchronous caller path already cleared ensure_group_commit_admitted).
            if !is_human_call || outcome.confirmed_batches > 0 || outcome.reconciled_confirmed {
                match self.ensure_group_change_admitted(group_id) {
                    Ok(()) => {
                        plan.held_reason = None;
                    }
                    Err(
                        error
                        @ (AppError::GroupCommitUndelivered(_) | AppError::GroupCatchingUp(_)),
                    ) => {
                        plan.pending_batches.insert(
                            0,
                            StoredInvitePlanBatch {
                                members: candidates,
                                tree_mode: next_batch.tree_mode,
                            },
                        );
                        plan.held_reason = Some(match error {
                            AppError::GroupCommitUndelivered(_) => {
                                StoredInvitePlanHoldReason::GroupCommitUndelivered
                            }
                            _ => StoredInvitePlanHoldReason::GroupCatchingUp,
                        });
                        self.hold_invite_plan_until(plan, ADMISSION_GATE_HOLD_MS)?;
                        outcome.held_admission = true;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }

            // Pre-batch check 6: KeyPackage resolution / refresh (reusing the
            // caller's fresh resolution on batch 1 only).
            let cached_for_batch =
                take_initial_kps_if_complete(&mut initial_resolved_kps, &candidates);
            let mut kps_by_account = if let Some(cached) = cached_for_batch {
                cached
            } else {
                match self.resolve_batch_key_packages(group_id, &candidates).await {
                    Ok(ResolvedMemberKeyPackages {
                        key_packages,
                        member_outcomes,
                        stats,
                    }) => {
                        self.record_key_package_read_coverage(stats.key_package_reads);
                        let mut grouped = self.group_key_packages_by_account(&key_packages)?;
                        let mut incomplete = Vec::new();
                        for res in &member_outcomes {
                            if res.status == MemberResolutionStatus::Selected {
                                continue;
                            }
                            let acct = res.account_id_hex.to_ascii_lowercase();
                            if res.status == MemberResolutionStatus::Incomplete {
                                incomplete.push(acct);
                                continue;
                            }
                            if let Some(failure) = member_failure_from_resolution_status(res.status)
                            {
                                grouped.remove(&acct);
                                set_member_status(
                                    plan,
                                    &acct,
                                    StoredInvitePlanMemberStatus::Failed(failure),
                                    now_ms(),
                                );
                            }
                        }
                        if !incomplete.is_empty() {
                            if plan.directory_incomplete_attempts
                                >= MAX_DIRECTORY_INCOMPLETE_RETRIES
                            {
                                for acct in &incomplete {
                                    set_member_status(
                                        plan,
                                        acct,
                                        StoredInvitePlanMemberStatus::Failed(
                                            StoredInvitePlanMemberFailure::DirectoryLookupIncomplete,
                                        ),
                                        now_ms(),
                                    );
                                }
                                plan.directory_incomplete_attempts = 0;
                            } else if !grouped.is_empty() {
                                // Keep incomplete members queued ahead of later
                                // batches while valid selected members advance now.
                                plan.pending_batches.insert(
                                    0,
                                    StoredInvitePlanBatch {
                                        members: incomplete,
                                        tree_mode: next_batch.tree_mode,
                                    },
                                );
                            } else {
                                candidates.retain(|acct| incomplete.contains(acct));
                                plan.pending_batches.insert(
                                    0,
                                    StoredInvitePlanBatch {
                                        members: candidates,
                                        tree_mode: next_batch.tree_mode,
                                    },
                                );
                                plan.directory_incomplete_attempts =
                                    plan.directory_incomplete_attempts.saturating_add(1);
                                let now = now_ms();
                                plan.next_attempt_at_ms = now.saturating_add(retry_backoff_ms(
                                    plan.directory_incomplete_attempts,
                                ));
                                plan.updated_at_ms = now;
                                recompute_plan_status(plan);
                                storage.save_invite_plan(plan)?;
                                break;
                            }
                        } else {
                            plan.directory_incomplete_attempts = 0;
                        }
                        grouped
                    }
                    Err(error) => {
                        if let Some(failure) = member_failure_from_app_error(&error)
                            && matches!(
                                failure,
                                StoredInvitePlanMemberFailure::NotGroupAdmin
                                    | StoredInvitePlanMemberFailure::GroupTerminal
                                    | StoredInvitePlanMemberFailure::GroupUnavailable
                            )
                        {
                            self.fail_remaining_pending_members(
                                plan,
                                failure,
                                Some(failure.kind_str()),
                            )?;
                            break;
                        }
                        if self.record_retryable_batch_failure(
                            plan,
                            Some(StoredInvitePlanBatch {
                                members: candidates,
                                tree_mode: next_batch.tree_mode,
                            }),
                            &error,
                            "key_package_lookup",
                        )? {
                            continue;
                        }
                        break;
                    }
                }
            };

            let mut ready_accounts: Vec<String> = candidates
                .into_iter()
                .filter(|acct| kps_by_account.contains_key(acct))
                .collect();
            if ready_accounts.is_empty() {
                recompute_plan_status(plan);
                plan.updated_at_ms = now_ms();
                storage.save_invite_plan(plan)?;
                continue;
            }

            #[cfg(test)]
            if self.test_fail_invite_plan_pre_batch_at_confirmed == Some(outcome.confirmed_batches)
            {
                self.test_fail_invite_plan_pre_batch_at_confirmed = None;
                return Err(AppError::Publish("injected pre-batch failure".into()));
            }

            let mut effective_tree_mode = next_batch.tree_mode;
            if effective_tree_mode == StoredInviteTreeMode::Reference {
                let mut legacy_accounts = Vec::new();
                let mut capable_accounts = Vec::new();
                for acct in &ready_accounts {
                    let supports = kps_by_account.get(acct).is_some_and(|kps| {
                        self.account_supports_ratchet_tree_reference(kps)
                            .unwrap_or(false)
                    });
                    if supports {
                        capable_accounts.push(acct.clone());
                    } else {
                        legacy_accounts.push(acct.clone());
                    }
                }
                if !legacy_accounts.is_empty() {
                    if !capable_accounts.is_empty() {
                        plan.pending_batches.insert(
                            0,
                            StoredInvitePlanBatch {
                                members: capable_accounts,
                                tree_mode: StoredInviteTreeMode::Reference,
                            },
                        );
                        ready_accounts = legacy_accounts;
                    }
                    effective_tree_mode = StoredInviteTreeMode::Inline;
                }
            }

            // Refresh routing, warm limits, and recheck multi-member batches
            // against live tree leaf count (tree grew since earlier batches).
            // Singletons bypass pre-batch splitting so runtime measurement
            // decides actual EventTooLarge refusals.
            self.refresh_routing()?;
            let member_admin_map = plan_admin_map(plan);
            if ready_accounts.len() > 1 {
                self.warm_limits_for_group_and_accounts(
                    group_id,
                    ready_accounts.iter().map(String::as_str),
                )
                .await;

                let mut pseudo_outcomes = Vec::with_capacity(ready_accounts.len());
                let mut batch_admin_ids = Vec::new();
                for acct in &ready_accounts {
                    pseudo_outcomes.push(MemberResolutionOutcome {
                        account_id_hex: acct.clone(),
                        status: MemberResolutionStatus::Selected,
                        selected_device_count: u32::try_from(
                            kps_by_account.get(acct).map_or(0, Vec::len),
                        )
                        .unwrap_or(u32::MAX),
                    });
                    if member_admin_map.get(acct).copied().unwrap_or(false)
                        && let Ok(bytes) = hex::decode(acct)
                    {
                        batch_admin_ids.push(MemberId::new(bytes));
                    }
                }
                let rechecked_batches = match effective_tree_mode {
                    StoredInviteTreeMode::Inline => self.build_inline_invite_batches(
                        group_id,
                        &batch_admin_ids,
                        &pseudo_outcomes,
                        &kps_by_account,
                    )?,
                    StoredInviteTreeMode::Reference => self.build_reference_invite_batches(
                        group_id,
                        &batch_admin_ids,
                        &pseudo_outcomes,
                        &kps_by_account,
                    )?,
                };
                if rechecked_batches.len() > 1 {
                    let mut iter = rechecked_batches.into_iter();
                    ready_accounts = iter.next().unwrap_or_default();
                    let remaining_tail: Vec<StoredInvitePlanBatch> = iter
                        .map(|members| StoredInvitePlanBatch {
                            members,
                            tree_mode: effective_tree_mode,
                        })
                        .collect();
                    for tail_batch in remaining_tail.into_iter().rev() {
                        plan.pending_batches.insert(0, tail_batch);
                    }
                }
            }

            // Collect ordered KPs and co-located `initial_admins` for THIS batch.
            let mut batch_kps = Vec::new();
            let mut batch_admins = Vec::new();
            let mut batch_admin_hexes = Vec::new();
            for acct in &ready_accounts {
                if let Some(kps) = kps_by_account.remove(acct) {
                    batch_kps.extend(kps);
                }
                if member_admin_map.get(acct).copied().unwrap_or(false)
                    && let Ok(bytes) = hex::decode(acct)
                {
                    batch_admins.push(MemberId::new(bytes));
                    batch_admin_hexes.push(acct.clone());
                }
            }

            let batch_tree_mode = if effective_tree_mode == StoredInviteTreeMode::Reference
                && self
                    .inline_invite_needs_reference_mode(group_id, &batch_kps, &batch_admins)
                    .await
                    .is_ok_and(|(exceeds, _)| exceeds)
            {
                OutboundRatchetTreeMode::ExternalReference
            } else {
                OutboundRatchetTreeMode::Inline
            };

            // Stage + publish strictly one batch at a time.
            let pre_send_sync_started_at = PerformanceTimer::start();
            let pre_send_sync = self.sync_runtime_group_for_send(Some(group_id)).await;
            record_app_performance(
                telemetry,
                AppPerformanceOperation::GroupInvitePreSendSync,
                pre_send_sync_started_at.elapsed(),
                pre_send_sync.is_ok(),
            );
            self.tolerate_pre_send_sync_failure("invite_members", pre_send_sync)?;

            let batch_seq = plan.next_batch_seq;
            plan.next_batch_seq = plan.next_batch_seq.saturating_add(1);
            let now = now_ms();
            plan.held_reason = None;
            plan.in_flight = Some(StoredInvitePlanInFlight {
                batch_seq,
                state: StoredInvitePlanInFlightState::Staging,
                tree_mode: match batch_tree_mode {
                    OutboundRatchetTreeMode::Inline => StoredInviteTreeMode::Inline,
                    OutboundRatchetTreeMode::ExternalReference => StoredInviteTreeMode::Reference,
                },
                commit_id_hex: None,
                members: ready_accounts.clone(),
                initial_admins: batch_admin_hexes,
            });
            for acct in &ready_accounts {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::InFlight, now);
            }
            plan.updated_at_ms = now;
            storage.save_invite_plan(plan)?;

            let audit_context = if is_human_call {
                let mut affected_fields = vec!["members"];
                let mut affected_components = Vec::new();
                if !batch_admins.is_empty() {
                    affected_fields.push("admins");
                    affected_components.push(GROUP_ADMIN_POLICY_COMPONENT_ID);
                }
                Self::local_human_action_context(
                    "invite_members",
                    affected_fields,
                    affected_components,
                    Some(ready_accounts.len() as u64),
                )
            } else {
                AuditEventContext::default()
            };

            #[cfg(test)]
            let injected_stage_error: Option<AppError> = self
                .test_fail_invite_plan_stage_for_account_hex
                .as_deref()
                .filter(|target| ready_accounts.iter().any(|acct| acct == *target))
                .map(|_| {
                    AppError::Publish("injected repeating non-typed invite stage failure".into())
                });
            #[cfg(not(test))]
            let injected_stage_error: Option<AppError> = None;
            let stage_result = match injected_stage_error {
                Some(error) => Err(error),
                None => {
                    self.stage_and_publish_invite_commit_with_mode(
                        group_id,
                        batch_kps,
                        batch_admins,
                        batch_tree_mode,
                        &audit_context,
                        telemetry,
                        |commit_id_hex| {
                            if let Some(in_flight) = plan.in_flight.as_mut() {
                                in_flight.state = StoredInvitePlanInFlightState::Publishing;
                                in_flight.commit_id_hex = Some(commit_id_hex.to_owned());
                            }
                            plan.updated_at_ms = now_ms();
                            storage.save_invite_plan(plan)?;
                            Ok(())
                        },
                    )
                    .await
                }
            };

            match stage_result {
                Ok(StagedInviteCommitOutcome::Queued(summary)) => {
                    outcome.last_maintenance_disposition = summary.maintenance_disposition;
                    self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                    self.invite_plan_wake_due = true;
                    outcome.queued_pending = true;
                    break;
                }
                Ok(StagedInviteCommitOutcome::Refused(refused_err)) => {
                    if let Some(StoredInvitePlanMemberFailure::EventTooLarge {
                        artifact,
                        size_class,
                    }) = member_failure_from_app_error(&refused_err)
                    {
                        let bisected = self.handle_reactive_size_refusal(
                            plan,
                            ready_accounts,
                            effective_tree_mode,
                            artifact,
                            size_class,
                            &mut remaining_bisect_budget,
                        )?;
                        if bisected {
                            continue;
                        }
                        break;
                    }
                    if self.handle_non_size_stage_or_publish_error(
                        plan,
                        ready_accounts,
                        effective_tree_mode,
                        &refused_err,
                    )? {
                        continue;
                    }
                    break;
                }
                Ok(StagedInviteCommitOutcome::PublishFailed {
                    commit_id_hex,
                    error,
                }) => {
                    if self.invite_plan_commit_is_still_pending(group_id, &commit_id_hex)? {
                        self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                        self.invite_plan_wake_due = true;
                        outcome.held_uncertain = true;
                        break;
                    }
                    if let Some(StoredInvitePlanMemberFailure::EventTooLarge {
                        artifact,
                        size_class,
                    }) = member_failure_from_app_error(&error)
                    {
                        let bisected = self.handle_reactive_size_refusal(
                            plan,
                            ready_accounts,
                            effective_tree_mode,
                            artifact,
                            size_class,
                            &mut remaining_bisect_budget,
                        )?;
                        if bisected {
                            continue;
                        }
                        break;
                    }
                    if self.handle_non_size_stage_or_publish_error(
                        plan,
                        ready_accounts,
                        effective_tree_mode,
                        &error,
                    )? {
                        continue;
                    }
                    break;
                }
                Ok(StagedInviteCommitOutcome::HeldUnresolved { effects, .. }) => {
                    outcome.last_maintenance_disposition = effects.maintenance_disposition;
                    self.remember_published_reports(&effects);
                    self.refresh_group(group_id);
                    self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                    self.invite_plan_wake_due = true;
                    outcome.held_uncertain = true;
                    break;
                }
                Ok(StagedInviteCommitOutcome::Published {
                    effects,
                    commit_id_hex,
                    summary,
                }) => {
                    outcome.last_maintenance_disposition = effects.maintenance_disposition;
                    self.finish_confirmed_invite_local_side_effects(
                        group_id,
                        &audit_context,
                        &effects,
                        telemetry,
                    );
                    let _ = self.deliver_stashed_batch_welcomes(telemetry).await;
                    self.note_ratchet_tree_custody_changed();

                    let ts = now_ms();
                    for acct in &ready_accounts {
                        set_member_status(
                            plan,
                            acct,
                            StoredInvitePlanMemberStatus::Confirmed {
                                commit_id_hex: commit_id_hex.clone(),
                            },
                            ts,
                        );
                    }
                    plan.in_flight = None;
                    plan.held_reason = None;
                    plan.retry_attempts = 0;
                    plan.directory_incomplete_attempts = 0;
                    plan.updated_at_ms = ts;
                    recompute_plan_status(plan);
                    storage.save_invite_plan(plan)?;

                    outcome.confirmed_batches = outcome.confirmed_batches.saturating_add(1);
                    if let Some(id) = summary.message_ids.into_iter().next() {
                        outcome.confirmed_commit_ids.push(id);
                    } else {
                        outcome.confirmed_commit_ids.push(commit_id_hex);
                    }
                }
                Err(error) => {
                    if self.handle_non_size_stage_or_publish_error(
                        plan,
                        ready_accounts,
                        effective_tree_mode,
                        &error,
                    )? {
                        continue;
                    }
                    break;
                }
            }
        }

        Ok(())
    }

    /// Stage and publish a single `Add` Commit using either inline or external
    /// Blossom ratchet-tree delivery (`R5`, `R7`), falling back to inline if a
    /// pre-publish Blossom upload fails while inline still fits relay limits.
    #[expect(
        clippy::too_many_arguments,
        reason = "passes group, invitees, admins, tree mode, audit context, telemetry, and staging callback"
    )]
    pub(crate) async fn stage_and_publish_invite_commit_with_mode(
        &mut self,
        group_id: &GroupId,
        key_packages: Vec<KeyPackage>,
        initial_admins: Vec<MemberId>,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        audit_context: &AuditEventContext,
        telemetry: Option<&PerformanceRecorder>,
        mut on_staged: impl FnMut(&str) -> Result<(), AppError>,
    ) -> Result<StagedInviteCommitOutcome, AppError> {
        let effective_mode = if ratchet_tree_mode == OutboundRatchetTreeMode::ExternalReference
            && self
                .ratchet_tree_upload_endpoints(Some(group_id))
                .is_empty()
        {
            OutboundRatchetTreeMode::Inline
        } else {
            ratchet_tree_mode
        };
        match effective_mode {
            OutboundRatchetTreeMode::Inline => {
                self.stage_and_publish_invite_commit_in_mode(
                    group_id,
                    key_packages,
                    initial_admins,
                    OutboundRatchetTreeMode::Inline,
                    audit_context,
                    telemetry,
                    on_staged,
                )
                .await
            }
            OutboundRatchetTreeMode::ExternalReference => {
                let fallback_inputs = (key_packages.clone(), initial_admins.clone());
                let outcome = self
                    .stage_and_publish_invite_commit_in_mode(
                        group_id,
                        key_packages,
                        initial_admins,
                        OutboundRatchetTreeMode::ExternalReference,
                        audit_context,
                        telemetry,
                        &mut on_staged,
                    )
                    .await?;
                if matches!(
                    outcome,
                    StagedInviteCommitOutcome::Refused(AppError::RatchetTreeBlobUploadFailed)
                ) {
                    let (_, inline_fits_relays) = self
                        .inline_invite_needs_reference_mode(
                            group_id,
                            &fallback_inputs.0,
                            &fallback_inputs.1,
                        )
                        .await
                        .unwrap_or((true, false));
                    if inline_fits_relays {
                        let fallback = self
                            .stage_and_publish_invite_commit_in_mode(
                                group_id,
                                fallback_inputs.0,
                                fallback_inputs.1,
                                OutboundRatchetTreeMode::Inline,
                                audit_context,
                                telemetry,
                                on_staged,
                            )
                            .await?;
                        return match fallback {
                            StagedInviteCommitOutcome::Refused(AppError::EventTooLarge {
                                ..
                            })
                            | StagedInviteCommitOutcome::PublishFailed {
                                error: AppError::EventTooLarge { .. },
                                ..
                            } => Ok(StagedInviteCommitOutcome::Refused(
                                AppError::RatchetTreeBlobUploadFailed,
                            )),
                            other => Ok(other),
                        };
                    }
                }
                Ok(outcome)
            }
        }
    }

    async fn abort_staged_reference_invite_commit(
        &mut self,
        prepared: PreparedSessionCommit,
        push_snapshot: &mut Option<super::push::RecordedPushSnapshot>,
    ) {
        let _ = self
            .runtime
            .rollback_prepared_session_commit(prepared)
            .await;
        if let Some(snapshot) = push_snapshot.take() {
            self.restore_push_snapshot_owed(snapshot);
        }
        self.note_ratchet_tree_custody_changed();
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "passes group, invitees, admins, resolved tree mode, audit context, telemetry, and staging callback"
    )]
    async fn stage_and_publish_invite_commit_in_mode(
        &mut self,
        group_id: &GroupId,
        key_packages: Vec<KeyPackage>,
        initial_admins: Vec<MemberId>,
        ratchet_tree_mode: OutboundRatchetTreeMode,
        audit_context: &AuditEventContext,
        telemetry: Option<&PerformanceRecorder>,
        mut on_staged: impl FnMut(&str) -> Result<(), AppError>,
    ) -> Result<StagedInviteCommitOutcome, AppError> {
        let _ = self.runtime.ensure_group_hydrated(group_id);
        let mut push_snapshot = match self.runtime.epoch_state(group_id) {
            Some(state) => {
                let after_epoch = if state.is_resolving_local_publish() {
                    state.epoch().0.saturating_sub(1)
                } else {
                    state.epoch().0
                };
                Some(self.record_push_snapshot_owed(group_id, after_epoch)?)
            }
            None => None,
        };

        let upload_endpoints = if ratchet_tree_mode == OutboundRatchetTreeMode::ExternalReference {
            self.ratchet_tree_upload_endpoints(Some(group_id))
        } else {
            Vec::new()
        };
        let engine_publish_started_at = PerformanceTimer::start();
        let commit_result = self
            .runtime
            .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
                SendIntent::Invite {
                    group_id: group_id.clone(),
                    key_packages,
                    initial_admins,
                },
                ratchet_tree_mode,
                &upload_endpoints,
                audit_context.clone(),
            )
            .await
            .map_err(AppError::from);

        let adds_leaves = match &commit_result {
            Ok(PreparedSessionSend::Commit(prepared)) => {
                !prepared.welcomes().is_empty()
                    || ratchet_tree_mode == OutboundRatchetTreeMode::ExternalReference
            }
            Ok(PreparedSessionSend::Queued(_)) => true,
            Ok(PreparedSessionSend::Refused(_)) | Err(_) => false,
        };
        if !adds_leaves && let Some(snapshot) = push_snapshot.take() {
            self.restore_push_snapshot_owed(snapshot);
        }

        let prepared = match commit_result {
            Ok(PreparedSessionSend::Commit(prepared)) => prepared,
            Ok(PreparedSessionSend::Queued(session_effects)) => {
                let queued = self
                    .runtime
                    .publish_prepared_session_effects_with_audit_context(
                        session_effects,
                        audit_context.clone(),
                    )
                    .await
                    .map_err(AppError::from);
                record_app_performance(
                    telemetry,
                    AppPerformanceOperation::GroupInviteEnginePublish,
                    engine_publish_started_at.elapsed(),
                    queued.is_ok(),
                );
                self.note_ratchet_tree_custody_changed();
                return Ok(StagedInviteCommitOutcome::Queued(
                    send_summary_from_effects(&queued?),
                ));
            }
            Ok(PreparedSessionSend::Refused(effects)) => {
                let refused_err = match self
                    .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                    .await
                {
                    Err(err) => err,
                    Ok(()) => publish_failure_error(&effects.failures),
                };
                record_app_performance(
                    telemetry,
                    AppPerformanceOperation::GroupInviteEnginePublish,
                    engine_publish_started_at.elapsed(),
                    false,
                );
                self.note_ratchet_tree_custody_changed();
                return Ok(StagedInviteCommitOutcome::Refused(refused_err));
            }
            Err(error) => {
                record_app_performance(
                    telemetry,
                    AppPerformanceOperation::GroupInviteEnginePublish,
                    engine_publish_started_at.elapsed(),
                    false,
                );
                return Err(error);
            }
        };

        let source_epoch = match self.runtime.epoch_state(group_id) {
            Some(cgka_traits::EpochState::PendingPublish(pending)) => {
                pending.epoch().0.checked_sub(1)
            }
            _ => None,
        };
        let commit_id = prepared
            .effects()
            .publish
            .iter()
            .find_map(|work| match work {
                PublishWork::GroupEvolution { msg, .. } => Some(msg.id.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                AppError::from(SessionError::from(EngineError::Backend(
                    "staged invite commit missing GroupEvolution work".into(),
                )))
            })?;
        let commit_id_hex = hex::encode(commit_id.as_slice());

        if ratchet_tree_mode == OutboundRatchetTreeMode::ExternalReference {
            let blob = match self
                .runtime
                .outbound_ratchet_tree_blob_for_commit(group_id, &commit_id)?
            {
                Some(blob) => blob,
                None => {
                    self.abort_staged_reference_invite_commit(prepared, &mut push_snapshot)
                        .await;
                    return Err(AppError::from(SessionError::from(EngineError::Backend(
                        "staged external invite missing outbound ratchet_tree blob".into(),
                    ))));
                }
            };
            match self
                .upload_ratchet_tree_blob_to_endpoints(&upload_endpoints, &blob)
                .await
            {
                Ok(locators) => {
                    if let Err(err) = self
                        .runtime
                        .attach_staged_ratchet_tree_locators(&blob.blob_sha256, &locators)
                    {
                        self.abort_staged_reference_invite_commit(prepared, &mut push_snapshot)
                            .await;
                        return Err(err.into());
                    }
                    match self
                        .runtime
                        .validate_prepared_reference_invite_before_publish(
                            &prepared,
                            &blob.blob_sha256,
                        )
                        .await
                    {
                        Ok(None) => {}
                        Ok(Some(oversized)) => {
                            self.abort_staged_reference_invite_commit(prepared, &mut push_snapshot)
                                .await;
                            record_app_performance(
                                telemetry,
                                AppPerformanceOperation::GroupInviteEnginePublish,
                                engine_publish_started_at.elapsed(),
                                false,
                            );
                            return Ok(StagedInviteCommitOutcome::Refused(
                                AppError::EventTooLarge {
                                    artifact: oversized.artifact,
                                    size_class: oversized.size_class,
                                },
                            ));
                        }
                        Err(err) => {
                            self.abort_staged_reference_invite_commit(prepared, &mut push_snapshot)
                                .await;
                            return Err(err.into());
                        }
                    }
                }
                Err(_) => {
                    self.abort_staged_reference_invite_commit(prepared, &mut push_snapshot)
                        .await;
                    record_app_performance(
                        telemetry,
                        AppPerformanceOperation::GroupInviteEnginePublish,
                        engine_publish_started_at.elapsed(),
                        false,
                    );
                    return Ok(StagedInviteCommitOutcome::Refused(
                        AppError::RatchetTreeBlobUploadFailed,
                    ));
                }
            }
        }

        let (session_effects, welcomes) = prepared.into_effects_and_welcomes();
        if let Err(error) = on_staged(&commit_id_hex) {
            tracing::warn!(
                target: "marmot_app::client",
                method = "stage_and_publish_invite_commit",
                error_kind = error.privacy_safe_kind(),
                "failed to persist staged invite commit id before publish; continuing publish so prepared commit effects are not dropped"
            );
        }

        let stashed_welcomes = !welcomes.is_empty();
        if stashed_welcomes {
            self.unpublished_welcome_delivery = Some(Box::new(UnpublishedWelcomeDelivery {
                group_id: group_id.clone(),
                audit_context: audit_context.clone(),
                kind: UnpublishedWelcomeKind::Invite {
                    welcome_ids: welcomes.into_iter().map(|welcome| welcome.id).collect(),
                },
            }));
        }

        let publish_res = match self
            .runtime
            .publish_prepared_session_effects_with_audit_context(
                session_effects,
                audit_context.clone(),
            )
            .await
            .map_err(AppError::from)
        {
            Ok(effects) => self
                .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                .await
                .map(|()| effects),
            Err(error) => Err(error),
        };
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteEnginePublish,
            engine_publish_started_at.elapsed(),
            publish_res.is_ok(),
        );
        self.note_ratchet_tree_custody_changed();

        let effects = match publish_res {
            Ok(effects) => effects,
            Err(error) => {
                if stashed_welcomes {
                    self.unpublished_welcome_delivery = None;
                }
                if let Some(snapshot) = push_snapshot
                    && self.runtime.epoch_state(group_id).is_some_and(|state| {
                        !state.is_resolving_local_publish() && Some(state.epoch().0) == source_epoch
                    })
                {
                    self.restore_push_snapshot_owed(snapshot);
                }
                return Ok(StagedInviteCommitOutcome::PublishFailed {
                    commit_id_hex,
                    error,
                });
            }
        };

        self.push_registration_share_queued |= push_snapshot.is_some();
        let summary = send_summary_from_effects(&effects);
        if accept_disposition_from_effects(&effects) != SendAcceptDisposition::Published {
            if stashed_welcomes {
                self.unpublished_welcome_delivery = None;
            }
            return Ok(StagedInviteCommitOutcome::HeldUnresolved { effects, summary });
        }
        Ok(StagedInviteCommitOutcome::Published {
            effects,
            commit_id_hex,
            summary,
        })
    }

    /// Record audit, telemetry, projection refresh, and retention pruning after
    /// a canonical or held invite Commit publish.
    pub(crate) fn finish_confirmed_invite_local_side_effects(
        &mut self,
        group_id: &GroupId,
        audit_context: &AuditEventContext,
        effects: &AccountDeviceEffects,
        telemetry: Option<&PerformanceRecorder>,
    ) {
        let local_refresh_started_at = PerformanceTimer::start();
        let local_refresh = (|| {
            if cfg!(feature = "test-policy-overrides")
                && self.app.inner.config.dev_fail_invite_local_refresh
            {
                return Err(AppError::Publish(
                    "injected invite local refresh failure".into(),
                ));
            }
            self.record_human_action_succeeded(group_id, audit_context, effects);
            self.remember_published_reports(effects);
            self.refresh_group(group_id);
            self.prune_plaintext_retention_for_group(group_id)?;
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
            Ok::<_, AppError>(())
        })();
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteLocalRefresh,
            local_refresh_started_at.elapsed(),
            local_refresh.is_ok(),
        );
        recover_post_canonical_result("invite_members_local_refresh", local_refresh);
    }

    /// Emit one `GroupInvite` notification trigger with `GroupInviteNotificationTrigger`
    /// telemetry. Called once per invite action / plan pass rather than per batch.
    pub(crate) async fn emit_group_invite_notification_with_telemetry(
        &mut self,
        group_id: &GroupId,
        telemetry: Option<&PerformanceRecorder>,
    ) {
        let notification_started_at = PerformanceTimer::start();
        self.publish_notification_trigger_best_effort(
            group_id,
            notifications::NotificationTrigger::GroupInvite,
        )
        .await;
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteNotificationTrigger,
            notification_started_at.elapsed(),
            true,
        );
    }

    fn hold_invite_plan_until(
        &self,
        plan: &mut StoredInvitePlan,
        delay_ms: u64,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let ts = now_ms();
        plan.next_attempt_at_ms = ts.saturating_add(delay_ms);
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(())
    }

    async fn confirm_in_flight_batch(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        in_flight: &StoredInvitePlanInFlight,
        commit_id_hex: &str,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<InFlightResolution, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        self.push_registration_share_queued = true;
        self.deliver_confirmed_batch_welcomes_if_owed(group_id, telemetry)
            .await;
        self.refresh_group(group_id);
        let ts = now_ms();
        for acct in &in_flight.members {
            set_member_status(
                plan,
                acct,
                StoredInvitePlanMemberStatus::Confirmed {
                    commit_id_hex: commit_id_hex.to_owned(),
                },
                ts,
            );
        }
        plan.in_flight = None;
        plan.held_reason = None;
        plan.retry_attempts = 0;
        plan.directory_incomplete_attempts = 0;
        plan.next_attempt_at_ms = ts;
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(InFlightResolution::Confirmed(commit_id_hex.to_owned()))
    }

    async fn reconcile_in_flight_batch(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<InFlightResolution, AppError> {
        let Some(in_flight) = plan.in_flight.clone() else {
            return Ok(InFlightResolution::None);
        };
        let _ = self.runtime.ensure_group_hydrated(group_id);

        if in_flight.state == StoredInvitePlanInFlightState::Publishing
            && let Some(commit_id_hex) = in_flight.commit_id_hex.as_deref()
        {
            let commit_bytes = hex::decode(commit_id_hex)?;
            let commit_id = MessageId::new(commit_bytes);

            let fanout_state = self
                .runtime
                .outbound_fanouts_for_group(group_id)?
                .into_iter()
                .find(|fanout| {
                    fanout.pending_origin_message_id() == Some(&commit_id)
                        || fanout.message_id() == &commit_id
                })
                .map(|fanout| fanout.mls_state());
            let is_pending_commit = self
                .runtime
                .pending_commit(group_id)?
                .is_some_and(|pending| pending.message_id == commit_id);

            if matches!(fanout_state, Some(FanoutMlsState::Pending(_))) || is_pending_commit {
                self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                return Ok(InFlightResolution::StillPending);
            }

            let stored_msg_state = match self.engine_storage.get_message(&commit_id) {
                Ok(msg) => Some(msg.state),
                Err(cgka_traits::storage::StorageError::NotFound) => None,
                Err(error) => return Err(AppError::from(error)),
            };
            let confirmed = matches!(fanout_state, Some(FanoutMlsState::Confirmed))
                || matches!(stored_msg_state, Some(MessageState::Processed));
            if confirmed {
                return self
                    .confirm_in_flight_batch(group_id, plan, &in_flight, commit_id_hex, telemetry)
                    .await;
            }

            // Not pending and not explicitly confirmed -> check not-delivered
            // reason or rolled-back/pruned disposition against live roster.
            let not_delivered_reason = self
                .runtime
                .group_changes_not_delivered(group_id)?
                .into_iter()
                .find(|record| record.commit_id == commit_id)
                .map(|record| record.reason);
            let is_size_refusal = not_delivered_reason.as_deref() == Some("event_too_large");

            return self
                .reconcile_in_flight_against_roster(
                    group_id,
                    plan,
                    &in_flight,
                    (!is_size_refusal).then_some(commit_id_hex),
                    is_size_refusal,
                    telemetry,
                )
                .await;
        }

        // Crash in Staging state (before commit_id_hex was persisted) or Queued.
        let engine_busy = self.runtime.pending_commit(group_id)?.is_some()
            || self.runtime.has_queued_outbound_intents(group_id)?
            || self
                .runtime
                .epoch_state(group_id)
                .is_some_and(|state| state.is_resolving_local_publish());
        if engine_busy {
            self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
            return Ok(InFlightResolution::StillPending);
        }

        self.reconcile_in_flight_against_roster(group_id, plan, &in_flight, None, false, telemetry)
            .await
    }

    async fn reconcile_in_flight_against_roster(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        in_flight: &StoredInvitePlanInFlight,
        pruned_publish_commit_hex: Option<&str>,
        is_size_refusal: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<InFlightResolution, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let current_members: HashSet<String> = self
            .runtime
            .members(group_id)
            .unwrap_or_default()
            .into_iter()
            .map(|member| hex::encode(member.id.as_slice()))
            .collect();

        // If a Publishing commit's fanout/message rows were already pruned,
        // no not-delivered refusal exists, and every batch member is now on
        // the roster, treat the batch as confirmed so Welcomes and push
        // registration updates still finish.
        if let Some(commit_id_hex) = pruned_publish_commit_hex
            && !in_flight.members.is_empty()
            && in_flight
                .members
                .iter()
                .all(|acct| current_members.contains(acct))
        {
            return self
                .confirm_in_flight_batch(group_id, plan, in_flight, commit_id_hex, telemetry)
                .await;
        }

        let ts = now_ms();
        let mut to_requeue = Vec::new();
        for acct in &in_flight.members {
            if current_members.contains(acct) {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::AlreadyMember, ts);
            } else {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::Pending, ts);
                to_requeue.push(acct.clone());
            }
        }
        plan.in_flight = None;
        plan.held_reason = None;
        if !to_requeue.is_empty() {
            if is_size_refusal && to_requeue.len() > 1 {
                let mid = to_requeue.len() / 2;
                let (left, right) = to_requeue.split_at(mid);
                plan.pending_batches.insert(
                    0,
                    StoredInvitePlanBatch {
                        members: right.to_vec(),
                        tree_mode: in_flight.tree_mode,
                    },
                );
                plan.pending_batches.insert(
                    0,
                    StoredInvitePlanBatch {
                        members: left.to_vec(),
                        tree_mode: in_flight.tree_mode,
                    },
                );
            } else if is_size_refusal && in_flight.members.len() == 1 && to_requeue.len() == 1 {
                // Only fail with EventTooLarge when the size-refused batch
                // itself started as a singleton; a multi-member batch that
                // shrank to one invitee via roster reconciliation gets retried
                // as a singleton first.
                set_member_status(
                    plan,
                    &to_requeue[0],
                    StoredInvitePlanMemberStatus::Failed(
                        StoredInvitePlanMemberFailure::EventTooLarge {
                            artifact: OversizedArtifact::Commit,
                            size_class: EventSizeClass::Under64Kib,
                        },
                    ),
                    ts,
                );
            } else {
                plan.pending_batches.insert(
                    0,
                    StoredInvitePlanBatch {
                        members: to_requeue,
                        tree_mode: in_flight.tree_mode,
                    },
                );
            }
        }
        plan.next_attempt_at_ms = ts;
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(InFlightResolution::Resolved)
    }

    async fn deliver_confirmed_batch_welcomes_if_owed(
        &mut self,
        group_id: &GroupId,
        telemetry: Option<&PerformanceRecorder>,
    ) {
        if self.unpublished_welcome_delivery.is_none()
            && let Ok(owed) = self.runtime.outstanding_welcome_deliveries()
        {
            let welcome_ids: Vec<MessageId> = owed
                .into_iter()
                .filter_map(|(welcome_group_id, msg)| {
                    (welcome_group_id == *group_id).then_some(msg.id)
                })
                .collect();
            if !welcome_ids.is_empty() {
                self.unpublished_welcome_delivery = Some(Box::new(UnpublishedWelcomeDelivery {
                    group_id: group_id.clone(),
                    audit_context: AuditEventContext::default(),
                    kind: UnpublishedWelcomeKind::Invite { welcome_ids },
                }));
            }
        }
        let _ = self.deliver_stashed_batch_welcomes(telemetry).await;
    }

    async fn deliver_stashed_batch_welcomes(
        &mut self,
        telemetry: Option<&PerformanceRecorder>,
    ) -> bool {
        if self.unpublished_welcome_delivery.is_none() {
            return false;
        }
        if self.detached_welcome_waves {
            self.start_unpublished_welcome_delivery(telemetry).await
        } else {
            let _ = self.drive_unpublished_welcome_delivery(telemetry).await;
            true
        }
    }

    fn handle_reactive_size_refusal(
        &self,
        plan: &mut StoredInvitePlan,
        ready_accounts: Vec<String>,
        tree_mode: StoredInviteTreeMode,
        artifact: OversizedArtifact,
        size_class: EventSizeClass,
        remaining_bisect_budget: &mut usize,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let ts = now_ms();
        plan.in_flight = None;
        plan.held_reason = None;

        if ready_accounts.len() > 1 && *remaining_bisect_budget > 0 {
            *remaining_bisect_budget -= 1;
            let mid = ready_accounts.len() / 2;
            let (left, right) = ready_accounts.split_at(mid);
            for acct in &ready_accounts {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::Pending, ts);
            }
            plan.pending_batches.insert(
                0,
                StoredInvitePlanBatch {
                    members: right.to_vec(),
                    tree_mode,
                },
            );
            plan.pending_batches.insert(
                0,
                StoredInvitePlanBatch {
                    members: left.to_vec(),
                    tree_mode,
                },
            );
            plan.next_attempt_at_ms = ts;
            plan.updated_at_ms = ts;
            recompute_plan_status(plan);
            storage.save_invite_plan(plan)?;
            return Ok(true);
        }

        // Single member batch (or bisect budget exhausted): record typed refusal.
        for acct in &ready_accounts {
            set_member_status(
                plan,
                acct,
                StoredInvitePlanMemberStatus::Failed(
                    StoredInvitePlanMemberFailure::EventTooLarge {
                        artifact,
                        size_class,
                    },
                ),
                ts,
            );
        }
        plan.next_attempt_at_ms = ts;
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(!plan.pending_batches.is_empty())
    }

    fn handle_non_size_stage_or_publish_error(
        &self,
        plan: &mut StoredInvitePlan,
        ready_accounts: Vec<String>,
        tree_mode: StoredInviteTreeMode,
        error: &AppError,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        plan.in_flight = None;
        plan.held_reason = None;
        if let Some(failure) = member_failure_from_app_error(error) {
            for acct in &ready_accounts {
                set_member_status(
                    plan,
                    acct,
                    StoredInvitePlanMemberStatus::Failed(failure),
                    now_ms(),
                );
            }
            if matches!(
                failure,
                StoredInvitePlanMemberFailure::NotGroupAdmin
                    | StoredInvitePlanMemberFailure::GroupTerminal
                    | StoredInvitePlanMemberFailure::GroupUnavailable
            ) {
                self.fail_remaining_pending_members(plan, failure, Some(failure.kind_str()))?;
                return Ok(false);
            }
            let ts = now_ms();
            plan.retry_attempts = 0;
            plan.next_attempt_at_ms = ts;
            plan.updated_at_ms = ts;
            recompute_plan_status(plan);
            storage.save_invite_plan(plan)?;
            return Ok(!plan.pending_batches.is_empty());
        }

        // Transient error: cap consecutive attempts so one stuck batch cannot
        // starve later batches or follow-up plans forever.
        self.record_retryable_batch_failure(
            plan,
            Some(StoredInvitePlanBatch {
                members: ready_accounts,
                tree_mode,
            }),
            error,
            "stage_or_publish",
        )
    }

    /// Record one retryable failure for either an already-popped batch or the
    /// head of `plan.pending_batches`, returning `true` when the caller should
    /// advance the next pending batch (or wake maintenance) after retiring a
    /// retry-capped batch.
    fn record_retryable_batch_failure(
        &self,
        plan: &mut StoredInvitePlan,
        popped_batch: Option<StoredInvitePlanBatch>,
        error: &AppError,
        phase: &'static str,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let ts = now_ms();
        plan.retry_attempts = plan.retry_attempts.saturating_add(1);
        if plan.retry_attempts >= MAX_STAGE_OR_PUBLISH_RETRIES {
            let failure = member_failure_from_app_error(error)
                .unwrap_or(StoredInvitePlanMemberFailure::StageFailed);
            let target_batch = popped_batch.or_else(|| {
                (!plan.pending_batches.is_empty()).then(|| plan.pending_batches.remove(0))
            });
            if let Some(batch) = target_batch {
                for acct in &batch.members {
                    if matches!(
                        plan.members
                            .iter()
                            .find(|m| m.account_id_hex == *acct)
                            .map(|m| &m.status),
                        Some(
                            StoredInvitePlanMemberStatus::Pending
                                | StoredInvitePlanMemberStatus::InFlight
                        )
                    ) {
                        set_member_status(
                            plan,
                            acct,
                            StoredInvitePlanMemberStatus::Failed(failure),
                            ts,
                        );
                    }
                }
            } else {
                for member in &mut plan.members {
                    if matches!(
                        member.status,
                        StoredInvitePlanMemberStatus::Pending
                            | StoredInvitePlanMemberStatus::InFlight
                    ) {
                        member.status = StoredInvitePlanMemberStatus::Failed(failure);
                        member.updated_at_ms = ts;
                    }
                }
            }
            plan.retry_attempts = 0;
            plan.held_reason = None;
            plan.next_attempt_at_ms = ts;
            if plan.pending_batches.is_empty() {
                plan.terminal_failure_kind = Some(error.privacy_safe_kind().to_owned());
            }
            plan.updated_at_ms = ts;
            recompute_plan_status(plan);
            storage.save_invite_plan(plan)?;
            tracing::warn!(
                target: "marmot_app::client",
                method = "drive_invite_plan",
                phase = phase,
                error_kind = error.privacy_safe_kind(),
                "invite plan batch exceeded retry cap; failing batch invitees"
            );
            return Ok(!plan.pending_batches.is_empty());
        }

        if let Some(batch) = popped_batch {
            for acct in &batch.members {
                if matches!(
                    plan.members
                        .iter()
                        .find(|m| m.account_id_hex == *acct)
                        .map(|m| &m.status),
                    Some(StoredInvitePlanMemberStatus::InFlight)
                ) {
                    set_member_status(plan, acct, StoredInvitePlanMemberStatus::Pending, ts);
                }
            }
            plan.pending_batches.insert(0, batch);
        }
        plan.next_attempt_at_ms = ts.saturating_add(retry_backoff_ms(plan.retry_attempts));
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        tracing::warn!(
            target: "marmot_app::client",
            method = "drive_invite_plan",
            phase = phase,
            error_kind = error.privacy_safe_kind(),
            retry_attempts = plan.retry_attempts,
            "invite plan batch deferred; retrying with backoff"
        );
        Ok(false)
    }

    fn fail_remaining_pending_members(
        &self,
        plan: &mut StoredInvitePlan,
        failure: StoredInvitePlanMemberFailure,
        terminal_failure_kind: Option<&str>,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let ts = now_ms();
        plan.in_flight = None;
        plan.held_reason = None;
        plan.retry_attempts = 0;
        plan.pending_batches.clear();
        plan.terminal_failure_kind = terminal_failure_kind.map(str::to_owned);
        for member in &mut plan.members {
            if matches!(
                member.status,
                StoredInvitePlanMemberStatus::Pending | StoredInvitePlanMemberStatus::InFlight
            ) {
                member.status = StoredInvitePlanMemberStatus::Failed(failure);
                member.updated_at_ms = ts;
            }
        }
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(())
    }

    pub(crate) fn group_key_packages_by_account(
        &self,
        key_packages: &[KeyPackage],
    ) -> Result<HashMap<String, Vec<KeyPackage>>, AppError> {
        let mut by_account: HashMap<String, Vec<KeyPackage>> = HashMap::new();
        for kp in key_packages {
            let meta = self
                .runtime
                .key_package_metadata(kp)
                .map_err(SessionError::from)?;
            by_account
                .entry(meta.credential_identity_hex.to_ascii_lowercase())
                .or_default()
                .push(kp.clone());
        }
        Ok(by_account)
    }

    async fn resolve_batch_key_packages(
        &mut self,
        group_id: &GroupId,
        accounts: &[String],
    ) -> Result<ResolvedMemberKeyPackages, AppError> {
        let requirements = self
            .runtime
            .invite_key_package_requirements(group_id)
            .map_err(SessionError::from)?;
        let mut resolved = self
            .app
            .directory()
            .resolve_compatible_member_key_packages(
                accounts.to_vec(),
                &requirements,
                MemberResolutionPurpose::CommitFresh,
                MemberResolutionPolicy::Partial,
            )
            .await?;
        self.check_selected_pq_keys(&mut resolved.key_packages, &mut resolved.member_outcomes)?;
        Ok(resolved)
    }

    pub(crate) async fn warm_limits_for_group_and_accounts<'a>(
        &self,
        group_id: &GroupId,
        accounts: impl IntoIterator<Item = &'a str>,
    ) {
        let mut endpoints: Vec<TransportEndpoint> = Vec::new();
        for route in self.routing.group_subscriptions() {
            if route.group_id == *group_id && route.retained_since.is_none() {
                for endpoint in route.endpoints {
                    if !endpoints.contains(&endpoint) {
                        endpoints.push(endpoint);
                    }
                }
            }
        }
        for account in accounts {
            if let Ok(bytes) = hex::decode(account)
                && let Ok(target) = self.routing.inbox_target(&MemberId::new(bytes))
            {
                for endpoint in target.endpoints() {
                    if !endpoints.contains(endpoint) {
                        endpoints.push(endpoint.clone());
                    }
                }
            }
        }
        if !endpoints.is_empty() {
            self.adapter.warm_event_limits(&endpoints).await;
        }
    }

    pub(crate) fn build_inline_invite_batches(
        &self,
        group_id: &GroupId,
        initial_admins: &[MemberId],
        member_outcomes: &[MemberResolutionOutcome],
        kps_by_account: &HashMap<String, Vec<KeyPackage>>,
    ) -> Result<Vec<Vec<String>>, AppError> {
        self.build_batches_with_mode(
            group_id,
            initial_admins,
            member_outcomes,
            kps_by_account,
            true,
        )
    }

    pub(crate) fn build_reference_invite_batches(
        &self,
        group_id: &GroupId,
        initial_admins: &[MemberId],
        member_outcomes: &[MemberResolutionOutcome],
        kps_by_account: &HashMap<String, Vec<KeyPackage>>,
    ) -> Result<Vec<Vec<String>>, AppError> {
        self.build_batches_with_mode(
            group_id,
            initial_admins,
            member_outcomes,
            kps_by_account,
            false,
        )
    }

    /// `group_id`'s tree for size estimates. The leaves that will carry a
    /// `0x8011` proof are those that carry one now, plus the committer's,
    /// whose UpdatePath leaf gains one if it lacks it. When the tree cannot be
    /// read, every leaf counts and the slots are unbounded.
    fn invite_tree(&self, group_id: &GroupId) -> Result<InviteTree, AppError> {
        let model = InviteSizeModel::for_ciphersuite(self.runtime.group_ciphersuite_id(group_id)?);
        let leaves = self.runtime.members(group_id)?.len();
        let (leaf_slots, v3_leaves) = self.runtime.group_member_pq_keys(group_id, None).map_or(
            (usize::MAX, leaves),
            |tree| {
                let slots = tree
                    .iter()
                    .map(|leaf| leaf.leaf_index as usize + 1)
                    .max()
                    .unwrap_or(0);
                let carrying = tree.iter().filter(|leaf| leaf.carries_v3).count();
                (slots, carrying.saturating_add(1).min(leaves))
            },
        );
        Ok(InviteTree {
            model,
            leaves,
            leaf_slots,
            v3_leaves,
        })
    }

    fn build_batches_with_mode(
        &self,
        group_id: &GroupId,
        initial_admins: &[MemberId],
        member_outcomes: &[MemberResolutionOutcome],
        kps_by_account: &HashMap<String, Vec<KeyPackage>>,
        include_inline_welcome_limits: bool,
    ) -> Result<Vec<Vec<String>>, AppError> {
        let limits = self.adapter.event_size_limits();
        let tree = self.invite_tree(group_id)?;
        let admin_set: HashSet<String> = initial_admins
            .iter()
            .map(|admin| hex::encode(admin.as_slice()))
            .collect();

        let group_route = self
            .routing
            .group_subscriptions()
            .into_iter()
            .find(|route| route.group_id == *group_id && route.retained_since.is_none());
        let group_endpoints: Vec<TransportEndpoint> = match group_route {
            Some(route) => {
                let target = TransportPublishTarget::Group {
                    group_id: route.group_id,
                    transport_group_id: route.transport_group_id,
                    endpoints: route.endpoints,
                };
                limits.publish_endpoints(&target)
            }
            None => Vec::new(),
        };
        let group_bounds = limit_bounds_for_endpoints(limits.as_ref(), &group_endpoints);

        let mut seen = BTreeSet::new();
        let mut sizing_inputs = Vec::new();
        for outcome in member_outcomes {
            if outcome.status != MemberResolutionStatus::Selected {
                continue;
            }
            let acct = outcome.account_id_hex.to_ascii_lowercase();
            if !seen.insert(acct.clone()) {
                continue;
            }
            let Some(kps) = kps_by_account.get(&acct) else {
                continue;
            };
            let kp_lens = kps.iter().map(|kp| kp.bytes.len()).collect::<Vec<_>>();
            let inbox_bounds = hex::decode(&acct)
                .ok()
                .and_then(|bytes| self.routing.inbox_target(&MemberId::new(bytes)).ok())
                .map(|target| {
                    let endpoints = limits.publish_endpoints(&target);
                    limit_bounds_for_endpoints(limits.as_ref(), &endpoints)
                })
                .unwrap_or(TargetLimitBounds {
                    target_bytes: COMMIT_SIZE_FLOOR_BYTES,
                    known_max_bytes: None,
                });
            sizing_inputs.push(InviteeSizingInput {
                account_id_hex: acct.clone(),
                kp_lens,
                initial_admin: admin_set.contains(&acct),
                inbox_target_welcome_bytes: inbox_bounds.target_bytes,
                inbox_known_max_welcome_bytes: inbox_bounds.known_max_bytes,
            });
        }

        if include_inline_welcome_limits {
            Ok(plan_inline_invite_batches(
                tree,
                group_bounds.target_bytes,
                group_bounds.known_max_bytes,
                &sizing_inputs,
            ))
        } else {
            Ok(plan_reference_invite_batches(
                tree,
                group_bounds.target_bytes,
                group_bounds.known_max_bytes,
                &sizing_inputs,
            ))
        }
    }
}

fn sync_member_outcomes_from_plan(
    plan: &StoredInvitePlan,
    member_outcomes: &mut [MemberResolutionOutcome],
) {
    let failures: HashMap<&str, MemberResolutionStatus> = plan
        .members
        .iter()
        .filter_map(|member| match member.status {
            StoredInvitePlanMemberStatus::Failed(failure) => {
                resolution_status_from_member_failure(failure)
                    .map(|status| (member.account_id_hex.as_str(), status))
            }
            _ => None,
        })
        .collect();
    for outcome in member_outcomes {
        let acct = outcome.account_id_hex.to_ascii_lowercase();
        if let Some(&status) = failures.get(acct.as_str()) {
            outcome.status = status;
            outcome.selected_device_count = 0;
        }
    }
}

fn take_initial_kps_if_complete(
    initial: &mut Option<HashMap<String, Vec<KeyPackage>>>,
    accounts: &[String],
) -> Option<HashMap<String, Vec<KeyPackage>>> {
    let available = initial.take()?;
    if accounts.iter().all(|acct| available.contains_key(acct)) {
        Some(available)
    } else {
        None
    }
}

fn plan_admin_map(plan: &StoredInvitePlan) -> HashMap<String, bool> {
    plan.members
        .iter()
        .map(|member| (member.account_id_hex.clone(), member.initial_admin))
        .collect()
}

fn set_member_status(
    plan: &mut StoredInvitePlan,
    account_id_hex: &str,
    status: StoredInvitePlanMemberStatus,
    updated_at_ms: u64,
) {
    if let Some(member) = plan
        .members
        .iter_mut()
        .find(|member| member.account_id_hex == account_id_hex)
    {
        member.status = status;
        member.updated_at_ms = updated_at_ms;
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    /// A one-member classical tree.
    fn classical_tree() -> InviteTree {
        InviteTree {
            model: InviteSizeModel::Classical,
            leaves: 1,
            leaf_slots: 1,
            v3_leaves: 0,
        }
    }

    /// A tree that cannot be read has unbounded leaf slots: its post-quantum
    /// Welcome estimate is too large for any relay rather than a panic.
    #[test]
    fn an_unbounded_tree_estimates_an_unsendable_welcome() {
        let model = InviteSizeModel::PostQuantum;
        assert_eq!(
            estimate_inline_welcome_json_bytes(model, 3, usize::MAX, 3, &[13_912]),
            usize::MAX
        );
        assert!(estimate_add_commit_json_bytes(model, 3, usize::MAX, &[13_912], false) > 0);
    }

    fn sized_invitee(
        account_id_hex: &str,
        target_welcome: usize,
        max_welcome: Option<usize>,
    ) -> InviteeSizingInput {
        InviteeSizingInput {
            account_id_hex: account_id_hex.to_owned(),
            kp_lens: vec![380],
            initial_admin: false,
            inbox_target_welcome_bytes: target_welcome,
            inbox_known_max_welcome_bytes: max_welcome,
        }
    }

    #[test]
    fn estimate_inline_welcome_aligns_with_founding_welcome_boundary() {
        let two_members =
            estimate_inline_welcome_json_bytes(InviteSizeModel::Classical, 1, 1, 0, &[380]);
        assert!(
            two_members < 10_000,
            "unexpected 2-member estimate: {two_members}"
        );

        let fifty_kps = vec![380; 50];
        let fifty_one =
            estimate_inline_welcome_json_bytes(InviteSizeModel::Classical, 1, 1, 0, &fifty_kps);
        assert!(
            fifty_one <= SIXTY_FOUR_KIB,
            "expected ~51 members to stay <= 64 KiB, got {fifty_one}"
        );

        let fifty_six_kps = vec![380; 56];
        let fifty_seven =
            estimate_inline_welcome_json_bytes(InviteSizeModel::Classical, 1, 1, 0, &fifty_six_kps);
        assert!(
            fifty_seven > SIXTY_FOUR_KIB,
            "expected 57 members to exceed 64 KiB, got {fifty_seven}"
        );
    }

    /// The 64 KiB relay limit `founding_welcome_sizes.json` measures against.
    const SIXTY_FOUR_KIB: usize = 65_536;

    /// A White Noise KeyPackage carrying both account-identity proofs
    /// (`0x8009` and `0x8011`), measured by
    /// `tests::invite_plans::conservative_estimate_above_limit_still_attempts_and_admits_fitting_singleton`.
    const DUAL_PROOF_KP_LEN: usize = 5_543;

    /// Every leaf of a dual-proof group carries the 3,836-byte `0x8011` proof,
    /// the committer's UpdatePath leaf and the founder's leaf included. The
    /// Welcome estimate must put each measured founding roster on the same side
    /// of 64 KiB, and the Commit estimate must not run under what is sent.
    #[test]
    fn estimates_track_dual_proof_leaves() {
        #[derive(serde::Deserialize)]
        struct Row {
            members: usize,
            gift_wrap_json_bytes: usize,
        }
        #[derive(serde::Deserialize)]
        struct Sizes {
            device_groups_on: Vec<Row>,
        }
        let sizes: Sizes = serde_json::from_str(include_str!(
            "../../tests/fixtures/founding_welcome_sizes.json"
        ))
        .unwrap();
        for row in sizes.device_groups_on {
            let estimate = estimate_inline_welcome_json_bytes(
                InviteSizeModel::Classical,
                1,
                1,
                1,
                &vec![DUAL_PROOF_KP_LEN; row.members - 1],
            );
            assert_eq!(
                estimate <= SIXTY_FOUR_KIB,
                row.gift_wrap_json_bytes <= SIXTY_FOUR_KIB,
                "{} members: estimate {estimate}, measured {}",
                row.members,
                row.gift_wrap_json_bytes
            );
        }
        // A one-member Add Commit whose UpdatePath carries the committer's
        // dual-proof leaf measures 13,744 bytes.
        let commit = estimate_add_commit_json_bytes(
            InviteSizeModel::Classical,
            1,
            1,
            &[DUAL_PROOF_KP_LEN],
            false,
        );
        assert!(commit >= 13_744, "Commit estimate {commit}");
    }

    #[test]
    fn small_invite_stays_single_batch_and_tight_limit_splits_preserving_order() {
        let small = vec![
            sized_invitee("aa", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("bb", COMMIT_SIZE_FLOOR_BYTES, None),
        ];
        let batches =
            plan_inline_invite_batches(classical_tree(), COMMIT_SIZE_FLOOR_BYTES, None, &small);
        assert_eq!(batches, vec![vec!["aa".to_owned(), "bb".to_owned()]]);

        // Tighten group relay limit to force multi-batch splitting across 6 invitees.
        let six = vec![
            sized_invitee("01", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("02", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("03", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("04", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("05", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("06", COMMIT_SIZE_FLOOR_BYTES, None),
        ];
        let single_commit =
            estimate_add_commit_json_bytes(InviteSizeModel::Classical, 1, 1, &[380], false);
        let split = plan_inline_invite_batches(
            classical_tree(),
            single_commit.saturating_add(400),
            Some(single_commit.saturating_add(400)),
            &six,
        );
        assert!(split.len() >= 3, "expected multiple batches, got {split:?}");
        let flattened: Vec<String> = split.into_iter().flatten().collect();
        assert_eq!(flattened, vec!["01", "02", "03", "04", "05", "06"]);
    }

    #[test]
    fn tight_singleton_invitee_isolates_as_singleton_batch_without_blocking_neighbors() {
        let mut inputs = vec![
            sized_invitee("valid-1", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("too-tiny-inbox", 2_000, Some(2_000)),
            sized_invitee("valid-2", COMMIT_SIZE_FLOOR_BYTES, None),
        ];
        inputs[2].initial_admin = true;
        let batches =
            plan_inline_invite_batches(classical_tree(), COMMIT_SIZE_FLOOR_BYTES, None, &inputs);
        assert_eq!(
            batches,
            vec![
                vec!["valid-1".to_owned()],
                vec!["too-tiny-inbox".to_owned()],
                vec!["valid-2".to_owned()],
            ]
        );
    }
}
