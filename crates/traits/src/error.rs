//! Typed errors returned by the engine and the peeler.
//!
//! Typed variants cover cases the engine can classify. `Backend(String)` is
//! the fallback for backend failures that do not yet have a narrower variant.

use crate::app_components::AppComponentId;
use crate::capabilities::GroupCapabilities;
use crate::types::{EpochId, GroupId, MemberId};

/// Errors returned by every [`crate::engine::CgkaEngine`] method.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("unknown group")]
    UnknownGroup(GroupId),

    /// The group was seeded by the session-open cheap pass but its full
    /// per-group hydration (MLS load, validation, pending-commit recovery)
    /// has not run yet (mdk#1161). Retryable: the caller can wait for the
    /// background hydration pipeline or drive `ensure_hydrated` on a `&mut`
    /// entry point. Distinct from [`Self::UnknownGroup`] so hosts can render
    /// "still loading" instead of "no such group".
    #[error("group not hydrated yet; retry after hydration")]
    GroupNotHydrated(GroupId),

    #[error("unknown pending send reference")]
    UnknownPending,

    #[error("local identity is not a member of the group")]
    NotAMember { group_id: GroupId },

    #[error("local identity is not an admin of the group")]
    NotGroupAdmin { group_id: GroupId },

    #[error("member is not in the group")]
    UnknownMember { group_id: GroupId, member: MemberId },

    /// A credential identity is not a valid Marmot account identity. Per
    /// `spec/foundation/identity.md`, a Marmot member-leaf credential identity
    /// MUST be exactly 32 bytes encoding a valid x-only secp256k1 (BIP-340)
    /// public key. Returned at every member/credential ingress (create,
    /// invite, join/welcome, inbound processing) and at local identity
    /// creation.
    #[error("invalid credential identity: {0}")]
    InvalidCredentialIdentity(String),

    /// Admins must leave the admin set before using SelfRemove.
    #[error("admin cannot self-remove: leave the admin set first")]
    AdminCannotSelfRemove { group_id: GroupId },

    /// A durable leave request already covers this group's current epoch, so a
    /// fresh SelfRemove proposal would be redundant.
    ///
    /// Not an engine bug and not a transient failure: the durable intent is
    /// already recorded and the engine re-proposes on each new epoch until a
    /// commit removes the local member. Callers should surface progress rather
    /// than retry.
    ///
    /// This is deliberately its own variant rather than an
    /// [`InvalidTransition`](crate::engine_state::InvalidTransition), which is
    /// documented below as indicating an engine bug: a user double-tapping Leave
    /// is routine input, and the classification has to be decided here — under
    /// the same lock as the durable read and write — because any check made
    /// above this layer is a check-then-act race.
    #[error("leave already requested for the current epoch")]
    LeaveAlreadyRequested { group_id: GroupId },

    /// Cancel was asked for a leave that is not blocked: no leave request, an
    /// epoch that is not `Stable`, or a selected branch on which the leave can
    /// still move forward.
    ///
    /// Only a blocked leave can be cancelled. A leave that is not blocked has
    /// a SelfRemove any member can commit, so clearing the local request would
    /// not stop the departure. Routine input, decided under the same lock as
    /// the durable read and write; callers should show the leave's progress.
    #[error("leave is not blocked")]
    LeaveNotBlocked { group_id: GroupId },

    /// MIP-03 §150 — a commit that would result in zero admins is rejected
    /// before construction. Used when an inbound SelfRemove from the only
    /// admin would deplete admins on commit.
    #[error("commit would deplete group admins")]
    AdminDepletion { group_id: GroupId },

    /// Invitee KeyPackage is missing a capability required by the group.
    /// `required` and `had` are populated so callers can render the diff.
    #[error("missing required capabilities: required={required:?} had={had:?}")]
    MissingRequiredCapabilities {
        required: Box<GroupCapabilities>,
        had: Box<GroupCapabilities>,
    },

    /// One or more current member leaves have not yet advertised lifecycle-v1
    /// support, so the group cannot atomically require the component.
    #[error("group disbanding is blocked by unsupported member leaves")]
    DisbandingUnsupportedMembers {
        group_id: GroupId,
        members: Vec<MemberId>,
    },

    /// The group has not yet installed and required lifecycle-v1, so it cannot
    /// accept a terminal disband request.
    #[error("group disbanding is not enabled")]
    DisbandingNotEnabled { group_id: GroupId },

    /// This device cannot turn on `marmot.group.account-devices.v1` in the
    /// group (account-devices-v1.md, "Activation in an existing group").
    /// Refused before anything is staged. `reason` is aggregate: it never
    /// names which members or devices block activation.
    #[error("account-devices activation refused: {reason}")]
    AccountDevicesActivationRefused {
        group_id: GroupId,
        reason: AccountDevicesActivationRefusal,
    },

    /// The configured MLS ciphersuite is not the Marmot mandatory-to-implement
    /// ciphersuite. Per `spec/foundation/mls-protocol.md`, Marmot requires
    /// `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (id `0x0001`); building an
    /// engine or creating a group with any other ciphersuite is rejected.
    #[error("unsupported MLS ciphersuite {got:#06x}: Marmot requires {required:#06x}")]
    UnsupportedCiphersuite { got: u16, required: u16 },

    /// MLS application-message plaintext is not a Marmot app event:
    /// unsigned Nostr-shaped JSON with a canonical NIP-01 `id` and no `sig`.
    #[error("invalid Marmot app message payload: {0}")]
    InvalidAppMessagePayload(String),

    /// A member leaf or KeyPackage does not carry a valid account-key proof
    /// binding the Marmot credential identity to the MLS leaf signature key.
    #[error("invalid account identity proof: {0}")]
    InvalidAccountIdentityProof(String),

    /// A transported KeyPackage is missing its MLS lifetime, is not currently
    /// valid, or exceeds the accepted OpenMLS lifetime range. The raw
    /// timestamps stay on the typed variant for callers that need them, but the
    /// display string intentionally omits them so audit details stay
    /// privacy-safe.
    #[error("invalid KeyPackage lifetime")]
    InvalidKeyPackageLifetime {
        not_before: Option<u64>,
        not_after: Option<u64>,
    },

    /// An invitee advertises default MLS capabilities forbidden by RFC 9420
    /// section 7.2. Keep the authenticated member available to typed callers,
    /// but omit its identity from Display and diagnostic classification.
    #[error("invalid KeyPackage capabilities: recipient must generate a new conforming KeyPackage")]
    InvalidKeyPackageCapabilities { member: MemberId },

    /// Group creation supplied an entry for a protocol component that carries
    /// no data at any location, such as `marmot.group.account-devices.v1`.
    /// The engine alone decides whether a group requires such a component,
    /// and no client creates an entry under its id. Nothing was created.
    #[error("group creation cannot supply data for no-data app component {component_id:#06x}")]
    NoDataAppComponent { component_id: AppComponentId },

    /// An application message pinned to `expected` (see
    /// [`SendIntent::AppMessage::expected_epoch`](crate::engine::SendIntent))
    /// reached encryption after the group had moved off that pin, to
    /// `current`: the send folded retained peer commits first. When the two
    /// numbers are equal, branch selection moved the group to another branch
    /// at the same epoch, which the pin's identity tells apart. Nothing was
    /// prepared or published. Routine input for epoch-bound payloads such as
    /// encrypted-media references, not an engine bug: the caller re-derives
    /// the payload for the current epoch (re-uploads the media).
    #[error(
        "application message pinned to epoch {expected} but the group has moved off it (now at epoch {current})"
    )]
    AppMessageEpochMismatch { expected: EpochId, current: EpochId },

    /// An application message pinned to `expected` arrived while the group's
    /// epoch is unsettled: a publication this client staged still awaits its
    /// outcome, retained convergence input is not yet applied, or an earlier
    /// send still waits in the outbound queue, which no send overtakes. Ordinary
    /// messages are retained and encrypted at drain time under whatever epoch
    /// the group lands on; a pinned message cannot be, so it is refused
    /// instead of queued. Nothing was persisted. Retry once the group settles
    /// and, if the epoch moved, re-derive the payload.
    #[error(
        "application message pinned to epoch {expected} refused while the group epoch is unsettled"
    )]
    AppMessageEpochUnsettled { expected: EpochId },

    /// An application message limited to some member accounts (see
    /// [`SendIntent::AppMessage::only_to_members`](crate::engine::SendIntent))
    /// reached encryption in an epoch whose members include an account it
    /// does not list. Nothing was prepared or published; sending it again
    /// gives the same answer while that account is a member.
    #[error("application message refused: the group has members it is not for")]
    AppMessageNewMembers,

    /// A [`SendIntent::LinkDevice`](crate::engine::SendIntent::LinkDevice),
    /// [`SendIntent::UnlinkDevice`](crate::engine::SendIntent::UnlinkDevice)
    /// or [`SendIntent::RecordRemovedSlot`](crate::engine::SendIntent::RecordRemovedSlot)
    /// refused instead of queued, because the device group has a Commit in
    /// flight, convergence input still unsettled or an earlier send still
    /// queued. Nothing was persisted.
    /// A link never waits in the outbound queue: the new device stops waiting
    /// for its Welcome, and a link sent after that would add a device that
    /// never joins. Retry once the group settles, while the new device still
    /// waits. An unlink is retried the same way, until it lands, and a
    /// removed slot's record while its caller still makes it.
    #[error("linking a device refused while the device group is unsettled")]
    LinkDeviceUnsettled { group_id: GroupId },

    /// A same-account Add that forwards its copy's invitation never waits in
    /// the outbound queue: the copy could change before the drain and leave
    /// it forwarding facts that no longer hold (mdk#3546). Retry once the
    /// chat settles, reading the copy again.
    #[error("adding a sibling with its invitation refused while the chat is unsettled")]
    SiblingAddUnsettled { group_id: GroupId },

    /// A [`SendIntent::ReplaceDeviceEntry`](crate::engine::SendIntent::ReplaceDeviceEntry)
    /// refused because the slot no longer holds the entry the replacement
    /// was computed from: a commit applied since changed or removed it.
    /// Nothing was staged. Read the roster again to retry.
    #[error("a device entry replacement refused: the entry changed since it was read")]
    DeviceEntryChanged { group_id: GroupId },

    /// A [`SendIntent::ReplaceAccountEntry`](crate::engine::SendIntent::ReplaceAccountEntry)
    /// refused because the roster no longer holds the account entry the
    /// replacement was computed from: a commit applied since changed it.
    /// Nothing was staged. Read the roster again to retry.
    #[error("an account entry replacement refused: the entry changed since it was read")]
    AccountEntryChanged { group_id: GroupId },

    /// A [`SendIntent::ReplaceAccountEntry`](crate::engine::SendIntent::ReplaceAccountEntry)
    /// refused instead of queued, because the device group has a Commit in
    /// flight, convergence input still unsettled or other work due first.
    /// Nothing was persisted. A backup change is answered only once it went
    /// out or was refused (mdk#2628 D75), and a queued one could still be
    /// refused at drain after the caller took it as sent. Retry once the
    /// group settles.
    #[error("an account entry replacement refused while the device group is unsettled")]
    AccountEntryUnsettled { group_id: GroupId },

    /// A Welcome refused because it is not the device-group Welcome a
    /// confirmed device link expects (mdk#2628 D28, D30, D41): it joins a
    /// group that requires the device roster with no link expecting it, it
    /// comes from a leaf other than the one the link named, it adds this
    /// device by a KeyPackage other than the one the link confirmed, it
    /// arrives after the link's wait, it joins a group id a link reserved
    /// without being that link's Welcome, or it adds this device to another
    /// group by the KeyPackage a waiting link reserved. Nothing was joined;
    /// an expectation it failed stays.
    #[error("Welcome refused: not the device-group Welcome a confirmed link expects")]
    UnexpectedDeviceGroupWelcome,

    /// Epoch fork detected that the current recovery manager could not
    /// resolve, usually because no pre-commit snapshot was available.
    /// Recoverable same-epoch commit races roll back and replay internally.
    #[error("forked epoch: last stable {last_stable}, conflicting {conflicting_epoch}")]
    ForkedEpoch {
        group_id: GroupId,
        last_stable: EpochId,
        conflicting_epoch: EpochId,
    },

    /// The group's durable outbound-intent retention queue is full
    /// (`MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP`), so this send was not
    /// accepted. Nothing was persisted; the intents already queued are intact
    /// and still drain when the group resolves.
    ///
    /// Deliberately **not** [`is_transient`](EngineError::is_transient): that
    /// predicate drives automatic retry loops, and a full queue cannot clear
    /// until the group leaves the state that is holding it — which, for a
    /// publication whose exposure is ambiguous, may be never. It is retryable
    /// by the user once the group recovers, not by a loop.
    #[error("queued outbound retention is at capacity for this group")]
    QueuedOutboundAtCapacity { group_id: GroupId },

    /// The group is halted `Unrecoverable` and refuses new work until a
    /// verified repair returns it to `Stable`. Its one legal exit is an
    /// authenticated replacement Welcome from another member, so no local retry
    /// can clear it and the engine cannot heal itself.
    /// [`SendIntent::Disband`](crate::engine::SendIntent::Disband) is the one
    /// exception the refusal makes: it persists a durable teardown request
    /// rather than preparing a Commit, so a halted group can still be torn down
    /// without waiting on a repair that may never come.
    ///
    /// Intents accepted before the halt stay retained and publish after the
    /// repair; only *new* work is refused, and nothing was persisted for it.
    ///
    /// Deliberately **not** [`is_transient`](EngineError::is_transient), for the
    /// same reason as [`EngineError::QueuedOutboundAtCapacity`]: that predicate
    /// drives automatic retry loops, and this clears on a remote member's
    /// schedule rather than on any timer this call could pick. Typed rather than
    /// [`EngineError::InvalidTransition`] because a halted group is a durable,
    /// host-actionable condition, not an engine bug (mdk#1177).
    #[error("group is unrecoverable and needs a verified repair before it can send")]
    GroupUnrecoverableRepairRequired { group_id: GroupId },

    /// Recovery cannot stage while the source group has unsettled evolution.
    #[error("group recovery requires a settled source")]
    GroupRecoveryUnsettled { group_id: GroupId },

    /// The authenticated recovery source advanced or changed. Start a fresh
    /// challenge; retrying the same grant cannot authorize a replacement.
    #[error("group recovery source no longer matches")]
    GroupRecoverySourceMismatch { group_id: GroupId },

    /// Signing a new sibling recovery grant was refused because an active
    /// grant for this group has not yet reached `grant.expires_at` or has
    /// already observed a matching Commit or Welcome (`marmot#574`).
    #[error("an active sibling recovery grant already exists for this group")]
    SiblingRecoveryGrantActive { group_id: GroupId },

    /// Superseding an expired sibling recovery grant that retained the chat
    /// leaf signing key requires explicit caller confirmation (`marmot#574`).
    #[error("superseding a sibling recovery grant with a retained signer requires confirmation")]
    SiblingRecoverySupersessionConfirmationRequired { group_id: GroupId },

    /// Illegal state-machine transition (from
    /// [`crate::engine_state::InvalidTransition`]). Indicates an engine bug.
    #[error(transparent)]
    InvalidTransition(#[from] crate::engine_state::InvalidTransition),

    #[error(transparent)]
    Storage(#[from] crate::storage::StorageError),

    #[error(transparent)]
    Peeler(#[from] PeelerError),

    /// An event fits none of the endpoints its publish would reach, so the
    /// change was refused before it was sent (mdk#2334): a founding create
    /// whose Welcome fails the [`crate::WelcomeSizeCheck`], or a queued
    /// intent the drain retired as [`crate::GroupEvent::QueuedIntentRefused`].
    #[error("an event fits none of its relays' known size limits")]
    EventTooLarge {
        artifact: crate::OversizedArtifact,
        size_class: crate::EventSizeClass,
    },

    #[error("serialization failure: {0}")]
    Serialize(String),

    /// The transport envelope decrypted successfully, but the carried MLS
    /// Welcome could not be validated or staged. This is terminal for that
    /// inbound object, not a backend outage worth retrying.
    #[error("invalid welcome")]
    InvalidWelcome,

    /// The Welcome requires an external ratchet tree that is currently
    /// unavailable (marmot-protocol/mdk#3516 Rule R4).
    ///
    /// Non-terminal: callers retain the delivery without marking either the
    /// delivery wrapper or the Welcome content id as settled/failed and retry
    /// fetching the ratchet tree until its deadline. Deliberately **not**
    /// [`is_transient`](EngineError::is_transient): that predicate drives
    /// local storage/lock retry loops rather than external tree availability.
    #[error("welcome ratchet tree unavailable")]
    WelcomeRatchetTreeUnavailable,

    /// This device has no private bundle for any KeyPackage referenced by the
    /// Welcome. Retrying the same invitation cannot recreate that material.
    #[error(
        "missing local key package for invitation; publish a new key package and ask the sender to invite you again"
    )]
    MissingWelcomeKeyPackage,

    /// The Welcome delivery names a KeyPackage this device did not publish,
    /// such as another device's of the same account. Not a failed join: the
    /// device leaves its KeyPackages as they were.
    #[error("welcome is not addressed to this device")]
    WelcomeNotAddressedToThisDevice,

    /// An identity-free Welcome's MLS-authenticated `GroupInfo` signer is
    /// locally blocked by the receiving user. Rejected post-MLS before
    /// persisting group state, leaving KeyPackages untouched.
    #[error("welcome author is locally blocked")]
    WelcomeAuthorBlocked,

    #[error("welcome already processed")]
    WelcomeAlreadyProcessed,

    /// A sibling Welcome into a chat this device still holds an active copy
    /// of, as one sent after a removal that has not reached it yet. Not a
    /// failed join: nothing was written, and the same Welcome joins once that
    /// copy reads removed or unrecoverable (mdk#2628 3.5b).
    #[error("sibling welcome held while the chat's local copy is active")]
    SiblingWelcomeHeld { group_id: GroupId },

    /// A sibling Welcome whose carrier is dated at or before this device
    /// forgot the chat. A sibling Welcome is dated by the message that
    /// carried it, so this refuses that carrier only: the same Welcome in a
    /// carrier dated after the forget still joins (mdk#2628 3.5b).
    #[error("sibling welcome carried before the chat was forgotten")]
    SiblingWelcomePredatesForget,

    /// An Epoch-1 `ReInit` Welcome or external non-`ReInit` Welcome failed
    /// predecessor validation against `G_old` / `ReInitInfo`
    /// (`protocol-core/reinit.md`, Category `authorization_failed`).
    #[error("reinit predecessor mismatch")]
    ReInitPredecessorMismatch,

    /// An Epoch-1 `ReInit` Welcome failed 1-to-1 leaf continuity or
    /// `ReInitLeafProofV1` verification (`protocol-core/reinit.md`,
    /// Category `authorization_failed`).
    #[error("reinit leaf continuity mismatch")]
    ReInitLeafMismatch,

    /// A `ReInit` Welcome or concurrent non-`ReInit` successor-group Welcome
    /// is deferred pending bounded predecessor `G_old` convergence.
    /// Non-terminal: preserves KeyPackage, init_key, and `resumption_psk_secret`.
    #[error("reinit welcome deferred pending predecessor convergence")]
    ReInitDeferred,

    /// The local deferred `ReInit` Welcome queue is at capacity; non-terminal
    /// refusal so redelivery can retry once space frees up.
    #[error("reinit deferred welcome queue at capacity")]
    ReInitDeferredCapacity { group_id: GroupId },

    /// A staged non-creator `kind 463` KeyPackage offer lapsed past
    /// `Lifetime.not_after` before `primary_creator` could build `G_new` Epoch 1.
    /// Phase 2 aborted fail-closed and erased `resumption_psk_secret`.
    #[error("reinit staged offer lapsed past not_after")]
    ReInitOfferLapsed,

    /// A `ReInit` control or commit action violated authorization or
    /// precondition invariants (`protocol-core/reinit.md`).
    #[error("reinit authorization failed: {0}")]
    ReInitAuthorizationFailed(&'static str),

    /// Last-resort bucket. Prefer adding a typed variant.
    #[error("backend failure: {0}")]
    Backend(String),

    /// Truly unclassified. Should be empty in practice.
    #[error("other: {0}")]
    Other(String),
}

impl EngineError {
    /// Stable, privacy-safe name for this failure.
    ///
    /// Names only the variant: no group ids, member ids, epochs, paths, or
    /// `Display` text. It lives beside the enum rather than in any one consumer
    /// so the engine's forensic audit rows, the app runtime's tracing fields,
    /// and the daemon's status JSON all say the same word for the same failure
    /// and an operator can join them.
    ///
    /// That join is byte-identical for every variant except [`Self::Storage`].
    /// This method reports the coarse `"storage"` bucket, and engine audit rows
    /// say `"storage"`; the app runtime deliberately unwraps one layer further
    /// and reports the nine [`crate::storage::StorageError`] kinds instead
    /// (`storage_busy`, `storage_not_found`, ...). The trade is intentional:
    /// among storage errors, [`Self::is_transient`] is true only for `StorageError::Busy`, so
    /// collapsing storage to one word app-side would hide the retryable failure
    /// among eight durable ones. A consumer joining engine rows to app fields
    /// must therefore treat `"storage"` as the prefix of the nine, not as a
    /// tenth peer.
    #[must_use]
    pub fn privacy_safe_kind(&self) -> &'static str {
        match self {
            EngineError::UnknownGroup(_) => "unknown_group",
            EngineError::GroupNotHydrated(_) => "group_not_hydrated",
            EngineError::UnknownPending => "unknown_pending",
            EngineError::NotAMember { .. } => "not_a_member",
            EngineError::NotGroupAdmin { .. } => "not_group_admin",
            EngineError::UnknownMember { .. } => "unknown_member",
            EngineError::InvalidCredentialIdentity(_) => "invalid_credential_identity",
            EngineError::AdminCannotSelfRemove { .. } => "admin_cannot_self_remove",
            EngineError::LeaveAlreadyRequested { .. } => "leave_already_requested",
            EngineError::LeaveNotBlocked { .. } => "leave_not_blocked",
            EngineError::AdminDepletion { .. } => "admin_depletion",
            EngineError::MissingRequiredCapabilities { .. } => "missing_required_capabilities",
            EngineError::DisbandingUnsupportedMembers { .. } => "disbanding_unsupported_members",
            EngineError::DisbandingNotEnabled { .. } => "disbanding_not_enabled",
            EngineError::AccountDevicesActivationRefused { .. } => {
                "account_devices_activation_refused"
            }
            EngineError::UnsupportedCiphersuite { .. } => "unsupported_ciphersuite",
            EngineError::InvalidAppMessagePayload(_) => "invalid_app_message_payload",
            EngineError::InvalidAccountIdentityProof(_) => "invalid_account_identity_proof",
            EngineError::InvalidKeyPackageLifetime { .. } => "invalid_key_package_lifetime",
            EngineError::InvalidKeyPackageCapabilities { .. } => "invalid_key_package_capabilities",
            EngineError::NoDataAppComponent { .. } => "no_data_app_component",
            EngineError::AppMessageEpochMismatch { .. } => "app_message_epoch_mismatch",
            EngineError::AppMessageEpochUnsettled { .. } => "app_message_epoch_unsettled",
            EngineError::AppMessageNewMembers => "app_message_new_members",
            EngineError::LinkDeviceUnsettled { .. } => "link_device_unsettled",
            EngineError::SiblingAddUnsettled { .. } => "sibling_add_unsettled",
            EngineError::DeviceEntryChanged { .. } => "device_entry_changed",
            EngineError::AccountEntryChanged { .. } => "account_entry_changed",
            EngineError::AccountEntryUnsettled { .. } => "account_entry_unsettled",
            EngineError::UnexpectedDeviceGroupWelcome => "unexpected_device_group_welcome",
            EngineError::ForkedEpoch { .. } => "forked_epoch",
            EngineError::QueuedOutboundAtCapacity { .. } => "queued_outbound_at_capacity",
            EngineError::GroupUnrecoverableRepairRequired { .. } => {
                "group_unrecoverable_repair_required"
            }
            EngineError::InvalidTransition(_) => "invalid_transition",
            EngineError::GroupRecoveryUnsettled { .. }
            | EngineError::SiblingRecoveryGrantActive { .. } => "group_recovery_unsettled",
            EngineError::GroupRecoverySourceMismatch { .. } => "group_recovery_source_mismatch",
            EngineError::SiblingRecoverySupersessionConfirmationRequired { .. } => {
                "rejoin_confirmation_required"
            }
            EngineError::Storage(_) => "storage",
            EngineError::Peeler(_) => "peeler",
            EngineError::EventTooLarge { .. } => "event_too_large",
            EngineError::Serialize(_) => "serialize",
            EngineError::InvalidWelcome => "invalid_welcome",
            EngineError::WelcomeRatchetTreeUnavailable => "welcome_ratchet_tree_unavailable",
            EngineError::MissingWelcomeKeyPackage => "missing_welcome_key_package",
            EngineError::WelcomeNotAddressedToThisDevice => "welcome_not_addressed_to_this_device",
            EngineError::WelcomeAuthorBlocked => "welcome_author_blocked",
            EngineError::WelcomeAlreadyProcessed => "welcome_already_processed",
            EngineError::SiblingWelcomeHeld { .. } => "sibling_welcome_held",
            EngineError::SiblingWelcomePredatesForget => "sibling_welcome_predates_forget",
            EngineError::ReInitPredecessorMismatch => "reinit_predecessor_mismatch",
            EngineError::ReInitLeafMismatch => "reinit_leaf_mismatch",
            EngineError::ReInitDeferred => "reinit_deferred",
            EngineError::ReInitDeferredCapacity { .. } => "reinit_deferred_capacity",
            EngineError::ReInitOfferLapsed => "reinit_offer_lapsed",
            EngineError::ReInitAuthorizationFailed(_) => "reinit_authorization_failed",
            EngineError::Backend(_) => "backend",
            EngineError::Other(_) => "other",
        }
    }

    /// Whether this error reflects transient backend contention or recovery
    /// waiting for group evolution or local state to settle, rather than a durable
    /// failure. Ineligible copies and mismatched recovery authority are not
    /// transient: recheck eligibility and, when appropriate, obtain a fresh
    /// authenticated challenge rather than retrying the same grant.
    /// Callers driving the
    /// publish-before-apply lifecycle use this to retry `confirm_published`
    /// instead of surfacing a lock blip as a fatal failure — the confirm path
    /// is structured to be retry-safe (the in-memory state-machine transition
    /// only runs after the durable storage transaction commits).
    #[must_use]
    pub fn is_transient(&self) -> bool {
        matches!(self, EngineError::GroupRecoveryUnsettled { .. })
            || matches!(self, EngineError::Storage(e) if e.is_transient())
            || matches!(self, EngineError::Peeler(PeelerError::Storage(e)) if e.is_transient())
    }
}

/// Why a group cannot turn on `marmot.group.account-devices.v1` now
/// (account-devices-v1.md, "Activation in an existing group"). As a refusal
/// each reason is about the whole group. The engine's per-account read pairs
/// the three leaf reasons with the accounts they apply to, never with a
/// device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountDevicesActivationRefusal {
    /// This device's account is not an active admin, and nothing else holds
    /// activation back: the group waits only on an admin, since only an admin
    /// may change the required-component list. Every other reason is checked
    /// first, so a member who is not an admin sees it too.
    NotAdmin,
    /// The group already requires the component.
    AlreadyRequired,
    /// The group is on the legacy profile, which never requires it.
    LegacyProfile,
    /// At least one current leaf does not advertise the component, so the
    /// activation Commit would break the support invariant.
    UnsupportedLeaves,
    /// At least one current leaf carries data under the component's id, which
    /// it defines none of. That leaf has to be replaced first.
    LeafCarriesData,
    /// At least one account has more than `max_leaves_per_account` leaves.
    LeafLimitExceeded,
}

impl AccountDevicesActivationRefusal {
    /// Stable snake_case name, safe for logs and status output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAdmin => "not_admin",
            Self::AlreadyRequired => "already_required",
            Self::LegacyProfile => "legacy_profile",
            Self::UnsupportedLeaves => "unsupported_leaves",
            Self::LeafCarriesData => "leaf_carries_data",
            Self::LeafLimitExceeded => "leaf_limit_exceeded",
        }
    }
}

impl std::fmt::Display for AccountDevicesActivationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a same-account Add of one sibling to a chat would be refused now
/// (device-group.md, "Sibling Welcomes"). The first three are facts about
/// the chat, the same for every sibling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiblingAddRefusal {
    /// The chat does not require `marmot.group.account-devices.v1`, so it
    /// takes no same-account Add.
    AccountDevicesNotRequired,
    /// The chat does not name one to 16 relays, none repeated once parsed,
    /// for a sibling Welcome to carry.
    ChatRelays,
    /// The chat already holds `max_leaves_per_account` leaves of this
    /// account, so an Add of another would make its state invalid.
    AccountLeaves,
    /// This device is not tagged in a device group it trusts.
    NotTagged,
    /// This copy applied the sibling's own SelfRemove and no selected leaf
    /// reads as that slot again. A different KeyPackage cannot resolve it.
    SiblingLeft,
    /// The selected chat already holds this sibling, identified by its slot
    /// tag or roster signature key. A different KeyPackage cannot resolve it.
    AlreadyPresent,
    /// The sibling's link is not made in this device's copy of the device
    /// group: its leaf there has not committed since the Add that linked it
    /// (marmot#521). Its first commit there resolves it; a different
    /// KeyPackage cannot.
    LinkPending,
    /// The KeyPackage cannot add that sibling to this chat: it is published,
    /// expired, another account's, not tagged as the sibling's slot, or does
    /// not advertise or prove what the chat requires.
    KeyPackage,
}

/// Errors returned by the peeler. The split mirrors the four-method peeler
/// surface (group/welcome × peel/wrap).
#[derive(Debug, thiserror::Error)]
pub enum PeelerError {
    #[error("malformed transport payload: {0}")]
    Malformed(String),

    /// A required outer transport signature or signed-event id failed
    /// authentication. Kept distinct from malformed byte encoding so callers
    /// can report the adopted `invalid_signature` category without parsing
    /// error strings.
    #[error("invalid transport signature")]
    InvalidSignature,

    /// The outer transport object names a routing id or recipient that does
    /// not match the transport envelope presented to the engine.
    #[error("transport input is addressed to another recipient")]
    WrongRecipient,

    /// A valid PQ Welcome (`kind 442`) did not open under any locally retained
    /// `0x8014` wrap key (for example addressed to a sibling device or a
    /// superseded KeyPackage), leaving local KeyPackages untouched.
    #[error("transport input is not addressed to this device")]
    NotAddressedToThisDevice,

    /// A legacy `kind 444` Welcome delivery was rejected under an opt-in
    /// strict PQ-only receiver policy, leaving local KeyPackages untouched.
    #[error("legacy kind 444 welcome rejected under strict PQ policy")]
    LegacyWelcomeRejected,

    #[error("decrypt failed (likely stale or wrong-epoch exporter secret)")]
    DecryptFailed,

    #[error("message epoch {message_epoch} is older than available context epoch {context_epoch}")]
    StaleEpoch {
        message_epoch: EpochId,
        context_epoch: EpochId,
    },

    #[error("required context secret missing: {label}")]
    MissingContext { label: String },

    /// Wrap-side failure, e.g. rumor signing failed.
    #[error("wrap failed: {0}")]
    WrapFailed(String),

    /// Storage backend failure while loading peeler state (e.g. wrap keys).
    #[error("peeler storage failure: {0}")]
    Storage(#[from] crate::storage::StorageError),

    /// Last-resort bucket.
    #[error("peeler backend failure: {0}")]
    Backend(String),
}
