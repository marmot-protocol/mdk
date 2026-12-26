//! Storage traits and the `StorageProvider` aggregate.
//!
//! Marmot-level traits compose with `openmls_traits::storage::StorageProvider`
//! (at `CURRENT_VERSION`) to form the single `S: StorageProvider` type
//! carried by the engine. The engine uses static storage dispatch.
//!
//! **Invariant:** storage trait methods are synchronous, as are OpenMLS and
//! the engine. A host that needs to keep blocking storage work off an async
//! executor can schedule the engine operation on a blocking worker.

use crate::app_components::AppComponentData;
use crate::capabilities::CapabilityRequirement;
use crate::convergence_pass::DurableConvergencePass;
use crate::engine::{GroupEvent, SendIntent};
use crate::group::Group;
use crate::maintenance::{
    DurableGroupEvolution, DurableTransportFanout, GroupMaintenanceState, KeyPackageLifecycleState,
    MaintenanceObligation, PeriodicMaintenancePolicy, TransportFanoutSchedule,
};
use crate::message::{DeferredMessageMetadata, MessageRecord, MessageState};
use crate::ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobMetadata, OutboundRatchetTreeBlobState,
    RatchetTreeInviteCustodyRecord, RatchetTreeInviteCustodyState, RatchetTreeLocator,
};
use crate::transport_adapter::OutboundFanout;
use crate::types::{Backend, EpochId, GroupId, MemberId, MessageId};
use crate::welcome::PendingWelcome;
use openmls_traits::storage::{
    CURRENT_VERSION, StorageProvider as OpenMlsStorageProvider, traits as openmls_storage_traits,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

/// Marmot-level storage error. Every trait method returns
/// `Result<_, StorageError>` so the engine can pattern-match rather than
/// string-parse.
#[derive(Clone, Debug, thiserror::Error)]
pub enum StorageError {
    #[error("record not found")]
    NotFound,
    #[error("record already exists")]
    AlreadyExists,
    #[error("snapshot not found: {0}")]
    SnapshotMissing(String),
    /// A canonical timeline cursor row was removed by retention. Callers should
    /// refresh from the timeline head instead of retrying the stale cursor.
    #[error("timeline cursor no longer exists; refresh the timeline")]
    TimelineCursorExpired,
    /// A supplied attachment body failed deterministic size or digest validation.
    /// Retrying identical input cannot repair it; callers must stop that attempt.
    #[error("invalid attachment body: {0}")]
    InvalidAttachmentBody(&'static str),
    /// Transient lock contention: the backend could not acquire the database
    /// lock in time (for SQLite this is `SQLITE_BUSY` / `SQLITE_LOCKED`). It is
    /// distinct from [`StorageError::Backend`] so callers can recognise a
    /// retryable condition instead of string-parsing "database is locked" and
    /// surfacing it to the user as a fatal failure. The storage backend already
    /// retries with backoff; this variant is what escapes only after those
    /// retries are exhausted, so callers may retry the whole operation or report
    /// it as a transient (not fatal) error.
    #[error("backend busy: {0}")]
    Busy(String),
    /// The backend reported a verified corruption code. A wrong encryption key
    /// or an unrecognized database format is not sufficient to classify this.
    #[error("backend corruption: {0}")]
    Corruption(String),
    /// The backend cannot persist because its storage capacity is exhausted.
    #[error("backend capacity exhausted: {0}")]
    Capacity(String),
    /// The backend has been closed and will not serve further operations.
    ///
    /// Distinct from [`StorageError::Backend`] because it is an *expected*
    /// terminal state, not a fault: a host that closes its store to release
    /// database file locks before process suspension (see
    /// `docs/marmot-architecture/overview/local-artifact-safety.md`) will race
    /// a small amount of in-flight work, and that work must be reportable as
    /// "we shut down" rather than as storage corruption. Never retryable —
    /// a closed backend is terminal for the handle, and callers reopen a fresh
    /// one instead.
    #[error("backend closed: {0}")]
    Closed(String),
    /// The database was opened by a binary whose schema migration list ends
    /// before a migration already recorded on disk. Callers must not retry or
    /// attempt to read application tables with this binary; re-upgrade the
    /// application or restore a database created before the unsupported
    /// migration.
    #[error(
        "database schema version {found} is newer than the latest supported version {latest_supported}"
    )]
    UnsupportedSchemaVersion { found: i64, latest_supported: i64 },
    #[error("backend failure: {0}")]
    Backend(String),
    #[error("serialization failure: {0}")]
    Serialization(String),
}

impl StorageError {
    /// Whether this error reflects transient contention worth retrying rather
    /// than a durable failure. Currently only [`StorageError::Busy`] is
    /// transient; everything else (not-found, serialization, backend faults) is
    /// terminal for the attempt.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        matches!(self, StorageError::Busy(_))
    }

    /// Whether this error means the backend has been deliberately closed.
    ///
    /// Callers use this to classify a failure as orderly shutdown rather than
    /// a storage fault — for example to downgrade log severity or to suppress
    /// a user-visible error while an app is being suspended.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self, StorageError::Closed(_))
    }
}

pub type StorageResult<T> = Result<T, StorageError>;

/// The error type of a [`StorageProvider`]'s OpenMLS storage.
pub type MlsStorageError<S> =
    <<S as StorageProvider>::Mls as OpenMlsStorageProvider<CURRENT_VERSION>>::Error;

/// Immutable, branch-addressed canonical group-state checkpoint.
///
/// The checkpoint id is derived from an authenticated MLS commit, while the
/// resulting epoch is retained only for bounded garbage collection.  Backends
/// must reject an attempt to replace an existing id with different contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStateCheckpointRef {
    pub id: String,
    pub resulting_epoch: EpochId,
}

// ── GroupStorage ────────────────────────────────────────────────────────────

/// CRUD for group metadata (no Nostr types; see `group.rs` invariants).
pub trait GroupStorage {
    /// Admission identity for the installed local copy, never the latest epoch.
    fn invitation_admission(
        &self,
        id: &GroupId,
    ) -> StorageResult<Option<crate::group::InvitationAdmission>>;

    /// Replace the local-copy association in the native join/create transaction.
    /// `None` removes the association; legacy sibling admissions remain unidentified.
    fn put_invitation_admission(
        &self,
        id: &GroupId,
        admission: Option<&crate::group::InvitationAdmission>,
    ) -> StorageResult<()>;

    /// Write `group` as merged (committed) state, and make its committed
    /// roster hold exactly `committed` in the same transaction (see
    /// [`CommittedRosterStorage`]). Every record write that merges, clears or
    /// re-derives membership uses this; staging and writes that change no
    /// committed membership use [`Self::put_group_keeping_roster`]. The two
    /// are separate methods so the compiler lists every site that chooses.
    fn put_group_with_roster(
        &self,
        group: &Group,
        committed: &CommittedMembers,
    ) -> StorageResult<()>;
    /// Write `group` and leave its committed roster as it is: a staged
    /// commit's projected members, or a change to anything but committed
    /// membership.
    fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()>;
    fn get_group(&self, id: &GroupId) -> StorageResult<Group>;
    fn delete_group(&self, id: &GroupId) -> StorageResult<()>;

    /// Atomically erase a group's local state and retain a reset cutoff.
    /// Repeated calls while awaiting a Welcome preserve the original cutoff.
    /// This is not an MLS leave or a protocol tombstone.
    /// Unsupported backends must fail without deleting anything.
    fn forget_group_local(&self, _id: &GroupId, _at: crate::Timestamp) -> StorageResult<bool> {
        Err(StorageError::Backend(
            "local group forgetting is unsupported".into(),
        ))
    }

    /// Whether this account-device is awaiting a fresh Welcome after a reset.
    fn is_group_forgotten(&self, _id: &GroupId) -> StorageResult<bool> {
        Ok(false)
    }

    /// Durable reset cutoff, retained even after a fresh join to reject old replay.
    fn group_local_reset_cutoff(&self, _id: &GroupId) -> StorageResult<Option<crate::Timestamp>> {
        Ok(None)
    }

    /// Maximum `forgotten_at` reset cutoff across all locally forgotten groups.
    fn max_group_local_reset_cutoff(&self) -> StorageResult<Option<crate::Timestamp>> {
        Ok(None)
    }

    /// Permit group insertion after a fully validated fresh Welcome. The caller
    /// must include this write in the same transaction as the MLS join. The
    /// cutoff remains intact; failed joins must roll back this transition.
    fn complete_group_local_reset(&self, _id: &GroupId) -> StorageResult<()> {
        Err(StorageError::Backend(
            "local group reset is unsupported".into(),
        ))
    }

    fn list_groups(&self) -> StorageResult<Vec<GroupId>>;

    /// Every stored group record in one pass. The engine's session-open seed
    /// walks all records (mdk#1161); backends should override the default
    /// `list_groups` + `get_group` loop with a single query.
    fn list_group_records(&self) -> StorageResult<Vec<Group>> {
        self.list_groups()?
            .iter()
            .map(|id| self.get_group(id))
            .collect()
    }

    /// Durable transport-route index: opaque transport routing-id bytes to
    /// MLS group id, many-to-one (a routing rotation retains the prior route
    /// for its overlap window, mdk#740). Each row carries the group epoch of
    /// the last write that observed the route as current, so the session-open
    /// seed can detect a stale route set (a crash between a commit apply and
    /// the route refresh) and the engine can retire prior routes once no
    /// epoch using them remains inside the retained-history window
    /// (routing-v1 overlap rule). Routes are a regenerable projection of MLS
    /// state — the engine rebuilds a missing route from the loaded group on
    /// demand — so the default implementations store nothing and return
    /// nothing. Backends without an override are correct but pay a per-group
    /// MLS load to re-derive routes on the first inbound lookup after
    /// reopen. No transport *types* here: routes are bytes only (`group.rs`
    /// invariants).
    fn put_transport_group_route(
        &self,
        transport_group_id: &[u8],
        group_id: &GroupId,
        source_epoch: EpochId,
    ) -> StorageResult<()> {
        let _ = (transport_group_id, group_id, source_epoch);
        Ok(())
    }

    fn list_transport_group_routes(&self) -> StorageResult<Vec<TransportGroupRoute>> {
        Ok(Vec::new())
    }

    /// Retire one route (routing-v1: a prior address stops being accepted
    /// once no epoch using it remains in either retained-history window).
    fn delete_transport_group_route(&self, transport_group_id: &[u8]) -> StorageResult<()> {
        let _ = transport_group_id;
        Ok(())
    }

    /// Retire every route of `group_id` whose `source_epoch` is below
    /// `cutoff` — the bulk form the engine uses when a route refresh advances
    /// the retention horizon.
    fn delete_transport_group_routes_below_epoch(
        &self,
        group_id: &GroupId,
        cutoff: EpochId,
    ) -> StorageResult<()> {
        let _ = (group_id, cutoff);
        Ok(())
    }

    fn delete_transport_group_routes_for_group(&self, group_id: &GroupId) -> StorageResult<()> {
        let _ = group_id;
        Ok(())
    }

    /// Persist one cryptographically authenticated `G_old -> G_new` ReInit
    /// lineage edge in protocol storage.
    ///
    /// Callers must pass only edges authenticated by OpenMLS `ReInit` commit,
    /// resumption PSK binding, and `0x8010` validation for non-device groups.
    /// Implementations must be idempotent for identical `(predecessor, successor)`
    /// facts and reject conflicting overwrites or cycles.
    fn record_group_reinit_lineage(
        &self,
        edge: &crate::group::GroupReInitLineageEdge,
    ) -> StorageResult<()>;

    /// Direct authenticated `ReInit` successor of `group_id`, if recorded.
    fn reinit_successor(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<crate::group::GroupReInitLineageEdge>>;

    /// List all persisted authenticated `G_old -> G_new` ReInit lineage edges.
    fn list_group_reinit_lineage(&self)
    -> StorageResult<Vec<crate::group::GroupReInitLineageEdge>>;
}

// ── CommittedRosterStorage ──────────────────────────────────────────────────

/// A committed roster's revision (mdk#3273 B). Each change to any group's
/// committed roster takes a value no earlier roster of this account-device
/// held, so a `(group, revision)` pair never comes back: not after the group
/// is forgotten, deleted or joined again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RosterRevision(pub u64);

/// The distinct member account ids of a group's committed membership, in
/// byte order. An account with several devices holds several leaves and
/// appears once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommittedMembers(Vec<MemberId>);

impl CommittedMembers {
    /// The distinct ids among `ids`.
    pub fn from_ids(ids: impl IntoIterator<Item = MemberId>) -> Self {
        let mut ids: Vec<MemberId> = ids.into_iter().collect();
        ids.sort_by(|left, right| left.as_slice().cmp(right.as_slice()));
        ids.dedup();
        Self(ids)
    }

    /// The distinct ids of `members`.
    pub fn of_members<'a>(members: impl IntoIterator<Item = &'a crate::group::Member>) -> Self {
        Self::from_ids(members.into_iter().map(|member| member.id.clone()))
    }

    /// The ids, in byte order.
    pub fn ids(&self) -> &[MemberId] {
        &self.0
    }
}

/// A group's committed roster and its revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedRoster {
    pub revision: RosterRevision,
    pub members: CommittedMembers,
}

/// What [`CommittedRosterStorage::put_committed_roster`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommittedRosterWrite {
    /// The roster already held these members; nothing was written.
    Unchanged(RosterRevision),
    /// The group had no roster; it now holds one at this revision.
    Recorded(RosterRevision),
    /// The roster held other members; it now holds these at this revision.
    Replaced(RosterRevision),
}

/// Each group's committed roster (mdk#3273 B): the distinct member account
/// ids of its merged MLS state, and a revision that moves in the same
/// transaction as any change to them. A pending local commit's projection
/// never reaches it. Only [`GroupStorage::put_group_with_roster`] and the
/// engine's hydration backfill ([`Self::put_committed_roster`]) write it.
/// Probes and staging never do.
///
/// It is outside every group snapshot, so rewinding a group onto a retained
/// anchor and restoring it leaves the roster as it was, and deleting the
/// group deletes it. A group that has no roster yet (written before this
/// store existed and not hydrated since) has an unknown membership, which a
/// reader must never treat as empty.
///
/// The roster alone does not say the group is live. The app trusts a roster
/// only while its published read state says the group is live in this
/// session and recorded this revision.
pub trait CommittedRosterStorage {
    /// `group_id`'s committed roster, or `None` when it has none.
    fn committed_roster(&self, group_id: &GroupId) -> StorageResult<Option<CommittedRoster>>;

    /// `group_id`'s committed roster revision, or `None` when it has none.
    fn committed_roster_revision(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<RosterRevision>>;

    /// Make `group_id`'s committed roster hold exactly `members`, writing
    /// nothing when it already does. The group's record must exist. For the
    /// engine's backfill at hydration only: every record write goes through
    /// [`GroupStorage::put_group_with_roster`] or
    /// [`GroupStorage::put_group_keeping_roster`].
    fn put_committed_roster(
        &self,
        group_id: &GroupId,
        members: &CommittedMembers,
    ) -> StorageResult<CommittedRosterWrite>;
}

/// One durable transport-route row; see
/// [`GroupStorage::put_transport_group_route`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportGroupRoute {
    /// Opaque transport routing-id bytes (no transport types).
    pub transport_group_id: Vec<u8>,
    pub group_id: GroupId,
    /// Group epoch of the last write that observed this route as current.
    pub source_epoch: EpochId,
}

// ── MessageStorage ──────────────────────────────────────────────────────────

/// Rows a backend may leave out of
/// [`MessageStorage::list_openmls_messages_in_states`].
///
/// A row is classified by its payload: the content type and epoch of the
/// OpenMLS message that [`crate::message::StoredMessagePayload::as_openmls_wire`]
/// carries. Every variant but [`Self::NoOpenMlsMessage`] leaves out rows
/// whose payload carries no OpenMLS wire message. A row the backend cannot
/// classify (an undecodable payload,
/// MLS bytes that are not a framed public or private message, an epoch the
/// backend cannot index) is never left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMlsContentFilter {
    /// Only commits.
    Commits,
    /// Every OpenMLS message except `Processed` applications whose epoch is
    /// at or below this one.
    WithoutProcessedApplicationsThrough(EpochId),
    /// Every OpenMLS message except `Processed` applications.
    WithoutProcessedApplications,
    /// Only applications whose epoch is this one.
    ApplicationsAt(EpochId),
    /// Only commits and proposals whose epoch is from `from` through
    /// `through`, the selection input inside a convergence pass's horizon.
    CommitsAndProposalsBetween { from: EpochId, through: EpochId },
    /// Only rows whose payload carries no OpenMLS wire message, such as the
    /// retained outbound Welcomes, leaving out every commit, proposal and
    /// application.
    NoOpenMlsMessage,
}

/// Retained messages and deferred-peel presence loaded for one group's startup
/// hydration (`Engine::hydrate_one_stored_group`, mdk#4517).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HydrationMessages {
    /// Retained rows needed to restore leave requests, convergence-gate inputs,
    /// and pending canonical application scheduling. Indexed backends return
    /// only `Sent`/`Processed` commits and proposals within `[scan_floor,
    /// ceiling]` (plus unclassified rows) and pending
    /// `Created`/`Retryable`/`ConvergenceDeferred` rows from `EpochId(0)`;
    /// backends using the single-scan default return all retained rows because
    /// hydration callers classify each row themselves.
    pub records: Vec<MessageRecord>,
    /// Whether the group holds any retained `PeelDeferred` row at or after
    /// `EpochId(0)`.
    pub has_deferred_peels: bool,
}

/// Messages + epoch-scoped snapshot/rollback hooks.
///
/// Snapshots are name-keyed per-group: the engine's `EpochManager` creates
/// one before entering a risky transition and either commits (`release_*`)
/// or rewinds (`rollback_*`). Invariant: snapshots capture every piece of
/// backend state needed to reload the group at the snapshot epoch, including
/// OpenMLS group state.
///
/// Every message listing and visitor MUST return rows in insertion (arrival)
/// order. The engine's correctness depends on that order, not merely on
/// determinism: the re-join replay applies retained commits as a chain in it,
/// and the removed copy's retention ring treats the first row visited as the
/// oldest. A backend that cannot retain arrival order is not conforming.
pub trait MessageStorage {
    fn put_message(&self, record: &MessageRecord) -> StorageResult<()>;
    fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord>;

    /// Read a batch by id, omitting missing rows. The result has no ordering
    /// contract; duplicate requested ids appear once. Other storage errors
    /// propagate, as they do for `get_message`.
    fn get_messages(
        &self,
        ids: &[MessageId],
    ) -> StorageResult<std::collections::HashMap<MessageId, MessageRecord>> {
        let mut records = std::collections::HashMap::with_capacity(ids.len());
        for id in ids {
            match self.get_message(id) {
                Ok(record) => {
                    records.insert(id.clone(), record);
                }
                Err(StorageError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(records)
    }

    fn delete_message(&self, id: &MessageId) -> StorageResult<()>;

    /// Release retained transport bytes without a terminal deduplication verdict.
    /// Backends with host receipt bookkeeping must atomically retain evidence
    /// that those receipts are obsolete, so losing the engine event cannot
    /// prevent exact-id redelivery. Backends without such bookkeeping may delete.
    fn release_message_for_replay(&self, record: &MessageRecord) -> StorageResult<()> {
        self.delete_message(&record.id)
    }

    /// [`Self::release_message_for_replay`] for a row whose release the engine
    /// judged not to be evidence that this device is missing history it could
    /// open — today, traffic that may predate this copy's Welcome
    /// (`Group::transport_message_predates_local_copy`).
    ///
    /// The release itself is identical: the same receipt obsolescence, and the
    /// id stays eligible for exact-id redelivery. A backend that turns its
    /// release evidence into a recovery demand (an epoch-gap backfill) must not
    /// raise one from this release as stall evidence. It may still raise one
    /// when that demand is the only thing that re-owes the released message.
    /// The default delegates, so a backend that does not distinguish keeps the
    /// conservative behavior.
    fn release_message_for_replay_without_stall_evidence(
        &self,
        record: &MessageRecord,
    ) -> StorageResult<()> {
        self.release_message_for_replay(record)
    }

    fn update_message_state(&self, id: &MessageId, new_state: MessageState) -> StorageResult<()>;
    fn list_messages(
        &self,
        group_id: &GroupId,
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>>;

    /// Whether any retained row for `group_id` at or after `at_or_after_epoch`
    /// is in one of `states`. Hot-path gates (outbound send checks, sweep
    /// short-circuits) call this before deciding whether a full
    /// [`Self::list_messages`] scan is worth paying, so backends should answer
    /// it with an indexed existence probe instead of materializing and
    /// decoding rows. An empty `states` slice answers `false`.
    fn has_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<bool> {
        Ok(self
            .list_messages(group_id, at_or_after_epoch)?
            .iter()
            .any(|record| states.contains(&record.state)))
    }

    /// [`Self::list_messages`] restricted to rows whose state is in `states`,
    /// in the same deterministic replay order. Backends should push the state
    /// filter into the query so callers interested in a rare state (for
    /// example `PeelDeferred`) do not pay to materialize and decode every
    /// retained row. An empty `states` slice returns no rows.
    fn list_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        Ok(self
            .list_messages(group_id, at_or_after_epoch)?
            .into_iter()
            .filter(|record| states.contains(&record.state))
            .collect())
    }

    /// [`Self::list_messages_in_states`], from which the backend may leave out
    /// the rows `filter` excludes, in the same order.
    ///
    /// The filter only narrows what is read: a backend may return rows it
    /// excludes, and the default returns every row, so callers classify each
    /// returned row themselves. It must not leave out any other row.
    /// Convergence pass seeding, the send gate, the deferred-peel commit
    /// fingerprint and a failed batch's check for new selection input list
    /// through this, so a backend that classifies rows does not hand them the
    /// group's whole delivered history.
    fn list_openmls_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
        _filter: OpenMlsContentFilter,
    ) -> StorageResult<Vec<MessageRecord>> {
        self.list_messages_in_states(group_id, states, at_or_after_epoch)
    }

    /// Load the retained records and deferred-peel presence needed to hydrate
    /// `group_id` at startup (mdk#4517).
    ///
    /// The default performs a single [`Self::list_messages`] scan from
    /// `EpochId(0)` so backends without indexed state/content filters pay one
    /// history read instead of separate scans for settled rows, pending work,
    /// and deferred peels. Indexed backends (such as SQLite) should override
    /// this with state- and content-filtered queries bounded by
    /// `[scan_floor, ceiling]`.
    fn load_group_hydration_messages(
        &self,
        group_id: &GroupId,
        scan_floor: EpochId,
        ceiling: EpochId,
    ) -> StorageResult<HydrationMessages> {
        let _ = (scan_floor, ceiling);
        let records = self.list_messages(group_id, EpochId(0))?;
        let has_deferred_peels = records
            .iter()
            .any(|record| record.state == MessageState::PeelDeferred);
        Ok(HydrationMessages {
            records,
            has_deferred_peels,
        })
    }

    /// Visit matching rows in insertion order (see the trait doc), stopping as
    /// soon as `visitor` returns false. Backends should stream rows so early
    /// termination avoids reading or decoding the remainder. The callback must not call back into storage:
    /// implementations may hold their connection lock while visiting a row.
    fn visit_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
        visitor: &mut dyn FnMut(MessageRecord) -> bool,
    ) -> StorageResult<()> {
        for record in self.list_messages_in_states(group_id, states, at_or_after_epoch)? {
            if !visitor(record) {
                break;
            }
        }
        Ok(())
    }

    /// Deferred rows in the same stable order as `list_messages_in_states`,
    /// without copying payload bytes when the backend supports separate metadata.
    /// This is a complete metadata enumeration: callers must still discover work
    /// behind an already-attempted prefix. Legacy backends may use the fallback.
    fn list_deferred_message_metadata(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<DeferredMessageMetadata>> {
        Ok(self
            .list_messages_in_states(group_id, &[MessageState::PeelDeferred], EpochId(0))?
            .into_iter()
            .map(DeferredMessageMetadata::from)
            .collect())
    }

    /// Persist authenticated app-visible output until its app projection has
    /// committed. Implementations accept `MessageReceived` and `GroupJoined`,
    /// keyed by their source message or Welcome id, and reject other events.
    /// The engine calls this on the same transaction rail that marks the source
    /// input processed, closing the crash gap between protocol ingest and app
    /// projection. Unknown source authority additionally persists a minimal
    /// retry request that survives output acknowledgement. Resolved authority
    /// upgrades an otherwise identical output and retires that request atomically.
    fn put_pending_application_event(&self, event: &GroupEvent) -> StorageResult<()>;

    /// Return pending app-visible outputs in deterministic ingress order.
    fn list_pending_application_events(&self) -> StorageResult<Vec<GroupEvent>>;

    /// Bounded source-authority retries. Requests survive app-output
    /// acknowledgement without retaining decrypted report explanations.
    fn pending_application_authority_batch(
        &self,
        after: Option<&MessageId>,
        limit: usize,
    ) -> StorageResult<Vec<crate::app_event::PendingAppMessageAuthority>>;

    /// Acknowledge app-visible outputs only after their app projection has
    /// committed. Unknown ids are harmless so replay remains idempotent.
    fn delete_pending_application_events(&self, ids: &[MessageId]) -> StorageResult<()>;

    /// Persist a bounded terminal duplicate-detection marker for inbound
    /// protocol material that cannot be associated with a durable group
    /// message (notably malformed or rejected welcomes). Implementations may
    /// evict these markers; correctness-critical processed group wrappers use
    /// [`Self::put_processed_transport_id`] instead.
    fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()>;
    fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool>;

    /// Persist the exact outer transport id of a group message whose peeled
    /// content has been durably admitted. This evidence must remain until its
    /// owning group is deleted and must not share a count-based eviction pool
    /// with unassociated ingress markers.
    ///
    /// When the canonical content row is first admitted by the same ingest,
    /// callers must invoke this inside the same [`StorageProvider::with_transaction`]
    /// unit as [`Self::put_message`].
    fn put_processed_transport_id(
        &self,
        group_id: &GroupId,
        transport_id: &MessageId,
    ) -> StorageResult<()>;
    fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool>;

    fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;

    /// [`Self::create_group_snapshot`] scoped to canonical group state: the
    /// group record, member capabilities, convergence policy, validation
    /// marker, and group-scoped OpenMLS values — the message ledger and
    /// outbound queue are not captured, and rolling back to such a snapshot
    /// leaves those tables untouched. Use this for snapshots taken on every
    /// canonical advance (retained anchors), where capturing the whole
    /// retained message history would make each applied commit O(stored
    /// bytes).
    ///
    /// Callers must not depend on the narrower scope for correctness: the
    /// default implementation captures a full snapshot, whose rollback also
    /// restores messages and queued outbound work (a superset image is always
    /// an acceptable substitute).
    fn create_group_state_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.create_group_snapshot(group_id, name)
    }

    fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>>;

    /// Optional content identity of one retained snapshot. Changes when the
    /// snapshot is replaced, even under the same name. Secret-derived material:
    /// callers must keep it in memory and never log or persist it. `None`
    /// disables retry suppression (or indicates a snapshot pruned meanwhile).
    fn group_snapshot_fingerprint(
        &self,
        _group_id: &GroupId,
        _name: &str,
    ) -> StorageResult<Option<[u8; 32]>> {
        Ok(None)
    }

    fn rollback_group_to_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;

    /// Restore only canonical group state from a named snapshot, ignoring any
    /// message-ledger or outbound-queue image the snapshot may contain. This is
    /// the restore counterpart to [`Self::create_group_state_snapshot`]: a
    /// rewind must not rewrite live input/work rows merely because the
    /// persisted anchor predates state-scoped capture.
    ///
    /// Backends that cannot distinguish snapshot fields may restore the full
    /// image. Rewinds onto a retained anchor therefore go through
    /// [`StorageProvider::rollback_group_state_keeping_live_records`], whose
    /// default builds on this method and puts the live rows back; a guard
    /// restoring its own capture of live state may call this directly.
    fn rollback_group_state_to_snapshot(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<()> {
        self.rollback_group_to_snapshot(group_id, name)
    }

    fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()>;

    /// Capture only canonical group state: the Marmot group projection,
    /// member-capability projection, validation marker, and every group-scoped
    /// OpenMLS provider value. Messages, outbound queues, and convergence-pass
    /// bookkeeping are deliberately excluded.
    fn create_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint: &GroupStateCheckpointRef,
    ) -> StorageResult<()>;

    fn restore_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()>;

    fn list_group_state_checkpoints(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<GroupStateCheckpointRef>>;

    fn release_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()>;
}

// ── OutboundIntentStorage ──────────────────────────────────────────────────

/// Durable queue for local outbound work that cannot be safely published
/// until convergence reaches `Settled`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedOutboundIntent {
    pub id: MessageId,
    pub group_id: GroupId,
    pub intent: SendIntent,
    pub created_at_ms: u64,
    /// How many times convergence has already superseded a commit carrying
    /// this intent and re-queued it (mdk#1734). Bounded by the engine so a
    /// perpetually losing edit cannot re-issue forever.
    #[serde(default)]
    pub reissue_attempts: u32,
}

/// The group state an own commit's intent was authored against, so a later
/// supersession can tell "the winner left my field alone" from "the winner
/// changed the same field" (mdk#1734).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OwnCommitBaseline {
    /// Membership intents carry no value to compare; validity is whether the
    /// targets are still members.
    None,
    /// The profile as it stood before an `UpdateGroupData` commit.
    GroupProfile { name: String, description: String },
    /// The exact bytes of every component an `UpdateAppComponents` commit
    /// replaced, as they stood before it.
    AppComponents { components: Vec<AppComponentData> },
}

/// Durable fresh-KeyPackage lookup state for an invitation withdrawn by convergence.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReinviteRetry {
    pub next_attempt_at_ms: u64,
    pub lookup_attempts: u32,
    pub abandoned: bool,
}

/// The intent behind a commit this device staged. A confirmed commit can still
/// be parked by convergence for as long as it sits inside the group's rewind
/// horizon, so the record outlives publication: it is removed when the publish
/// is rolled back, when a supersession has been decided, or once the commit's
/// source epoch falls below the horizon. When convergence parks the commit, the
/// record is what lets the engine re-issue the intent against the canonical
/// state or report why it cannot (mdk#1734).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnCommitIntent {
    /// Transport `MessageId` of the staged commit.
    pub commit_id: MessageId,
    pub group_id: GroupId,
    /// Epoch the commit was staged from.
    pub source_epoch: EpochId,
    pub intent: SendIntent,
    pub baseline: OwnCommitBaseline,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reinvite: Option<ReinviteRetry>,
    #[serde(default)]
    pub reissue_attempts: u32,
    pub created_at_ms: u64,
}

/// Where a group change that was not delivered came from (mdk#2332).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChangeOrigin {
    /// A change the host asked for and the engine prepared at once. The
    /// record's `commit_id` names it.
    Direct,
    /// A queued intent, named by the id [`SendResult::Queued`] returned.
    ///
    /// [`SendResult::Queued`]: crate::engine::SendResult::Queued
    QueuedIntent { intent_id: MessageId },
}

/// A group change this device rolled back after its caller was given an
/// unresolved result (mdk#2332): a queued intent the drain retired, or a
/// host's change whose commit rolled back on a pass after the call that
/// staged it. The rollback's transaction writes it, so a crash before the
/// host reads events loses nothing. It stays until the host acknowledges it
/// by commit id or the group's local state is removed; another commit
/// confirming does not clear it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeNotDelivered {
    pub group_id: GroupId,
    /// The rolled-back commit, its frozen fanout's message id.
    pub commit_id: MessageId,
    pub origin: ChangeOrigin,
    /// Stable name of the intent's kind, as
    /// [`GroupEvent::QueuedIntentRefused`] names it, such as
    /// `update_group_data`.
    pub intent_kind: String,
    /// Stable name of why: `not_delivered` (no relay received it),
    /// `event_too_large` (it fits none of its relays) or `refused` (every
    /// relay refused it for another reason).
    pub reason: String,
    /// When the rollback committed, in local wall-clock milliseconds.
    pub at_ms: u64,
}

pub trait OutboundIntentStorage {
    fn put_queued_outbound_intent(&self, record: &QueuedOutboundIntent) -> StorageResult<()>;
    fn list_queued_outbound_intents(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<QueuedOutboundIntent>>;
    fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()>;
    /// Delete a queued intent the engine refused on the settled state.
    /// `error_kind` is the refusal's
    /// [`EngineError::privacy_safe_kind`](crate::error::EngineError::privacy_safe_kind),
    /// so a host's storage can record what the refusal means for its own
    /// state in the same transaction.
    fn retire_refused_queued_outbound_intent(
        &self,
        record: &QueuedOutboundIntent,
        error_kind: &str,
    ) -> StorageResult<()> {
        let _ = error_kind;
        self.delete_queued_outbound_intent(&record.id)
    }

    /// Record or replace the intent behind a staged own commit.
    fn put_own_commit_intent(&self, record: &OwnCommitIntent) -> StorageResult<()>;
    fn own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<Option<OwnCommitIntent>>;
    /// Every retained own-commit intent, or only one group's when `group_id`
    /// is given, in staging order.
    fn list_own_commit_intents(
        &self,
        group_id: Option<&GroupId>,
    ) -> StorageResult<Vec<OwnCommitIntent>>;
    /// Idempotent: a commit that never recorded an intent is not an error.
    fn delete_own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<()>;

    /// Record a group change that was not delivered (mdk#2332). The engine
    /// calls it inside the rollback's transaction. A record already stored
    /// for the same commit is kept as it is.
    fn put_change_not_delivered(&self, record: &ChangeNotDelivered) -> StorageResult<()>;
    /// The group's records, oldest first.
    fn changes_not_delivered(&self, group_id: &GroupId) -> StorageResult<Vec<ChangeNotDelivered>>;
    /// Delete the group's record for `commit_id`, saying whether there was
    /// one.
    fn delete_change_not_delivered(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<bool>;
}

// ── OutboundFanoutStorage ──────────────────────────────────────────────────

/// Durable frozen transport fanouts, keyed by the signed message id.
pub trait OutboundFanoutStorage {
    fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> StorageResult<()>;

    fn outbound_fanout(&self, message_id: &MessageId) -> StorageResult<Option<OutboundFanout>>;

    fn list_outbound_fanouts(&self) -> StorageResult<Vec<OutboundFanout>>;

    /// Fanouts carrying an application event, in staging order. Event-id hex
    /// comparison is case insensitive, as decoding it to bytes would be.
    fn outbound_fanouts_for_app_event(
        &self,
        app_event_id: &str,
    ) -> StorageResult<Vec<OutboundFanout>> {
        Ok(self
            .list_outbound_fanouts()?
            .into_iter()
            .filter(|fanout| {
                fanout.application_message().is_some_and(|application| {
                    application.app_event_id.eq_ignore_ascii_case(app_event_id)
                })
            })
            .collect())
    }

    /// Read fanouts for one MLS group in original staging order.
    ///
    /// Hydration uses this indexed lookup instead of scanning every account
    /// fanout once per group.
    fn list_outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<OutboundFanout>>;

    /// Remove a terminal fanout after its outcome has been surfaced.
    fn delete_outbound_fanout(&self, message_id: &MessageId) -> StorageResult<()>;
}

// ── LeaveRequestStorage ────────────────────────────────────────────────────

/// Durable user intent to leave a group.
///
/// MLS SelfRemove proposals are epoch-bound, but the product intent is not:
/// once a user asks to leave, the engine keeps trying until a commit actually
/// removes the local member, a reorg restores the membership, or the user
/// cancels a blocked leave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaveRequest {
    pub group_id: GroupId,
    pub requested_at_ms: u64,
    pub last_proposed_epoch: Option<EpochId>,
    /// Why the leave cannot move forward on the selected branch, if it
    /// cannot. Set and cleared by the engine's leave re-drive; while set, the
    /// request stays, nothing retries, and only a user Cancel clears it.
    #[serde(default)]
    pub blocked: Option<LeaveBlockReason>,
}

/// Why a durable leave request cannot move forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaveBlockReason {
    /// The selected branch makes this account the group's last active admin.
    /// An admin steps down before its SelfRemove, and the last one cannot.
    LastActiveAdmin,
}

pub trait LeaveRequestStorage {
    fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()>;
    fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>>;
    fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()>;
}

// ── DisbandRequestStorage ──────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisbandFailureReason {
    NoLongerAdmin,
    NoLongerMember,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisbandRequestStatus {
    #[default]
    Pending,
    Failed(DisbandFailureReason),
}

/// Durable irreversible product intent to terminate a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisbandRequest {
    pub group_id: GroupId,
    pub requested_at_ms: u64,
    #[serde(default)]
    pub status: DisbandRequestStatus,
    /// Last epoch for which this client prepared a disband Commit. The product
    /// intent is not epoch-bound; a losing branch clears this and retries.
    pub last_prepared_epoch: Option<EpochId>,
}

pub trait DisbandRequestStorage {
    fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()>;
    fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>>;
    fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()>;
}

/// Authenticated terminal Commit evidence retained while the Commit competes
/// in the mandatory bounded convergence pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisbandCandidate {
    pub group_id: GroupId,
    pub source_epoch: EpochId,
    /// Identifier used by the durable convergence record. Locally authored
    /// commits use the exact signed transport id; inbound commits are already
    /// rebound to their content-derived id by ingest.
    pub commit_id: MessageId,
    /// SHA-256 of the MLS commit bytes, matching convergence's canonical
    /// cross-transport identifier.
    pub content_commit_id: MessageId,
    pub commit_digest: [u8; 32],
    pub actor: crate::types::MemberId,
    pub local_was_committer_leaf: bool,
    /// Deduplicated account roster from the candidate parent.
    pub former_members: Vec<crate::group::Member>,
}

pub trait DisbandCandidateStorage {
    fn put_disband_candidate(&self, candidate: &DisbandCandidate) -> StorageResult<()>;
    fn disband_candidate(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<DisbandCandidate>>;
    fn list_disband_candidates(&self, group_id: &GroupId) -> StorageResult<Vec<DisbandCandidate>>;
    fn clear_disband_candidates(&self, group_id: &GroupId) -> StorageResult<()>;
}

/// Minimal authenticated terminal guard. Unlike the presentation `Group`
/// record this row deliberately has no foreign key, so deleting local history
/// cannot make a disbanded MLS group id joinable again.
pub trait DisbandTombstoneStorage {
    /// Write or rewrite the guard for `group_id`.
    ///
    /// `DisbandTombstone::announced` is owned by
    /// [`Self::mark_disband_tombstone_announced`], not by callers of this
    /// method: implementations must preserve an already-set marker rather than
    /// take it from `tombstone`. A rewrite that cleared it would resurrect the
    /// per-open `GroupDisbanded` replay.
    fn put_disband_tombstone(
        &self,
        group_id: &GroupId,
        tombstone: &crate::group::DisbandTombstone,
    ) -> StorageResult<()>;
    fn disband_tombstone(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<crate::group::DisbandTombstone>>;

    /// Enumerate terminal guards independently from live group records. This is
    /// required after a user deletes local history and only the anti-
    /// resurrection tombstone remains.
    fn list_disband_tombstones(
        &self,
    ) -> StorageResult<Vec<(GroupId, crate::group::DisbandTombstone)>>;

    /// Flip this guard's `announced` marker so later opens stop replaying its
    /// terminal `GroupDisbanded`.
    ///
    /// Not a destructive read: the guard row itself must survive, or a
    /// disbanded MLS group id becomes joinable again. Idempotent, and a no-op
    /// when no guard is stored for `group_id`.
    ///
    /// This is the first read-modify-write over a stored `DisbandTombstone`,
    /// which makes the record's encoding lossy across versions in a way a
    /// pure-append field never was: an older build re-marking a guard written
    /// by a newer one deserializes into its own narrower struct and writes back
    /// a record missing the newer fields. Every field added to
    /// `DisbandTombstone` from here on must therefore be loss-safe — recoverable
    /// or re-derivable if a downgrade strips it — or this method needs to
    /// become a field-level update instead of a whole-record rewrite.
    fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()>;
}

// ── WelcomeStorage ──────────────────────────────────────────────────────────

pub trait WelcomeStorage {
    fn put_welcome(&self, welcome: &PendingWelcome) -> StorageResult<()>;
    fn take_welcome(&self, id: &MessageId) -> StorageResult<PendingWelcome>;
    fn list_welcomes(&self) -> StorageResult<Vec<PendingWelcome>>;
}

// ── CapabilityStorage ───────────────────────────────────────────────────────

/// Feature registry.
///
/// Members' capabilities are not stored: the engine reads them from each
/// current leaf of the MLS tree, so every device of an account counts on its
/// own.
pub trait CapabilityStorage {
    fn register_feature(
        &self,
        feature: crate::capabilities::Feature,
        req: CapabilityRequirement,
    ) -> StorageResult<()>;

    fn feature_requirement(
        &self,
        feature: &crate::capabilities::Feature,
    ) -> StorageResult<Option<CapabilityRequirement>>;
}

// ── ConvergencePolicyStorage ────────────────────────────────────────────────

/// Durable per-group convergence policy.
///
/// The storage layer keeps opaque bytes so `cgka_traits` does not need to own
/// the engine's policy schema. Engines are responsible for versioned
/// serialization and validation.
pub trait ConvergencePolicyStorage {
    fn put_convergence_policy(&self, group_id: &GroupId, policy: &[u8]) -> StorageResult<()>;
    fn convergence_policy(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>>;
}

// ── MemberValidationCacheStorage ────────────────────────────────────────────

/// Durable per-group marker certifying that a specific ratchet-tree state
/// already passed member-credential + account-identity-proof validation.
///
/// The engine keys the marker on the exact exported ratchet-tree bytes, so any
/// change to membership, a leaf node, or an account-identity proof yields a
/// different marker and forces full re-validation. Storage keeps opaque bytes;
/// the engine owns marker derivation and versioning. The marker lives in the
/// same encrypted, account-device-scoped database as the group state it
/// certifies, so it never widens the trust boundary: an attacker who could
/// forge a marker row could already tamper the group state it guards.
pub trait MemberValidationCacheStorage {
    fn put_validated_tree_marker(&self, group_id: &GroupId, marker: &[u8]) -> StorageResult<()>;
    fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>>;
}

// ── AccountDeviceSignerStorage ─────────────────────────────────────────────

/// Wire value of `SignatureScheme::ED25519` (`0x0807`, RFC 9420).
/// Stored canonically in [`AccountDeviceSignerBinding::mls_signature_public_key`]
/// for backward compatibility with existing persisted bindings.
pub const ED25519_SIGNATURE_SCHEME_ID: u16 = 0x0807;

/// Wire value of `Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`
/// (`0x0001`, RFC 9420). Stored canonically in
/// [`AccountDeviceSignerBinding::account_identity_proof`] for backward
/// compatibility with existing persisted bindings.
pub const DEFAULT_CIPHERSUITE_ID: u16 = 0x0001;

/// Account-device-local binding from Marmot identity to MLS signer lookup keys
/// and durable kind-450 (`0x8009`) account identity proofs.
///
/// OpenMLS stores signature keypairs keyed by their MLS signing public key.
/// Marmot sessions are opened from stable identity bytes instead. For the
/// Nostr-backed profile, those identity bytes are the Nostr public key. This
/// binding lets a session recover which MLS signing keypair belongs to each
/// configured `SignatureScheme` of that Marmot account-device identity. Key
/// material itself remains in OpenMLS storage.
///
/// Backward compatibility: legacy serialized bindings carry only
/// `mls_signature_public_key` (which corresponds to `ED25519`, `0x0807`) and
/// optionally `account_identity_proof` (which corresponds to `0x0001`). Both
/// fields remain the canonical storage for those wire IDs while additional
/// schemes and ciphersuites live in `signature_public_keys` and
/// `account_identity_proofs` keyed by `u16` wire value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDeviceSignerBinding {
    pub marmot_identity: MemberId,
    #[serde(default)]
    pub mls_signature_public_key: Vec<u8>,
    /// Current-profile account identity proof component for `0x0001`, validated
    /// by the engine against this binding and `0x0001` before every reuse.
    /// Older records have no proof and acquire one on their next current open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_identity_proof: Option<Vec<u8>>,
    /// Additional MLS signature public keys keyed by `SignatureScheme` wire
    /// value (`u16`, e.g., ML-DSA-44/65/87). `ED25519` (`0x0807`) is stored
    /// canonically in `mls_signature_public_key` for backward compatibility.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signature_public_keys: BTreeMap<u16, Vec<u8>>,
    /// Additional durable current-profile kind-450 (`0x8009`) account identity
    /// proofs keyed by MLS `Ciphersuite` wire value (`u16`). `0x0001` is stored
    /// canonically in `account_identity_proof` for backward compatibility.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub account_identity_proofs: BTreeMap<u16, Vec<u8>>,
    /// Durable hybrid PQ (`0x8011`) account identity proofs keyed by MLS
    /// `Ciphersuite` wire value (`u16`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub account_identity_proofs_v3: BTreeMap<u16, Vec<u8>>,
}

impl AccountDeviceSignerBinding {
    /// Construct an empty binding for `marmot_identity`.
    #[must_use]
    pub fn new(marmot_identity: MemberId) -> Self {
        Self {
            marmot_identity,
            mls_signature_public_key: Vec::new(),
            account_identity_proof: None,
            signature_public_keys: BTreeMap::new(),
            account_identity_proofs: BTreeMap::new(),
            account_identity_proofs_v3: BTreeMap::new(),
        }
    }

    /// Return the persisted MLS signature public key for `scheme` (`SignatureScheme`
    /// wire value), if any non-empty key is stored.
    #[must_use]
    pub fn signature_public_key(&self, scheme: u16) -> Option<&[u8]> {
        if scheme == ED25519_SIGNATURE_SCHEME_ID {
            (!self.mls_signature_public_key.is_empty())
                .then_some(self.mls_signature_public_key.as_slice())
                .or_else(|| {
                    self.signature_public_keys
                        .get(&scheme)
                        .filter(|key| !key.is_empty())
                        .map(Vec::as_slice)
                })
        } else {
            self.signature_public_keys
                .get(&scheme)
                .filter(|key| !key.is_empty())
                .map(Vec::as_slice)
        }
    }

    /// Record `public_key` for `scheme`, keeping `ED25519` (`0x0807`) in
    /// `mls_signature_public_key` without duplicating it into the map.
    pub fn set_signature_public_key(&mut self, scheme: u16, public_key: Vec<u8>) {
        if scheme == ED25519_SIGNATURE_SCHEME_ID {
            self.mls_signature_public_key = public_key;
            self.signature_public_keys.remove(&scheme);
        } else if public_key.is_empty() {
            self.signature_public_keys.remove(&scheme);
        } else {
            self.signature_public_keys.insert(scheme, public_key);
        }
    }

    /// Return the persisted current-profile kind-450 (`0x8009`) proof component
    /// for `ciphersuite` (`Ciphersuite` wire value), if present.
    #[must_use]
    pub fn account_identity_proof(&self, ciphersuite: u16) -> Option<&[u8]> {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            self.account_identity_proof.as_deref().or_else(|| {
                self.account_identity_proofs
                    .get(&ciphersuite)
                    .map(Vec::as_slice)
            })
        } else {
            self.account_identity_proofs
                .get(&ciphersuite)
                .map(Vec::as_slice)
        }
    }

    /// Record a validated current-profile kind-450 (`0x8009`) proof component
    /// for `ciphersuite`, keeping `0x0001` in `account_identity_proof` without
    /// duplicating it into the map.
    pub fn set_account_identity_proof(&mut self, ciphersuite: u16, proof: Vec<u8>) {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            self.account_identity_proof = Some(proof);
            self.account_identity_proofs.remove(&ciphersuite);
        } else {
            self.account_identity_proofs.insert(ciphersuite, proof);
        }
    }

    /// Remove any stored kind-450 proof component for `ciphersuite`.
    pub fn remove_account_identity_proof(&mut self, ciphersuite: u16) {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            self.account_identity_proof = None;
            self.account_identity_proofs.remove(&ciphersuite);
        } else {
            self.account_identity_proofs.remove(&ciphersuite);
        }
    }

    /// Return the persisted hybrid PQ (`0x8011`) account identity proof
    /// component for `ciphersuite` (`Ciphersuite` wire value), if present.
    #[must_use]
    pub fn account_identity_proof_v3(&self, ciphersuite: u16) -> Option<&[u8]> {
        self.account_identity_proofs_v3
            .get(&ciphersuite)
            .map(Vec::as_slice)
    }

    /// Record a validated hybrid PQ (`0x8011`) proof component for `ciphersuite`.
    pub fn set_account_identity_proof_v3(&mut self, ciphersuite: u16, proof: Vec<u8>) {
        self.account_identity_proofs_v3.insert(ciphersuite, proof);
    }

    /// Remove any stored hybrid PQ (`0x8011`) proof component for `ciphersuite`.
    pub fn remove_account_identity_proof_v3(&mut self, ciphersuite: u16) {
        self.account_identity_proofs_v3.remove(&ciphersuite);
    }
}

pub trait AccountDeviceSignerStorage {
    fn put_account_device_signer(&self, binding: &AccountDeviceSignerBinding) -> StorageResult<()>;
    fn account_device_signer(
        &self,
        marmot_identity: &MemberId,
    ) -> StorageResult<Option<AccountDeviceSignerBinding>>;
}

// ── AccountDeviceHistoryKeyStorage ─────────────────────────────────────────

/// This device's history key (mdk#2628 4.1): an HPKE key pair under
/// `ciphersuite`, whose public half the device writes into its own entry in
/// its device group's roster so siblings can seal chat history to it. A
/// device keeps one key per `(marmot_identity, ciphersuite)` for as long as its
/// account-device storage lives.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountDeviceHistoryKey {
    pub marmot_identity: MemberId,
    /// The MLS ciphersuite whose HPKE the key pair belongs to.
    pub ciphersuite: u16,
    pub public_key: Vec<u8>,
    pub private_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for AccountDeviceHistoryKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountDeviceHistoryKey")
            .field("marmot_identity", &self.marmot_identity)
            .field("ciphersuite", &self.ciphersuite)
            .field("public_key", &self.public_key)
            .field("private_key", &RedactedValue)
            .finish()
    }
}

pub trait AccountDeviceHistoryKeyStorage {
    /// Store `key` unless a history key is already stored for `(key.marmot_identity,
    /// key.ciphersuite)`, and return the one stored afterwards: `key`, or the
    /// earlier one.
    fn put_account_device_history_key_if_absent(
        &self,
        key: &AccountDeviceHistoryKey,
    ) -> StorageResult<AccountDeviceHistoryKey>;
    fn account_device_history_key(
        &self,
        marmot_identity: &MemberId,
        ciphersuite: u16,
    ) -> StorageResult<Option<AccountDeviceHistoryKey>>;
}

// ── DeviceGroupWelcomeStorage ──────────────────────────────────────────────

/// The Welcome a new device waits for after a confirmed device link
/// (mdk#2628 D28, D30, D41): into `group_id`, a group that requires the
/// device roster, sent by the leaf whose MLS signature key is
/// `sender_signature_key`, adding this device by the KeyPackage whose
/// `KeyPackageRef` is `key_package_ref`, before `expires_at` (Unix seconds).
///
/// While it is stored and unexpired, it reserves both: the engine joins no
/// other Welcome into `group_id`, and no Welcome into another group that
/// adds this device by `key_package_ref`. The join that matches it consumes
/// it in the join's own transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGroupWelcomeExpectation {
    pub group_id: GroupId,
    pub sender_signature_key: Vec<u8>,
    /// A record stored before the link named its KeyPackage reads as empty,
    /// which matches no Welcome.
    #[serde(default)]
    pub key_package_ref: Vec<u8>,
    pub expires_at: u64,
}

pub trait DeviceGroupWelcomeStorage {
    /// Store `expectation`, replacing any for the same group.
    fn put_device_group_welcome_expectation(
        &self,
        expectation: &DeviceGroupWelcomeExpectation,
    ) -> StorageResult<()>;
    fn device_group_welcome_expectation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DeviceGroupWelcomeExpectation>>;
    /// Every stored expectation, expired ones included. One stands for each
    /// link this device waits on, so there are few.
    fn device_group_welcome_expectations(
        &self,
    ) -> StorageResult<Vec<DeviceGroupWelcomeExpectation>>;
    /// Consume an exact expectation after authenticated native Welcome validation,
    /// in the same transaction as the join. Providers may compose local admission
    /// bookkeeping here. The default preserves ordinary expectation consumption;
    /// device-group move support requires the provider's local move owner.
    fn accept_device_group_welcome(
        &self,
        expected: &DeviceGroupWelcomeExpectation,
        _joined_at: crate::Timestamp,
    ) -> StorageResult<bool> {
        if self
            .device_group_welcome_expectation(&expected.group_id)?
            .as_ref()
            != Some(expected)
        {
            return Ok(false);
        }
        self.delete_device_group_welcome_expectation(&expected.group_id)
    }

    /// Whether an expectation for `group_id` was there to delete.
    fn delete_device_group_welcome_expectation(&self, group_id: &GroupId) -> StorageResult<bool>;
}

// ── KeyPackageBundleStorage ────────────────────────────────────────────────

/// Account-device-local enumeration of a persisted OpenMLS KeyPackage row.
///
/// OpenMLS exposes point lookup and deletion by KeyPackage reference, but no
/// enumeration API. A strict protocol-profile cutover and durability ownership
/// scan must nevertheless find every persisted row, including unpublished or
/// corrupt bundles. Storage therefore decodes each row through its own OpenMLS
/// value codec (rather than exposing raw serialized bytes), separating
/// undecodable rows (`bundle: None`) from operational storage failures (`Err`).
///
/// `lookup_key_package_ref` records the raw `KeyPackageRef` bytes that
/// OpenMLS's point lookup (`OpenMlsStorageProvider::key_package`) resolves to
/// this exact row, allowing callers to prove key ownership in a single pass
/// without re-reading or re-deserializing the bundle.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredKeyPackageBundle<B> {
    pub storage_key: Vec<u8>,
    /// Decoded KeyPackage bundle, or `None` when the stored row could not be
    /// decoded in any supported encoding.
    pub bundle: Option<B>,
    /// Raw `KeyPackageRef` bytes that OpenMLS's point lookup resolves to this
    /// exact row, or `None` when the row's storage key is non-canonical or is
    /// shadowed by a current-format row for the same reference.
    pub lookup_key_package_ref: Option<Vec<u8>>,
}

struct RedactedValue;

impl fmt::Debug for RedactedValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

struct UndecodableValue;

impl fmt::Debug for UndecodableValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<undecodable>")
    }
}

impl<B> fmt::Debug for StoredKeyPackageBundle<B> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = formatter.debug_struct("StoredKeyPackageBundle");
        s.field("storage_key", &self.storage_key)
            .field("lookup_key_package_ref", &self.lookup_key_package_ref);
        if self.bundle.is_some() {
            s.field("bundle", &RedactedValue);
        } else {
            s.field("bundle", &UndecodableValue);
        }
        s.finish()
    }
}

pub trait KeyPackageBundleStorage {
    /// Enumerate every persisted OpenMLS KeyPackage row, decoding each row
    /// through the backend's OpenMLS value codec.
    ///
    /// Corrupt or undecodable rows are returned with `bundle: None` rather
    /// than failing the scan; operational storage errors propagate as `Err`.
    fn stored_key_package_bundles<B: openmls_storage_traits::KeyPackage<CURRENT_VERSION>>(
        &self,
    ) -> StorageResult<Vec<StoredKeyPackageBundle<B>>>;

    /// Whether any OpenMLS KeyPackage row is currently stored.
    ///
    /// Storage backends such as SQLite answer this directly from row presence
    /// without decoding bundle payloads.
    fn has_stored_key_package_bundles(&self) -> StorageResult<bool>;

    fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()>;

    fn put_welcome_wrap_key(&self, _key: &crate::peeler::LocalWelcomeWrapKey) -> StorageResult<()> {
        Err(StorageError::Backend(
            "welcome wrap key storage is not implemented by this backend".into(),
        ))
    }

    fn welcome_wrap_key(
        &self,
        _key_package_ref: &[u8],
    ) -> StorageResult<Option<crate::peeler::LocalWelcomeWrapKey>> {
        Ok(None)
    }

    fn list_welcome_wrap_keys(&self) -> StorageResult<Vec<crate::peeler::LocalWelcomeWrapKey>> {
        Ok(Vec::new())
    }

    fn delete_welcome_wrap_key(&self, _key_package_ref: &[u8]) -> StorageResult<()> {
        Ok(())
    }
}

// ── PrivateKeyPackageStorage ───────────────────────────────────────────────

/// Differentiates unpublished single-use KeyPackages retained locally across
/// `cgka_private_key_packages`: device-group sibling KeyPackages (`kind 460`) vs
/// in-group `ReInit` KeyPackage offers (`kind 463`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateKeyPackageKind {
    #[default]
    Sibling,
    ReInitOffer {
        old_group_id: GroupId,
        old_leaf_index: u32,
        old_leaf_signature_key: Vec<u8>,
        target_ciphersuite: u16,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        answered_request_ids: Vec<String>,
    },
}

/// A single-use KeyPackage this device issued to one sibling in its device
/// group (`Sibling`) or as an unpublished in-group `ReInit` offer
/// (`ReInitOffer`), never published to public relays. Its private bundle sits
/// in OpenMLS storage under `key_package_ref`; the engine writes and deletes
/// the two together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedPrivateKeyPackage {
    pub key_package_ref: Vec<u8>,
    /// The sibling's KeyPackage slot, the Nostr `d` its roster entry is keyed
    /// by (`[0; 32]` for `ReInitOffer`).
    pub recipient_slot: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    /// The KeyPackage as an `mls_key_package` MLSMessage, for its hand-off.
    pub key_package: Vec<u8>,
    pub issued_at: u64,
    /// Whether its hand-off has been queued to the device group. One that was
    /// not is sent again.
    pub hand_off_queued: bool,
    /// Whether it counts toward the sibling's stock. A request from the
    /// sibling stops every earlier record counting, since their hand-offs may
    /// be lost; their private keys stay until used or expired.
    pub counted: bool,
    /// The request this record answers, so a request is answered once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<MessageId>,
    /// Differentiates `Sibling` private KeyPackages from `ReInitOffer` ones.
    #[serde(default)]
    pub kind: PrivateKeyPackageKind,
}

/// When a private KeyPackage stops counting as usable stock: halfway through
/// its lifetime, about 15 days in. It stays valid until `not_after`.
pub fn private_key_package_halfway(not_before: u64, not_after: u64) -> u64 {
    not_before + not_after.saturating_sub(not_before) / 2
}

/// The private KeyPackages this device issued to its siblings.
pub trait PrivateKeyPackageStorage {
    fn put_issued_private_key_package(&self, record: &IssuedPrivateKeyPackage)
    -> StorageResult<()>;
    fn issued_private_key_package(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<IssuedPrivateKeyPackage>>;
    /// Every issued record, oldest first.
    fn list_issued_private_key_packages(&self) -> StorageResult<Vec<IssuedPrivateKeyPackage>>;
    fn delete_issued_private_key_package(&self, key_package_ref: &[u8]) -> StorageResult<()>;
}

// ── RosterTagKeyStorage ────────────────────────────────────────────────────

/// A tag signature key a device-group roster listed for one of its slots, in
/// the slot's device entry or its `removed` record (mdk#2761).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RosterTagKey {
    /// The device's KeyPackage slot, the Nostr `d` its roster entry is keyed
    /// by.
    pub slot: [u8; 32],
    pub tag_signature_key: Vec<u8>,
    /// Whether a roster state listed it in the slot's `removed` record, or
    /// recorded the slot as `removed` with no key while this device kept it
    /// (marmot#520). A recorded key keeps this once any state this device
    /// applied did, so the app knows a `removed` record for the slot was
    /// held even after it went (mdk#2761, "The removal Commit").
    pub held_as_removed: bool,
}

/// How long a tag signature key is kept after the last roster state this
/// device applied that listed it: as long as a `removed` record lasts, so a
/// device the roster stopped listing stays recognizable for that long by
/// this device's own clock.
pub const ROSTER_TAG_KEY_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;

/// How many tag signature keys each slot of a group keeps, newest first. A
/// slot holds one per link of it. Its newest key held as removed is kept
/// besides, so a slot keeps at most one more.
pub const ROSTER_TAG_KEYS_PER_SLOT: usize = 4;

/// Every tag signature key a device-group roster this device held listed, by
/// group and slot (mdk#2761). The engine records each roster state it
/// applies; nothing in the engine reads them back. The app reads them to
/// clean up after a device whose key the roster no longer lists, and to add
/// no device in a slot held as removed to its chats. It renews a removed
/// slot's keys while a chat still holds that device's leaf, so they outlast
/// the retention (mdk#3679).
pub trait RosterTagKeyStorage {
    /// Record `keys` as seen in `group_id`'s roster at `seen_at`, in the
    /// order this device applied the roster states that listed them: a key
    /// later in `keys`, or in a later call, is more recently seen, whatever
    /// the clock says. A pair already recorded keeps the later of the two
    /// times, and is held as removed once either sighting was.
    fn record_roster_tag_keys(
        &self,
        group_id: &GroupId,
        keys: &[RosterTagKey],
        seen_at: u64,
    ) -> StorageResult<()>;
    /// Drop every key last seen before `before`, and each group slot's keys
    /// beyond its `per_slot` most recently seen, except the slot's most
    /// recently seen key held as removed: that one goes only by time, so the
    /// slot stays known to have held its `removed` record.
    fn prune_roster_tag_keys(&self, before: u64, per_slot: usize) -> StorageResult<()>;
    /// Mark every key of `group_id`'s `slot` last seen at or after `since`
    /// as last seen at `seen_at`, in one step, keeping the order they were
    /// seen in (mdk#3679). A key keeps the later of the two times. A renewal
    /// adds no key and moves none past another, and an interrupted renewal
    /// renews either all of them or none. It extends only the time bound:
    /// renewed keys still count toward the slot's `per_slot` most recently
    /// seen, so a key a later sighting pushes past that limit is pruned as
    /// any other.
    fn renew_roster_tag_keys(
        &self,
        group_id: &GroupId,
        slot: &[u8; 32],
        since: u64,
        seen_at: u64,
    ) -> StorageResult<()>;
    /// Hold every key of `group_id`'s `slot` last seen at or after `since`
    /// as removed, keeping their sighting times and order, unless one of
    /// them already is: a roster state recorded the slot as `removed` with
    /// no key (marmot#520), so the keys this device keeps for it say the
    /// record was held. A slot that already holds a key keeps it as its one
    /// newest held key, the one a prune past `per_slot` keeps.
    fn hold_roster_tag_keys_as_removed(
        &self,
        group_id: &GroupId,
        slot: &[u8; 32],
        since: u64,
    ) -> StorageResult<()>;
    /// What `group_id`'s rosters listed, last seen at or after `since`: by
    /// slot, and within a slot the most recently seen first.
    fn roster_tag_keys(&self, group_id: &GroupId, since: u64) -> StorageResult<Vec<RosterTagKey>>;
}

// ── SiblingAddStorage ──────────────────────────────────────────────────────

/// A sibling device this device's own confirmed Commit added to a group
/// (mdk#2628 D76): the slot the added leaf's device tag read as, against the
/// device group's roster when the Commit was confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingAdd {
    pub group_id: GroupId,
    pub slot: [u8; 32],
    pub added_at: u64,
}

/// How long a sibling add is kept: as long as the history it owes.
pub const SIBLING_ADD_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;

/// The sibling devices this device's own confirmed Commits added to groups
/// (mdk#2628 D76). The engine records each in the transaction that confirms
/// its Commit and never reads them; the app owes each the group's history
/// and then forgets it.
pub trait SiblingAddStorage {
    /// Record that a Commit confirmed at `added_at` added the siblings at
    /// `slots` to `group_id`, and drop every add recorded before
    /// `added_at - SIBLING_ADD_RETENTION_SECS`. A pair already recorded takes
    /// the later time.
    fn record_sibling_adds(
        &self,
        group_id: &GroupId,
        slots: &[[u8; 32]],
        added_at: u64,
    ) -> StorageResult<()>;
    /// Every recorded add, oldest first.
    fn sibling_adds(&self) -> StorageResult<Vec<SiblingAdd>>;
    /// Forget `add`, unless the pair was recorded again since.
    fn forget_sibling_add(&self, add: &SiblingAdd) -> StorageResult<()>;
}

// ── MaintenanceStorage ─────────────────────────────────────────────────────

/// Account-device-local maintenance and immutable publication recovery.
///
/// Implementations must keep these records in the same encrypted database as
/// the MLS state.  Multi-record transitions use `StorageProvider::with_transaction`.
pub trait MaintenanceStorage {
    fn key_package_lifecycle(
        &self,
        ciphersuite: u16,
    ) -> StorageResult<Option<KeyPackageLifecycleState>>;
    /// List every stored KeyPackage lifecycle row, keyed by ciphersuite id.
    fn list_key_package_lifecycles(&self) -> StorageResult<Vec<(u16, KeyPackageLifecycleState)>> {
        Ok(self
            .key_package_lifecycle(crate::DEFAULT_CIPHERSUITE_ID)?
            .map(|state| vec![(crate::DEFAULT_CIPHERSUITE_ID, state)])
            .unwrap_or_default())
    }
    fn put_key_package_lifecycle(
        &self,
        ciphersuite: u16,
        state: &KeyPackageLifecycleState,
    ) -> StorageResult<()>;

    fn group_maintenance(&self, group_id: &GroupId)
    -> StorageResult<Option<GroupMaintenanceState>>;
    fn put_group_maintenance(&self, state: &GroupMaintenanceState) -> StorageResult<()>;
    fn delete_group_maintenance(&self, group_id: &GroupId) -> StorageResult<()>;

    /// Group ids whose maintenance record holds an unsettled `ReInit` request or candidate.
    ///
    /// Implementations may return a superset of matching group IDs (for example,
    /// returning every maintenance row carrying an unsettled `ReInit` request or
    /// candidate without filtering by `group_ids`); callers that require exact
    /// membership filter the returned IDs against their candidate set. Backends
    /// should override this with a single bulk query so session-open seeding
    /// avoids per-group maintenance reads.
    fn list_reinit_guard_group_ids(&self, group_ids: &[GroupId]) -> StorageResult<Vec<GroupId>> {
        let mut out = Vec::new();
        for group_id in group_ids {
            if let Some(state) = self.group_maintenance(group_id)?
                && (state.reinit_request.is_some() || !state.reinit_candidates.is_empty())
            {
                out.push(group_id.clone());
            }
        }
        Ok(out)
    }

    fn put_maintenance_obligation(&self, record: &MaintenanceObligation) -> StorageResult<()>;
    fn maintenance_obligation(
        &self,
        id: &MessageId,
    ) -> StorageResult<Option<MaintenanceObligation>>;
    fn list_maintenance_obligations(&self) -> StorageResult<Vec<MaintenanceObligation>>;
    fn list_maintenance_obligations_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<MaintenanceObligation>>;
    fn delete_maintenance_obligation(&self, id: &MessageId) -> StorageResult<()>;

    fn put_group_evolution(&self, record: &DurableGroupEvolution) -> StorageResult<()>;
    fn group_evolution(&self, id: &MessageId) -> StorageResult<Option<DurableGroupEvolution>>;
    fn list_group_evolutions(&self) -> StorageResult<Vec<DurableGroupEvolution>>;
    fn list_group_evolutions_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<DurableGroupEvolution>>;
    fn delete_group_evolution(&self, id: &MessageId) -> StorageResult<()>;

    fn put_transport_fanout(&self, record: &DurableTransportFanout) -> StorageResult<()>;
    fn transport_fanout(&self, id: &MessageId) -> StorageResult<Option<DurableTransportFanout>>;

    /// Read only the requested transport retry records, keyed by id. Missing
    /// ids are omitted and duplicate ids appear once; other read errors
    /// propagate. An empty request performs no reads.
    fn transport_fanouts_by_ids(
        &self,
        ids: &[MessageId],
    ) -> StorageResult<std::collections::HashMap<MessageId, DurableTransportFanout>> {
        let mut records = std::collections::HashMap::with_capacity(ids.len());
        for id in ids {
            if let Some(record) = self.transport_fanout(id)? {
                records.insert(id.clone(), record);
            }
        }
        Ok(records)
    }

    fn list_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>>;

    /// The fanouts that belong to a group, in [`Self::list_transport_fanouts`]
    /// order. A Welcome's fanout belongs to none.
    fn list_group_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        let mut fanouts = self.list_transport_fanouts()?;
        fanouts.retain(|fanout| fanout.group_id.is_some());
        Ok(fanouts)
    }

    /// Every fanout's [`DurableTransportFanout::schedule`], in
    /// [`Self::list_transport_fanouts`] order.
    fn list_transport_fanout_schedules(&self) -> StorageResult<Vec<TransportFanoutSchedule>> {
        Ok(self
            .list_transport_fanouts()?
            .iter()
            .map(DurableTransportFanout::schedule)
            .collect())
    }

    fn delete_transport_fanout(&self, id: &MessageId) -> StorageResult<()>;

    fn periodic_maintenance_policy(&self) -> StorageResult<PeriodicMaintenancePolicy>;
    fn put_periodic_maintenance_policy(
        &self,
        policy: PeriodicMaintenancePolicy,
    ) -> StorageResult<()>;
}

// ── ConvergencePassStorage ─────────────────────────────────────────────────

/// Account-device-local frozen convergence-pass state.
///
/// This is a required part of the engine store because resolving a mutable
/// re-enumeration after restart would violate the convergence cutoff.
pub trait ConvergencePassStorage {
    fn convergence_pass(&self, group_id: &GroupId)
    -> StorageResult<Option<DurableConvergencePass>>;
    fn put_convergence_pass(&self, pass: &DurableConvergencePass) -> StorageResult<()>;
    fn list_convergence_passes(&self) -> StorageResult<Vec<DurableConvergencePass>>;
    fn delete_convergence_pass(&self, group_id: &GroupId) -> StorageResult<()>;
}

// ── DeferredPeelGenerationStorage ────────────────────────────────────────

/// Durable barrier for one deferred-peel evidence generation.
///
/// A sweep may recover several messages before it has examined the complete
/// deferred set. Applying convergence to that prefix can freeze an incomplete
/// branch verdict or prune an epoch before its raw application rows are peeled.
/// The engine therefore persists this marker before buffering recovered rows and
/// clears it only after every row has received a definitive result under the
/// final peel-context fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredPeelGeneration {
    /// MLS group whose deferred rows belong to this generation.
    pub group_id: GroupId,
    /// Complete peel-context fingerprint that defines this generation.
    pub context_fingerprint: [u8; 32],
}

/// Persistence for the deferred-peel generation barrier.
pub trait DeferredPeelGenerationStorage {
    /// Return the active generation barrier for `group_id`, if any.
    fn deferred_peel_generation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DeferredPeelGeneration>>;
    /// Insert or replace a group's active generation barrier.
    fn put_deferred_peel_generation(
        &self,
        generation: &DeferredPeelGeneration,
    ) -> StorageResult<()>;
    /// Remove a group's completed generation barrier.
    fn delete_deferred_peel_generation(&self, group_id: &GroupId) -> StorageResult<()>;
}

// ── RatchetTreeCustodyStorage ────────────────────────────────────────────────

/// Durable sender-side custody for encrypted out-of-band ratchet tree blobs
/// and per-invitee expiry tracking (`R8`, `R12`, `#3516` PR 5).
pub trait RatchetTreeCustodyStorage {
    /// Persist a staged or prepared outbound ratchet-tree blob record.
    fn put_outbound_ratchet_tree_blob(&self, blob: &OutboundRatchetTreeBlob) -> StorageResult<()>;

    /// Load one outbound ratchet-tree blob record by SHA-256 hash.
    fn get_outbound_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
    ) -> StorageResult<Option<OutboundRatchetTreeBlob>>;

    /// Find the staged or active outbound blob attached to `(group_id, commit_id)`.
    fn find_outbound_ratchet_tree_blob_by_commit(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<OutboundRatchetTreeBlob>>;

    /// List outbound blobs filtered optionally by group and/or lifecycle state.
    fn list_outbound_ratchet_tree_blobs(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<OutboundRatchetTreeBlob>>;

    /// List lightweight metadata views (omitting ciphertext and upload keys)
    /// filtered optionally by group and/or lifecycle state.
    fn list_outbound_ratchet_tree_blob_metadata(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<OutboundRatchetTreeBlobMetadata>>;

    /// Durably record candidate Blossom locators before issuing PUT so crash or
    /// malformed descriptor responses still retain cleanup targets.
    fn record_ratchet_tree_blob_attempted_locators(
        &self,
        blob_sha256: &[u8; 32],
        attempted_locators: &[RatchetTreeLocator],
    ) -> StorageResult<()>;

    /// Attach verified Blossom locators and mark the blob `Uploaded` before Commit publish.
    fn attach_ratchet_tree_blob_locators(
        &self,
        blob_sha256: &[u8; 32],
        locators: &[RatchetTreeLocator],
        uploaded_at: u64,
    ) -> StorageResult<()>;

    /// Atomically mark a blob `Released` (keeping the latest `available_until` across all
    /// deliveries referencing it) and promote any `Unreleased` custody rows to `Active`.
    fn release_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        released_at: u64,
        available_until: u64,
    ) -> StorageResult<()>;

    /// Record a successful availability verification (`HEAD` / repair) on a `Released` blob,
    /// resetting `repair_attempts` to zero and clearing any retry deadline.
    fn record_ratchet_tree_blob_verification(
        &self,
        blob_sha256: &[u8; 32],
        verified_at: u64,
    ) -> StorageResult<()>;

    /// Schedule the next repair check/retry timestamp and persist the incremented
    /// `repair_attempts` counter without claiming verification succeeded.
    fn schedule_ratchet_tree_blob_retry(
        &self,
        blob_sha256: &[u8; 32],
        repair_attempts: u32,
        next_retry_at: u64,
    ) -> StorageResult<()>;

    /// Atomically mark a blob `Condemned`, clear stored `ciphertext` while merging
    /// `attempted_locators` into `locators` and retaining `upload_secret_key` for remote
    /// BUD-02 DELETE, and transition matching `Unreleased` (and when
    /// `cancel_active_custody`, `Active`) custody rows to `RemovedOrReplaced`.
    fn condemn_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        reason: &str,
        cancel_active_custody: bool,
        now: u64,
    ) -> StorageResult<()>;

    /// Persist remaining Blossom locators and exponential retry backoff after a
    /// partial or transient remote DELETE pass.
    fn update_ratchet_tree_blob_delete_progress(
        &self,
        blob_sha256: &[u8; 32],
        remaining_locators: &[RatchetTreeLocator],
        delete_attempts: u32,
        next_retry_at: Option<u64>,
    ) -> StorageResult<()>;

    /// Purge a blob row after all remote Blossom locators have returned deleted/404.
    fn delete_outbound_ratchet_tree_blob(&self, blob_sha256: &[u8; 32]) -> StorageResult<()>;

    /// Insert or replace per-invitee custody tracking records.
    fn put_ratchet_tree_invite_custody(
        &self,
        records: &[RatchetTreeInviteCustodyRecord],
    ) -> StorageResult<()>;

    /// Load one per-invitee custody record by `custody_id`.
    fn get_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
    ) -> StorageResult<Option<RatchetTreeInviteCustodyRecord>>;

    /// List per-invitee custody records filtered optionally by group and/or state.
    fn list_ratchet_tree_invite_custody(
        &self,
        group_id: Option<&GroupId>,
        state: Option<RatchetTreeInviteCustodyState>,
    ) -> StorageResult<Vec<RatchetTreeInviteCustodyRecord>>;

    /// Update one invitee's custody state and observation timestamp.
    fn update_ratchet_tree_invite_custody_state(
        &self,
        custody_id: &str,
        state: RatchetTreeInviteCustodyState,
        observed_at: u64,
    ) -> StorageResult<()>;

    /// Transition an `Expired` invitee custody observation to `Dismissed`;
    /// returns `StorageError::NotFound` if missing or not currently `Expired`.
    fn dismiss_expired_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
        observed_at: u64,
    ) -> StorageResult<()>;

    /// Condemn unreleased outbound blobs for `group_id` (clearing `ciphertext`
    /// while preserving deletion keys and verified/attempted locators) and clear
    /// local custody rows, while keeping `Released` blobs intact until `available_until`.
    fn condemn_group_ratchet_tree_blobs(
        &self,
        group_id: &GroupId,
        reason: &str,
        now: u64,
    ) -> StorageResult<()>;
}

// ── StorageProvider aggregate ───────────────────────────────────────────────

/// Where one group's durable answer inputs stand, as counted by a backend
/// that tracks its own writes (mdk#3273). Values from one open storage handle
/// compare only for equality: a changed value means some input may have
/// changed, an equal one that none has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupWriteGeneration {
    /// Moves on every write to a durable input of the group's published
    /// answers: its record and commit-derived MLS state, its convergence
    /// pass, disband rows, fanouts, maintenance rows, withdrawn-commit
    /// message states, and the app's device-group and self-membership rows.
    /// Application-message ratchet state and message rows that are not
    /// withdrawn commits do not move it.
    pub state: u64,
    /// Moves on every write to the group's record or commit-derived MLS
    /// state: what answers that need a loaded group read.
    pub committed: u64,
}

/// Canonical group state loaded read-only from a persisted snapshot into an
/// isolated in-memory OpenMLS store for speculative copy-on-write probes.
pub struct GroupStateImage<M> {
    pub group: Group,
    pub convergence_policy: Option<Vec<u8>>,
    pub validated_tree_marker: Option<Vec<u8>>,
    pub openmls: M,
}

/// Branch-addressed canonical group-state checkpoint loaded read-only into an
/// isolated in-memory OpenMLS store for speculative copy-on-write probes.
pub struct GroupCheckpointImage<M> {
    pub group: Group,
    pub validated_tree_marker: Option<Vec<u8>>,
    pub openmls: M,
}

/// The single storage type parameter carried by the engine.
///
/// Marmot storage concerns live on this trait. OpenMLS storage is exposed
/// through `mls_storage()` so the engine can build an `OpenMlsProvider`
/// bundle without hand-forwarding every OpenMLS storage method.
pub trait StorageProvider:
    GroupStorage
    + CommittedRosterStorage
    + MessageStorage
    + OutboundIntentStorage
    + OutboundFanoutStorage
    + LeaveRequestStorage
    + DisbandRequestStorage
    + DisbandCandidateStorage
    + DisbandTombstoneStorage
    + WelcomeStorage
    + CapabilityStorage
    + ConvergencePolicyStorage
    + ConvergencePassStorage
    + DeferredPeelGenerationStorage
    + MemberValidationCacheStorage
    + AccountDeviceSignerStorage
    + AccountDeviceHistoryKeyStorage
    + DeviceGroupWelcomeStorage
    + KeyPackageBundleStorage
    + RatchetTreeCustodyStorage
    + Send
    + Sync
{
    /// Concrete OpenMLS storage type this provider owns.
    type Mls: OpenMlsStorageProvider<CURRENT_VERSION> + Send + Sync;

    /// Reference to the OpenMLS storage side. Used by the engine to construct
    /// `OpenMlsProvider`-shaped objects for MLS operations.
    fn mls_storage(&self) -> &Self::Mls;

    /// The storage failure behind an error from [`Self::mls_storage`], or
    /// `None` when the error is a stored value that did not decode: a fact
    /// about that row, which a scan may skip. A failed read (I/O, busy,
    /// closed) is never such a fact. A backend that cannot tell the two apart
    /// keeps this default, which answers a failure for every error, so no
    /// failed read is skipped.
    fn mls_storage_failure(&self, error: &MlsStorageError<Self>) -> Option<StorageError> {
        Some(StorageError::Backend(error.to_string()))
    }

    /// Monotonic high-water covering every persisted, restorable pending-send
    /// reference in outbound fanouts or group evolutions. Writers must raise this account-device bound
    /// atomically with those artifacts, preserve all `u64` values, and never
    /// lower it on deletion or snapshot restoration. Construction reserves it
    /// before any group hydrates or stages new work.
    ///
    /// This metadata must be independent of artifact decoding so a malformed
    /// group payload can be quarantined without blocking unrelated groups.
    /// Missing, corrupt, or unestablishable legacy bounds must return an error,
    /// not zero or an estimate. Zero is valid only for a known empty history.
    fn pending_ref_high_water(&self) -> StorageResult<u64>;

    /// Count of writes to the OpenMLS state store, when the backend tracks
    /// them. The engine keeps loaded `MlsGroup`s across calls and reuses one
    /// only while this value equals the value observed when it was stored;
    /// `None` disables that reuse. A tracking backend must change the count on
    /// every write to the OpenMLS store, including transaction rollbacks,
    /// snapshot restores that bypass the OpenMLS provider, and commits made
    /// by other connections or processes, so a cached object can never
    /// outlive the state it was loaded from.
    fn mls_write_generation(&self) -> Option<u64> {
        None
    }

    /// [`Self::mls_write_generation`] narrowed to what `group_id`'s loaded
    /// `MlsGroup` depends on: the engine reuses a cached group only while
    /// this value is unchanged. A tracking backend must change it on every
    /// write to the OpenMLS rows `MlsGroup::load` reads for the group, every
    /// transaction rollback, every snapshot restore, and every commit made by
    /// other connections or processes. Writes to other groups' rows, or to
    /// rows no group owns, may leave it unchanged. The default answers the
    /// whole store's generation, which is always correct.
    fn mls_group_write_generation(&self, _group_id: &GroupId) -> Option<u64> {
        self.mls_write_generation()
    }

    /// Where `group_id`'s durable answer inputs stand, when the backend
    /// counts its own writes; see [`GroupWriteGeneration`]. `None` means the
    /// backend does not count, and every answer must be treated as changed.
    /// The count covers every write this process makes to the store, through
    /// any of its handles, including transaction rollbacks and snapshot
    /// restores, and moves only once the write is visible to readers. Writes
    /// by other processes are not counted: a caller that caches by this value
    /// keeps them off the store while it does.
    fn group_write_generation(&self, _group_id: &GroupId) -> Option<GroupWriteGeneration> {
        None
    }

    /// Optional write generation for reusing retained-anchor peel contexts.
    /// A tracking backend must change this value on every OpenMLS state write,
    /// rollback or restore, and every snapshot creation, replacement (including
    /// under an unchanged name), or release. Writes through other connections
    /// or processes must also invalidate it. Conservative extra bumps are safe.
    ///
    /// Opting in also requires an exclusive writer boundary for
    /// `with_transaction` and atomic rollback through `with_group_savepoint`.
    /// From the transaction callback's first generation read through its
    /// completion, other writers must not change live state or snapshots.
    /// The engine captures a historical context, restores live state, and
    /// stamps its cache before releasing that boundary. Failed units, including
    /// commit failures and panic cleanup, must invalidate their generations.
    /// A snapshot-backed, committing fallback alone cannot meet this contract.
    ///
    /// `None` disables historical context caching. Implementing
    /// `mls_write_generation` alone does not opt a backend into this stronger
    /// snapshot-lifetime contract. Keep this value in memory; never persist or
    /// log it as part of a peel-context identity.
    fn past_peel_context_generation(&self) -> Option<u64> {
        None
    }

    /// Optional cryptographic content fingerprint for resumable group replay.
    /// Covers live canonical/OpenMLS state (including secret ratchets), member
    /// validation/capabilities/policy, and every retained snapshot/checkpoint
    /// that replay can restore. Capture must be a consistent read. Mutable
    /// message/outbound/app-projection rows are excluded: callers separately
    /// validate their exact frozen inputs and pass identity.
    ///
    /// Unlike `mls_write_generation`, unchanged content may retain this value
    /// across no-op restores or unrelated writes through another connection.
    /// `None` leaves callers using strict generation invalidation. This is
    /// memory-only, secret-derived validation material: never log or persist it.
    fn group_replay_state_fingerprint(
        &self,
        _group_id: &GroupId,
    ) -> StorageResult<Option<[u8; 32]>> {
        Ok(None)
    }

    /// Compose read-only provider calls within the backend's transaction
    /// boundary. Transactional backends should use a deferred read transaction;
    /// an enclosing transaction remains caller-owned. The default only inherits
    /// `with_transaction`'s boundary and does not reject callback writes. A
    /// backend must override this method to enforce read-only access (SQLite
    /// does so with query-only mode). Callers must not await or mutate through
    /// the callback regardless of backend enforcement. Engine callers also
    /// hold the live engine borrow.
    fn with_read_snapshot<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.with_transaction(f)
    }

    /// Optional account-device maintenance store.
    ///
    /// This is accessor composition for the same reason as `mls_storage()`:
    /// fault-injection and alternate engine stores that predate maintenance
    /// remain valid `StorageProvider`s, while production SQLCipher storage
    /// exposes the durable maintenance capability.
    fn maintenance_storage(&self) -> Option<&dyn MaintenanceStorage> {
        None
    }

    /// Optional store of the private KeyPackages this device issued to its
    /// siblings (mdk#2628 item 3.4b). A backend without one issues none.
    fn private_key_package_storage(&self) -> Option<&dyn PrivateKeyPackageStorage> {
        None
    }

    /// Optional store of the tag signature keys device-group rosters listed
    /// (mdk#2761). A backend without one records none.
    fn roster_tag_key_storage(&self) -> Option<&dyn RosterTagKeyStorage> {
        None
    }

    /// Optional store of the sibling devices this device's own Commits added
    /// (mdk#2628 D76). A backend without one records none.
    fn sibling_add_storage(&self) -> Option<&dyn SiblingAddStorage> {
        None
    }

    /// Run a storage operation inside one backend transaction when the backend
    /// supports it. Backends without transactional support use the closure
    /// directly; SQLite overrides this so multi-write OpenMLS transitions are
    /// committed or rolled back as one unit.
    ///
    /// The closure receives this same provider, and every write issued on it
    /// for the closure's duration joins the one unit — whether through the
    /// passed handle or through another reference to the same value. Engine
    /// helpers that write through their own `&S` field rely on this, so an
    /// implementation must not hand the closure a different connection or a
    /// distinct `Self`: that would silently split a unit whose atomicity
    /// callers depend on.
    fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        f(self)
    }

    /// Observe a successful write only after its owning storage unit commits.
    ///
    /// An implementation must defer `callback` through the outermost transaction
    /// and any rollbackable savepoint, discarding it on rollback, failed commit,
    /// or panic. Outside such a unit, it may run immediately after the caller's
    /// successful write. Callbacks must not panic and are best-effort observers,
    /// never part of the write's success or a completeness guarantee.
    ///
    /// The default drops the callback. A backend opts in only when it can uphold
    /// this ordering, including its snapshot-backed savepoint fallback; running
    /// immediately merely because an inner transaction returned would announce
    /// work an enclosing unit can still undo. Unsupported backends therefore
    /// omit positive stored-state audit evidence rather than record tentative
    /// writes as committed. Wrappers may forward only when their complete
    /// transaction and savepoint semantics share that boundary.
    fn after_commit(&self, _callback: Box<dyn FnOnce() + Send + 'static>) {}

    /// Run `f` as one unit that a failure undoes without ending the caller's
    /// transaction. When `f` returns `Err`, `group_id`'s state as
    /// [`MessageStorage::create_group_snapshot`] captures it (group record,
    /// OpenMLS state, message ledger and outbound queue) is back to what it was
    /// before `f` ran, and an enclosing [`Self::with_transaction`] can still
    /// commit its other work. On success `f`'s writes join the enclosing
    /// transaction, or commit as one unit when there is none. A backend may
    /// undo more on failure, up to every write `f` made, so callers must not
    /// depend on any write of a failed `f` surviving. A backend whose database
    /// aborts the whole transaction by itself (SQLite does after a full disk,
    /// an I/O error or out of memory mid-statement) returns `f`'s error, and
    /// the rest of the enclosing transaction then fails rather than commits.
    ///
    /// The default is [`with_group_snapshot_rollback`]: a full group snapshot
    /// named `fallback_snapshot`, which costs time and space in proportion to
    /// the group's stored history. On a backend without transactions that
    /// snapshot survives a crash inside `f`, so callers choose a name their
    /// recovery can find and restore. SQLite overrides this with a `SAVEPOINT`,
    /// whose cost does not grow with history and which writes no snapshot
    /// (see [`Self::has_atomic_group_savepoints`]).
    fn with_group_savepoint<T, E, F>(
        &self,
        group_id: &GroupId,
        fallback_snapshot: &str,
        f: F,
    ) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        with_group_snapshot_rollback(self, group_id, fallback_snapshot, f)
    }

    /// Whether [`Self::with_group_savepoint`] is a real savepoint: it writes
    /// no snapshot, and a crash inside `f` leaves none of `f`'s writes. The
    /// default snapshot fallback is neither, so this is `false` unless a
    /// backend overrides `with_group_savepoint` with a savepoint, as SQLite
    /// does, and overrides this with it.
    ///
    /// A caller that keeps its own snapshot for crash recovery reads this.
    /// Without atomic savepoints, wrapping its work in `with_group_savepoint`
    /// would leave the fallback's snapshot beside its own after a crash, so it
    /// runs the work outside one, on its own snapshot alone.
    fn has_atomic_group_savepoints(&self) -> bool {
        false
    }

    /// Whether speculative read-only probes may run over an in-memory
    /// copy-on-write overlay instead of mutating this store inside a
    /// rolled-back savepoint or guard snapshot.
    ///
    /// A backend that returns `true` MUST also implement
    /// [`Self::load_group_state_snapshot_readonly`] and
    /// [`Self::load_group_state_checkpoint_readonly`] returning `Ok(Some(_))`
    /// for existing snapshots and checkpoints without mutating `self`.
    fn supports_readonly_overlay(&self) -> bool {
        false
    }

    /// Whether `self` is already an in-memory copy-on-write overlay, so nested
    /// speculative probes use `self`'s in-memory savepoints instead of wrapping
    /// another overlay type recursively.
    fn is_memory_overlay(&self) -> bool {
        false
    }

    /// Read canonical group state from the named snapshot `name` into an
    /// isolated in-memory [`Self::Mls`] store without mutating `self`.
    ///
    /// Returns `Ok(None)` when the backend does not support read-only snapshot
    /// loading, or `Err(StorageError::SnapshotMissing(_))` when `name` does not
    /// exist.
    fn load_group_state_snapshot_readonly(
        &self,
        _group_id: &GroupId,
        _name: &str,
    ) -> StorageResult<Option<GroupStateImage<Self::Mls>>> {
        Ok(None)
    }

    /// Read a branch-addressed group-state checkpoint into an isolated
    /// in-memory [`Self::Mls`] store without mutating `self`.
    ///
    /// Returns `Ok(None)` when the backend does not support read-only
    /// checkpoint loading, or `Err(StorageError::SnapshotMissing(_))` when
    /// `checkpoint_id` does not exist.
    fn load_group_state_checkpoint_readonly(
        &self,
        _group_id: &GroupId,
        _checkpoint_id: &str,
    ) -> StorageResult<Option<GroupCheckpointImage<Self::Mls>>> {
        Ok(None)
    }

    /// Roll `group_id`'s canonical state back to the snapshot `name` and leave
    /// its message ledger, outbound queue and pending app-visible outputs as
    /// they are, even when `name` is a full snapshot whose image of those rows
    /// is older (a retained anchor captured before state-scoped capture).
    /// Every rewind onto a retained anchor goes this way: probes read the
    /// anchor's state, and a historical apply replays the selected branch
    /// over the live rows.
    ///
    /// The default is [`rollback_group_state_and_put_back_live_records`]: it
    /// reads those rows, calls
    /// [`MessageStorage::rollback_group_state_to_snapshot`] (which may restore
    /// the full image), and writes the live rows back, so its cost grows with
    /// the group's stored history. SQLite overrides this with its
    /// canonical-state-only restore, which touches none of those rows.
    fn rollback_group_state_keeping_live_records(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<()>
    where
        Self: Sized,
    {
        rollback_group_state_and_put_back_live_records(self, group_id, name)
    }

    /// Every snapshot, in any group, whose name starts with one of `prefixes`,
    /// as `(group, name)` pairs in no particular order. Engine construction
    /// uses this to find interrupted rewinds in every group before it reads
    /// any group's state, so it should cost one read rather than one per
    /// group.
    ///
    /// The default lists each stored group's snapshots. SQLite overrides it
    /// with one scan of the snapshot keys that reads no snapshot body.
    fn list_snapshots_with_prefixes(
        &self,
        prefixes: &[&str],
    ) -> StorageResult<Vec<(GroupId, String)>> {
        let mut found = Vec::new();
        for group_id in self.list_groups()? {
            for name in self.list_group_snapshots(&group_id)? {
                if prefixes.iter().any(|prefix| name.starts_with(prefix)) {
                    found.push((group_id.clone(), name));
                }
            }
        }
        Ok(found)
    }

    fn backend(&self) -> Backend;
}

/// [`StorageProvider::rollback_group_state_keeping_live_records`] for backends
/// whose [`MessageStorage::rollback_group_state_to_snapshot`] may restore a
/// full image.
///
/// Reads `group_id`'s message rows, queued outbound intents and pending
/// app-visible outputs, then, as one [`StorageProvider::with_group_savepoint`]
/// unit, rolls back, removes the rows and intents the image brought back, and
/// puts the read ones back. A full image deletes the pending outputs of
/// messages it lacks, so those are put back after their rows. The unit matters
/// to probes, whose snapshot guard restores rows but not pending outputs.
/// Snapshots hold no pending outputs either, so when the unit fails on a
/// backend that undoes it from a snapshot, the missing outputs are put back
/// once more before the error returns; a crash inside the unit on such a
/// backend still loses them.
pub fn rollback_group_state_and_put_back_live_records<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    name: &str,
) -> StorageResult<()> {
    let messages = storage.list_messages(group_id, EpochId(0))?;
    let queued = storage.list_queued_outbound_intents(group_id)?;
    let pending = pending_application_events_of(storage, group_id)?;
    let unit = format!("keep-live-records-{name}");
    let result = storage.with_group_savepoint(group_id, &unit, |storage| {
        storage.rollback_group_state_to_snapshot(group_id, name)?;
        let live = messages
            .iter()
            .map(|message| &message.id)
            .collect::<std::collections::HashSet<_>>();
        for restored in storage.list_messages(group_id, EpochId(0))? {
            if !live.contains(&restored.id) {
                storage.delete_message(&restored.id)?;
            }
        }
        for message in &messages {
            storage.put_message(message)?;
        }
        let live = queued
            .iter()
            .map(|intent| &intent.id)
            .collect::<std::collections::HashSet<_>>();
        for restored in storage.list_queued_outbound_intents(group_id)? {
            if !live.contains(&restored.id) {
                storage.delete_queued_outbound_intent(&restored.id)?;
            }
        }
        for intent in &queued {
            storage.put_queued_outbound_intent(intent)?;
        }
        put_back_pending_application_events(storage, group_id, &pending)
    });
    if result.is_err() {
        // Best effort on the way out: the unit's own error is the one to
        // report, and a savepoint backend has nothing left to put back.
        let _ = put_back_pending_application_events(storage, group_id, &pending);
    }
    result
}

/// Put back the outputs of `pending` that `group_id` no longer holds.
fn put_back_pending_application_events<S: MessageStorage>(
    storage: &S,
    group_id: &GroupId,
    pending: &[(MessageId, GroupEvent)],
) -> StorageResult<()> {
    let kept = pending_application_events_of(storage, group_id)?
        .into_iter()
        .map(|(id, _)| id)
        .collect::<std::collections::HashSet<_>>();
    for (id, event) in pending {
        if !kept.contains(id) {
            storage.put_pending_application_event(event)?;
        }
    }
    Ok(())
}

/// `group_id`'s pending app-visible outputs, keyed as
/// [`MessageStorage::put_pending_application_event`] keys them.
fn pending_application_events_of<S: MessageStorage>(
    storage: &S,
    group_id: &GroupId,
) -> StorageResult<Vec<(MessageId, GroupEvent)>> {
    Ok(storage
        .list_pending_application_events()?
        .into_iter()
        .filter_map(|event| {
            let (group, id) = match &event {
                GroupEvent::MessageReceived {
                    group_id: group,
                    message_id: id,
                    ..
                }
                | GroupEvent::GroupJoined {
                    group_id: group,
                    via_welcome: id,
                    ..
                } => (group, id),
                _ => return None,
            };
            (group == group_id).then(|| (id.clone(), event.clone()))
        })
        .collect())
}

/// [`StorageProvider::with_group_savepoint`] for backends without savepoints.
///
/// Captures a full snapshot of `group_id` named `snapshot`, runs `f`, and
/// releases the snapshot in the same transaction as `f`'s writes. If `f` or
/// that transaction fails, the group is rolled back to the snapshot and the
/// snapshot released before the error is returned.
pub fn with_group_snapshot_rollback<S, T, E, F>(
    storage: &S,
    group_id: &GroupId,
    snapshot: &str,
    f: F,
) -> Result<T, E>
where
    S: StorageProvider,
    E: From<StorageError>,
    F: FnOnce(&S) -> Result<T, E>,
{
    storage.create_group_snapshot(group_id, snapshot)?;
    let result = storage.with_transaction(|storage| {
        let value = f(storage)?;
        storage.release_group_snapshot(group_id, snapshot)?;
        Ok(value)
    });
    if result.is_err() {
        storage.rollback_group_to_snapshot(group_id, snapshot)?;
        storage.release_group_snapshot(group_id, snapshot)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_key_package_debug_redacts_decoded_private_key_material() {
        let bundle = StoredKeyPackageBundle {
            storage_key: b"public-storage-key".to_vec(),
            bundle: Some(vec![222u8, 173, 190, 239]),
            lookup_key_package_ref: Some(vec![1, 2, 3, 4]),
        };
        let debug = format!("{bundle:?}");

        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("222, 173, 190, 239"));

        let undecodable: StoredKeyPackageBundle<Vec<u8>> = StoredKeyPackageBundle {
            storage_key: b"corrupt-storage-key".to_vec(),
            bundle: None,
            lookup_key_package_ref: None,
        };
        let undecodable_debug = format!("{undecodable:?}");
        assert!(undecodable_debug.contains("<undecodable>"));
        assert!(!undecodable_debug.contains("[REDACTED]"));
    }

    #[test]
    fn signer_binding_wire_constants_match_openmls_types() {
        assert_eq!(
            openmls_traits::types::SignatureScheme::ED25519 as u16,
            ED25519_SIGNATURE_SCHEME_ID
        );
        assert_eq!(
            u16::from(
                openmls_traits::types::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
            ),
            DEFAULT_CIPHERSUITE_ID
        );
    }

    #[test]
    fn signer_binding_deserializes_legacy_json_and_omits_empty_maps() {
        let legacy_no_proof: AccountDeviceSignerBinding = serde_json::from_slice(
            br#"{"marmot_identity":[1,2,3,4],"mls_signature_public_key":[5,6,7]}"#,
        )
        .unwrap();
        assert_eq!(
            legacy_no_proof.signature_public_key(ED25519_SIGNATURE_SCHEME_ID),
            Some(&[5, 6, 7][..])
        );
        assert_eq!(
            legacy_no_proof.account_identity_proof(DEFAULT_CIPHERSUITE_ID),
            None
        );

        let legacy_with_proof: AccountDeviceSignerBinding = serde_json::from_slice(
            br#"{"marmot_identity":[1,2,3,4],"mls_signature_public_key":[5,6,7],"account_identity_proof":[9,10]}"#,
        )
        .unwrap();
        assert_eq!(
            legacy_with_proof.account_identity_proof(DEFAULT_CIPHERSUITE_ID),
            Some(&[9, 10][..])
        );

        let json = serde_json::to_string(&legacy_with_proof).unwrap();
        assert!(!json.contains("signature_public_keys"));
        assert!(!json.contains("account_identity_proofs"));
        assert!(!json.contains("account_identity_proofs_v3"));
    }

    #[test]
    fn signer_binding_supports_map_only_default_entries_and_multi_scheme_round_trip() {
        let map_only: AccountDeviceSignerBinding = serde_json::from_str(
            r#"{"marmot_identity":[1,2],"signature_public_keys":{"2055":[11,12]},"account_identity_proofs":{"1":[21,22]}}"#,
        )
        .unwrap();
        assert_eq!(
            map_only.signature_public_key(ED25519_SIGNATURE_SCHEME_ID),
            Some(&[11, 12][..])
        );
        assert_eq!(
            map_only.account_identity_proof(DEFAULT_CIPHERSUITE_ID),
            Some(&[21, 22][..])
        );

        let mut binding = AccountDeviceSignerBinding::new(MemberId::new(vec![1; 32]));
        binding.set_signature_public_key(ED25519_SIGNATURE_SCHEME_ID, vec![0x01; 32]);
        binding.set_signature_public_key(0x0904, vec![0x04; 1312]);
        binding.set_signature_public_key(0x0905, vec![0x05; 1952]);
        binding.set_signature_public_key(0x0906, vec![0x06; 2592]);
        binding.set_account_identity_proof(DEFAULT_CIPHERSUITE_ID, vec![0x11; 64]);
        binding.set_account_identity_proof(0x0020, vec![0x20; 64]);
        binding.set_account_identity_proof(0x0021, vec![0x21; 64]);
        binding.set_account_identity_proof(0x0022, vec![0x22; 64]);
        binding.set_account_identity_proof_v3(DEFAULT_CIPHERSUITE_ID, vec![0x31; 16]);
        binding.set_account_identity_proof_v3(0x0020, vec![0x32; 16]);

        let encoded = serde_json::to_vec(&binding).unwrap();
        let decoded: AccountDeviceSignerBinding = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, binding);
        assert_eq!(
            decoded.account_identity_proof_v3(DEFAULT_CIPHERSUITE_ID),
            Some(&[0x31; 16][..])
        );
        assert_eq!(
            decoded.account_identity_proof_v3(0x0020),
            Some(&[0x32; 16][..])
        );
        assert_eq!(decoded.mls_signature_public_key, vec![0x01; 32]);
        assert!(
            !decoded
                .signature_public_keys
                .contains_key(&ED25519_SIGNATURE_SCHEME_ID)
        );
        assert_eq!(
            decoded.account_identity_proof.as_deref(),
            Some(&[0x11; 64][..])
        );
        assert!(
            !decoded
                .account_identity_proofs
                .contains_key(&DEFAULT_CIPHERSUITE_ID)
        );
        assert_eq!(
            decoded.signature_public_key(0x0904),
            Some(&[0x04; 1312][..])
        );
        assert_eq!(
            decoded.signature_public_key(0x0905),
            Some(&[0x05; 1952][..])
        );
        assert_eq!(
            decoded.signature_public_key(0x0906),
            Some(&[0x06; 2592][..])
        );
        assert_eq!(
            decoded.account_identity_proof(0x0020),
            Some(&[0x20; 64][..])
        );
        assert_eq!(
            decoded.account_identity_proof(0x0021),
            Some(&[0x21; 64][..])
        );
        assert_eq!(
            decoded.account_identity_proof(0x0022),
            Some(&[0x22; 64][..])
        );

        let mut cleared = decoded;
        cleared.remove_account_identity_proof(DEFAULT_CIPHERSUITE_ID);
        assert_eq!(cleared.account_identity_proof(DEFAULT_CIPHERSUITE_ID), None);
        assert_eq!(
            cleared.account_identity_proof(0x0020),
            Some(&[0x20; 64][..])
        );
        cleared.remove_account_identity_proof(0x0020);
        assert_eq!(cleared.account_identity_proof(0x0020), None);
        assert_eq!(
            cleared.account_identity_proof(0x0022),
            Some(&[0x22; 64][..])
        );
    }
}
