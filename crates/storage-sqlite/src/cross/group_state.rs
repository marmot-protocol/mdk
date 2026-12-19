//! Composite read-only group-state snapshot for `MarmotApp::group()` (mdk#3983):
//! reads one projected group row from the app side together with the engine's
//! leave-request, disband-request, disband-candidate, and disband-tombstone
//! overlays under a single deferred WAL read-only transaction.
//!
//! [`SqliteAppStorage::reinit_successor_wait`] reads the same `ReInit` facts
//! for one group on its own, for `MarmotApp::groups()`, which reads each
//! overlay in its own query.

use crate::app::account_projection::load_account_groups;
use crate::protocol::storage::disband_requests::{
    disband_request_tx, has_disband_candidates_tx, has_disband_tombstone_tx,
};
use crate::protocol::storage::leave_requests::leave_request_tx;
use crate::protocol::storage::reinit_lineage::{
    has_reinitialized_state_tx, reinit_tombstone_awaiting_successor_tx,
};
use crate::{SqliteAppStorage, StoredAccountGroup};
use cgka_traits::storage::{DisbandRequest, LeaveRequest, StorageResult};
use cgka_traits::types::GroupId;

/// One projected app group row paired with its engine-owned leave, disband,
/// and reinit state, captured from one consistent WAL read-only snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAccountGroupState {
    pub group: StoredAccountGroup,
    pub leave_request: Option<LeaveRequest>,
    pub disband_request: Option<DisbandRequest>,
    pub has_disband_candidates: bool,
    pub disbanded: bool,
    pub reinitialized: bool,
    /// The group's wait for its `ReInit` successor, when it was reinitialized
    /// and this device has recorded no successor for it.
    pub reinit_successor_wait: Option<StoredReInitSuccessorWait>,
}

/// What the engine's `ReInit` tombstone says about a reinitialized group whose
/// successor this device has not recorded: the successor's id, and the facts
/// that decide whether to tell the user it did not arrive
/// (`features/group-reinit.md`, `protocol-core/reinit.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredReInitSuccessorWait {
    /// The successor group id the `ReInit` Commit named.
    pub new_group_id: GroupId,
    /// When this device settled the group into `Reinitialized`, in Unix seconds.
    pub settled_at: u64,
    /// When the resumption secret is erased if no successor arrives, in Unix
    /// seconds.
    pub abandonment_deadline: u64,
    /// The resumption secret is gone (offer lapse, abandonment deadline, or
    /// dismissal), so this successor can no longer be joined.
    pub resumption_psk_erased: bool,
    /// The user dismissed the "successor group not received" notice.
    pub dismissed: bool,
}

impl From<cgka_traits::group::ReInitTombstone> for StoredReInitSuccessorWait {
    fn from(tombstone: cgka_traits::group::ReInitTombstone) -> Self {
        Self {
            new_group_id: tombstone.new_group_id,
            settled_at: tombstone.settled_at,
            abandonment_deadline: tombstone.abandonment_deadline,
            resumption_psk_erased: tombstone.resumption_psk_erased,
            dismissed: tombstone.dismissed,
        }
    }
}

fn canonical_group_id(group_id_hex: &str) -> Option<GroupId> {
    match hex::decode(group_id_hex) {
        Ok(bytes) if hex::encode(&bytes) == group_id_hex => Some(GroupId::new(bytes)),
        _ => None,
    }
}

impl SqliteAppStorage {
    /// Read one projected group row and its engine-owned leave/disband/reinit
    /// state under one deferred WAL read-only snapshot.
    ///
    /// Preserves list-overlay parity for noncanonical persisted ids: engine
    /// overlays only match canonical lowercase hex keys equal to the persisted
    /// `group_id_hex`.
    pub fn account_group_state(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<StoredAccountGroupState>> {
        self.connection.with_deferred_read_only(|conn| {
            let Some(group) = load_account_groups(conn, Some(group_id_hex))?.pop() else {
                return Ok(None);
            };
            let (
                leave_request,
                disband_request,
                has_disband_candidates,
                disbanded,
                reinitialized,
                reinit_successor_wait,
            ) = match canonical_group_id(&group.group_id_hex) {
                Some(group_id) => (
                    leave_request_tx(conn, &group_id)?,
                    disband_request_tx(conn, &group_id)?,
                    has_disband_candidates_tx(conn, &group_id)?,
                    has_disband_tombstone_tx(conn, &group_id)?,
                    has_reinitialized_state_tx(conn, &group_id)?,
                    reinit_tombstone_awaiting_successor_tx(conn, &group_id)?.map(Into::into),
                ),
                None => (None, None, false, false, false, None),
            };
            Ok(Some(StoredAccountGroupState {
                reinitialized: group.reinitialized || reinitialized,
                group,
                leave_request,
                disband_request,
                has_disband_candidates,
                disbanded,
                reinit_successor_wait,
            }))
        })
    }

    /// One group's wait for its `ReInit` successor, as
    /// [`StoredAccountGroupState::reinit_successor_wait`] reads it.
    pub fn reinit_successor_wait(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<StoredReInitSuccessorWait>> {
        let Some(group_id) = canonical_group_id(group_id_hex) else {
            return Ok(None);
        };
        self.connection.with_deferred_read_only(|conn| {
            Ok(reinit_tombstone_awaiting_successor_tx(conn, &group_id)?.map(Into::into))
        })
    }
}
