//! Composite read-only group-state snapshot for `MarmotApp::group()` (mdk#3983):
//! reads one projected group row from the app side together with the engine's
//! leave-request, disband-request, disband-candidate, and disband-tombstone
//! overlays under a single deferred WAL read-only transaction.

use crate::app::account_projection::load_account_groups;
use crate::protocol::storage::disband_requests::{
    disband_request_tx, has_disband_candidates_tx, has_disband_tombstone_tx,
};
use crate::protocol::storage::leave_requests::leave_request_tx;
use crate::protocol::storage::reinit_lineage::has_reinitialized_state_tx;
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
            let (leave_request, disband_request, has_disband_candidates, disbanded, reinitialized) =
                match hex::decode(&group.group_id_hex) {
                    Ok(bytes) if hex::encode(&bytes) == group.group_id_hex => {
                        let group_id = GroupId::new(bytes);
                        (
                            leave_request_tx(conn, &group_id)?,
                            disband_request_tx(conn, &group_id)?,
                            has_disband_candidates_tx(conn, &group_id)?,
                            has_disband_tombstone_tx(conn, &group_id)?,
                            has_reinitialized_state_tx(conn, &group_id)?,
                        )
                    }
                    _ => (None, None, false, false, false),
                };
            Ok(Some(StoredAccountGroupState {
                reinitialized: group.reinitialized || reinitialized,
                group,
                leave_request,
                disband_request,
                has_disband_candidates,
                disbanded,
            }))
        })
    }
}
