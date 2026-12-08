//! Each current member's latest visible message in one group (mdk#4089),
//! for a members page sorted by last message or filtered to inactive
//! members. The roster is the one `members` reads; the messages are this
//! device's stored timeline, read by
//! [`storage_sqlite::SqliteAppStorage::group_member_activity`].

use super::AppClient;
use crate::AppError;
use cgka_traits::GroupId;
use serde::{Deserialize, Serialize};
use storage_sqlite::{GroupMemberActivity, GroupMemberActivityError, GroupMemberActivityQuery};

/// How much of the group's history this device can vouch for. A member
/// reported without a message, or as quiet since some time, may still have
/// written something this device never received.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberActivityHistory {
    /// Creation time, Unix seconds, of the Welcome that installed this
    /// device's copy of the group, clamped by the engine to no later than the
    /// join. This copy cannot open messages sent before about then, so
    /// silence before it means nothing; history imported from a linked
    /// device or a backup can still hold older messages. `None` when this
    /// device created the group, or the copy predates recording the time. It
    /// is not the member's join time, and neither is any member's oldest
    /// message.
    pub local_copy_since: Option<u64>,
    /// History recovery is still fetching this group's messages.
    pub catching_up: bool,
    /// A history notice covers this group or the whole account: messages may
    /// be missing for good. The same notices `history_notices` lists.
    pub may_be_incomplete: bool,
}

/// One page of `group_member_activity`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppGroupMemberActivityPage {
    pub members: Vec<GroupMemberActivity>,
    /// Present exactly when more rows follow; pass it back with the same
    /// order and filter to read them.
    pub next_cursor: Option<String>,
    pub history: GroupMemberActivityHistory,
}

impl AppClient {
    /// A page of the group's current members with each one's latest
    /// visible message on this device. One row per account, whatever devices
    /// it uses; a removed member is never listed. Reads only local storage.
    pub fn group_member_activity(
        &self,
        group_id: &GroupId,
        query: &GroupMemberActivityQuery,
    ) -> Result<AppGroupMemberActivityPage, AppError> {
        self.ensure_group(group_id)?;
        let roster = crate::groups::member_accounts(&self.runtime.members(group_id)?)
            .into_iter()
            .map(|(member_id, _)| hex::encode(member_id.as_slice()))
            .collect::<Vec<_>>();
        let group_id_hex = hex::encode(group_id.as_slice());
        let page = self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .group_member_activity(&group_id_hex, &roster, query)
            .map_err(|error| match error {
                GroupMemberActivityError::Storage(error) => AppError::from(error),
                error => AppError::InvalidGroupMemberActivityQuery(error.to_string()),
            })?;
        let local_copy_since = self
            .runtime
            .group_record(group_id)?
            .local_copy_welcome_created_at
            .map(|created_at| created_at.0);
        let recovery = self.account_recovery_status()?;
        Ok(AppGroupMemberActivityPage {
            members: page.members,
            next_cursor: page.next_cursor,
            history: GroupMemberActivityHistory {
                local_copy_since,
                catching_up: recovery.catching_up_group_ids_hex.contains(&group_id_hex),
                may_be_incomplete: recovery.notices.iter().any(|notice| {
                    notice
                        .group_id_hex
                        .as_ref()
                        .is_none_or(|group| group == &group_id_hex)
                }),
            },
        })
    }
}
