//! Each current member's latest visible message in one group (mdk#4089),
//! for a members page sorted by last message or filtered to inactive
//! members. The roster is the one `members` reads; the messages are this
//! device's stored timeline, read by
//! [`storage_sqlite::SqliteAppStorage::group_member_activity`].

use super::AppClient;
use crate::AppError;
use cgka_traits::GroupId;
use cgka_traits::storage::GroupStorage;
use serde::{Deserialize, Serialize};
use storage_sqlite::{GroupMemberActivity, GroupMemberActivityError, GroupMemberActivityQuery};

/// Where this device's copy of the group starts. Messages from before it
/// could not be opened here, though history imported from a linked device or
/// a backup can still hold some. It is never a member's join time, and
/// neither is any member's oldest message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupLocalCopyStart {
    /// This device founded the group, so its copy starts with the group.
    Founded,
    /// This device joined through a Welcome created at this Unix time in
    /// seconds, clamped by the engine to no later than the join.
    Joined { welcome_created_at: u64 },
    /// Not known: a copy that joined without a recorded Welcome time, or one
    /// stored before this device recorded how its copy started.
    #[default]
    Unknown,
}

/// How much of the group's history this device holds. A member without a
/// message on the page means only that this device's history shows none:
/// the member may have written messages this device never received.
/// Neither flag being set does not prove the history is complete.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberActivityHistory {
    /// Where this device's copy of the group starts.
    pub local_copy_start: GroupLocalCopyStart,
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
        let local_copy_start = match self
            .runtime
            .group_record(group_id)?
            .local_copy_welcome_created_at
        {
            Some(created_at) => GroupLocalCopyStart::Joined {
                welcome_created_at: created_at.0,
            },
            None => {
                let founded = self
                    .app
                    .account_storage(&self.state.label)?
                    .invitation_admission(group_id)?
                    .is_some_and(|admission| admission.created_locally);
                if founded {
                    GroupLocalCopyStart::Founded
                } else {
                    GroupLocalCopyStart::Unknown
                }
            }
        };
        let recovery = self.account_recovery_status()?;
        Ok(AppGroupMemberActivityPage {
            members: page.members,
            next_cursor: page.next_cursor,
            history: GroupMemberActivityHistory {
                local_copy_start,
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
