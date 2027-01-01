//! Group lifecycle, membership, admin, profile, and MLS-state commands.
//!
//! The group-admin preflight helpers and the group-detail/management/mutation
//! builders are co-located here because the group commands are their only
//! callers.

#[cfg(feature = "app-performance-telemetry")]
use std::time::Instant;

use cgka_traits::GroupId;

use crate::Marmot;
use crate::conversions::{
    AccountDevicesReadinessFfi, AppBlobEndpointFfi, AppExpiredInvitationFfi, AppGroupMemberIdsFfi,
    AppGroupMemberRecordFfi, AppGroupMlsStateFfi, AppGroupRecordFfi, AppInvitePlanFfi,
    AppQuarantinedGroupFfi, DetailedGroupCreationResultFfi, DisbandRequestFfi,
    ExternalTreeInviteAcceptOutcomeFfi, GroupAppComponentFfi, GroupCatchUpOutcomeFfi,
    GroupCommitDeliveryFfi, GroupConversationSnapshotFfi, GroupCreationResultFfi, GroupDetailsFfi,
    GroupInviteDeclineResultFfi, GroupInviteResultFfi, GroupMaintenanceStatusFfi,
    GroupManagementStateFfi, GroupMemberActionStateFfi, GroupMutationResultFfi, GroupRosterFfi,
    InviteMembersResultFfi, InviteMembersWithPlanResultFfi, KeyPackageMaintenanceStatusFfi,
    MaintenanceRunSummaryFfi, MemberRefFfi, PendingExternalTreeInviteFfi,
    PeriodicMaintenancePolicyFfi, SendSummaryFfi, group_conversation_snapshot_ffi,
    group_details_from_conversation_snapshot_ffi, group_id_from_hex, group_management_state_ffi,
    group_roster_ffi, normalize_member_ref_ffi,
};
use crate::errors::MarmotKitError;

#[derive(Clone, uniffi::Record)]
pub struct InitialGroupImageFfi {
    pub plaintext: Vec<u8>,
    pub media_type: String,
    pub source_url: Option<String>,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MemberKeyPackagePrewarmSummaryFfi {
    pub requested_members: u64,
    pub unique_members: u64,
    pub reused_members: u64,
    pub network_resolved_members: u64,
}

impl From<marmot_app::MemberKeyPackagePrewarmSummary> for MemberKeyPackagePrewarmSummaryFfi {
    fn from(value: marmot_app::MemberKeyPackagePrewarmSummary) -> Self {
        Self {
            requested_members: value.requested_members,
            unique_members: value.unique_members,
            reused_members: value.reused_members,
            network_resolved_members: value.network_resolved_members,
        }
    }
}

impl std::fmt::Debug for InitialGroupImageFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitialGroupImageFfi")
            .field("plaintext_len", &self.plaintext.len())
            .field("media_type", &self.media_type)
            .field("has_source_url", &self.source_url.is_some())
            .field("dim", &self.dim)
            .field("thumbhash", &self.thumbhash)
            .finish()
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct CreateGroupOptionsFfi {
    pub description: Option<String>,
    pub initial_image: Option<InitialGroupImageFfi>,
    /// Zero preserves the compatibility behavior: disappearing messages are
    /// disabled and retention is not a founding capability requirement.
    pub disappearing_message_secs: u64,
    /// Founding member references to grant admin rights in the initial Welcome.
    /// The creator is always an admin.
    #[uniffi(default = [])]
    pub initial_admins: Vec<String>,
}

/// Founding options for a new direct conversation. They never change a
/// reused or retried conversation.
#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct DirectConversationOptionsFfi {
    /// Disappearing-message retention written into the founding MLS state
    /// and Welcome. Zero disables it and adds no founding capability
    /// requirement.
    pub disappearing_message_secs: u64,
}

impl From<DirectConversationOptionsFfi> for marmot_app::DirectConversationOptions {
    fn from(options: DirectConversationOptionsFfi) -> Self {
        Self {
            disappearing_message_secs: options.disappearing_message_secs,
        }
    }
}

impl From<InitialGroupImageFfi> for marmot_app::AppInitialGroupImage {
    fn from(image: InitialGroupImageFfi) -> Self {
        Self {
            plaintext: image.plaintext,
            media_type: image.media_type,
            source_url: image.source_url,
            dim: image.dim,
            thumbhash: image.thumbhash,
        }
    }
}

impl From<CreateGroupOptionsFfi> for marmot_app::AppCreateGroupOptions {
    fn from(options: CreateGroupOptionsFfi) -> Self {
        Self {
            description: options.description.unwrap_or_default(),
            initial_image: options.initial_image.map(Into::into),
            disappearing_message_secs: options.disappearing_message_secs,
            initial_admins: options.initial_admins,
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PreparedGroupImageUploadStateFfi {
    Staged,
    Uploading,
    Uploaded,
    Failed,
    Consumed,
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreparedGroupImageUploadFfi {
    pub upload_id: String,
    pub state: PreparedGroupImageUploadStateFfi,
    pub attempt_count: u32,
    pub last_error_kind: Option<String>,
    pub group_id_hex: Option<String>,
}

impl std::fmt::Debug for PreparedGroupImageUploadFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedGroupImageUploadFfi")
            .field("upload_id", &self.upload_id)
            .field("state", &self.state)
            .field("attempt_count", &self.attempt_count)
            .field("last_error_kind", &self.last_error_kind)
            .field("has_group_id", &self.group_id_hex.is_some())
            .finish()
    }
}

impl From<marmot_app::AppPreparedGroupImageUpload> for PreparedGroupImageUploadFfi {
    fn from(value: marmot_app::AppPreparedGroupImageUpload) -> Self {
        Self {
            upload_id: value.upload_id,
            state: match value.state {
                marmot_app::AppPreparedGroupImageUploadState::Staged => {
                    PreparedGroupImageUploadStateFfi::Staged
                }
                marmot_app::AppPreparedGroupImageUploadState::Uploading => {
                    PreparedGroupImageUploadStateFfi::Uploading
                }
                marmot_app::AppPreparedGroupImageUploadState::Uploaded => {
                    PreparedGroupImageUploadStateFfi::Uploaded
                }
                marmot_app::AppPreparedGroupImageUploadState::Failed => {
                    PreparedGroupImageUploadStateFfi::Failed
                }
                marmot_app::AppPreparedGroupImageUploadState::Consumed => {
                    PreparedGroupImageUploadStateFfi::Consumed
                }
            },
            attempt_count: value.attempt_count,
            last_error_kind: value.last_error_kind,
            group_id_hex: value.group_id_hex,
        }
    }
}

async fn invite_group_members(
    kit: &Marmot,
    account_ref: &str,
    group_id_hex: &str,
    member_refs: &[String],
    initial_admin_refs: &[String],
) -> Result<
    (
        GroupId,
        marmot_app::GroupMemberResult<marmot_app::SendSummary>,
    ),
    MarmotKitError,
> {
    let (group_id, group_id_hex, state) = group_preflight(kit, account_ref, group_id_hex).await?;
    ensure_group_admin(&state, &group_id_hex)?;
    let summary = kit
        .runtime
        .invite_members_with_initial_admins(
            account_ref,
            &group_id,
            member_refs,
            initial_admin_refs,
            marmot_app::MemberResolutionPolicy::Partial,
        )
        .await?;
    Ok((group_id, summary))
}

pub(crate) async fn group_details_for(
    kit: &Marmot,
    account_ref: &str,
    group_id: &GroupId,
) -> Result<GroupDetailsFfi, MarmotKitError> {
    #[cfg(feature = "app-performance-telemetry")]
    let started_at = Instant::now();
    let result = async {
        let snapshot = kit
            .runtime
            .group_conversation_snapshot(account_ref, group_id)
            .await?;
        group_details_from_conversation_snapshot_ffi(snapshot)
    }
    .await;
    #[cfg(feature = "app-performance-telemetry")]
    kit.runtime
        .record_group_details_read(started_at.elapsed(), result.is_ok());
    result
}

pub(crate) async fn group_conversation_snapshot_for(
    kit: &Marmot,
    account_ref: &str,
    group_id: &GroupId,
) -> Result<GroupConversationSnapshotFfi, MarmotKitError> {
    #[cfg(feature = "app-performance-telemetry")]
    let started_at = Instant::now();
    let result = async {
        let snapshot = kit
            .runtime
            .group_conversation_snapshot(account_ref, group_id)
            .await?;
        let my_account_id_hex = snapshot.my_account_id_hex.clone();
        let details = group_details_from_conversation_snapshot_ffi(snapshot)?;
        Ok(group_conversation_snapshot_ffi(
            &my_account_id_hex,
            details,
            kit.app.admin_leave_steps_down(),
        ))
    }
    .await;
    #[cfg(feature = "app-performance-telemetry")]
    kit.runtime
        .record_group_conversation_snapshot_read(started_at.elapsed(), result.is_ok());
    result
}

async fn group_management_snapshot(
    kit: &Marmot,
    account_ref: &str,
    group_id: &GroupId,
) -> Result<(GroupDetailsFfi, GroupManagementStateFfi), MarmotKitError> {
    let account = kit.runtime.accounts().resolve(account_ref)?;
    let details = group_details_for(kit, account_ref, group_id).await?;
    let management = group_management_state_ffi(
        &account.account_id_hex,
        &details,
        kit.app.admin_leave_steps_down(),
    );
    Ok((details, management))
}

async fn group_preflight(
    kit: &Marmot,
    account_ref: &str,
    group_id_hex: &str,
) -> Result<(GroupId, String, GroupManagementStateFfi), MarmotKitError> {
    let group_id = group_id_from_hex(group_id_hex)?;
    let canonical = hex::encode(group_id.as_slice());
    let (_, state) = group_management_snapshot(kit, account_ref, &group_id).await?;
    Ok((group_id, canonical, state))
}

async fn group_mutation_result_for(
    kit: &Marmot,
    account_ref: &str,
    group_id: &GroupId,
    summary: SendSummaryFfi,
) -> Result<GroupMutationResultFfi, MarmotKitError> {
    let (details, management_state) = group_management_snapshot(kit, account_ref, group_id).await?;
    Ok(GroupMutationResultFfi {
        summary,
        details,
        management_state,
    })
}

fn group_member_action<'a>(
    state: &'a GroupManagementStateFfi,
    group_id_hex: &str,
    member_ref: &str,
) -> Result<(&'a GroupMemberActionStateFfi, MemberRefFfi), MarmotKitError> {
    let normalized = normalize_member_ref_ffi(member_ref)?;
    let action = state
        .member_actions
        .iter()
        .find(|member| member.member_id_hex == normalized.account_id_hex)
        .ok_or_else(|| MarmotKitError::MemberNotInGroup {
            group_id_hex: group_id_hex.to_string(),
            member_id_hex: normalized.account_id_hex.clone(),
        })?;
    Ok((action, normalized))
}

fn ensure_group_admin(
    state: &GroupManagementStateFfi,
    group_id_hex: &str,
) -> Result<(), MarmotKitError> {
    if state.is_self_admin {
        Ok(())
    } else {
        Err(MarmotKitError::NotGroupAdmin {
            group_id_hex: group_id_hex.to_string(),
        })
    }
}

fn validate_group_image_plaintext(plaintext: &[u8]) -> Result<(), MarmotKitError> {
    if plaintext.is_empty() {
        Err(MarmotKitError::InvalidMediaReference {
            details: "group image cannot be empty; use clear_group_image to remove it".into(),
        })
    } else {
        Ok(())
    }
}

fn ensure_can_remove_members(
    state: &GroupManagementStateFfi,
    group_id_hex: &str,
    member_refs: &[String],
) -> Result<(), MarmotKitError> {
    ensure_group_admin(state, group_id_hex)?;
    let admin_count = state
        .member_actions
        .iter()
        .filter(|member| member.is_admin)
        .count();
    for member_ref in member_refs {
        let (action, _) = group_member_action(state, group_id_hex, member_ref)?;
        if action.is_self {
            return Err(MarmotKitError::AdminCannotSelfRemove {
                group_id_hex: group_id_hex.to_string(),
            });
        }
        if action.is_admin && admin_count == 1 {
            return Err(MarmotKitError::WouldRemoveLastAdmin {
                group_id_hex: group_id_hex.to_string(),
            });
        }
        // Display gates (pending invitation, frozen/disbanding state) do not
        // establish a command refusal. The runtime validates current policy.
    }
    Ok(())
}

fn ensure_can_promote_admin(
    state: &GroupManagementStateFfi,
    group_id_hex: &str,
    member_ref: &str,
) -> Result<(), MarmotKitError> {
    ensure_group_admin(state, group_id_hex)?;
    let (action, normalized) = group_member_action(state, group_id_hex, member_ref)?;
    if action.is_admin {
        Err(MarmotKitError::AlreadyAdmin {
            group_id_hex: group_id_hex.to_string(),
            member_id_hex: normalized.account_id_hex,
        })
    } else {
        Ok(())
    }
}

fn ensure_can_demote_admin(
    state: &GroupManagementStateFfi,
    group_id_hex: &str,
    member_ref: &str,
) -> Result<(), MarmotKitError> {
    ensure_group_admin(state, group_id_hex)?;
    let (action, normalized) = group_member_action(state, group_id_hex, member_ref)?;
    if !action.is_admin {
        return Err(MarmotKitError::NotAdmin {
            group_id_hex: group_id_hex.to_string(),
            member_id_hex: normalized.account_id_hex,
        });
    }
    if state.is_last_admin {
        return Err(MarmotKitError::WouldRemoveLastAdmin {
            group_id_hex: group_id_hex.to_string(),
        });
    }
    Ok(())
}

fn ensure_can_request_leave(
    state: &GroupManagementStateFfi,
    group_id_hex: &str,
) -> Result<(), MarmotKitError> {
    // A fast-path reject only, not the source of correctness: this read and
    // the worker command that acts on it are not atomic, so two concurrent
    // leaves can both pass here. The engine settles it under its own lock and
    // returns `EngineError::LeaveAlreadyRequested`, which maps to this same
    // variant — see `MarmotKitError::from_engine_error`.
    //
    // Keep pending intent ahead of the roster/admin preflight: a durable
    // leave can coexist with a locally classified departure.
    if state.leave_request_pending {
        return Err(MarmotKitError::LeaveAlreadyRequested {
            group_id_hex: group_id_hex.to_owned(),
        });
    }
    if state.requires_self_demote_before_leave {
        return Err(MarmotKitError::AdminCannotSelfRemove {
            group_id_hex: group_id_hex.to_owned(),
        });
    }
    // `can_leave` is a display hint and is also false for invitations or
    // frozen/disbanding groups. It cannot prove missing membership. Let
    // the runtime report its current lifecycle/policy refusal for those.
    if !state.member_actions.iter().any(|member| member.is_self) {
        return Err(MarmotKitError::MemberNotInGroup {
            group_id_hex: group_id_hex.to_owned(),
            member_id_hex: state.my_account_id_hex.clone(),
        });
    }
    Ok(())
}

fn ensure_can_self_demote_admin(
    state: &GroupManagementStateFfi,
    group_id_hex: &str,
) -> Result<(), MarmotKitError> {
    if !state.is_self_admin {
        return Err(MarmotKitError::NotAdmin {
            group_id_hex: group_id_hex.to_string(),
            member_id_hex: state.my_account_id_hex.clone(),
        });
    }
    if state.is_last_admin {
        return Err(MarmotKitError::WouldRemoveLastAdmin {
            group_id_hex: group_id_hex.to_string(),
        });
    }
    Ok(())
}

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    // -----------------------------------------------------------------------
    // Groups
    // -----------------------------------------------------------------------

    /// Resolve the current composition roster before Create is tapped. The
    /// result is aggregate-only; no package is reserved or consumed, and the
    /// later create call discovers routes and fetches packages again.
    pub async fn prewarm_group_member_key_packages(
        &self,
        account_ref: String,
        member_refs: Vec<String>,
    ) -> Result<MemberKeyPackagePrewarmSummaryFfi, MarmotKitError> {
        Ok(self
            .runtime
            .prewarm_group_member_key_packages(&account_ref, &member_refs)
            .await?
            .into())
    }

    /// Reuse a local direct conversation with this hex or npub peer, or create
    /// an unnamed group with both accounts as founding admins. Returns the
    /// canonical MLS group id as hex, not a Welcome delivery acknowledgement.
    /// Cancellation detaches the wait; retry reuses canonical local state.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn start_direct_conversation(
        &self,
        account_ref: String,
        peer_account_id: String,
    ) -> Result<String, MarmotKitError> {
        let group_id = self
            .runtime
            .start_direct_conversation(&account_ref, &peer_account_id)
            .await?;
        Ok(hex::encode(group_id.as_slice()))
    }

    /// `start_direct_conversation` with founding options for a new group. A
    /// nonzero retention value is written into the founding MLS state and
    /// Welcome. Reuse and retry return the existing conversation with its
    /// founding duration and roles, whatever duration they propose. A nonzero
    /// duration requires the peer to support message retention, as
    /// `create_group_with_options` does; otherwise nothing is created.
    #[marmot_uniffi_macros::survives_cancellation]
    pub async fn start_direct_conversation_with_options(
        &self,
        account_ref: String,
        peer_account_id: String,
        options: DirectConversationOptionsFfi,
    ) -> Result<String, MarmotKitError> {
        let group_id = self
            .runtime
            .start_direct_conversation_with_options(&account_ref, &peer_account_id, options.into())
            .await?;
        Ok(hex::encode(group_id.as_slice()))
    }

    /// Create a new MLS group with `name` and the given members. Members are
    /// referenced by `npub` or hex account id. Returns ordered member outcomes
    /// and an optional canonical group id. A nonempty roster with no eligible
    /// account creates nothing; an empty roster creates a creator-only group.
    /// Selection is not Welcome delivery. `WelcomeDeliveryPending` is a delivery-failure signal, not an
    /// acknowledgement. Hosts should subscribe before creation and/or query
    /// `pending_welcome_deliveries` afterward before presenting invitation
    /// success.
    pub async fn create_group(
        &self,
        account_ref: String,
        name: String,
        member_refs: Vec<String>,
        description: Option<String>,
    ) -> Result<GroupCreationResultFfi, MarmotKitError> {
        let group_id = self
            .runtime
            .create_group(&account_ref, &name, &member_refs, description)
            .await?;
        Ok(group_id.into())
    }

    /// Create a group with forward-compatible founding options. A nonzero
    /// retention value is written into the founding MLS state and Welcome;
    /// it does not emit a follow-up retention commit or publication.
    pub async fn create_group_with_options(
        &self,
        account_ref: String,
        name: String,
        member_refs: Vec<String>,
        options: CreateGroupOptionsFfi,
    ) -> Result<GroupCreationResultFfi, MarmotKitError> {
        let group_id = self
            .runtime
            .create_group_with_options(&account_ref, &name, &member_refs, options.into())
            .await?;
        Ok(group_id.into())
    }

    /// Return member outcomes and, when created, the exact durable chat-list
    /// row available to subscriptions and queries at the response boundary.
    pub async fn create_group_detailed(
        &self,
        account_ref: String,
        name: String,
        member_refs: Vec<String>,
        description: Option<String>,
    ) -> Result<DetailedGroupCreationResultFfi, MarmotKitError> {
        Ok(self
            .runtime
            .create_group_detailed(&account_ref, &name, &member_refs, description)
            .await?
            .into())
    }

    /// Return member outcomes and the optional canonical group with its exact
    /// durable chat-list row, using the supplied founding options.
    pub async fn create_group_with_options_detailed(
        &self,
        account_ref: String,
        name: String,
        member_refs: Vec<String>,
        options: CreateGroupOptionsFfi,
    ) -> Result<DetailedGroupCreationResultFfi, MarmotKitError> {
        Ok(self
            .runtime
            .create_group_with_options_detailed(&account_ref, &name, &member_refs, options.into())
            .await?
            .into())
    }

    /// Create a group with an optional initial avatar. MDK prefers an
    /// encrypted Blossom image and uses `source_url` only when the founding
    /// members do not all support that component but do support URL avatars.
    pub async fn create_group_with_initial_image(
        &self,
        account_ref: String,
        name: String,
        member_refs: Vec<String>,
        description: Option<String>,
        initial_image: Option<InitialGroupImageFfi>,
    ) -> Result<GroupCreationResultFfi, MarmotKitError> {
        let initial_image = initial_image.map(Into::into);
        let group_id = self
            .runtime
            .create_group_with_initial_image(
                &account_ref,
                &name,
                &member_refs,
                description,
                initial_image,
            )
            .await?;
        Ok(group_id.into())
    }

    /// Validate and durably encrypt a founding image without performing any
    /// network transfer. The opaque id survives process restart; keys,
    /// ciphertext, and the content hash stay inside MDK's SQLCipher database.
    pub async fn stage_prepared_group_image(
        &self,
        account_ref: String,
        plaintext: Vec<u8>,
        media_type: String,
    ) -> Result<PreparedGroupImageUploadFfi, MarmotKitError> {
        validate_group_image_plaintext(&plaintext)?;
        Ok(self
            .runtime
            .stage_prepared_group_image(&account_ref, plaintext, media_type)
            .await?
            .into())
    }

    /// Upload a staged founding image. A transfer failure is returned as an
    /// error after its failed status is durably recorded, and can be retried
    /// with the same id; an already uploaded id performs no duplicate HTTP
    /// transfer.
    pub async fn upload_prepared_group_image(
        &self,
        account_ref: String,
        upload_id: String,
    ) -> Result<PreparedGroupImageUploadFfi, MarmotKitError> {
        Ok(self
            .runtime
            .upload_prepared_group_image(&account_ref, upload_id)
            .await?
            .into())
    }

    pub async fn prepared_group_image_status(
        &self,
        account_ref: String,
        upload_id: String,
    ) -> Result<PreparedGroupImageUploadFfi, MarmotKitError> {
        Ok(self
            .runtime
            .prepared_group_image_status(&account_ref, upload_id)
            .await?
            .into())
    }

    pub async fn prepared_group_images(
        &self,
        account_ref: String,
    ) -> Result<Vec<PreparedGroupImageUploadFfi>, MarmotKitError> {
        super::ffi_list(self.runtime.prepared_group_images(&account_ref).await)
    }

    /// Fast founding-image create path. `upload_id` must already be uploaded;
    /// the image component is present in epoch-zero metadata and no Blossom
    /// request occurs on this call. Reusing a consumed id returns its original
    /// canonical group and retained member report rather than creating a duplicate.
    /// `CreatedGroupMemberReportUnavailable` identifies a canonical group whose
    /// original report was not retained; use that group instead of recreating it.
    pub async fn create_group_with_prepared_initial_image(
        &self,
        account_ref: String,
        name: String,
        member_refs: Vec<String>,
        description: Option<String>,
        upload_id: String,
    ) -> Result<GroupCreationResultFfi, MarmotKitError> {
        let group_id = self
            .runtime
            .create_group_with_prepared_initial_image(
                &account_ref,
                &name,
                &member_refs,
                description,
                upload_id,
            )
            .await?;
        Ok(group_id.into())
    }

    pub async fn create_group_with_initial_image_detailed(
        &self,
        account_ref: String,
        name: String,
        member_refs: Vec<String>,
        description: Option<String>,
        initial_image: Option<InitialGroupImageFfi>,
    ) -> Result<DetailedGroupCreationResultFfi, MarmotKitError> {
        let initial_image = initial_image.map(Into::into);
        Ok(self
            .runtime
            .create_group_with_initial_image_detailed(
                &account_ref,
                &name,
                &member_refs,
                description,
                initial_image,
            )
            .await?
            .into())
    }

    /// Normalize a member reference for group-management UI. Accepts hex,
    /// `npub`, `nostr:npub...`, `nprofile`, `nostr:nprofile...`, and
    /// `marmot://profile/...` references. nprofile relay hints are
    /// discarded and never used for routing or membership authorization.
    /// Duplicate type-0 TLV entries keep the first key. After wrapper
    /// normalization, the nprofile fallback rejects encoded tokens longer
    /// than 1023 UTF-8 bytes; a valid 1023-byte token still decodes when
    /// wrapped.
    pub fn normalize_member_ref(&self, member_ref: String) -> Result<MemberRefFfi, MarmotKitError> {
        normalize_member_ref_ffi(&member_ref)
    }

    /// Membership roster for `group_id_hex`: one row per member account, with
    /// how many of its devices are in the group.
    pub async fn group_members(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<Vec<AppGroupMemberRecordFfi>, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let members = self.runtime.group_members(&account_ref, &group_id).await?;
        Ok(members.into_iter().map(Into::into).collect())
    }

    /// Identifier-only rosters for a bounded page of groups.
    ///
    /// This is the chat-projection companion read: it is one worker command,
    /// performs no profile enrichment, and fails the whole page if any group
    /// is unknown or quarantined. Each row includes member account and admin
    /// identifiers, each account once, so recipient-selection screens do not
    /// need a per-group `group_roster` fanout.
    pub async fn group_member_ids_page(
        &self,
        account_ref: String,
        group_ids_hex: Vec<String>,
    ) -> Result<Vec<AppGroupMemberIdsFfi>, MarmotKitError> {
        if group_ids_hex.len() > marmot_app::MAX_GROUP_MEMBER_IDS_PAGE_SIZE {
            return Err(MarmotKitError::InvalidGroupMembershipPage {
                max_groups: marmot_app::MAX_GROUP_MEMBER_IDS_PAGE_SIZE as u64,
            });
        }
        let group_ids = group_ids_hex
            .iter()
            .map(|group_id_hex| group_id_from_hex(group_id_hex))
            .collect::<Result<Vec<_>, _>>()?;
        super::ffi_list(
            self.runtime
                .group_member_ids_page(&account_ref, &group_ids)
                .await,
        )
    }

    /// Group plus enriched member rows for detail screens, one per member
    /// account.
    pub async fn group_details(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupDetailsFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        group_details_for(self, &account_ref, &group_id).await
    }

    /// Group details and management state captured for conversation loading in
    /// one worker command. The authoritative group record, roster, and MLS
    /// state share one session/snapshot frontier; management state is derived
    /// from those exact returned details without another await.
    pub async fn group_conversation_snapshot(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupConversationSnapshotFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        group_conversation_snapshot_for(self, &account_ref, &group_id).await
    }

    /// Lightweight membership roster projection for membership screens: one
    /// entry per member account, and `member_count` counts accounts.
    pub async fn group_roster(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupRosterFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let roster = self.runtime.group_roster(&account_ref, &group_id).await?;
        group_roster_ffi(roster)
    }

    /// Current caller permissions plus per-member action availability.
    pub async fn group_management_state(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupManagementStateFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let (_, state) = group_management_snapshot(self, &account_ref, &group_id).await?;
        Ok(state)
    }

    /// Install lifecycle-v1 and require it in one admin Commit.
    pub async fn enable_group_disbanding(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupMutationResultFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_group_admin(&state, &canonical)?;
        let summary = self
            .runtime
            .enable_group_disbanding(&account_ref, &group_id)
            .await?;
        group_mutation_result_for(self, &account_ref, &group_id, summary.into()).await
    }

    /// What turning on account-devices in the group waits on, so its own
    /// devices can later add and remove each other there without an admin.
    /// Ask before offering `enable_account_devices`, or to show any member
    /// what the group waits on. `activation` is the group's reason for every
    /// member (`NotAdmin` only once nothing else holds it back);
    /// `own_account` says when this account's own devices hold it back; and
    /// `blocking_accounts` names each blocking account, only for an active
    /// admin. Never which of an account's devices, or how many.
    pub async fn account_devices_activation(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<AccountDevicesReadinessFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .account_devices_activation(&account_ref, &group_id)
            .await?
            .into())
    }

    /// Turn on account-devices in one admin Commit now. While device groups
    /// are on, an admin's device also turns it on by itself once the group is
    /// eligible, after a random delay of up to 15 minutes; it can never be
    /// turned off. Refused with
    /// `AccountDevicesActivationRefused` unless `account_devices_activation`
    /// would answer `Eligible`.
    pub async fn enable_account_devices(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupMutationResultFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        // The engine checks the admin last, so a non-admin learns what the
        // group waits on, as `account_devices_activation` says.
        let summary = self
            .runtime
            .enable_account_devices(&account_ref, &group_id)
            .await?;
        group_mutation_result_for(self, &account_ref, &group_id, summary.into()).await
    }

    /// Durably accept an irreversible disband request. Completion is observed
    /// through normal group state updates after bounded convergence.
    pub async fn disband_group(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<DisbandRequestFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_group_admin(&state, &canonical)?;
        let request = self.runtime.disband_group(&account_ref, &group_id).await?;
        Ok(request.into())
    }

    pub async fn acknowledge_disband_failure(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .acknowledge_disband_failure(&account_ref, &group_id)
            .await?)
    }

    /// Invite eligible accounts from `member_refs` atomically in a single Commit
    /// and report each account's resolution outcome. A nonempty request with no
    /// eligible account creates no operation or Commit. Empty requests, oversized
    /// or mixed-limit invites, active-plan conflicts, and native membership-edit
    /// refusals fail atomically; use [`Self::invite_members_with_plan`] for
    /// durable size-driven batching and per-invitee execution failures.
    pub async fn invite_members(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_refs: Vec<String>,
    ) -> Result<InviteMembersResultFfi, MarmotKitError> {
        self.invite_members_with_initial_admins(account_ref, group_id_hex, member_refs, Vec::new())
            .await
    }

    /// Invite `member_refs` and grant admin to `initial_admin_refs` atomically
    /// in one invite commit. Each initial admin must be requested as an invitee;
    /// only selected accounts receive the grant. Use [`Self::invite_members_with_plan`]
    /// for durable size-driven batching and per-invitee execution failures.
    pub async fn invite_members_with_initial_admins(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_refs: Vec<String>,
        initial_admin_refs: Vec<String>,
    ) -> Result<InviteMembersResultFfi, MarmotKitError> {
        let (_, summary) = invite_group_members(
            self,
            &account_ref,
            &group_id_hex,
            &member_refs,
            &initial_admin_refs,
        )
        .await?;
        Ok(summary.into())
    }

    /// Invite `member_refs` (and promote `initial_admin_refs`), automatically
    /// splitting into a durable SQLite-backed multi-batch invite plan when
    /// relay limits, mixed target limits, or an already-active plan require it.
    ///
    /// Small invites whose single Commit and inline Welcomes fit relay limits
    /// execute on the fast single-Commit path with `plan = None`. Larger,
    /// mixed-limit, or queued invites return `plan = Some(...)` carrying the
    /// durable `plan_id`, `held_reason`, and typed per-invitee statuses; poll
    /// [`Self::invite_plan`] or [`Self::invite_plans`] to observe background
    /// batch completion.
    pub async fn invite_members_with_plan(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_refs: Vec<String>,
        initial_admin_refs: Vec<String>,
    ) -> Result<InviteMembersWithPlanResultFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_group_admin(&state, &canonical)?;
        let outcome = self
            .runtime
            .invite_members_with_plan(
                &account_ref,
                &group_id,
                &member_refs,
                &initial_admin_refs,
                marmot_app::MemberResolutionPolicy::Partial,
            )
            .await?;
        Ok(outcome.into())
    }

    /// List durable batched invite plans for `group_id_hex`, or all active
    /// durable invite plans for the account when `group_id_hex` is `None`.
    pub async fn invite_plans(
        &self,
        account_ref: String,
        group_id_hex: Option<String>,
    ) -> Result<Vec<AppInvitePlanFfi>, MarmotKitError> {
        let group_id = group_id_hex.as_deref().map(group_id_from_hex).transpose()?;
        super::ffi_list(
            self.runtime
                .invite_plans(&account_ref, group_id.as_ref())
                .await,
        )
    }

    /// Read one durable batched invite plan by `plan_id`.
    pub async fn invite_plan(
        &self,
        account_ref: String,
        plan_id: String,
    ) -> Result<Option<AppInvitePlanFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .invite_plan(&account_ref, &plan_id)
            .await?
            .map(Into::into))
    }

    /// List durable unresolved expired-invitation observations for `group_id_hex`,
    /// or across all groups of the account when `group_id_hex` is `None`.
    pub async fn expired_invitations(
        &self,
        account_ref: String,
        group_id_hex: Option<String>,
    ) -> Result<Vec<AppExpiredInvitationFfi>, MarmotKitError> {
        let group_id = group_id_hex.as_deref().map(group_id_from_hex).transpose()?;
        super::ffi_list(
            self.runtime
                .expired_invitations(&account_ref, group_id.as_ref())
                .await,
        )
    }

    /// Dismiss one durable expired-invitation observation locally by `custody_id`.
    pub async fn dismiss_expired_invitation(
        &self,
        account_ref: String,
        custody_id: String,
    ) -> Result<(), MarmotKitError> {
        Ok(self
            .runtime
            .dismiss_expired_invitation(&account_ref, &custody_id)
            .await?)
    }

    pub async fn remove_members(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_refs: Vec<String>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_remove_members(&state, &canonical, &member_refs)?;
        let summary = self
            .runtime
            .remove_members(&account_ref, &group_id, &member_refs)
            .await?;
        Ok(summary.into())
    }

    pub async fn leave_group(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_request_leave(&state, &canonical)?;
        let summary = self.runtime.leave_group(&account_ref, &group_id).await?;
        Ok(summary.into())
    }

    /// Cancel this account's blocked leave, on this device only. Offer it
    /// while `GroupManagementStateFfi::can_cancel_leave` holds: the leave is
    /// blocked because this account is the group's last active admin. The
    /// chat reads as joined again, and the account can send. Any other state
    /// returns `MarmotKitError::LeaveNotBlocked`. With device groups on,
    /// the account's other devices keep their own blocked leaves.
    pub async fn cancel_leave(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<(), MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self.runtime.cancel_leave(&account_ref, &group_id).await?)
    }

    /// Dismiss the "successor group not received" notice of a reinitialized
    /// group, on this device. Offer it while the group's
    /// `AppGroupRecordFfi::successor_status` is `NotReceived`; afterwards it
    /// reads `Dismissed`. The successor can no longer be joined here, and an
    /// ordinary invitation can bring the account back. Pass the
    /// reinitialized group's own id. A group that was not reinitialized is
    /// refused; nothing is published.
    pub async fn dismiss_reinit_successor_notice(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<(), MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .dismiss_reinit_successor_notice(&account_ref, &group_id)
            .await?)
    }

    /// Reset a group on this account-device, without sending an
    /// MLS leave or disband. Erases local history and protocol state, cancels
    /// group work, and rejects old welcomes. A valid Welcome whose authenticated
    /// inner creation time is strictly newer than the reset's Unix-second
    /// cutoff can join the same group with fresh state. Equal-second invitations
    /// are rejected; receipt time and outer wrapper time do not establish freshness. Hosts
    /// should close the group's UI subscriptions and clear their media caches.
    /// Returns true when resetting, false when already awaiting a fresh Welcome.
    pub async fn forget_group_local(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .forget_group_local(&account_ref, &group_id)
            .await?)
    }

    /// Delete this group's local app data without performing an MLS leave. The
    /// caller should cancel any active UI subscriptions for the group before
    /// invoking the wipe. The runtime removes the active transport route, then
    /// transactionally drops the chat-list/account projection, plaintext app
    /// events, timeline rows, push-token rows, and cached encrypted-media epoch
    /// secrets. MLS/OpenMLS group state is left
    /// intact; a future fresh group delivery can recreate a local chat row.
    /// Returns true if any local rows or a live route were removed.
    pub async fn delete_group_local(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .delete_group_local(&account_ref, &group_id)
            .await?)
    }

    /// Read local committed application-owned state; None means absent.
    /// Refresh on group events. Ids below the application range
    /// (`APP_OWNED_APP_COMPONENT_ID_START`, 0xf000) are protocol space and
    /// are rejected.
    pub async fn group_app_component(
        &self,
        account_ref: String,
        group_id_hex: String,
        component_id: u16,
    ) -> Result<Option<GroupAppComponentFfi>, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .group_app_component(&account_ref, &group_id, component_id)
            .await?
            .map(|data| GroupAppComponentFfi { component_id, data }))
    }

    /// Admin-only replacement of optional application-owned group state.
    /// Ids below the application range (0xf000), required components and data
    /// over `APP_COMPONENT_DATA_MAX_LEN` are rejected. Empty bytes do not
    /// remove the component. State survives message expiry and is included in
    /// Welcomes, so it is re-encoded into every later commit; keep it small.
    pub async fn update_app_component(
        &self,
        account_ref: String,
        group_id_hex: String,
        component_id: u16,
        data: Vec<u8>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .update_app_component(&account_ref, &group_id, component_id, data)
            .await?
            .into())
    }

    /// Set the per-group disappearing-message retention, wrapping the engine's
    /// `update_message_retention`. `disappearing_message_secs` of `0` disables
    /// expiry; any positive value is the retention window in seconds. Thin
    /// passthrough over the already-public engine API (mdk#571).
    pub async fn update_message_retention(
        &self,
        account_ref: String,
        group_id_hex: String,
        disappearing_message_secs: u64,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .update_message_retention(&account_ref, &group_id, disappearing_message_secs)
            .await?;
        Ok(summary.into())
    }

    /// Run a bounded, targeted history catch-up for a single group's routes
    /// (mdk#2283), bypassing per-route/relay recovery backoff and cooldowns for
    /// that group alone. Call after a group change fails with `GroupCatchingUp`
    /// (or proactively before a group change): if this returns `CaughtUp` or
    /// `NotBehind`, re-invoke the normal group-change command once; otherwise
    /// wait or ask the user before calling `acknowledge_group_catching_up`.
    /// `max_wait_ms` defaults to 5000 ms when `None` and is clamped to at most
    /// 30000 ms.
    pub async fn catch_up_group(
        &self,
        account_ref: String,
        group_id_hex: String,
        max_wait_ms: Option<u32>,
    ) -> Result<GroupCatchUpOutcomeFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let budget = max_wait_ms.map(|ms| std::time::Duration::from_millis(u64::from(ms)));
        Ok(self
            .runtime
            .catch_up_group(&account_ref, &group_id, budget)
            .await?
            .into())
    }

    /// After a group change fails with `GroupCatchingUp`, record that the user
    /// accepts the risk: this device may be behind its group, so the change can
    /// split the group for everyone. Retry the change afterwards. Admits one
    /// change attempt at the device's current epoch, consumed even if it
    /// fails, and is not persisted. Returns false when the group is not
    /// catching up.
    pub async fn acknowledge_group_catching_up(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .acknowledge_group_catching_up(&account_ref, &group_id)
            .await?)
    }

    /// After a group change fails with `GroupCommitUndelivered`, record that the
    /// user accepts the risk: the group's changes have not reached every relay,
    /// so members on those relays may not follow this change either. Retry the
    /// change afterwards. Every relay refusal in the group is dismissed for
    /// good, across restarts too. It also admits one change attempt, consumed
    /// even if it fails and not persisted, while only the changes owed or
    /// refused now gate. Returns false when no relay is owed or has refused a
    /// change of yours.
    pub async fn acknowledge_group_commit_undelivered(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .acknowledge_group_commit_undelivered(&account_ref, &group_id)
            .await?)
    }

    /// The group's oldest change of yours that a group relay refused, until
    /// acknowledged, or else the oldest one some group relays have not accepted
    /// yet; `None` once no relay is owed a change of yours and every relay
    /// refusal has been acknowledged. `refusedRelays` lists the relays that
    /// refused it: MDK will not deliver it there, and members who read only
    /// those relays may not have it. Group changes fail with
    /// `GroupCommitUndelivered` at once on a refusal. With only owed relays,
    /// `Some` means show "not delivered to every relay yet"; it does not mean
    /// the next change fails: group changes fail only once `since` is two
    /// minutes old, because a healthy relay cut off at the first
    /// acknowledgement is retried after 30 seconds. No event announces
    /// delivery completing; poll while showing it.
    pub async fn group_commit_delivery(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<Option<GroupCommitDeliveryFfi>, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .group_commit_delivery(&account_ref, &group_id)
            .await?
            .map(|delivery| GroupCommitDeliveryFfi {
                group_id_hex,
                owed_relay_urls: delivery.owed_relay_urls,
                relay_count: delivery.relay_count,
                since: delivery.since,
                refused_relays: delivery
                    .refused_relays
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            }))
    }

    /// The group's changes of yours that were not applied, oldest first
    /// (mdk#2332). Each one's call answered `CompletionUnknown` (or
    /// `AcceptedPending`, queued) and MDK then gave its commit up: no relay
    /// received it, none would take it, or every relay refused it. Nothing
    /// reached members and MDK does not send it again. A record stays, across
    /// restarts and later changes, until `acknowledge_change_not_delivered`
    /// or the group's local state is removed; read it on start, since the
    /// `GroupChangeNotDelivered` and `QueuedIntentRefused` events only
    /// notify. Local read; no network I/O.
    pub async fn group_changes_not_delivered(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<Vec<crate::conversions::GroupChangeNotDeliveredFfi>, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        super::ffi_list(
            self.runtime
                .group_changes_not_delivered(&account_ref, &group_id)
                .await,
        )
    }

    /// The group's own commit that has not confirmed yet, or `None`
    /// (mdk#2332). While it is pending, group changes fail with
    /// `GroupCommitPending`. `Sending` covers its first ten minutes, and any
    /// time no relay may hold it; `Stuck` means some relay may hold it, none
    /// has acknowledged it, and MDK keeps sending it without ever giving it
    /// up. It ends by confirming, which no event announces, or by being given
    /// up, which `group_changes_not_delivered` reports for a change of yours.
    /// Poll while showing it. Local read; no network I/O.
    pub async fn group_pending_commit(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<Option<crate::conversions::GroupPendingCommitFfi>, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .group_pending_commit(&account_ref, &group_id)
            .await?
            .map(|commit| crate::conversions::GroupPendingCommitFfi::new(group_id_hex, commit)))
    }

    /// Delete one of `group_changes_not_delivered` by its `commit_id_hex`
    /// once the user has seen it (mdk#2332). Returns false, changing nothing,
    /// when the group holds no such record. No network I/O.
    pub async fn acknowledge_change_not_delivered(
        &self,
        account_ref: String,
        group_id_hex: String,
        commit_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .acknowledge_change_not_delivered(&account_ref, &group_id, &commit_id_hex)
            .await?)
    }

    /// Canonical creates or confirmed Adds whose Welcome is still owed, oldest first. The coarse
    /// size class is a best-effort diagnosis, never a terminal verdict. The
    /// pending notice is once per process/Welcome; re-read this query for later
    /// causes. Coarse legacy retries may replace a specific cause with None
    /// (Unknown) while the same repair handle and debt remain.
    pub async fn pending_welcome_deliveries(
        &self,
        account_ref: String,
    ) -> Result<Vec<crate::conversions::PendingWelcomeDeliveryFfi>, MarmotKitError> {
        super::ffi_list(self.runtime.pending_welcome_deliveries(&account_ref).await)
    }

    /// Whether each of this account's invites reached the invited account's
    /// inbox relays (mdk#1706): one answer per group and invited account, for
    /// `group_id_hex` or, when `None`, every group. `RelayAccepted` means a
    /// relay stored the Welcome, not that the recipient received it or joined.
    /// Read from durable records, so it answers after a restart and for a group
    /// not loaded yet; `InviteDeliveryChanged` reports changes. Only invites
    /// sent after this device upgraded are listed; an older Welcome stays in
    /// `pending_welcome_deliveries`. Local read; no network I/O.
    pub async fn invite_deliveries(
        &self,
        account_ref: String,
        group_id_hex: Option<String>,
    ) -> Result<Vec<crate::conversions::InviteDeliveryFfi>, MarmotKitError> {
        let group_id = group_id_hex.as_deref().map(group_id_from_hex).transpose()?;
        super::ffi_list(
            self.runtime
                .invite_deliveries(&account_ref, group_id.as_ref())
                .await,
        )
    }

    /// Re-read on GroupStateUpdated; display uncertainty separately from whether
    /// the user accepted the original invitation. `history_notice_ids` are this
    /// group's "history may be incomplete" occurrences.
    pub async fn group_recovery_status(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<crate::conversions::GroupRecoveryStatusFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .group_recovery_status(&account_ref, &group_id)
            .await?
            .into())
    }

    /// Call only after explicit user consent to replace the active copy. Show
    /// the offer's authenticated inviter and pass its exact id and state token.
    pub async fn confirm_group_rejoin(
        &self,
        account_ref: String,
        welcome_id_hex: String,
        local_state_token: String,
    ) -> Result<crate::conversions::GroupRecoveryStatusFfi, MarmotKitError> {
        let welcome_id = cgka_traits::MessageId::new(welcome_id_bytes(&welcome_id_hex)?);
        let token = rejoin_token_bytes(&local_state_token)?;
        Ok(self
            .runtime
            .confirm_group_rejoin(&account_ref, &welcome_id, &token)
            .await?
            .into())
    }

    pub async fn decline_group_rejoin(
        &self,
        account_ref: String,
        welcome_id_hex: String,
    ) -> Result<(), MarmotKitError> {
        let welcome_id = cgka_traits::MessageId::new(welcome_id_bytes(&welcome_id_hex)?);
        Ok(self
            .runtime
            .decline_group_rejoin(&account_ref, &welcome_id)
            .await?)
    }

    /// Explicitly request trusted device-group sibling chat healing for
    /// `group_id_hex`. Broadcasts a read-only probe inside the account's
    /// trusted device group and returns the updated `GroupRecoveryStatusFfi`
    /// (including `sibling_recovery`). Idempotent while an unexpired episode is
    /// already in flight; re-read `group_recovery_status` on `GroupStateUpdated`.
    pub async fn request_sibling_chat_resync(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<crate::conversions::GroupRecoveryStatusFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .request_sibling_chat_resync(&account_ref, &group_id)
            .await?
            .into())
    }

    /// Explicitly confirm a pending pre-grant sibling chat recovery offer
    /// (`SiblingChatRecoveryStateFfi::AwaitingGrantConfirmation`, including
    /// superseding an expired grant that retained the signer) and sign/send
    /// its `grant`. Returns the updated `GroupRecoveryStatusFfi`.
    pub async fn confirm_sibling_chat_resync(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<crate::conversions::GroupRecoveryStatusFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .confirm_sibling_chat_resync(&account_ref, &group_id)
            .await?
            .into())
    }

    /// Cancel an active sibling chat recovery episode (`Probing`,
    /// `AwaitingGrantConfirmation`, `Granted`, or `AwaitingConfirmation`)
    /// without discarding the local chat copy. For a live `Granted` episode,
    /// marks the durable grant cancelled while retaining its private
    /// KeyPackages/signers so any late `recovery_welcome` still requires fresh
    /// explicit confirmation via `confirm_group_rejoin`. Returns the updated
    /// `GroupRecoveryStatusFfi`.
    pub async fn cancel_sibling_chat_resync(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<crate::conversions::GroupRecoveryStatusFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .cancel_sibling_chat_resync(&account_ref, &group_id)
            .await?
            .into())
    }

    /// List incoming invites whose external ratchet tree is hosted only outside
    /// the deployment's media servers and therefore await explicit user consent
    /// before any external host is contacted. Refresh on
    /// `PendingExternalTreeInvitesChanged`.
    pub async fn pending_external_tree_invites(
        &self,
        account_ref: String,
    ) -> Result<Vec<PendingExternalTreeInviteFfi>, MarmotKitError> {
        super::ffi_list(
            self.runtime
                .pending_external_tree_invites(&account_ref)
                .await,
        )
    }

    /// Consent to fetch the external ratchet tree for `delivery_id_hex` from
    /// its external host(s) and complete the MLS join. Call only after showing
    /// the invite's `external_hosts` and warning that group metadata cannot be
    /// MLS-authenticated until the fetch succeeds.
    pub async fn accept_external_tree_invite(
        &self,
        account_ref: String,
        delivery_id_hex: String,
    ) -> Result<ExternalTreeInviteAcceptOutcomeFfi, MarmotKitError> {
        Ok(self
            .runtime
            .accept_external_tree_invite(&account_ref, &delivery_id_hex)
            .await?
            .into())
    }

    /// Decline a consent-pending external ratchet-tree invite without
    /// contacting any external host or consuming any KeyPackage.
    pub async fn decline_external_tree_invite(
        &self,
        account_ref: String,
        delivery_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        Ok(self
            .runtime
            .decline_external_tree_invite(&account_ref, &delivery_id_hex)
            .await?)
    }

    pub async fn accept_group_invite(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<AppGroupRecordFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let group = self
            .runtime
            .accept_group_invite(&account_ref, &group_id)
            .await?;
        Ok(group.into())
    }

    pub async fn decline_group_invite(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupInviteDeclineResultFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let result = self
            .runtime
            .decline_group_invite(&account_ref, &group_id)
            .await?;
        Ok(result.into())
    }

    pub async fn update_group_profile(
        &self,
        account_ref: String,
        group_id_hex: String,
        name: Option<String>,
        description: Option<String>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .update_group_profile(&account_ref, &group_id, name, description)
            .await?;
        Ok(summary.into())
    }

    /// Encrypt and upload a group avatar to Blossom, then commit the
    /// `marmot.group.blossom.image.v1` component. `plaintext` must contain the
    /// decoded image bytes; use `clear_group_image` to remove an existing
    /// encrypted Blossom avatar.
    pub async fn update_group_image(
        &self,
        account_ref: String,
        group_id_hex: String,
        plaintext: Vec<u8>,
        media_type: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        validate_group_image_plaintext(&plaintext)?;
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .update_group_image(&account_ref, &group_id, plaintext, media_type)
            .await?;
        Ok(summary.into())
    }

    /// Clear the group's encrypted Blossom avatar by committing the absent
    /// `marmot.group.blossom.image.v1` component state.
    pub async fn clear_group_image(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .update_group_image(&account_ref, &group_id, Vec::new(), String::new())
            .await?;
        Ok(summary.into())
    }

    /// Fetch and decrypt the group's encrypted Blossom avatar
    /// (`marmot.group.blossom.image.v1`) into raw image bytes (PNG/JPEG/…).
    /// Errors when the group has no Blossom image set. Presence and the
    /// content hash (for caching) are on `AppGroupRecordFfi::image_hash_hex`;
    /// when the group also carries a URL avatar, the URL takes precedence
    /// for rendering.
    pub async fn download_group_blossom_image(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<Vec<u8>, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let bytes = self
            .runtime
            .download_group_blossom_image(&account_ref, &group_id)
            .await?;
        Ok(bytes)
    }

    /// Set (or clear, with `url = None`) the group's URL-based avatar
    /// (`marmot.group.avatar-url.v1`). The URL is validated (https-only, no
    /// localhost/private hosts) and normalized before it is committed.
    pub async fn update_group_avatar_url(
        &self,
        account_ref: String,
        group_id_hex: String,
        url: Option<String>,
        dim: Option<String>,
        thumbhash: Option<String>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .update_group_avatar_url(&account_ref, &group_id, url, dim, thumbhash)
            .await?;
        Ok(summary.into())
    }

    /// Replace the group's encrypted-media default blob endpoints as a full
    /// `marmot.group.encrypted-media.v1` component update. Requires the caller
    /// to be an admin. Sets primary upload targets only: default uploads
    /// without an explicit `blossom_server` still best-effort mirror ciphertext
    /// to the sender's receiver-fetchable deployment media endpoints when the
    /// primary host is not in that subset.
    pub async fn replace_encrypted_media_blob_endpoints(
        &self,
        account_ref: String,
        group_id_hex: String,
        endpoints: Vec<AppBlobEndpointFfi>,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let summary = self
            .runtime
            .replace_encrypted_media_blob_endpoints(
                &account_ref,
                &group_id,
                endpoints.into_iter().map(Into::into).collect(),
            )
            .await?;
        Ok(summary.into())
    }

    /// Grant admin rights to `member_ref` (npub or hex). Requires the caller
    /// to be an admin; publishes a group state update.
    pub async fn promote_admin(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_ref: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_promote_admin(&state, &canonical, &member_ref)?;
        let summary = self
            .runtime
            .promote_admin(&account_ref, &group_id, &member_ref)
            .await?;
        Ok(summary.into())
    }

    /// Revoke `member_ref`'s admin rights.
    pub async fn demote_admin(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_ref: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_demote_admin(&state, &canonical, &member_ref)?;
        let summary = self
            .runtime
            .demote_admin(&account_ref, &group_id, &member_ref)
            .await?;
        Ok(summary.into())
    }

    /// Step down as an admin of `group_id_hex` (demote the active account).
    pub async fn self_demote_admin(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<SendSummaryFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_self_demote_admin(&state, &canonical)?;
        let summary = self
            .runtime
            .self_demote_admin(&account_ref, &group_id)
            .await?;
        Ok(summary.into())
    }

    /// Same as [`Self::invite_members`], returning the post-mutation group
    /// snapshot.
    pub async fn invite_members_detailed(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_refs: Vec<String>,
    ) -> Result<GroupInviteResultFfi, MarmotKitError> {
        self.invite_members_detailed_with_initial_admins(
            account_ref,
            group_id_hex,
            member_refs,
            Vec::new(),
        )
        .await
    }

    /// Same as [`Self::invite_members_with_initial_admins`], returning the
    /// post-mutation group snapshot.
    pub async fn invite_members_detailed_with_initial_admins(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_refs: Vec<String>,
        initial_admin_refs: Vec<String>,
    ) -> Result<GroupInviteResultFfi, MarmotKitError> {
        let (group_id, summary) = invite_group_members(
            self,
            &account_ref,
            &group_id_hex,
            &member_refs,
            &initial_admin_refs,
        )
        .await?;
        let details = group_details_for(self, &account_ref, &group_id).await?;
        let account = self.runtime.accounts().resolve(&account_ref)?;
        let management_state = group_management_state_ffi(
            &account.account_id_hex,
            &details,
            self.app.admin_leave_steps_down(),
        );
        Ok(GroupInviteResultFfi {
            invite: summary.into(),
            details,
            management_state,
        })
    }

    pub async fn remove_members_detailed(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_refs: Vec<String>,
    ) -> Result<GroupMutationResultFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_remove_members(&state, &canonical, &member_refs)?;
        let summary = self
            .runtime
            .remove_members(&account_ref, &group_id, &member_refs)
            .await?;
        group_mutation_result_for(self, &account_ref, &group_id, summary.into()).await
    }

    pub async fn promote_admin_detailed(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_ref: String,
    ) -> Result<GroupMutationResultFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_promote_admin(&state, &canonical, &member_ref)?;
        let summary = self
            .runtime
            .promote_admin(&account_ref, &group_id, &member_ref)
            .await?;
        group_mutation_result_for(self, &account_ref, &group_id, summary.into()).await
    }

    pub async fn demote_admin_detailed(
        &self,
        account_ref: String,
        group_id_hex: String,
        member_ref: String,
    ) -> Result<GroupMutationResultFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_demote_admin(&state, &canonical, &member_ref)?;
        let summary = self
            .runtime
            .demote_admin(&account_ref, &group_id, &member_ref)
            .await?;
        group_mutation_result_for(self, &account_ref, &group_id, summary.into()).await
    }

    pub async fn self_demote_admin_detailed(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupMutationResultFfi, MarmotKitError> {
        let (group_id, canonical, state) =
            group_preflight(self, &account_ref, &group_id_hex).await?;
        ensure_can_self_demote_admin(&state, &canonical)?;
        let summary = self
            .runtime
            .self_demote_admin(&account_ref, &group_id)
            .await?;
        group_mutation_result_for(self, &account_ref, &group_id, summary.into()).await
    }

    /// Current MLS state (epoch, member count, required components) for the
    /// conversation developer/debug view.
    pub async fn group_mls_state(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<AppGroupMlsStateFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let state = self
            .runtime
            .group_mls_state(&account_ref, &group_id)
            .await?;
        Ok(state.into())
    }

    /// Stored groups that failed session-open hydration and were skipped so the
    /// rest of the account could open (mdk#151 / #417). These groups are
    /// not in the live roster and otherwise vanish from the account with no
    /// explanation; surface them in a per-group recovery flow (mdk#426)
    /// distinct from healthy and archived groups, using `reason` to pick the
    /// per-reason guidance, and offer
    /// [`Self::retry_hydrate_quarantined_group`].
    pub async fn quarantined_groups(
        &self,
        account_ref: String,
    ) -> Result<Vec<AppQuarantinedGroupFfi>, MarmotKitError> {
        let groups = self.runtime.quarantined_groups(&account_ref).await?;
        Ok(groups.into_iter().map(Into::into).collect())
    }

    /// Re-attempt hydration of a single quarantined group (mdk#426).
    ///
    /// Non-destructive, user-initiated recovery for a transiently-bad group
    /// (e.g. a partial DB restore that has since completed). Returns `true` if
    /// the group recovered and is now a live chat (it leaves the quarantine
    /// list and reappears in the chat list), `false` if it is still unhealthy
    /// and stays quarantined. Errors with `UnknownGroup` if the id is not
    /// currently quarantined.
    pub async fn retry_hydrate_quarantined_group(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<bool, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .retry_hydrate_quarantined_group(&account_ref, &group_id)
            .await?)
    }

    /// Flag a group archived (or restore it). Local-only projection state —
    /// it does not change membership or publish anything. The chats list
    /// filters archived groups unless `include_archived` is set.
    pub async fn set_group_archived(
        &self,
        account_ref: String,
        group_id_hex: String,
        archived: bool,
    ) -> Result<AppGroupRecordFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        let group_id_hex = hex::encode(group_id.as_slice());
        let group = self
            .runtime
            .set_group_archived(&account_ref, &group_id_hex, archived)
            .await?;
        Ok(group.into())
    }

    pub async fn group_maintenance_status(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupMaintenanceStatusFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .maintenance_status(&account_ref, &group_id)
            .await?
            .into())
    }

    pub async fn key_package_maintenance_status(
        &self,
        account_ref: String,
    ) -> Result<Option<KeyPackageMaintenanceStatusFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .key_package_maintenance_status(&account_ref)
            .await?
            .map(Into::into))
    }

    pub async fn schedule_group_self_update(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<String, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .schedule_manual_self_update(&account_ref, &group_id)
            .await?)
    }

    pub async fn periodic_maintenance_policy(
        &self,
        account_ref: String,
    ) -> Result<PeriodicMaintenancePolicyFfi, MarmotKitError> {
        Ok(self
            .runtime
            .periodic_maintenance_policy(&account_ref)
            .await?
            .into())
    }

    pub async fn set_periodic_maintenance_policy(
        &self,
        account_ref: String,
        policy: PeriodicMaintenancePolicyFfi,
    ) -> Result<(), MarmotKitError> {
        Ok(self
            .runtime
            .set_periodic_maintenance_policy(&account_ref, policy.into())
            .await?)
    }

    /// Pause background maintenance for an account (periodic maintenance,
    /// quiet history-recovery sweeps and rechecks, content-report backfill,
    /// legacy message-row promotion, and periodic compaction). Live delivery,
    /// held-frame fence unblocking, and explicit foreground repair passes stay
    /// active. Hosts should pause only while backgrounded and call
    /// `resume_maintenance` upon returning to the foreground.
    pub async fn pause_maintenance(&self, account_ref: String) -> Result<(), MarmotKitError> {
        Ok(self.runtime.pause_maintenance(&account_ref).await?)
    }

    /// Resume background maintenance paused by `pause_maintenance`.
    pub async fn resume_maintenance(&self, account_ref: String) -> Result<(), MarmotKitError> {
        Ok(self.runtime.resume_maintenance(&account_ref).await?)
    }

    pub async fn run_due_maintenance(
        &self,
        account_ref: String,
    ) -> Result<MaintenanceRunSummaryFfi, MarmotKitError> {
        Ok(self.runtime.run_due_maintenance(&account_ref).await?.into())
    }
}

fn welcome_id_bytes(value: &str) -> Result<Vec<u8>, MarmotKitError> {
    hex::decode(value).map_err(|_| MarmotKitError::InvalidHex {
        details: "invalid Welcome identifier".into(),
    })
}

fn rejoin_token_bytes(value: &str) -> Result<Vec<u8>, MarmotKitError> {
    if value.len() != 64 {
        return Err(MarmotKitError::InvalidHex {
            details: "rejoin token must contain 32 bytes".into(),
        });
    }
    hex::decode(value).map_err(|_| MarmotKitError::InvalidHex {
        details: "invalid rejoin token".into(),
    })
}

#[cfg(test)]
mod tests {
    use crate::commands::test_support as support;
    use cgka_traits::TransportEndpoint;
    use marmot_app::{AccountSetupRequest, MarmotApp};
    use nostr_sdk::local_relay::MockRelay;

    use super::*;

    fn white_noise_test_kit(url: &str) -> (tempfile::TempDir, Marmot) {
        let root = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay_and_config(
            root.path(),
            url.to_owned(),
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        (root, support::kit(app))
    }

    /// marmot-app's account read-state oracle stays off in a downstream
    /// crate's tests, though this crate links marmot-app with `test-support`
    /// (mdk#3273). marmot-app's
    /// `read_state_oracle_runs_in_marmot_app_integration_tests` is the other
    /// half.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_state_oracle_stays_off_in_downstream_tests() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await.to_string();
        let (_root, kit) = white_noise_test_kit(&url);
        let endpoint = TransportEndpoint(url);
        let account = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint],
                ..AccountSetupRequest::default()
            })
            .await
            .unwrap()
            .account
            .account_id_hex;
        marmot_app::worker_fences::worker_round_trip(&kit.runtime, &account)
            .await
            .unwrap();
        assert_eq!(marmot_app::read_state_oracle_checks(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_component_and_key_package_status_ffi_roundtrip() {
        let relay = nostr_sdk::local_relay::LocalRelay::builder()
            .max_event_size(2 * 1024 * 1024)
            .build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        let (_root, kit) = white_noise_test_kit(&url);
        let account = support::create_identity(&kit, url)
            .await
            .account
            .account_id_hex;
        // Reuse this genuine identity publication for the summary's opaque
        // KeyPackage and signed event. This is a conversion contrast, not a
        // second key generation/publication or a replay of native lifecycle proof.
        let published = kit
            .runtime
            .key_package_maintenance_status(&account)
            .await
            .unwrap()
            .expect("identity published a KeyPackage");
        let artifact = published.authored_signed_event.clone().unwrap();
        let expected_event = hex::encode(artifact.id.as_slice());
        let targets: Vec<_> = [
            (cgka_traits::TransportFanoutAttemptState::Accepted, 1),
            (cgka_traits::TransportFanoutAttemptState::Unattempted, 2),
            (cgka_traits::TransportFanoutAttemptState::AttemptedFailed, 3),
            (
                cgka_traits::TransportFanoutAttemptState::PolicyProhibited,
                4,
            ),
        ]
        .into_iter()
        .flat_map(|(state, count)| {
            (0..count).map(move |index| {
                let attempted = matches!(
                    state,
                    cgka_traits::TransportFanoutAttemptState::Accepted
                        | cgka_traits::TransportFanoutAttemptState::AttemptedFailed
                        | cgka_traits::TransportFanoutAttemptState::PolicyProhibited
                );
                cgka_traits::TransportFanoutTarget {
                    endpoint: TransportEndpoint(format!("wss://{state:?}-{index}.example")),
                    state,
                    attempt_count: u32::from(attempted),
                    last_attempt_at: attempted.then_some(artifact.created_at),
                    failure_code: match state {
                        cgka_traits::TransportFanoutAttemptState::AttemptedFailed => {
                            Some("publish_failed".into())
                        }
                        cgka_traits::TransportFanoutAttemptState::PolicyProhibited => {
                            Some("endpoint_removed_from_policy".into())
                        }
                        _ => None,
                    },
                }
            })
        })
        .collect();
        let mut current = published.clone();
        current.phase = cgka_traits::MaintenancePhase::Fanout;
        current.publication_targets = targets;
        let summary = KeyPackageMaintenanceStatusFfi::from(current);
        assert_eq!(
            (
                summary.accepted_fanout_targets,
                summary.unattempted_fanout_targets,
                summary.failed_fanout_targets,
                summary.policy_prohibited_fanout_targets
            ),
            (1, 2, 3, 4)
        );
        assert_eq!(
            (
                summary.pending_event_id_hex,
                summary.pending_attempt_count,
                summary.pending_last_failure_code
            ),
            (None, 0, None)
        );
        let mut pending =
            cgka_traits::KeyPackageLifecycleState::slot_only(published.stable_slot_id);
        pending.phase = cgka_traits::MaintenancePhase::Retry;
        pending.pending_replacement = Some(cgka_traits::PendingKeyPackageReplacement {
            generation_revision: published.generation_revision,
            key_package: published.current_key_package.unwrap(),
            key_package_ref: published.current_key_package_ref.unwrap(),
            authored_created_at: artifact.created_at,
            not_before: published.current_not_before.unwrap(),
            not_after: published.current_not_after.unwrap(),
            refresh_at: published.refresh_at.unwrap(),
            signed_event: Some(artifact),
            targets: published
                .publication_targets
                .into_iter()
                .map(|mut target| {
                    // Every configured endpoint was attempted; a still-pending
                    // failed publication has no accepted or unattempted target.
                    target.state = cgka_traits::TransportFanoutAttemptState::AttemptedFailed;
                    target.attempt_count = 1;
                    target.failure_code = Some("publish_failed".into());
                    target
                })
                .collect(),
            attempt_count: 1,
            last_failure_code: Some("publish_failed".into()),
            consumed_at: None,
        });
        let summary = KeyPackageMaintenanceStatusFfi::from(pending.clone());
        assert_eq!(
            (
                summary.pending_event_id_hex,
                summary.pending_attempt_count,
                summary.pending_last_failure_code
            ),
            (Some(expected_event), 1, Some("publish_failed".into()))
        );
        pending.phase = cgka_traits::MaintenancePhase::PendingPublication;
        let unsigned = pending.pending_replacement.as_mut().unwrap();
        unsigned.signed_event = None;
        unsigned.attempt_count = 0;
        unsigned.last_failure_code = None;
        // Before signing, no transport target has been attempted.
        for target in &mut unsigned.targets {
            target.state = cgka_traits::TransportFanoutAttemptState::Unattempted;
            target.attempt_count = 0;
            target.last_attempt_at = None;
            target.failure_code = None;
        }
        let summary = KeyPackageMaintenanceStatusFfi::from(pending);
        assert_eq!(
            summary.phase,
            crate::conversions::MaintenancePhaseFfi::PendingPublication
        );
        assert_eq!(
            (
                summary.pending_event_id_hex,
                summary.pending_attempt_count,
                summary.pending_last_failure_code
            ),
            (None, 0, None)
        );
        let peer = support::create_identity(&kit, relay.url().await.to_string())
            .await
            .account
            .account_id_hex;
        let direct = kit
            .start_direct_conversation_with_options(
                account.clone(),
                peer.clone(),
                DirectConversationOptionsFfi {
                    disappearing_message_secs: 300,
                },
            )
            .await
            .expect("start through the exported binding");
        let details = kit
            .group_details(account.clone(), direct.clone())
            .await
            .expect("returned hex MLS id is accepted by binding queries");
        assert_eq!(details.group.name, "");
        assert_eq!(details.group.disappearing_message_secs, 300);
        let mut admins = details.group.admins;
        admins.sort();
        let mut expected_admins = vec![account.clone(), peer.clone()];
        expected_admins.sort();
        assert_eq!(admins, expected_admins);
        assert_eq!(
            kit.start_direct_conversation(account.clone(), npub(&peer))
                .await
                .unwrap(),
            direct
        );
        assert_eq!(
            kit.group_details(account.clone(), direct.clone())
                .await
                .unwrap()
                .group
                .disappearing_message_secs,
            300
        );
        for name in ["generic", ""] {
            let generic = support::create_group(&kit, &account, name, vec![peer.clone()]).await;
            let details = kit.group_details(account.clone(), generic).await.unwrap();
            assert_eq!(details.group.admins, vec![account.clone()]);
        }

        let group = support::create_group(&kit, &account, "components", vec![]).await;
        assert!(
            kit.group_app_component(account.clone(), group.clone(), 0xf301)
                .await
                .unwrap()
                .is_none()
        );
        for data in [vec![0, 1, 255], vec![]] {
            kit.update_app_component(account.clone(), group.clone(), 0xf301, data.clone())
                .await
                .unwrap();
            let value = kit
                .group_app_component(account.clone(), group.clone(), 0xf301)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(value.component_id, 0xf301);
            assert_eq!(value.data, data);
        }
        let invalid = kit
            .update_app_component(account.clone(), group.clone(), 0x8003, vec![])
            .await;
        assert!(matches!(
            invalid,
            Err(MarmotKitError::InvalidAppComponent { .. })
        ));
        let malformed = kit
            .group_app_component(account, "not hex".into(), 0xf301)
            .await;
        assert!(matches!(malformed, Err(MarmotKitError::InvalidHex { .. })));
        kit.runtime.shutdown_and_close().await.unwrap();
    }

    #[test]
    fn group_conversation_snapshot_round_trips_shape_and_errors() {
        support::on_large_stack(
            "ffi-group-conversation-snapshot",
            group_conversation_snapshot_round_trip_body,
        );
    }

    async fn group_conversation_snapshot_round_trip_body() {
        let (_relay, _root, kit, relay_url) = support::mock_kit().await;
        let account_ref = support::create_identity(&kit, relay_url)
            .await
            .account
            .account_id_hex;
        let group_id_hex =
            support::create_group(&kit, &account_ref, "Snapshot test", Vec::new()).await;

        let details = kit
            .group_details(account_ref.clone(), group_id_hex.clone())
            .await
            .expect("individual details");
        let management = kit
            .group_management_state(account_ref.clone(), group_id_hex.clone())
            .await
            .expect("individual management state");
        #[cfg(feature = "app-performance-telemetry")]
        let before = kit.app_performance_snapshot();
        let snapshot = kit
            .group_conversation_snapshot(account_ref.clone(), group_id_hex.clone())
            .await
            .expect("combined conversation snapshot");

        assert_eq!(
            snapshot.details.group.group_id_hex,
            details.group.group_id_hex
        );
        assert_eq!(snapshot.details.group.name, details.group.name);
        assert_eq!(snapshot.details.group.admins, details.group.admins);
        assert_eq!(snapshot.details.mls_state.epoch, details.mls_state.epoch);
        assert_eq!(snapshot.details.members.len(), details.members.len());
        assert_eq!(
            snapshot.management_state.my_account_id_hex,
            management.my_account_id_hex
        );
        assert_eq!(
            snapshot.management_state.is_self_admin,
            management.is_self_admin
        );
        assert_eq!(
            snapshot.management_state.member_actions.len(),
            snapshot.details.members.len()
        );

        let unknown = kit
            .group_conversation_snapshot(account_ref.clone(), "00".to_owned())
            .await
            .expect_err("unknown group must retain typed error mapping");
        assert!(matches!(unknown, MarmotKitError::UnknownGroup { .. }));

        #[cfg(feature = "app-performance-telemetry")]
        {
            let after = kit.app_performance_snapshot();
            assert_eq!(
                after.group_conversation_snapshot_read.attempts,
                before.group_conversation_snapshot_read.attempts + 2
            );
            assert_eq!(
                after.group_conversation_snapshot_read.successes,
                before.group_conversation_snapshot_read.successes + 1
            );
            assert_eq!(
                after.group_conversation_snapshot_read.failures,
                before.group_conversation_snapshot_read.failures + 1
            );
        }

        kit.runtime.shutdown().await;
        let stopped = kit
            .group_conversation_snapshot(account_ref, group_id_hex)
            .await
            .expect_err("stopped account must retain typed error mapping");
        assert!(matches!(stopped, MarmotKitError::RuntimeStopping));
    }

    const SELF_ID: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const OTHER_ID: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const ABSENT_ID: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    const GROUP_ID: &str = "0123456789abcdef0123456789abcdef";

    // Native scalar policy builds coherent guard inputs, not expected results.
    // No full group record, reader execution or command forwarding is claimed.
    fn state(self_admin: bool, other_admin: bool, unrecoverable: bool) -> GroupManagementStateFfi {
        let authority = marmot_app::conversation_presentation::ConversationAuthority {
            is_member: true,
            self_membership: marmot_app::SelfMembership::Member,
            is_admin: self_admin,
            admin_count: usize::from(self_admin) + usize::from(other_admin),
            pending_confirmation: false,
            leave_request_pending: false,
            leave_blocked: false,
            lifecycle: if unrecoverable {
                marmot_app::AppGroupLifecycleState::Unrecoverable
            } else {
                marmot_app::AppGroupLifecycleState::Stable
            },
            unrecoverable,
            disbanding: false,
            disbanding_enabled: true,
            has_disbanding_blockers: false,
            admin_leave_steps_down: false,
        };
        let capabilities = authority.capabilities();
        GroupManagementStateFfi {
            my_account_id_hex: SELF_ID.into(),
            is_self_admin: capabilities.is_self_admin,
            is_last_admin: capabilities.is_last_admin,
            can_invite: capabilities.can_invite,
            can_leave: capabilities.can_leave,
            requires_self_demote_before_leave: capabilities.requires_self_demote_before_leave,
            leave_request_pending: authority.leave_request_pending,
            leave_requested_at_ms: None,
            leave_blocked: authority.leave_blocked,
            can_cancel_leave: capabilities.can_cancel_leave,
            lifecycle_state: authority.lifecycle.into(),
            disbanding_enabled: authority.disbanding_enabled,
            disbanding: authority.disbanding,
            can_enable_disbanding: capabilities.can_enable_disbanding,
            can_disband: capabilities.can_disband,
            has_disbanding_blockers: false,
            own_account_blocks_disbanding: false,
            disbanding_blockers: vec![],
            disband_request: None,
            member_actions: [(SELF_ID, true, self_admin), (OTHER_ID, false, other_admin)]
                .into_iter()
                .map(|(member_id, is_self, is_admin)| {
                    let actions = authority.member_actions(is_self, is_admin);
                    GroupMemberActionStateFfi {
                        member_id_hex: member_id.into(),
                        is_self,
                        is_admin,
                        can_remove: actions.can_remove,
                        can_promote: actions.can_promote,
                        can_demote: actions.can_demote,
                    }
                })
                .collect(),
        }
    }

    fn npub(member_id: &str) -> String {
        use nostr::prelude::{PublicKey, ToBech32};
        PublicKey::from_hex(member_id).unwrap().to_bech32().unwrap()
    }

    #[test]
    fn remove_preflight_uses_role_and_target_not_display_capabilities() {
        for other_admin in [false, true] {
            let state = state(true, other_admin, true);
            assert!(!state.member_actions[1].can_remove);
            assert!(ensure_can_remove_members(&state, GROUP_ID, &[npub(OTHER_ID)]).is_ok());
        }
        let state = state(true, true, false);
        assert!(matches!(
            ensure_can_remove_members(&state, GROUP_ID, &[npub(SELF_ID)]),
            Err(MarmotKitError::AdminCannotSelfRemove { group_id_hex })
                if group_id_hex == GROUP_ID
        ));
    }

    #[test]
    fn promote_preflight_returns_already_admin() {
        let err = ensure_can_promote_admin(&state(true, true, false), GROUP_ID, &npub(OTHER_ID))
            .expect_err("promoting an admin should fail");
        assert!(
            matches!(err, MarmotKitError::AlreadyAdmin { group_id_hex, member_id_hex }
            if group_id_hex == GROUP_ID && member_id_hex == OTHER_ID)
        );
        assert!(
            ensure_can_promote_admin(&state(true, false, false), GROUP_ID, &npub(OTHER_ID)).is_ok()
        );
        let absent =
            ensure_can_promote_admin(&state(true, true, false), GROUP_ID, &npub(ABSENT_ID))
                .expect_err("an absent target must retain its normalized identity");
        assert!(
            matches!(absent, MarmotKitError::MemberNotInGroup { group_id_hex, member_id_hex }
            if group_id_hex == GROUP_ID && member_id_hex == ABSENT_ID)
        );
    }

    #[test]
    fn leave_preflight_does_not_confuse_disabled_display_with_missing_membership() {
        let mut state = state(false, true, true);
        assert!(!state.can_leave);
        // The native lifecycle owns the eventual command refusal. These next
        // two legacy contrasts exercise the lower helper with no self row;
        // they do not claim a current reader produces this retained roster.
        assert!(ensure_can_request_leave(&state, GROUP_ID).is_ok());
        state.member_actions.retain(|member| !member.is_self);
        assert!(matches!(
            ensure_can_request_leave(&state, GROUP_ID),
            Err(MarmotKitError::MemberNotInGroup { group_id_hex, member_id_hex })
                if group_id_hex == GROUP_ID && member_id_hex == SELF_ID
        ));
        state.leave_request_pending = true;
        state.leave_requested_at_ms = Some(1_700_000_000_123);
        assert!(matches!(
            ensure_can_request_leave(&state, GROUP_ID),
            Err(MarmotKitError::LeaveAlreadyRequested { group_id_hex })
                if group_id_hex == GROUP_ID
        ));
    }

    /// Without device groups an admin demotes before Leave, as before 0.15
    /// (mdk#3014 interim); the preflight refuses before any command runs.
    #[test]
    fn leave_preflight_asks_an_admin_to_demote_first() {
        for other_admin in [false, true] {
            assert!(matches!(
                ensure_can_request_leave(&state(true, other_admin, false), GROUP_ID),
                Err(MarmotKitError::AdminCannotSelfRemove { group_id_hex })
                    if group_id_hex == GROUP_ID
            ));
        }
        assert!(ensure_can_request_leave(&state(false, true, false), GROUP_ID).is_ok());
    }

    #[test]
    fn self_demote_preflight_protects_last_admin() {
        let err = ensure_can_self_demote_admin(&state(true, false, false), GROUP_ID)
            .expect_err("last admin self-demote should fail");
        assert!(
            matches!(err, MarmotKitError::WouldRemoveLastAdmin { group_id_hex }
            if group_id_hex == GROUP_ID)
        );
        let nonadmin = ensure_can_self_demote_admin(&state(false, true, false), GROUP_ID)
            .expect_err("a non-admin cannot demote itself");
        assert!(
            matches!(nonadmin, MarmotKitError::NotAdmin { group_id_hex, member_id_hex }
            if group_id_hex == GROUP_ID && member_id_hex == SELF_ID)
        );
        assert!(ensure_can_self_demote_admin(&state(true, true, false), GROUP_ID).is_ok());
    }

    #[test]
    fn admin_mutation_preflight_checks_caller_admin_first() {
        let nonadmin_state = state(false, true, false);
        let err = ensure_can_demote_admin(&nonadmin_state, GROUP_ID, OTHER_ID)
            .expect_err("non-admin caller should fail");
        assert!(matches!(err, MarmotKitError::NotGroupAdmin { group_id_hex }
            if group_id_hex == GROUP_ID));
        let empty_remove = ensure_can_remove_members(&nonadmin_state, GROUP_ID, &[])
            .expect_err("even an empty target list requires caller authorization");
        assert!(
            matches!(empty_remove, MarmotKitError::NotGroupAdmin { group_id_hex }
            if group_id_hex == GROUP_ID)
        );

        // A sole admin targeting the non-admin must get the target-role error
        // before the last-admin guard, with canonical rather than npub context.
        let target = ensure_can_demote_admin(&state(true, false, false), GROUP_ID, &npub(OTHER_ID))
            .expect_err("demotion requires an admin target");
        assert!(
            matches!(target, MarmotKitError::NotAdmin { group_id_hex, member_id_hex }
            if group_id_hex == GROUP_ID && member_id_hex == OTHER_ID)
        );
        assert!(
            ensure_can_demote_admin(&state(true, true, false), GROUP_ID, &npub(OTHER_ID)).is_ok()
        );
    }

    #[test]
    fn admin_mutation_preflight_checks_admin_before_membership() {
        // Preserve the membership-existence oracle guard (mdk#667), including
        // malformed input: authorization precedes parsing and target lookup.
        let state = state(false, true, false);
        for target in [ABSENT_ID, "not-a-member-ref"] {
            let promote_err = ensure_can_promote_admin(&state, GROUP_ID, target)
                .expect_err("non-admin promote should fail");
            assert!(
                matches!(promote_err, MarmotKitError::NotGroupAdmin { group_id_hex }
                if group_id_hex == GROUP_ID)
            );
            let demote_err = ensure_can_demote_admin(&state, GROUP_ID, target)
                .expect_err("non-admin demote should fail");
            assert!(
                matches!(demote_err, MarmotKitError::NotGroupAdmin { group_id_hex }
                if group_id_hex == GROUP_ID)
            );
            let remove_err = ensure_can_remove_members(&state, GROUP_ID, &[target.into()])
                .expect_err("non-admin remove should fail");
            assert!(
                matches!(remove_err, MarmotKitError::NotGroupAdmin { group_id_hex }
                if group_id_hex == GROUP_ID)
            );
        }
    }

    #[test]
    fn welcome_identifiers_preserve_opaque_lengths() {
        for length in [8, 16, 32, 48] {
            assert_eq!(
                welcome_id_bytes(&"aa".repeat(length)).unwrap(),
                vec![0xaa; length]
            );
        }
        assert!(matches!(welcome_id_bytes("xyz"),
            Err(MarmotKitError::InvalidHex { details }) if details == "invalid Welcome identifier"));
    }

    #[test]
    fn rejoin_tokens_require_exactly_32_bytes() {
        assert_eq!(
            rejoin_token_bytes(&"aa".repeat(32)).unwrap(),
            vec![0xaa; 32]
        );
        for (invalid, expected) in [
            (String::new(), "rejoin token must contain 32 bytes"),
            ("aa".repeat(16), "rejoin token must contain 32 bytes"),
            ("aa".repeat(33), "rejoin token must contain 32 bytes"),
            ("zz".repeat(32), "invalid rejoin token"),
        ] {
            assert!(matches!(
                rejoin_token_bytes(&invalid),
                Err(MarmotKitError::InvalidHex { details }) if details == expected
            ));
        }
    }

    #[test]
    fn initial_group_image_debug_hides_image_bytes_and_source_url() {
        // A complete 1x1 RGBA8 PNG, matching the native image keeper's format.
        let image = InitialGroupImageFfi {
            plaintext: hex::decode("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c63606060f80f00010401005fe5c34b0000000049454e44ae426082").unwrap(),
            media_type: "image/png".into(),
            source_url: Some("https://private-source-3049.example/private-source-3049.png".into()),
            dim: Some("1x1".into()),
            thumbhash: None,
        };
        let debug = format!("{image:?}");
        for forbidden in ["137, 80, 78, 71", "89504e470d0a1a0a", "private-source-3049"] {
            assert!(
                !debug.contains(forbidden),
                "private image data leaked: {forbidden}"
            );
        }
        assert!(debug.contains("plaintext_len: 70"));
        assert!(debug.contains("has_source_url: true"));
        assert!(debug.contains("image/png"));
        assert!(debug.contains("1x1"));
    }

    #[test]
    fn prepared_group_image_host_states_keep_labels_and_group_privacy() {
        use super::PreparedGroupImageUploadStateFfi as FfiState;
        use marmot_app::AppPreparedGroupImageUploadState as NativeState;

        // Each row is an independent current snapshot. First-attempt Uploading
        // retains staged count 0; success or failure gives count 1 and Consumed
        // retains the successful count. IDs match the current 16-byte hex shape.
        for (state, expected, attempt_count, error_kind, group_id) in [
            (NativeState::Staged, FfiState::Staged, 0, None, None),
            (NativeState::Uploading, FfiState::Uploading, 0, None, None),
            (NativeState::Uploaded, FfiState::Uploaded, 1, None, None),
            (
                NativeState::Failed,
                FfiState::Failed,
                1,
                Some("blob_store"),
                None,
            ),
            (
                NativeState::Consumed,
                FfiState::Consumed,
                1,
                None,
                Some("a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7"),
            ),
        ] {
            let ffi = PreparedGroupImageUploadFfi::from(marmot_app::AppPreparedGroupImageUpload {
                upload_id: "b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9".into(),
                state,
                attempt_count,
                last_error_kind: error_kind.map(str::to_owned),
                group_id_hex: group_id.map(str::to_owned),
            });
            assert_eq!(ffi.state, expected);
            if expected == FfiState::Consumed {
                let debug = format!("{ffi:?}");
                assert!(!debug.contains("a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7"));
                assert!(debug.contains("has_group_id: true"));
                // Artifact id and aggregate status are intentionally visible.
                assert!(debug.contains("b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9"));
                assert!(debug.contains("Consumed"));
                assert!(debug.contains("attempt_count: 1"));
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invite_members_mixed_limit_atomic_legacy_and_durable_plan_through_binding() {
        use std::collections::BTreeSet;

        use crate::conversions::{
            AppInvitePlanMemberFailureFfi, AppInvitePlanMemberStatusFfi, AppInvitePlanStatusFfi,
        };
        use crate::{EventSizeClassFfi, OversizedArtifactFfi};

        let open_relay = nostr_sdk::local_relay::LocalRelay::builder()
            .max_event_size(2 * 1024 * 1024)
            .build();
        open_relay.run().await.expect("start open relay");
        let tiny_relay = MockRelay::run().await.expect("start tiny mock relay");
        let open_url = open_relay.url().await.to_string();
        let tiny_url = tiny_relay.url().await.to_string();

        // Create invitees on a peer app without the 200-byte limit so `tiny`
        // can publish its kind-10050 inbox relay list pointing to `tiny_relay`
        // while keeping its KeyPackage discoverable on `open_relay`.
        let peer_root = tempfile::tempdir().expect("peer tempdir");
        let peer_app = MarmotApp::with_relays_and_config(
            peer_root.path(),
            vec![open_url.clone()],
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let peer_runtime = peer_app.runtime();
        let mut peer_ids = Vec::with_capacity(3);
        for (name, inbox_url) in [
            ("bob", open_url.as_str()),
            ("tiny", tiny_url.as_str()),
            ("carol", open_url.as_str()),
        ] {
            let setup = peer_runtime
                .create_identity(AccountSetupRequest {
                    default_relays: vec![TransportEndpoint(open_url.clone())],
                    bootstrap_relays: vec![TransportEndpoint(open_url.clone())],
                    inbox_relays: vec![TransportEndpoint(inbox_url.to_owned())],
                    discovery_relays: vec![TransportEndpoint(open_url.clone())],
                    publish_missing_relay_lists: true,
                    publish_initial_key_package: true,
                    ..AccountSetupRequest::default()
                })
                .await
                .unwrap_or_else(|err| panic!("create {name}: {err:?}"));
            peer_ids.push(setup.account.account_id_hex);
        }
        let bob_hex = peer_ids[0].clone();
        let tiny_hex = peer_ids[1].clone();
        let carol_hex = peer_ids[2].clone();

        // Inviter runtime configures explicit deployment relay limits: `open_relay`
        // admits normal inline Welcomes while `tiny_relay` refuses events > 200 B.
        let alice_root = tempfile::tempdir().expect("alice tempdir");
        let deployment = marmot_app::MarmotDeployment {
            relay_event_limits: vec![
                marmot_app::RelayEventLimit {
                    relay: open_url.clone(),
                    max_event_bytes: 262_144,
                },
                marmot_app::RelayEventLimit {
                    relay: tiny_url.clone(),
                    max_event_bytes: 200,
                },
            ],
            ..marmot_app::MarmotDeployment::white_noise()
        };
        let alice_app = MarmotApp::with_relays_and_config(
            alice_root.path(),
            vec![open_url.clone()],
            marmot_app::MarmotAppConfig::white_noise()
                .with_deployment(deployment)
                .with_allow_loopback_relay_endpoints(true),
        );
        let kit = Marmot {
            runtime: alice_app.runtime(),
            app: alice_app,
        };
        let alice_hex = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![TransportEndpoint(open_url.clone())],
                bootstrap_relays: vec![TransportEndpoint(open_url.clone())],
                discovery_relays: vec![TransportEndpoint(open_url)],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create alice")
            .account
            .account_id_hex;

        let group_id_hex = kit
            .create_group(
                alice_hex.clone(),
                "mixed-limit-binding".to_owned(),
                Vec::new(),
                None,
            )
            .await
            .expect("create group")
            .group_id_hex
            .expect("group id");

        // 1. Legacy binding `invite_members` refuses atomically rather than
        // reporting partial failures as Selected + Published.
        let legacy_err = kit
            .invite_members(
                alice_hex.clone(),
                group_id_hex.clone(),
                vec![bob_hex.clone(), tiny_hex.clone(), carol_hex.clone()],
            )
            .await
            .expect_err("legacy invite_members must refuse mixed-limit invite atomically");
        // The inline Welcome does not fit Tiny's inbox; without an external
        // Blossom server in this offline fixture, the oversized inline Welcome
        // is refused atomically.
        assert!(matches!(
            legacy_err,
            MarmotKitError::EventTooLarge {
                artifact: OversizedArtifactFfi::Welcome,
                ..
            }
        ));
        assert!(
            kit.invite_plans(alice_hex.clone(), Some(group_id_hex.clone()))
                .await
                .unwrap()
                .is_empty()
        );
        let details_after_refusal = kit
            .group_details(alice_hex.clone(), group_id_hex.clone())
            .await
            .unwrap();
        assert_eq!(details_after_refusal.members.len(), 1);

        // 2. Durable plan binding `invite_members_with_plan` returns the plan,
        // adds bob and carol (with carol as admin), and records tiny's typed
        // `EventTooLarge { Welcome, From64To128Kib }` refusal.
        let with_plan = kit
            .invite_members_with_plan(
                alice_hex.clone(),
                group_id_hex.clone(),
                vec![bob_hex.clone(), tiny_hex.clone(), carol_hex.clone()],
                vec![carol_hex.clone()],
            )
            .await
            .expect("invite_members_with_plan must complete partial mixed-limit batch");
        let plan = with_plan
            .plan
            .expect("mixed-limit binding call creates durable plan");
        assert_eq!(plan.status, AppInvitePlanStatusFfi::CompletedWithFailures);
        assert_eq!(plan.held_reason, None);
        assert_eq!(plan.members.len(), 3);
        assert!(matches!(
            plan.members[0].status,
            AppInvitePlanMemberStatusFfi::Confirmed { .. }
        ));
        assert_eq!(
            plan.members[1].status,
            AppInvitePlanMemberStatusFfi::Failed {
                failure: AppInvitePlanMemberFailureFfi::EventTooLarge {
                    artifact: OversizedArtifactFfi::Welcome,
                    size_class: EventSizeClassFfi::From64To128Kib,
                },
            }
        );
        assert!(matches!(
            plan.members[2].status,
            AppInvitePlanMemberStatusFfi::Confirmed { .. }
        ));
        assert!(plan.members[2].initial_admin);

        assert_eq!(
            kit.invite_plan(alice_hex.clone(), plan.plan_id.clone())
                .await
                .unwrap()
                .as_ref(),
            Some(&plan)
        );
        assert_eq!(
            kit.invite_plans(alice_hex.clone(), Some(group_id_hex.clone()))
                .await
                .unwrap(),
            vec![plan]
        );

        let details = kit
            .group_details(alice_hex.clone(), group_id_hex)
            .await
            .unwrap();
        let member_ids: BTreeSet<String> = details
            .members
            .iter()
            .map(|member| member.member_id_hex.clone())
            .collect();
        assert_eq!(
            member_ids,
            BTreeSet::from([alice_hex.clone(), bob_hex, carol_hex.clone()])
        );
        let admin_ids: BTreeSet<String> = details.group.admins.into_iter().collect();
        assert_eq!(admin_ids, BTreeSet::from([alice_hex, carol_hex]));

        kit.runtime.shutdown_and_close().await.unwrap();
        peer_runtime.shutdown_and_close().await.unwrap();
    }

    #[tokio::test]
    async fn request_sibling_chat_resync_validates_variable_length_group_id_and_routes_to_runtime()
    {
        use cgka_traits::TransportEndpoint;
        use marmot_app::{AccountSetupRequest, MarmotApp};

        let relay = nostr_sdk::local_relay::MockRelay::run()
            .await
            .expect("mock relay");
        let relay_url = relay.url().await.to_string();

        let root = tempfile::tempdir().expect("tempdir");
        let app = MarmotApp::with_relays_and_config(
            root.path(),
            vec![relay_url.clone()],
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let kit = Marmot {
            runtime: app.runtime(),
            app,
        };
        let alice_hex = kit
            .runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![TransportEndpoint(relay_url.clone())],
                bootstrap_relays: vec![TransportEndpoint(relay_url.clone())],
                discovery_relays: vec![TransportEndpoint(relay_url.clone())],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("create alice")
            .account
            .account_id_hex;

        // Invalid and empty hex fail at the binding boundary before reaching
        // the account worker across request, confirm, and cancel.
        for bad_hex in [String::new(), "zz".to_owned()] {
            assert!(matches!(
                kit.request_sibling_chat_resync(alice_hex.clone(), bad_hex.clone())
                    .await,
                Err(MarmotKitError::InvalidHex { .. })
            ));
            assert!(matches!(
                kit.confirm_sibling_chat_resync(alice_hex.clone(), bad_hex.clone())
                    .await,
                Err(MarmotKitError::InvalidHex { .. })
            ));
            assert!(matches!(
                kit.cancel_sibling_chat_resync(alice_hex.clone(), bad_hex)
                    .await,
                Err(MarmotKitError::InvalidHex { .. })
            ));
        }

        // A real 16-byte OpenMLS group id passes variable-length MLS GroupId
        // decoding (not rejected by any 32-byte route-id check) and reaches
        // marmot-app::request_sibling_chat_resync / confirm / cancel.
        let group_id_hex = kit
            .create_group(
                alice_hex.clone(),
                "sibling-resync-binding".to_owned(),
                Vec::new(),
                None,
            )
            .await
            .expect("create group")
            .group_id_hex
            .expect("group id");
        assert_eq!(
            group_id_hex.len(),
            32,
            "OpenMLS group id must be 16 bytes (32 hex chars), not a 32-byte route id"
        );

        let before = kit
            .group_recovery_status(alice_hex.clone(), group_id_hex.clone())
            .await
            .expect("initial recovery status");
        assert_eq!(before.sibling_recovery, None);

        // Single-device account without a linked trusted device group receives
        // the runtime's Refused { code: "not_trusted_device_group" } on request,
        // Refused { code: "no_pending_sibling_recovery_grant" } on confirm,
        // and Ok (no-op with sibling_recovery = None) on cancel.
        let err = kit
            .request_sibling_chat_resync(alice_hex.clone(), group_id_hex.clone())
            .await
            .expect_err("account without a trusted device group must refuse sibling resync");
        assert!(
            matches!(
                &err,
                MarmotKitError::Refused { code } if code == "not_trusted_device_group"
            ),
            "expected Refused(not_trusted_device_group), got {err:?}"
        );

        let confirm_err = kit
            .confirm_sibling_chat_resync(alice_hex.clone(), group_id_hex.clone())
            .await
            .expect_err("confirm without a pending grant must refuse");
        assert!(
            matches!(
                &confirm_err,
                MarmotKitError::Refused { code } if code == "no_pending_sibling_recovery_grant"
            ),
            "expected Refused(no_pending_sibling_recovery_grant), got {confirm_err:?}"
        );

        let cancelled = kit
            .cancel_sibling_chat_resync(alice_hex.clone(), group_id_hex.clone())
            .await
            .expect("cancel without an active episode returns current recovery status");
        assert_eq!(cancelled.group_id_hex, group_id_hex);
        assert_eq!(cancelled.sibling_recovery, None);

        let missing_group = "cd".repeat(16);
        assert!(matches!(
            kit.confirm_sibling_chat_resync(alice_hex.clone(), missing_group.clone())
                .await,
            Err(MarmotKitError::UnknownGroup { .. })
        ));
        assert!(matches!(
            kit.cancel_sibling_chat_resync(alice_hex.clone(), missing_group)
                .await,
            Err(MarmotKitError::UnknownGroup { .. })
        ));

        kit.runtime.shutdown_and_close().await.unwrap();

        // With device groups disabled, the same 16-byte group id fails with
        // Refused { code: "roster_unsupported" } on request, confirm, and cancel.
        let disabled_app = MarmotApp::with_relays_and_config(
            root.path(),
            vec![relay_url],
            marmot_app::MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_device_groups(false),
        );
        let disabled_kit = Marmot {
            runtime: disabled_app.runtime(),
            app: disabled_app,
        };
        let disabled_err = disabled_kit
            .request_sibling_chat_resync(alice_hex.clone(), group_id_hex.clone())
            .await
            .expect_err("device-groups-disabled runtime must refuse sibling resync");
        assert!(
            matches!(
                &disabled_err,
                MarmotKitError::Refused { code } if code == "roster_unsupported"
            ),
            "expected Refused(roster_unsupported), got {disabled_err:?}"
        );
        let disabled_confirm_err = disabled_kit
            .confirm_sibling_chat_resync(alice_hex.clone(), group_id_hex.clone())
            .await
            .expect_err("device-groups-disabled runtime must refuse confirm sibling resync");
        assert!(
            matches!(
                &disabled_confirm_err,
                MarmotKitError::Refused { code } if code == "roster_unsupported"
            ),
            "expected Refused(roster_unsupported) on confirm, got {disabled_confirm_err:?}"
        );
        let disabled_cancel_err = disabled_kit
            .cancel_sibling_chat_resync(alice_hex, group_id_hex)
            .await
            .expect_err("device-groups-disabled runtime must refuse cancel sibling resync");
        assert!(
            matches!(
                &disabled_cancel_err,
                MarmotKitError::Refused { code } if code == "roster_unsupported"
            ),
            "expected Refused(roster_unsupported) on cancel, got {disabled_cancel_err:?}"
        );
        disabled_kit.runtime.shutdown_and_close().await.unwrap();
    }
}
