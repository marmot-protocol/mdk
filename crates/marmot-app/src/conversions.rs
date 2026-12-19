//! Mechanical mappers between `storage_sqlite` `Stored*` types and this crate's
//! app-facing DTOs.
//!
//! These are pure, stateless conversions for account state, groups, group
//! components, messages, app events, notification/push registrations, and
//! telemetry/audit/usage-diagnostics settings. They hold no `MarmotApp` state.

use crate::error::AppError;
use crate::notifications;
use crate::{
    AccountState, AppGroupAdminPolicyComponent, AppGroupAvatarUrlComponent,
    AppGroupEncryptedMediaComponent, AppGroupImageInput, AppGroupMessageRetentionComponent,
    AppGroupNostrRoutingComponent, AppGroupOpaqueComponent, AppGroupProfileComponent,
    AppGroupRecord, AppMessageProjection, AppMessageRecord, AuditLogSettings, ChatNotificationMode,
    ChatNotificationSettings, GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_AVATAR_URL_COMPONENT_ID,
    GROUP_BLOSSOM_IMAGE_COMPONENT_ID, GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    GROUP_PROFILE_COMPONENT_ID, GroupPushTokenRecord, NOSTR_ROUTING_COMPONENT_ID,
    NotificationSettings, PushPlatform, PushRegistration, PushServerKemConfig,
    RelayTelemetrySettings, UsageDiagnosticsDecision, UsageDiagnosticsSettings,
};
use cgka_traits::app_components::{
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
};
use storage_sqlite::{
    AccountChatNotificationMode, AccountChatNotificationSettings, AccountGroupPushToken,
    AccountGroupPushTokenTombstone, AccountGroupPushTokenTombstoneV2, AccountGroupPushTokenV2,
    AccountNotificationSettings, AccountPendingPushRegistrationRemoval, AccountPushRegistration,
    AccountPushServerKemConfig, AccountPushTokenRemovalProof, AccountStoredPushRegistration,
    StoredAccountGroup, StoredAccountGroupComponent, StoredAccountState, StoredAppEvent,
    StoredAppMessageRecord, StoredAuditLogSettings, StoredNostrRoute, StoredRelayTelemetrySettings,
    StoredUsageDiagnosticsSettings,
};

pub(crate) fn stored_state_from_account_state(state: &AccountState) -> StoredAccountState {
    StoredAccountState {
        label: state.label.clone(),
        seen_events: state.seen_events.clone(),
        last_transport_timestamp: state.last_transport_timestamp,
        groups: state
            .groups
            .iter()
            .map(stored_group_from_app_group)
            .collect(),
    }
}

pub(crate) fn account_state_from_stored(
    stored: StoredAccountState,
) -> Result<AccountState, AppError> {
    Ok(AccountState {
        label: stored.label,
        seen_events: stored.seen_events,
        last_transport_timestamp: stored.last_transport_timestamp,
        groups: stored
            .groups
            .into_iter()
            .map(app_group_from_stored_group)
            .collect::<Result<Vec<_>, _>>()?
            .into(),
    })
}

pub(crate) fn stored_group_from_app_group(group: &AppGroupRecord) -> StoredAccountGroup {
    StoredAccountGroup {
        group_id_hex: group.group_id_hex.clone(),
        endpoint: group.endpoint.clone(),
        profile_name: group.profile.name.clone(),
        profile_description: group.profile.description.clone(),
        image_hash_hex: group.image.image_hash_hex.clone(),
        image_key_hex: group.image.image_key_hex.clone(),
        image_nonce_hex: group.image.image_nonce_hex.clone(),
        image_upload_key_hex: group.image.image_upload_key_hex.clone(),
        image_media_type: group.image.media_type.clone(),
        admin_keys_hex: group.admin_policy.admins.join(","),
        archived: group.archived,
        pending_confirmation: group.pending_confirmation,
        member_count: group.member_count,
        direct_member_ids_hex: group.direct_member_ids_hex.clone(),
        presentation_member_ids_hex: group.presentation_member_ids_hex.clone(),
        // Ignored by the projection save (owned by `set_group_self_membership`);
        // carried for struct completeness and round-trip symmetry.
        self_membership: group.self_membership,
        reinitialized: group.reinitialized,
        welcomer_account_id_hex: group.welcomer_account_id_hex.clone(),
        via_welcome_message_id_hex: group.via_welcome_message_id_hex.clone(),
        nostr_routing_last_epoch: group.nostr_routing_last_epoch,
        prior_nostr_routes: group
            .prior_nostr_routes
            .iter()
            .map(|route| StoredNostrRoute {
                nostr_group_id_hex: route.nostr_group_id_hex.clone(),
                relays: route.relays.clone(),
                last_epoch: route.last_epoch,
                replaced_at: route.replaced_at,
            })
            .collect(),
        components: stored_components_from_app_group(group),
    }
}

pub(crate) fn stored_components_from_app_group(
    group: &AppGroupRecord,
) -> Vec<StoredAccountGroupComponent> {
    let mut components = Vec::new();
    if group.profile.present {
        components.push(StoredAccountGroupComponent {
            component_id: group.profile.component_id,
            component_name: group.profile.component.clone(),
            component_data_hex: group.profile.data_hex.clone(),
        });
    }
    components.extend([
        StoredAccountGroupComponent {
            component_id: group.image.component_id,
            component_name: group.image.component.clone(),
            component_data_hex: group.image.data_hex.clone(),
        },
        StoredAccountGroupComponent {
            component_id: group.admin_policy.component_id,
            component_name: group.admin_policy.component.clone(),
            component_data_hex: group.admin_policy.data_hex.clone(),
        },
        StoredAccountGroupComponent {
            component_id: group.message_retention.component_id,
            component_name: group.message_retention.component.clone(),
            component_data_hex: group.message_retention.data_hex.clone(),
        },
        StoredAccountGroupComponent {
            component_id: group.nostr_routing.component_id,
            component_name: group.nostr_routing.component.clone(),
            component_data_hex: group.nostr_routing.data_hex.clone(),
        },
    ]);
    if group.avatar_url.present {
        components.push(StoredAccountGroupComponent {
            component_id: group.avatar_url.component_id,
            component_name: group.avatar_url.component.clone(),
            component_data_hex: group.avatar_url.data_hex.clone(),
        });
    }
    if group.encrypted_media.required {
        components.push(StoredAccountGroupComponent {
            component_id: group.encrypted_media.component_id,
            component_name: group.encrypted_media.component.clone(),
            component_data_hex: group.encrypted_media.data_hex.clone(),
        });
    }
    components.extend(
        group
            .unknown_components
            .iter()
            .filter(|component| !is_projected_group_component(component.component_id))
            .map(|component| StoredAccountGroupComponent {
                component_id: component.component_id,
                component_name: component.component.clone(),
                component_data_hex: component.data_hex.clone(),
            }),
    );
    components
}

pub(crate) fn app_group_from_stored_group(
    stored: StoredAccountGroup,
) -> Result<AppGroupRecord, AppError> {
    let unknown_components = stored
        .components
        .iter()
        .filter(|component| !is_projected_group_component(component.component_id))
        .map(|component| AppGroupOpaqueComponent {
            component_id: component.component_id,
            component: component.component_name.clone(),
            data_hex: component.component_data_hex.clone(),
        })
        .collect();
    let routing_bytes = hex::decode(
        account_component_data_hex(&stored.components, NOSTR_ROUTING_COMPONENT_ID).ok_or_else(
            || AppError::InvalidNostrRouting("stored group is missing routing".into()),
        )?,
    )?;
    let profile_bytes = account_component_data_hex(&stored.components, GROUP_PROFILE_COMPONENT_ID)
        .map(hex::decode)
        .transpose()?;
    let retention =
        account_component_data_hex(&stored.components, GROUP_MESSAGE_RETENTION_COMPONENT_ID)
            .map(hex::decode)
            .transpose()?
            .map(|bytes| AppGroupMessageRetentionComponent::from_bytes(&bytes))
            .unwrap_or_else(AppGroupMessageRetentionComponent::disabled);
    let mut group = AppGroupRecord::new(
        stored.group_id_hex,
        AppGroupNostrRoutingComponent::from_bytes(&routing_bytes)?,
        stored.profile_name,
        stored.profile_description,
        AppGroupImageInput {
            image_hash_hex: stored.image_hash_hex,
            image_key_hex: stored.image_key_hex,
            image_nonce_hex: stored.image_nonce_hex,
            image_upload_key_hex: stored.image_upload_key_hex,
            media_type: stored.image_media_type,
        },
        AppGroupAdminPolicyComponent::new(parse_admin_keys_hex(&stored.admin_keys_hex)),
        retention,
    );
    group.profile = profile_bytes
        .as_deref()
        .map(AppGroupProfileComponent::from_bytes)
        .unwrap_or_else(AppGroupProfileComponent::absent);
    if let Some(avatar_hex) =
        account_component_data_hex(&stored.components, GROUP_AVATAR_URL_COMPONENT_ID)
        && !avatar_hex.is_empty()
    {
        let avatar_bytes = hex::decode(avatar_hex)?;
        group.avatar_url = AppGroupAvatarUrlComponent::from_bytes(&avatar_bytes);
    }
    let stored_media = [
        GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
        GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    ]
    .into_iter()
    .find_map(|component_id| {
        account_component_data_hex(&stored.components, component_id)
            .filter(|data_hex| !data_hex.is_empty())
            .map(|data_hex| (component_id, data_hex))
    });
    if let Some((component_id, media_hex)) = stored_media {
        let media_bytes = hex::decode(media_hex)?;
        group.encrypted_media =
            AppGroupEncryptedMediaComponent::from_bytes(component_id, &media_bytes);
        if component_id == GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID {
            group.protocol_profile = crate::AppProtocolProfile::Current;
        }
    }
    group.archived = stored.archived;
    group.pending_confirmation = stored.pending_confirmation;
    group.self_membership = stored.self_membership;
    group.reinitialized = stored.reinitialized;
    group.member_count = stored.member_count;
    group.direct_member_ids_hex = stored.direct_member_ids_hex;
    group.presentation_member_ids_hex = stored.presentation_member_ids_hex;
    group.welcomer_account_id_hex = stored.welcomer_account_id_hex;
    group.via_welcome_message_id_hex = stored.via_welcome_message_id_hex;
    group.nostr_routing_last_epoch = stored.nostr_routing_last_epoch;
    group.prior_nostr_routes = stored
        .prior_nostr_routes
        .into_iter()
        .map(|route| crate::AppPriorNostrRoute {
            nostr_group_id_hex: route.nostr_group_id_hex,
            relays: route.relays,
            last_epoch: route.last_epoch,
            replaced_at: route.replaced_at,
        })
        .collect();
    group.unknown_components = unknown_components;
    Ok(group)
}

fn is_projected_group_component(component_id: u16) -> bool {
    matches!(
        component_id,
        GROUP_PROFILE_COMPONENT_ID
            | GROUP_BLOSSOM_IMAGE_COMPONENT_ID
            | GROUP_ADMIN_POLICY_COMPONENT_ID
            | NOSTR_ROUTING_COMPONENT_ID
            | GROUP_MESSAGE_RETENTION_COMPONENT_ID
            | GROUP_AVATAR_URL_COMPONENT_ID
            | GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID
            | GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID
    )
}

pub(crate) fn account_component_data_hex(
    components: &[StoredAccountGroupComponent],
    component_id: u16,
) -> Option<&str> {
    components
        .iter()
        .find(|component| component.component_id == component_id)
        .map(|component| component.component_data_hex.as_str())
}

pub(crate) fn parse_admin_keys_hex(value: &str) -> Vec<[u8; 32]> {
    value
        .split(',')
        .filter_map(|key| {
            let bytes = hex::decode(key).ok()?;
            let array: [u8; 32] = bytes.try_into().ok()?;
            Some(array)
        })
        .collect()
}

pub(crate) fn app_message_record_from_stored(record: StoredAppMessageRecord) -> AppMessageRecord {
    AppMessageRecord {
        authority: record.authority,
        message_id_hex: record.message_id_hex,
        direction: record.direction,
        group_id_hex: record.group_id_hex,
        sender: record.sender,
        plaintext: record.plaintext,
        kind: record.kind,
        tags: record.tags,
        source_epoch: record.source_epoch,
        retention: record.retention,
        recorded_at: record.recorded_at,
        received_at: record.received_at,
        insert_order: record.insert_order,
        invalidated: record.invalidated,
        moderation_grant: record.moderation_grant,
    }
}

pub(crate) fn stored_app_event_from_projection(
    message: &AppMessageProjection,
    received_at: u64,
) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: message.group_id_hex.clone(),
        message_id_hex: message.message_id_hex.clone(),
        source_message_id_hex: message.source_message_id_hex.clone(),
        direction: message.direction.clone(),
        sender: message.sender.clone(),
        plaintext: message.plaintext.clone(),
        kind: message.kind,
        tags: message.tags.clone(),
        source_epoch: message.source_epoch,
        recorded_at: message.recorded_at.unwrap_or(received_at),
        received_at,
        origin_commit_id: message.origin_commit_id.clone(),
        moderation_grant: message.moderation_grant,
    }
}

pub(crate) fn stored_app_event_from_message_record(record: &AppMessageRecord) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: record.group_id_hex.clone(),
        message_id_hex: record.message_id_hex.clone(),
        source_message_id_hex: None,
        direction: record.direction.clone(),
        sender: record.sender.clone(),
        plaintext: record.plaintext.clone(),
        kind: record.kind,
        tags: record.tags.clone(),
        source_epoch: record.source_epoch,
        recorded_at: record.recorded_at,
        received_at: record.received_at,
        origin_commit_id: None,
        // Legacy-import records predate moderation deletes, so none carries a
        // grant.
        moderation_grant: false,
    }
}

pub(crate) fn notification_settings_from_account(
    settings: AccountNotificationSettings,
) -> NotificationSettings {
    NotificationSettings {
        account_ref: settings.account_label,
        account_id_hex: settings.account_id_hex,
        local_notifications_enabled: settings.local_notifications_enabled,
        native_push_enabled: settings.native_push_enabled,
    }
}

pub(crate) fn chat_notification_settings_from_account(
    account_ref: String,
    account_id_hex: String,
    settings: AccountChatNotificationSettings,
) -> ChatNotificationSettings {
    ChatNotificationSettings {
        account_ref,
        account_id_hex,
        group_id_hex: settings.group_id_hex,
        muted: settings.muted,
        muted_until_ms: settings.muted_until_ms,
        updated_at_ms: settings.updated_at_ms,
        mode: match settings.mode {
            AccountChatNotificationMode::All => ChatNotificationMode::All,
            AccountChatNotificationMode::DirectMentionsOnly => {
                ChatNotificationMode::DirectMentionsOnly
            }
        },
    }
}

pub(crate) fn chat_notification_mode_to_account(
    mode: ChatNotificationMode,
) -> AccountChatNotificationMode {
    match mode {
        ChatNotificationMode::All => AccountChatNotificationMode::All,
        ChatNotificationMode::DirectMentionsOnly => AccountChatNotificationMode::DirectMentionsOnly,
    }
}

pub(crate) fn relay_telemetry_settings_from_storage(
    settings: StoredRelayTelemetrySettings,
) -> RelayTelemetrySettings {
    RelayTelemetrySettings {
        export_enabled: settings.export_enabled,
        export_interval_seconds: settings.export_interval_seconds,
    }
}

pub(crate) fn relay_telemetry_settings_to_storage(
    settings: RelayTelemetrySettings,
) -> StoredRelayTelemetrySettings {
    StoredRelayTelemetrySettings {
        export_enabled: settings.export_enabled,
        export_interval_seconds: settings.export_interval_seconds,
    }
}

pub(crate) fn usage_diagnostics_settings_from_storage(
    r: &StoredUsageDiagnosticsSettings,
) -> UsageDiagnosticsSettings {
    UsageDiagnosticsSettings {
        decision: match r.decision {
            1 => UsageDiagnosticsDecision::Declined,
            2 => UsageDiagnosticsDecision::Granted,
            _ => UsageDiagnosticsDecision::AcceptanceRequired,
        },
        policy_revision: r.policy_revision.clone(),
        registry_revision: r.registry_revision.clone(),
        updated_at_ms: r.updated_at_ms,
        previously_enabled: r.previously_enabled,
    }
}

pub(crate) fn audit_log_settings_from_storage(
    settings: StoredAuditLogSettings,
) -> AuditLogSettings {
    AuditLogSettings {
        enabled: settings.enabled,
    }
}

pub(crate) fn audit_log_settings_to_storage(settings: AuditLogSettings) -> StoredAuditLogSettings {
    StoredAuditLogSettings {
        enabled: settings.enabled,
    }
}

pub(crate) fn normalize_relay_telemetry_settings(
    settings: RelayTelemetrySettings,
) -> Result<RelayTelemetrySettings, AppError> {
    settings
        .validate()
        .map_err(AppError::InvalidRelayTelemetrySettings)?;
    Ok(settings)
}

pub(crate) fn account_push_registration_from_app(
    registration: PushRegistration,
) -> AccountPushRegistration {
    AccountPushRegistration {
        account_label: registration.account_ref,
        account_id_hex: registration.account_id_hex,
        platform: registration.platform.platform_byte(),
        token_fingerprint: registration.token_fingerprint,
        server_pubkey_hex: registration.server_pubkey_hex,
        relay_hint: registration.relay_hint,
        created_at_ms: registration.created_at_ms,
        updated_at_ms: registration.updated_at_ms,
        last_shared_at_ms: registration.last_shared_at_ms,
    }
}

pub(crate) fn stored_push_registration_from_account(
    stored: AccountStoredPushRegistration,
) -> Result<notifications::StoredPushRegistration, AppError> {
    Ok(notifications::StoredPushRegistration {
        registration: PushRegistration {
            account_ref: stored.registration.account_label,
            account_id_hex: stored.registration.account_id_hex,
            platform: PushPlatform::from_platform_byte(stored.registration.platform)?,
            token_fingerprint: stored.registration.token_fingerprint,
            server_pubkey_hex: stored.registration.server_pubkey_hex,
            relay_hint: stored.registration.relay_hint,
            created_at_ms: stored.registration.created_at_ms,
            updated_at_ms: stored.registration.updated_at_ms,
            last_shared_at_ms: stored.registration.last_shared_at_ms,
        },
        token_bytes: stored.token_bytes,
    })
}

pub(crate) fn pending_push_registration_removal_from_account(
    pending: AccountPendingPushRegistrationRemoval,
) -> Result<(String, PushRegistration), AppError> {
    Ok((
        pending.group_id_hex,
        PushRegistration {
            account_ref: pending.registration.account_label,
            account_id_hex: pending.registration.account_id_hex,
            platform: PushPlatform::from_platform_byte(pending.registration.platform)?,
            token_fingerprint: pending.registration.token_fingerprint,
            server_pubkey_hex: pending.registration.server_pubkey_hex,
            relay_hint: pending.registration.relay_hint,
            created_at_ms: pending.registration.created_at_ms,
            updated_at_ms: pending.registration.updated_at_ms,
            last_shared_at_ms: None,
        },
    ))
}

pub(crate) fn account_group_push_token_from_app(
    token: &GroupPushTokenRecord,
) -> AccountGroupPushToken {
    AccountGroupPushToken {
        group_id_hex: token.group_id_hex.clone(),
        member_id_hex: token.member_id_hex.clone(),
        leaf_index: token.leaf_index,
        platform: token.platform.platform_byte(),
        token_fingerprint: token.token_fingerprint.clone(),
        server_pubkey_hex: token.server_pubkey_hex.clone(),
        relay_hint: token.relay_hint.clone(),
        encrypted_token: token.encrypted_token.clone(),
        owner_ts: token.owner_ts,
        owner_sig: token.owner_sig.clone(),
        // Stored so the storage layer can compare ordering stamps without the
        // crypto code. Recomputed from the record's owner-signed bytes;
        // best-effort because legacy/placeholder records may carry non-canonical
        // fields — owner-verified gossip records always produce a real digest.
        record_digest: token.record_digest().unwrap_or_default(),
        updated_at_ms: token.updated_at_ms,
    }
}

/// Read a stored token record back with its stored digest. The digest is kept
/// only when it equals the one recomputed from the record's fields.
pub(crate) fn group_push_token_from_account(
    token: AccountGroupPushToken,
) -> Result<notifications::StoredGroupPushToken, AppError> {
    let record = GroupPushTokenRecord {
        group_id_hex: token.group_id_hex,
        member_id_hex: token.member_id_hex,
        leaf_index: token.leaf_index,
        platform: PushPlatform::from_platform_byte(token.platform)?,
        token_fingerprint: token.token_fingerprint,
        server_pubkey_hex: token.server_pubkey_hex,
        relay_hint: token.relay_hint,
        encrypted_token: token.encrypted_token,
        owner_ts: token.owner_ts,
        owner_sig: token.owner_sig,
        updated_at_ms: token.updated_at_ms,
    };
    let record_digest = record
        .record_digest()
        .ok()
        .filter(|digest| *digest == token.record_digest);
    Ok(notifications::StoredGroupPushToken {
        record,
        record_digest,
    })
}

/// The tombstone an owner-verified removal leaves, keeping the removal's
/// fingerprint and signature so any member can relay it.
pub(crate) fn account_push_token_tombstone_from_removal(
    group_id_hex: &str,
    removal: &notifications::PushTokenRemovalRecord,
    created_at_ms: i64,
) -> Result<AccountGroupPushTokenTombstone, AppError> {
    Ok(AccountGroupPushTokenTombstone {
        group_id_hex: group_id_hex.to_owned(),
        member_id_hex: removal.member_id_hex.clone(),
        leaf_index: removal.leaf_index,
        platform: removal.platform.platform_byte(),
        server_pubkey_hex: removal.server_pubkey_hex.clone(),
        owner_ts: removal.owner_ts,
        record_digest: removal.record_digest(group_id_hex)?,
        removal_proof: Some(AccountPushTokenRemovalProof {
            token_fingerprint: removal.token_fingerprint.clone(),
            owner_sig: removal.owner_sig.clone(),
        }),
        created_at_ms,
    })
}

/// Read a stored tombstone back, rebuilding its owner-signed removal when the
/// tombstone kept one.
pub(crate) fn push_token_tombstone_from_account(
    tombstone: AccountGroupPushTokenTombstone,
) -> Result<notifications::StoredPushTokenTombstone, AppError> {
    let platform = PushPlatform::from_platform_byte(tombstone.platform)?;
    let removal = tombstone
        .removal_proof
        .map(|proof| notifications::PushTokenRemovalRecord {
            member_id_hex: tombstone.member_id_hex,
            leaf_index: tombstone.leaf_index,
            platform,
            token_fingerprint: proof.token_fingerprint,
            server_pubkey_hex: tombstone.server_pubkey_hex,
            owner_ts: tombstone.owner_ts,
            owner_sig: proof.owner_sig,
        });
    Ok(notifications::StoredPushTokenTombstone {
        record_digest: tombstone.record_digest,
        removal,
    })
}

pub(crate) fn push_server_kem_config_from_account(
    config: AccountPushServerKemConfig,
) -> PushServerKemConfig {
    PushServerKemConfig {
        server_pubkey_hex: config.server_pubkey_hex,
        server_kem_pk: config.server_kem_pk,
        server_key_id_hex: config.server_key_id_hex,
        updated_at_ms: config.updated_at_ms,
    }
}

pub(crate) fn account_push_server_kem_config_from_app(
    config: &PushServerKemConfig,
) -> AccountPushServerKemConfig {
    AccountPushServerKemConfig {
        server_pubkey_hex: config.server_pubkey_hex.clone(),
        server_kem_pk: config.server_kem_pk.clone(),
        server_key_id_hex: config.server_key_id_hex.clone(),
        updated_at_ms: config.updated_at_ms,
    }
}

pub(crate) fn account_group_push_token_v2_from_app(
    stored: &notifications::StoredGroupPushTokenV2,
    updated_at_ms: i64,
) -> AccountGroupPushTokenV2 {
    let record = &stored.record;
    AccountGroupPushTokenV2 {
        group_id_hex: record.group_id_hex.clone(),
        member_id_hex: record.member_id_hex.clone(),
        leaf_index: record.leaf_index,
        leaf_instance_id_hex: record.leaf_instance_id_hex.clone(),
        leaf_sig_key_hash_hex: stored.leaf_sig_key_hash_hex.clone(),
        platform: record.platform.platform_byte(),
        server_pubkey_hex: record.server_pubkey_hex.clone(),
        token_fingerprint: record.token_fingerprint.clone(),
        relay_hint: record.relay_hint.clone(),
        encrypted_token: record.encrypted_token.clone(),
        owner_ts: record.owner_ts,
        owner_sig: record.owner_sig.clone(),
        record_digest: stored.record_digest.clone(),
        updated_at_ms,
        inactive_since_epoch: None,
    }
}

pub(crate) fn stored_group_push_token_v2_from_account(
    token: AccountGroupPushTokenV2,
) -> Result<notifications::StoredGroupPushTokenV2, AppError> {
    Ok(notifications::StoredGroupPushTokenV2 {
        record: notifications::push_v2::GroupPushTokenRecordV2 {
            group_id_hex: token.group_id_hex,
            member_id_hex: token.member_id_hex,
            leaf_index: token.leaf_index,
            leaf_instance_id_hex: token.leaf_instance_id_hex,
            platform: PushPlatform::from_platform_byte(token.platform)?,
            token_fingerprint: token.token_fingerprint,
            server_pubkey_hex: token.server_pubkey_hex,
            relay_hint: token.relay_hint,
            encrypted_token: token.encrypted_token,
            owner_ts: token.owner_ts,
            owner_sig: token.owner_sig,
        },
        leaf_sig_key_hash_hex: token.leaf_sig_key_hash_hex,
        record_digest: token.record_digest,
    })
}

pub(crate) fn account_push_token_tombstone_v2_from_app(
    group_id_hex: &str,
    tombstone: &notifications::StoredPushTokenTombstoneV2,
    created_at_ms: i64,
) -> AccountGroupPushTokenTombstoneV2 {
    let removal = &tombstone.removal;
    AccountGroupPushTokenTombstoneV2 {
        group_id_hex: group_id_hex.to_owned(),
        member_id_hex: removal.member_id_hex.clone(),
        leaf_index: removal.leaf_index,
        leaf_instance_id_hex: removal.leaf_instance_id_hex.clone(),
        leaf_sig_key_hash_hex: tombstone.leaf_sig_key_hash_hex.clone(),
        platform: removal.platform.platform_byte(),
        server_pubkey_hex: removal.server_pubkey_hex.clone(),
        token_fingerprint: removal.token_fingerprint.clone(),
        owner_ts: removal.owner_ts,
        owner_sig: removal.owner_sig.clone(),
        record_digest: tombstone.record_digest.clone(),
        created_at_ms,
        inactive_since_epoch: None,
    }
}

pub(crate) fn stored_push_token_tombstone_v2_from_account(
    tombstone: AccountGroupPushTokenTombstoneV2,
) -> Result<notifications::StoredPushTokenTombstoneV2, AppError> {
    Ok(notifications::StoredPushTokenTombstoneV2 {
        leaf_sig_key_hash_hex: tombstone.leaf_sig_key_hash_hex,
        record_digest: tombstone.record_digest,
        removal: notifications::push_v2::PushTokenRemovalRecordV2 {
            member_id_hex: tombstone.member_id_hex,
            leaf_index: tombstone.leaf_index,
            leaf_instance_id_hex: tombstone.leaf_instance_id_hex,
            platform: PushPlatform::from_platform_byte(tombstone.platform)?,
            token_fingerprint: tombstone.token_fingerprint,
            server_pubkey_hex: tombstone.server_pubkey_hex,
            owner_ts: tombstone.owner_ts,
            owner_sig: tombstone.owner_sig,
        },
    })
}
