pub mod nostr_stack;

use cgka_engine::feature_registry::FeatureRegistry;
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{
    ChosenGroup, CreateGroupOptions, CreateGroupRequest, FoundingLink, KeyPackage, SendIntent,
};
use cgka_traits::{GroupId, Timestamp, TransportMessage};
use marmot_session::{AccountDeviceSession, PublishWork};

pub(crate) fn group_request(
    name: impl Into<String>,
    members: Vec<KeyPackage>,
) -> CreateGroupRequest {
    CreateGroupRequest {
        name: name.into(),
        description: String::new(),
        members,
        required_features: vec![],
        app_components: vec![],
        initial_admins: vec![],
    }
}

/// Found the group under `group_id`, as a device link does.
pub(crate) fn under_id(
    group_id: GroupId,
    roster_update: Option<Vec<u8>>,
    welcome_deliver_until: Timestamp,
) -> CreateGroupOptions {
    CreateGroupOptions {
        chosen: Some(ChosenGroup {
            group_id,
            link: Some(FoundingLink {
                welcome_deliver_until,
                roster_update,
            }),
        }),
        ..Default::default()
    }
}

pub(crate) async fn legacy_group_welcome(
    creator: &mut AccountDeviceSession,
    request: CreateGroupRequest,
) -> (GroupId, TransportMessage) {
    let effects = creator.create_group(request).await.unwrap();
    let created = nostr_stack::CreatedGroup::from_effects(creator, effects).await;
    creator.confirm_published(created.pending).await.unwrap();
    (created.group_id, created.welcome)
}

pub(crate) fn chat_message(group_id: GroupId, payload: Vec<u8>) -> SendIntent {
    SendIntent::AppMessage {
        group_id,
        payload,
        expected_epoch: None,
        only_to_members: None,
    }
}

pub(crate) fn rename_group(group_id: GroupId, name: &str) -> SendIntent {
    SendIntent::UpdateGroupData {
        group_id,
        name: Some(name.into()),
        description: None,
    }
}

pub(crate) fn selfremove_registry() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    registry
}

pub(crate) fn invite_member(group_id: GroupId, package: KeyPackage) -> SendIntent {
    SendIntent::Invite {
        group_id,
        key_packages: vec![package],
        initial_admins: vec![],
    }
}

pub(crate) async fn create_confirmed_group(
    session: &mut AccountDeviceSession,
    request: CreateGroupRequest,
) -> GroupId {
    let created = session.create_group(request).await.unwrap();
    let PublishWork::GroupCreated { pending, .. } = created.effects.publish[0] else {
        panic!("legacy founding commit");
    };
    session.confirm_published(pending).await.unwrap();
    created.group_id
}
