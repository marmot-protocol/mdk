pub mod nostr_stack;

use cgka_traits::engine::{CreateGroupRequest, KeyPackage};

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
