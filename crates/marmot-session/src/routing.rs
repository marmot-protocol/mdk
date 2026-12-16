//! Transport routing policy: the routing trait, its errors, and the static
//! routing harness, plus publish-target inspection helpers.

use std::collections::HashMap;

use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::{
    GroupId, MemberId, TransportEndpoint, TransportGroupSubscription, TransportPublishTarget,
};

pub trait TransportRoutingPolicy: Send + Sync {
    fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint>;
    fn key_package_endpoints(&self) -> Vec<TransportEndpoint>;
    fn group_subscriptions(&self) -> Vec<TransportGroupSubscription>;
    fn publish_target(
        &self,
        message: &TransportMessage,
    ) -> Result<TransportPublishTarget, TransportRoutingError>;
    /// Pending invitations supply no ordinary publication or subscription route.
    /// The runtime uses this target only for a locally authored departure.
    #[doc(hidden)]
    fn departure_publish_target(
        &self,
        _message: &TransportMessage,
    ) -> Option<TransportPublishTarget> {
        None
    }
    /// Frozen targets must also wait when their local copy is pending consent.
    #[doc(hidden)]
    fn group_awaits_confirmation(&self, _group_id: &GroupId) -> bool {
        false
    }
    /// Where an account-inbox message for `recipient` is published.
    fn inbox_target(
        &self,
        recipient: &MemberId,
    ) -> Result<TransportPublishTarget, TransportRoutingError>;
    fn required_acks(&self, target: &TransportPublishTarget) -> usize;
}

#[derive(Debug, thiserror::Error)]
pub enum TransportRoutingError {
    #[error("missing inbox route for recipient: {0}")]
    MissingInboxRoute(MissingInboxRouteCause),
    #[error("missing group route for transport group id")]
    MissingGroupRoute,
}

/// Why a Welcome's recipient has no inbox route: what the routing policy
/// knows of the recipient's inbox endpoint list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MissingInboxRouteCause {
    /// No inbox list is known for the recipient.
    #[error("no list")]
    NoList,
    /// The recipient's inbox list names no endpoint.
    #[error("empty list")]
    EmptyList,
    /// The list names endpoints, and this device's endpoint policy refuses
    /// every one of them.
    #[error("none usable")]
    NoneUsable,
}

#[derive(Clone, Debug)]
pub struct StaticTransportRouting {
    local_inbox_endpoints: Vec<TransportEndpoint>,
    key_package_endpoints: Vec<TransportEndpoint>,
    inbox_routes: HashMap<MemberId, Vec<TransportEndpoint>>,
    group_routes: Vec<TransportGroupSubscription>,
    required_acks: usize,
}

impl StaticTransportRouting {
    pub fn new(local_inbox_endpoints: Vec<TransportEndpoint>) -> Self {
        Self {
            key_package_endpoints: local_inbox_endpoints.clone(),
            local_inbox_endpoints,
            inbox_routes: HashMap::new(),
            group_routes: Vec::new(),
            required_acks: 1,
        }
    }

    pub fn key_package_endpoints(mut self, endpoints: Vec<TransportEndpoint>) -> Self {
        self.key_package_endpoints = endpoints;
        self
    }

    pub fn required_acks(mut self, required_acks: usize) -> Self {
        self.required_acks = required_acks;
        self
    }

    pub fn with_inbox_route(
        mut self,
        account_id: MemberId,
        endpoints: Vec<TransportEndpoint>,
    ) -> Self {
        self.inbox_routes.insert(account_id, endpoints);
        self
    }

    pub fn with_group_route(
        mut self,
        group_id: GroupId,
        transport_group_id: Vec<u8>,
        endpoints: Vec<TransportEndpoint>,
    ) -> Self {
        self.group_routes.push(TransportGroupSubscription {
            group_id,
            transport_group_id,
            endpoints,
            retained_since: None,
        });
        self
    }
}

impl TransportRoutingPolicy for StaticTransportRouting {
    fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint> {
        self.local_inbox_endpoints.clone()
    }

    fn key_package_endpoints(&self) -> Vec<TransportEndpoint> {
        self.key_package_endpoints.clone()
    }

    fn group_subscriptions(&self) -> Vec<TransportGroupSubscription> {
        self.group_routes.clone()
    }

    fn publish_target(
        &self,
        message: &TransportMessage,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        match &message.envelope {
            TransportEnvelope::Welcome { recipient } => self.inbox_target(recipient),
            TransportEnvelope::GroupMessage { transport_group_id } => {
                let route = self
                    .group_routes
                    .iter()
                    .find(|route| route.transport_group_id == *transport_group_id)
                    .cloned()
                    .ok_or(TransportRoutingError::MissingGroupRoute)?;
                Ok(TransportPublishTarget::Group {
                    group_id: route.group_id,
                    transport_group_id: route.transport_group_id,
                    endpoints: route.endpoints,
                })
            }
        }
    }

    fn inbox_target(
        &self,
        recipient: &MemberId,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        let endpoints = self.inbox_routes.get(recipient).cloned().ok_or(
            TransportRoutingError::MissingInboxRoute(MissingInboxRouteCause::NoList),
        )?;
        Ok(TransportPublishTarget::Inbox {
            recipient: recipient.clone(),
            endpoints,
        })
    }

    fn required_acks(&self, _target: &TransportPublishTarget) -> usize {
        self.required_acks
    }
}

pub(crate) fn publish_target_kind(target: &TransportPublishTarget) -> &'static str {
    match target {
        TransportPublishTarget::Group { .. } => "group",
        TransportPublishTarget::Inbox { .. } => "inbox",
    }
}

pub(crate) fn publish_target_relay_urls(target: &TransportPublishTarget) -> Vec<String> {
    target
        .endpoints()
        .iter()
        .map(|endpoint| endpoint.0.clone())
        .collect()
}

pub(crate) fn publish_target_group_id(target: &TransportPublishTarget) -> Option<GroupId> {
    match target {
        TransportPublishTarget::Group { group_id, .. } => Some(group_id.clone()),
        TransportPublishTarget::Inbox { .. } => None,
    }
}

/// The endpoints whose event limits an invite's size checks read (mdk#3499):
/// the current route of `group_id`, which its commit is published to, and the
/// inbox of each of `recipients`, which their Welcomes are. Each once. None
/// without a recipient: only an invite's events are checked.
pub(crate) fn size_check_endpoints<R: TransportRoutingPolicy + ?Sized>(
    routing: &R,
    group_id: Option<&GroupId>,
    recipients: &[MemberId],
) -> Vec<TransportEndpoint> {
    if recipients.is_empty() {
        return Vec::new();
    }
    let group = group_id.into_iter().flat_map(|group_id| {
        routing
            .group_subscriptions()
            .into_iter()
            .filter(move |route| route.group_id == *group_id && route.retained_since.is_none())
            .flat_map(|route| route.endpoints)
    });
    // A recipient without a route fails when its Welcome is published.
    let inboxes = recipients
        .iter()
        .filter_map(|recipient| routing.inbox_target(recipient).ok())
        .flat_map(|target| match target {
            TransportPublishTarget::Group { endpoints, .. }
            | TransportPublishTarget::Inbox { endpoints, .. } => endpoints,
        });
    let mut endpoints = Vec::new();
    for endpoint in group.chain(inboxes) {
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    endpoints
}
