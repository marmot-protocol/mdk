use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_traits::engine::KeyPackage;
use cgka_traits::{MemberId, MessageId, TransportAdapterError, TransportEndpoint};
use transport_nostr_peeler::NostrTransportEvent;

use crate::{NostrPublishOutcome, NostrRelayClient};

pub const KIND_MARMOT_KEY_PACKAGE: u64 = 30_443;

pub const CLIENT_TAG: &str = "client";

/// Longest client name, in bytes, that a KeyPackage `client` tag carries.
pub const CLIENT_NAME_MAX_BYTES: usize = 64;

const D_TAG: &str = "d";
const IDENTITY_TAG: &str = "i";
const MLS_PROTOCOL_VERSION_TAG: &str = "mls_protocol_version";
const MLS_CIPHERSUITE_TAG: &str = "mls_ciphersuite";
const MLS_EXTENSIONS_TAG: &str = "mls_extensions";
const MLS_PROPOSALS_TAG: &str = "mls_proposals";
const APP_COMPONENTS_TAG: &str = "app_components";

/// Whether `name` fits a KeyPackage `client` tag: 1 to
/// [`CLIENT_NAME_MAX_BYTES`] bytes of UTF-8.
pub fn is_valid_client_name(name: &str) -> bool {
    (1..=CLIENT_NAME_MAX_BYTES).contains(&name.len())
}

/// The client name a KeyPackage event's `client` tag carries, read the one way
/// every MDK reader reads it.
///
/// The name is the tag's first value; later values are ignored unvalidated.
/// More than one `client` tag, a first value that is missing or outside the
/// name bounds, or an event that is not a KeyPackage reads as no tag. The name
/// is self-reported display metadata: it never makes an event invalid and
/// never decides validity, selection or group state.
pub fn key_package_client_name(event: &NostrTransportEvent) -> Option<&str> {
    if event.kind != KIND_MARMOT_KEY_PACKAGE {
        return None;
    }
    let mut tags = event
        .tags
        .iter()
        .filter(|tag| tag.first().is_some_and(|name| name == CLIENT_TAG));
    let tag = tags.next()?;
    if tags.next().is_some() {
        return None;
    }
    tag.get(1)
        .map(String::as_str)
        .filter(|name| is_valid_client_name(name))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrKeyPackagePublication {
    /// Advisory host application label, absent for generic MDK consumers.
    /// Must satisfy [`is_valid_client_name`]; it becomes the only value of the
    /// event's one `client` tag.
    pub client_name: Option<String>,
    pub account_id: MemberId,
    pub key_package: KeyPackage,
    pub key_package_slot_id: String,
    pub key_package_ref: String,
    pub mls_ciphersuite: String,
    pub mls_extensions: Vec<String>,
    pub mls_proposals: Vec<String>,
    pub app_components: Vec<String>,
    pub publish_endpoints: Vec<TransportEndpoint>,
}

impl NostrKeyPackagePublication {
    pub fn to_event(&self) -> Result<NostrTransportEvent, TransportAdapterError> {
        self.to_event_at(crate::unix_now_seconds())
    }

    pub fn to_event_at(
        &self,
        created_at: u64,
    ) -> Result<NostrTransportEvent, TransportAdapterError> {
        if self.account_id.as_slice().len() != 32 {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage account id must be a 32-byte Nostr pubkey".into(),
            ));
        }
        if self.key_package_slot_id.is_empty() {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage d tag must not be empty".into(),
            ));
        }
        if self.key_package_ref.is_empty() {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage i tag must not be empty".into(),
            ));
        }
        if self.mls_ciphersuite.is_empty() {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage mls_ciphersuite tag must not be empty".into(),
            ));
        }
        if self.mls_extensions.is_empty() {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage mls_extensions tag must not be empty".into(),
            ));
        }
        if self.mls_proposals.is_empty() {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage mls_proposals tag must not be empty".into(),
            ));
        }
        if self.app_components.is_empty() {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage app_components tag must not be empty".into(),
            ));
        }
        if self.publish_endpoints.is_empty() {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage publish endpoints must not be empty".into(),
            ));
        }
        if self
            .client_name
            .as_deref()
            .is_some_and(|name| !is_valid_client_name(name))
        {
            return Err(TransportAdapterError::Publish(
                "Marmot KeyPackage client tag must carry a 1 to 64 byte name".into(),
            ));
        }

        let identity = hex::encode(self.account_id.as_slice());
        let mut tags = vec![
            vec![D_TAG.into(), self.key_package_slot_id.clone()],
            vec![MLS_PROTOCOL_VERSION_TAG.into(), "1.0".into()],
            vec![IDENTITY_TAG.into(), self.key_package_ref.clone()],
            vec![MLS_CIPHERSUITE_TAG.into(), self.mls_ciphersuite.clone()],
            values_tag(MLS_EXTENSIONS_TAG, &self.mls_extensions),
            values_tag(MLS_PROPOSALS_TAG, &self.mls_proposals),
            values_tag(APP_COMPONENTS_TAG, &self.app_components),
        ];

        if let Some(name) = &self.client_name {
            tags.push(vec![CLIENT_TAG.into(), name.clone()]);
        }

        Ok(NostrTransportEvent::new_unsigned_at(
            identity,
            KIND_MARMOT_KEY_PACKAGE,
            tags,
            BASE64_STANDARD.encode(self.key_package.bytes()),
            created_at,
        ))
    }

    /// Whether a prepared, signed `event` is exactly the event this
    /// publication describes at the event's own `created_at`: same author,
    /// kind, tags and content. Only such an event is ever sent, so one that
    /// does not match, for example because an earlier build signed it under
    /// rules this one no longer accepts, can never be published.
    pub fn matches_prepared_event(
        &self,
        event: &NostrTransportEvent,
    ) -> Result<bool, TransportAdapterError> {
        let expected = self.to_event_at(event.created_at)?;
        Ok(event.sig.is_some()
            && event.pubkey == expected.pubkey
            && event.kind == expected.kind
            && event.tags == expected.tags
            && event.content == expected.content
            && event.created_at == expected.created_at)
    }
}

/// The unsigned kind 5 request asking relays to stop serving one KeyPackage
/// slot: exactly one `a` tag, `30443:<lowercase hex author>:<d>` with no relay
/// hint, and one `k` tag. Relays drop every publication in the slot up to
/// `created_at`.
pub fn key_package_slot_deletion_event(
    account_id: &MemberId,
    slot_id: &str,
    created_at: u64,
) -> NostrTransportEvent {
    let author = hex::encode(account_id.as_slice());
    let address = format!("{KIND_MARMOT_KEY_PACKAGE}:{author}:{slot_id}");
    NostrTransportEvent::new_unsigned_at(
        author,
        KIND_EVENT_DELETION,
        vec![
            vec!["a".to_owned(), address],
            vec!["k".to_owned(), KIND_MARMOT_KEY_PACKAGE.to_string()],
        ],
        String::new(),
        created_at,
    )
}

/// The unsigned kind 5 request asking relays to stop serving one event in
/// the author's own KeyPackage slot, by id (mdk#2628 item 3.4, D63): exactly
/// one `e` tag naming it and one `k` tag. It covers that event whatever its
/// `created_at`, which a slot deletion cannot when the event is dated past
/// the request. Receivers selecting KeyPackages ignore `e` tags.
pub fn key_package_event_deletion_event(
    account_id: &MemberId,
    event_id_hex: &str,
    created_at: u64,
) -> NostrTransportEvent {
    NostrTransportEvent::new_unsigned_at(
        hex::encode(account_id.as_slice()),
        KIND_EVENT_DELETION,
        vec![
            vec!["e".to_owned(), event_id_hex.to_owned()],
            vec!["k".to_owned(), KIND_MARMOT_KEY_PACKAGE.to_string()],
        ],
        String::new(),
        created_at,
    )
}

const KIND_EVENT_DELETION: u64 = 5;

#[derive(Clone)]
pub struct NostrKeyPackagePublisher {
    relay_client: Arc<dyn NostrRelayClient>,
    required_acks: usize,
}

impl NostrKeyPackagePublisher {
    pub fn new(relay_client: Arc<dyn NostrRelayClient>) -> Self {
        Self {
            relay_client,
            required_acks: 1,
        }
    }

    pub fn required_acks(mut self, required_acks: usize) -> Self {
        self.required_acks = required_acks;
        self
    }

    pub async fn publish_key_package(
        &self,
        publication: &NostrKeyPackagePublication,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        let event = publication.to_event()?;
        let event_id = MessageId::new(hex::decode(&event.id).map_err(|err| {
            TransportAdapterError::Publish(format!("invalid KeyPackage event id: {err}"))
        })?);
        let mut outcome = self
            .relay_client
            .publish_event(&publication.publish_endpoints, &event, self.required_acks)
            .await?;
        outcome.message_id.get_or_insert(event_id);
        Ok(outcome)
    }

    /// Publish a caller-prepared exact signed event. No fields are regenerated
    /// and the relay client verifies the supplied signature before sending.
    pub async fn publish_prepared_key_package(
        &self,
        publication: &NostrKeyPackagePublication,
        event: &NostrTransportEvent,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        if !publication.matches_prepared_event(event)? {
            return Err(TransportAdapterError::Publish(
                "prepared KeyPackage event does not match publication".into(),
            ));
        }
        let event_id = MessageId::new(hex::decode(&event.id).map_err(|err| {
            TransportAdapterError::Publish(format!("invalid KeyPackage event id: {err}"))
        })?);
        let mut outcome = self
            .relay_client
            .publish_event(&publication.publish_endpoints, event, self.required_acks)
            .await?;
        outcome.message_id.get_or_insert(event_id);
        Ok(outcome)
    }
}

fn values_tag(name: &str, values: &[String]) -> Vec<String> {
    std::iter::once(name.to_owned())
        .chain(values.iter().cloned())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};

    use super::*;
    use crate::NostrSubscription;

    #[derive(Default)]
    struct RecordingRelay {
        published: Mutex<Vec<(Vec<TransportEndpoint>, NostrTransportEvent, usize)>>,
        outcome: Mutex<Option<NostrPublishOutcome>>,
    }

    #[async_trait]
    impl NostrRelayClient for RecordingRelay {
        async fn subscribe(
            &self,
            _subscription: NostrSubscription,
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn unsubscribe(
            &self,
            _subscription: NostrSubscription,
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn unsubscribe_account(
            &self,
            _account_id: &MemberId,
            _replacements: &[NostrSubscription],
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn publish_event(
            &self,
            endpoints: &[TransportEndpoint],
            event: &NostrTransportEvent,
            required_acks: usize,
        ) -> Result<NostrPublishOutcome, TransportAdapterError> {
            self.published
                .lock()
                .unwrap()
                .push((endpoints.to_vec(), event.clone(), required_acks));
            Ok(self
                .outcome
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| NostrPublishOutcome::accepted(endpoints.to_vec())))
        }
    }

    #[test]
    fn marmot_key_package_event_uses_kind_30443_and_marmot_tags() {
        let publication = sample_publication();

        let event = publication.to_event().unwrap();

        assert_eq!(event.kind, KIND_MARMOT_KEY_PACKAGE);
        assert_eq!(event.pubkey, "a1".repeat(32));
        assert_eq!(event.content, "AQIDBA==");
        assert_eq!(tag(&event, "d"), Some("slot-1"));
        assert_eq!(tag(&event, "mls_protocol_version"), Some("1.0"));
        assert_eq!(tag(&event, "i"), Some("bb".repeat(32).as_str()));
        assert_eq!(tag(&event, "mls_ciphersuite"), Some("0x0001"));
        assert_eq!(tag(&event, "encoding"), None);
        assert_eq!(tag(&event, "relays"), None);
        for (name, expected) in [
            (
                "mls_extensions",
                vec!["mls_extensions", "0x0006", "0xf2f1", "0x000a"],
            ),
            ("mls_proposals", vec!["mls_proposals", "0x0008", "0x000a"]),
        ] {
            assert_eq!(
                event
                    .tags
                    .iter()
                    .find(|tag| tag.first().is_some_and(|tag| tag == name))
                    .unwrap(),
                &expected,
            );
        }
        assert_eq!(
            event
                .tags
                .iter()
                .find(|candidate| candidate
                    .first()
                    .is_some_and(|name| name == "app_components"))
                .unwrap(),
            &vec![
                "app_components".to_string(),
                "0x8001".to_string(),
                "0x8003".to_string(),
                "0x8004".to_string()
            ]
        );
    }

    #[test]
    fn slot_deletion_names_only_the_slot_address_and_kind() {
        let account_id = MemberId::new(vec![0xAB; 32]);
        let event = key_package_slot_deletion_event(&account_id, "slot-1", 1_700_000_000);
        assert_eq!(event.kind, 5);
        assert_eq!(event.pubkey, "ab".repeat(32));
        assert_eq!(event.created_at, 1_700_000_000);
        assert_eq!(event.content, "");
        assert_eq!(
            event.tags,
            vec![
                vec!["a".to_owned(), format!("30443:{}:slot-1", "ab".repeat(32))],
                vec!["k".to_owned(), "30443".to_owned()],
            ]
        );
    }

    #[test]
    fn event_deletion_names_only_the_event_and_kind() {
        let account_id = MemberId::new(vec![0xAB; 32]);
        let event_id = "cd".repeat(32);
        let event = key_package_event_deletion_event(&account_id, &event_id, 1_700_000_000);
        assert_eq!(event.kind, 5);
        assert_eq!(event.pubkey, "ab".repeat(32));
        assert_eq!(event.created_at, 1_700_000_000);
        assert_eq!(event.content, "");
        assert_eq!(
            event.tags,
            vec![
                vec!["e".to_owned(), event_id],
                vec!["k".to_owned(), "30443".to_owned()],
            ]
        );
    }

    #[test]
    fn key_package_event_carries_one_bounded_client_tag_or_refuses_the_name() {
        let mut publication = sample_publication();
        assert!(client_tags(&publication.to_event().unwrap()).is_empty());
        // Bounds count bytes, not characters: 32 two-byte characters fit.
        for name in [
            "whitenoise".to_owned(),
            "a".to_owned(),
            "x".repeat(CLIENT_NAME_MAX_BYTES),
            "é".repeat(CLIENT_NAME_MAX_BYTES / 2),
        ] {
            publication.client_name = Some(name.clone());
            let event = publication.to_event().unwrap();
            assert_eq!(
                client_tags(&event),
                [&vec![CLIENT_TAG.to_owned(), name.clone()]]
            );
            assert_eq!(key_package_client_name(&event), Some(name.as_str()));
        }
        for name in [
            String::new(),
            "x".repeat(CLIENT_NAME_MAX_BYTES + 1),
            "é".repeat(CLIENT_NAME_MAX_BYTES / 2 + 1),
        ] {
            publication.client_name = Some(name);
            assert!(
                matches!(publication.to_event(), Err(TransportAdapterError::Publish(reason))
                if reason == "Marmot KeyPackage client tag must carry a 1 to 64 byte name")
            );
        }
    }

    #[test]
    fn client_name_reader_ignores_malformed_tags_without_rejecting_them() {
        let with_client_tags = |client_tags: &[&[&str]]| {
            let mut event = sample_publication().to_event().unwrap();
            event.tags.extend(client_tags.iter().map(|tag| {
                std::iter::once(CLIENT_TAG)
                    .chain(tag.iter().copied())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            }));
            event
        };
        let longest = "x".repeat(CLIENT_NAME_MAX_BYTES);
        let overlong = "x".repeat(CLIENT_NAME_MAX_BYTES + 1);
        for (tags, expected) in [
            (vec![], None),
            (vec![&["whitenoise"][..]], Some("whitenoise")),
            (vec![&[longest.as_str()][..]], Some(longest.as_str())),
            // Values after the name are ignored without validation.
            (
                vec![&["whitenoise", "31990:abc:app", "wss://hint.example"][..]],
                Some("whitenoise"),
            ),
            (vec![&["whitenoise", ""][..]], Some("whitenoise")),
            (vec![&["whitenoise"][..], &["whitenoise"][..]], None),
            (vec![&["whitenoise"][..], &["other"][..]], None),
            (vec![&["whitenoise"][..], &[][..]], None),
            (vec![&[][..]], None),
            (vec![&[""][..]], None),
            (vec![&[overlong.as_str()][..]], None),
        ] {
            assert_eq!(
                key_package_client_name(&with_client_tags(&tags)),
                expected,
                "{tags:?}"
            );
        }
        // The tag means nothing on any other event shape.
        let mut relay_list = with_client_tags(&[&["whitenoise"]]);
        relay_list.kind = crate::KIND_NIP65_RELAY_LIST;
        assert_eq!(key_package_client_name(&relay_list), None);
    }

    #[test]
    fn a_client_value_that_is_not_unicode_cannot_reach_the_reader() {
        // JSON text is UTF-8, so a value that is not valid UTF-8 can only be
        // spelled as a lone surrogate escape. Such an event never decodes, so
        // every name the reader sees is UTF-8 by type.
        let mut event = sample_publication().to_event().unwrap();
        event
            .tags
            .push(vec![CLIENT_TAG.into(), "not-unicode".into()]);
        let json = serde_json::to_string(&event).unwrap();
        assert!(serde_json::from_str::<NostrTransportEvent>(&json).is_ok());
        let json = json.replace("not-unicode", "\\ud800");
        assert!(serde_json::from_str::<NostrTransportEvent>(&json).is_err());
    }

    #[tokio::test]
    async fn publisher_sends_marmot_key_package_event_to_configured_endpoints() {
        let relay = Arc::new(RecordingRelay::default());
        let publisher = NostrKeyPackagePublisher::new(relay.clone()).required_acks(2);
        let publication = sample_publication();

        let outcome = publisher.publish_key_package(&publication).await.unwrap();

        assert_eq!(outcome.accepted.len(), 2);
        let published = relay.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, publication.publish_endpoints);
        assert_eq!(published[0].1.kind, KIND_MARMOT_KEY_PACKAGE);
        assert_eq!(published[0].2, 2);
        let event = &published[0].1;
        assert_eq!(event, &publication.to_event_at(event.created_at).unwrap());
        assert_eq!(
            outcome.message_id,
            Some(MessageId::new(hex::decode(&event.id).unwrap()))
        );
    }

    #[test]
    fn key_package_publication_rejects_each_missing_required_field() {
        type InvalidatePublication = fn(&mut NostrKeyPackagePublication);
        let invalid: [(InvalidatePublication, &str); 8] = [
            (
                |p| p.account_id = MemberId::new(vec![0; 31]),
                "account id must be a 32-byte Nostr pubkey",
            ),
            (|p| p.key_package_slot_id.clear(), "d tag must not be empty"),
            (|p| p.key_package_ref.clear(), "i tag must not be empty"),
            (
                |p| p.mls_ciphersuite.clear(),
                "mls_ciphersuite tag must not be empty",
            ),
            (
                |p| p.mls_extensions.clear(),
                "mls_extensions tag must not be empty",
            ),
            (
                |p| p.mls_proposals.clear(),
                "mls_proposals tag must not be empty",
            ),
            (
                |p| p.app_components.clear(),
                "app_components tag must not be empty",
            ),
            (
                |p| p.publish_endpoints.clear(),
                "publish endpoints must not be empty",
            ),
        ];
        for (invalidate, reason) in invalid {
            let mut publication = sample_publication();
            invalidate(&mut publication);
            assert!(
                matches!(publication.to_event_at(42), Err(TransportAdapterError::Publish(actual))
                if actual == format!("Marmot KeyPackage {reason}")),
                "{reason}"
            );
        }
        assert_eq!(sample_publication().to_event_at(42).unwrap().created_at, 42);
    }

    #[tokio::test]
    async fn prepared_key_package_forwards_only_the_exact_signed_artifact() {
        let keys = Keys::generate();
        let mut publication = sample_publication();
        publication.account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        let unsigned = publication.to_event_at(42).unwrap();
        let signed = EventBuilder::new(Kind::Custom(30_443), unsigned.content.clone())
            .tags(
                unsigned
                    .tags
                    .iter()
                    .cloned()
                    .map(Tag::parse)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
            )
            .custom_created_at(Timestamp::from_secs(42))
            .finalize(&keys)
            .unwrap();
        let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
        let relay = Arc::new(RecordingRelay::default());
        let publisher = NostrKeyPackagePublisher::new(relay.clone()).required_acks(2);
        let invalid: [fn(&mut NostrTransportEvent); 5] = [
            |e| e.pubkey = "11".repeat(32),
            |e| e.kind = 10002,
            |e| e.tags[0][1] = "other-slot".into(),
            |e| e.content.push('x'),
            |e| e.sig = None,
        ];
        for alter in invalid {
            let mut changed = event.clone();
            alter(&mut changed);
            assert!(
                matches!(publisher.publish_prepared_key_package(&publication, &changed).await,
                Err(TransportAdapterError::Publish(reason))
                    if reason == "prepared KeyPackage event does not match publication")
            );
            assert!(relay.published.lock().unwrap().is_empty());
        }
        let fallback = publisher
            .publish_prepared_key_package(&publication, &event)
            .await
            .unwrap();
        assert_eq!(
            fallback.message_id,
            Some(MessageId::new(signed.id.to_bytes().to_vec()))
        );
        assert_eq!(
            fallback.accepted,
            NostrPublishOutcome::accepted(publication.publish_endpoints.clone()).accepted
        );
        assert!(fallback.failed.is_empty());
        let supplied = NostrPublishOutcome {
            message_id: Some(MessageId::new(vec![0xEF; 32])),
            ..NostrPublishOutcome::accepted(vec![publication.publish_endpoints[0].clone()])
        };
        *relay.outcome.lock().unwrap() = Some(supplied.clone());
        assert_eq!(
            publisher
                .publish_prepared_key_package(&publication, &event)
                .await
                .unwrap(),
            supplied
        );
        let published = relay.published.lock().unwrap();
        assert_eq!(
            published.as_slice(),
            &[
                (publication.publish_endpoints.clone(), event.clone(), 2),
                (publication.publish_endpoints.clone(), event, 2),
            ]
        );
    }

    fn sample_publication() -> NostrKeyPackagePublication {
        NostrKeyPackagePublication {
            client_name: None,
            account_id: MemberId::new(vec![0xA1; 32]),
            key_package: KeyPackage::new(vec![1, 2, 3, 4]),
            key_package_slot_id: "slot-1".into(),
            key_package_ref: "bb".repeat(32),
            mls_ciphersuite: "0x0001".into(),
            mls_extensions: vec!["0x0006".into(), "0xf2f1".into(), "0x000a".into()],
            mls_proposals: vec!["0x0008".into(), "0x000a".into()],
            app_components: vec!["0x8001".into(), "0x8003".into(), "0x8004".into()],
            publish_endpoints: vec![
                TransportEndpoint("wss://kp-a.example".into()),
                TransportEndpoint("wss://kp-b.example".into()),
            ],
        }
    }

    fn client_tags(event: &NostrTransportEvent) -> Vec<&Vec<String>> {
        event
            .tags
            .iter()
            .filter(|tag| tag.first().is_some_and(|name| name == CLIENT_TAG))
            .collect()
    }

    fn tag<'a>(event: &'a NostrTransportEvent, name: &str) -> Option<&'a str> {
        event
            .tags
            .iter()
            .find(|candidate| candidate.first().is_some_and(|tag_name| tag_name == name))
            .and_then(|candidate| candidate.get(1))
            .map(String::as_str)
    }

    #[test]
    fn key_package_publication_accepts_96_hex_sha384_i_tag_while_keeping_32_byte_account_id() {
        let keys = Keys::generate();
        let mut publication = sample_publication();
        publication.account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        let sha384_ref_hex = "cc".repeat(48);
        publication.key_package_ref = sha384_ref_hex.clone();
        publication.mls_ciphersuite = "0x0020".into();

        let unsigned = publication.to_event_at(1_700_000_000).unwrap();
        assert_eq!(tag(&unsigned, "i"), Some(sha384_ref_hex.as_str()));
        assert_eq!(tag(&unsigned, "mls_ciphersuite"), Some("0x0020"));

        let signed = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16),
            unsigned.content.clone(),
        )
        .tags(
            unsigned
                .tags
                .iter()
                .cloned()
                .map(Tag::parse)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
        )
        .custom_created_at(Timestamp::from_secs(1_700_000_000))
        .finalize(&keys)
        .unwrap();
        let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
        assert!(publication.matches_prepared_event(&event).unwrap());

        let mut mismatch = event.clone();
        for tag in &mut mismatch.tags {
            if tag.first().is_some_and(|name| name == "i") {
                tag[1] = "dd".repeat(32);
            }
        }
        assert!(!publication.matches_prepared_event(&mismatch).unwrap());

        let bad_account = NostrKeyPackagePublication {
            account_id: MemberId::new(vec![0xA1; 48]),
            ..publication
        };
        assert!(matches!(
            bad_account.to_event_at(1_700_000_000),
            Err(TransportAdapterError::Publish(msg)) if msg.contains("32-byte Nostr pubkey")
        ));

        let mut pq_pub = sample_publication();
        pq_pub.account_id = MemberId::new(keys.public_key().to_bytes().to_vec());
        pq_pub.app_components.push("0x8014".into());
        let pq_unsigned = pq_pub.to_event_at(1_700_000_001).unwrap();
        let pq_signed = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16),
            pq_unsigned.content.clone(),
        )
        .tags(
            pq_unsigned
                .tags
                .iter()
                .cloned()
                .map(Tag::parse)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
        )
        .custom_created_at(Timestamp::from_secs(1_700_000_001))
        .finalize(&keys)
        .unwrap();
        let pq_event = NostrTransportEvent::from_nostr_event(&pq_signed).unwrap();
        assert!(pq_event.tags.iter().any(|t| {
            t.first().map(String::as_str) == Some(APP_COMPONENTS_TAG)
                && t.iter().any(|v| v == "0x8014")
        }));
        assert!(pq_pub.matches_prepared_event(&pq_event).unwrap());
    }
}
