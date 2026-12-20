//! Deployment choices a host makes for its users: which services they rely on.
//!
//! MDK serves any Marmot client, so these are configuration, not protocol.
//! [`MarmotDeployment::white_noise`] is White Noise's deployment and keeps its
//! behaviour exactly. [`MarmotDeployment::neutral`] configures none of them.

pub use nostr_directory::config::OpenRankingProvider;

/// The services and identifiers one deployment's users rely on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarmotDeployment {
    /// Relays this deployment operates. A route's history certifies once its
    /// operated relays finish an untruncated comparison; every other relay on
    /// the route is best effort and never blocks completion. A route with no
    /// operated relay requires all of its relays.
    pub recovery_operated_relays: Vec<String>,
    /// Public relays onboarding and account setup also search for an account's
    /// relay list and profile, besides the discovery relays the host passes.
    /// They are never adopted as the account's messaging relays.
    pub discovery_indexer_relays: Vec<String>,
    /// Blossom servers signed into a new group's encrypted-media component.
    /// Each must accept opaque `application/octet-stream` blobs: encrypted
    /// media is indistinguishable from random bytes. These endpoints are also
    /// the only hosts contacted for automatic `TrustedServersOnly` attachment
    /// fetches and for pre-acceptance invite ratchet trees (an invite whose
    /// tree is elsewhere is held until the user consents, so its sender cannot
    /// learn the recipient's address). On default encrypted-media uploads
    /// (`blossom_server: None`), MDK preserves group endpoint order for the
    /// primary upload, runs a bounded best-effort mirror to a receiver-fetchable
    /// server here (preferring one also in group endpoints) when the winning
    /// primary server is not in this receiver-fetchable subset, and falls back
    /// here only if every usable group endpoint fails.
    pub new_group_media_endpoints: Vec<String>,
    /// Blossom server for encrypted group images. Group state records no
    /// server, so every client sharing a group must use the same one.
    pub group_image_endpoint: Option<String>,
    /// Public profile-image upload server. The resulting URL is published in
    /// kind:0 metadata. Peers' avatars load from their own profile URL, and
    /// this server's origin is also trusted for automatic `RemoteImage` avatar
    /// acquisition under `TrustedServersOnly` (never for group attachments).
    pub profile_image_endpoint: Option<String>,
    /// Optional Open Ranking discovery tier for directory search.
    pub open_ranking: Option<OpenRankingProvider>,
    /// NIP-32 namespace of the report label on moderation reports. The
    /// operator's report parser matches it. Reporting refuses a destination
    /// while this is unset.
    pub moderation_label_namespace: Option<String>,
    /// Platform keychain service name for account secrets. Changing it for an
    /// existing install strands the secrets stored under the old name.
    pub keychain_service: String,
    /// The largest event each listed relay accepts, for relays that do not
    /// advertise it (mdk#2334). MDK sends no group event, Welcome or
    /// account-signed event over a relay's known limit. A send that fits none
    /// of its relays reaches none, and a call that returns relay errors then
    /// fails as `EventTooLarge`. An unlisted relay is limited only by the message size
    /// its NIP-11 document advertises, and otherwise not at all.
    pub relay_event_limits: Vec<RelayEventLimit>,
    /// The `marmot-push-v2` KEM key of each push server this deployment
    /// vouches for. A device registered with a listed server encrypts its push
    /// token to that key without the host pinning it. A key the host pins
    /// itself (`set_push_server_kem_public_key`) wins. A post-quantum group
    /// takes only push v2, so a device registered with a server it has no key
    /// for founds and upgrades groups on a classical suite (mdk#4236).
    pub push_server_kems: Vec<PushServerKem>,
}

/// One push server's `MLKEM768-X25519` (`0x647a`) public key, as the server
/// publishes it. Values are lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushServerKem {
    /// The server's Nostr public key.
    pub server_pubkey_hex: String,
    /// The server's 1216-byte KEM public key.
    pub server_kem_pk_hex: String,
    /// The 8-byte key id the server publishes with the key. It names the
    /// KEM (`0x647a`) and the key, so an entry whose key does not hash to it
    /// is dropped: a mistyped or wrong-suite key never reaches a token.
    pub server_key_id_hex: String,
}

/// The largest event, in bytes of serialized event JSON, one relay accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEventLimit {
    pub relay: String,
    pub max_event_bytes: u64,
}

/// Neutral keychain service name for hosts that never chose one.
pub const NEUTRAL_KEYCHAIN_SERVICE_NAME: &str = "org.marmot-protocol.mdk";

/// White Noise's values. Each is defined once, here.
mod white_noise {
    pub(super) const OPERATED_RELAYS: &[&str] = &[
        "wss://relay.eu.whitenoise.chat",
        "wss://relay.us.whitenoise.chat",
    ];
    pub(super) const VERTEX_RELAY: &str = "wss://relay.vertexlab.io";
    pub(super) const DISCOVERY_INDEXERS: &[&str] = &[
        "wss://purplepag.es",
        VERTEX_RELAY,
        "wss://nos.lol",
        "wss://relay.ditto.pub",
        "wss://relay.primal.net",
    ];
    pub(super) const MEDIA_SERVERS: &[&str] =
        &["https://blossom.divine.video", "https://blossom.ditto.pub"];
    pub(super) const PROFILE_IMAGE_SERVER: &str = "https://blossom.primal.net";
    pub(super) const OPEN_RANKING_SEARCH: &str = "https://ranking.vertexlab.io/search/pubkeys";
    pub(super) const MODERATION_LABEL_NAMESPACE: &str = "chat.whitenoise.report";
    pub(super) const KEYCHAIN_SERVICE: &str = "com.marmot.whitenoise";
    /// The operated relays' strfry `events.maxEventSize`, which their NIP-11
    /// documents do not advertise.
    pub(super) const OPERATED_RELAY_MAX_EVENT_BYTES: u64 = 2 * 1024 * 1024;
    /// White Noise's push servers' `marmot-push-v2` keys: staging, then
    /// production. Each build registers with one of them.
    pub(super) const PUSH_SERVER_KEMS: &[(&str, &str, &str)] = &[
        (
            "94186f72f66d09f94ca33599fda4b39cd8ac403769647658252dc48b8318f0c9",
            STAGING_PUSH_SERVER_KEM_PK,
            "ea65e141171a6db7",
        ),
        (
            "73a4996bd18de19f6ac5f6ad42f5f2671eba6e5b739ea9695f07b00b0693fc04",
            PRODUCTION_PUSH_SERVER_KEM_PK,
            "fb4f562a6e57f1a7",
        ),
    ];
    const STAGING_PUSH_SERVER_KEM_PK: &str = concat!(
        "e8c7315e16767837b0c11241272828d3a0b529d4b97bcb274dec93866746f603773dd24944ca9125629de5cac30d39c1",
        "c4a5b667ca801f53647d77cb5e4a5a1b68c94541a6dae62467cb4e9d62c4303c583a5c017494336996c5cc6659a39904",
        "860b124d582f24f82885d6b7b82074de4b7e1b638b4e959dae9caae86cbe5ec459e916165823598f46449a6977b8f35a",
        "728b71bc014f4cd820abd2b511669c908775da919039f37ba0745340376a9ce8391e709d7f892b9bcc15126a7707f1a6",
        "21c679d82ba15ba91429c49f867c0333557bcdb89e33532b3c020a64066cb456551e0b184902c15ba25f58526b03e5c2",
        "9ba06333044342fcaa9d1b3aa0227f4369c12396a6dc6311cd20ae69b2ce01f96714a8aadab01e3c1077c56a1edd5ca9",
        "c8547b7741016ca7b1ab04095299b4a2239bf94a6fb244582d3093884c51545459e9e185cf214ab2a36fbf82af4c6605",
        "43578e54b61409d212bad5c89ea0cffab3cf91cab331ba7be1417b2741006561a27f43c3b5f93d628a2fe29a3f6e0cbc",
        "55cb21ce994fdac74b28a70ca5a5b7dc60663f46c32ef0a2c6d496b11414e923c01eb0154b3b9f58f4cc34a288bb9b7b",
        "1cac41572a3e0c448aaaa7853aa1731a43c52c160b420ab30c49a994b426491c525a19a254a440ba1b8c31598672100f",
        "d813379980af4db6a3073769af00aa008db18ad1cc2617a763eb1dde963536d33635326d49f1839f024a4acc9b43d04c",
        "95787d41024b9d687fd9a22425eb07c0dc75053a38743ba66ab5a7d7fa780d7bad180b013dd5b09816045380c4da8b81",
        "5b12a4623774d9c3a9dfd055315c25a1777cca803fe923843ad7853295c6af318c33c7af1ce09f30d47237109f0a26b1",
        "67a11f61e5911aaac5d340caaa48b40f11846c88b9c21acae4365de2f1608d9386eb03a9a8f41d3423970dd82e52c1c4",
        "c31bcf2501369d15b32f4774f55a7e55ea0ffa0988964892b180805b5a85621b5eaa262339213ae4949dd22973417845",
        "f3198c1bba5b4261112ed055acdcb280168fdcf6107cb62ad23ab90eb8adb629144f0a481cf15c4407ceee654905c929",
        "e485a6ae6874b6d49e95432aefc11d482a8d665b4090e29cb61467c377110dba991b0b77010c04e5fc0c8fe26f642a71",
        "d984c774b77408811ee6e58b7a342560210e5fba758e215ada84885ac887a2744c33a2bacdf8ac88c219390aa0f42c8d",
        "4b1bafd0798afcd2ba64f9c69e3aa2ca977ea9e3aff27a5886635a6bb48dd8a3b0e33b5f268a1c69584a6e0c80159b94",
        "d4a9b2bb5b6fcc6a26bdfa53d689212404621ad25545a36da06c433dabaf09268d8f2a560dc408cf2c167a71b7712463",
        "dc78c8d7e90e1dc7ba6b9a520bb757b926b90e462bceecbb74ba418e552a66687b8fdc0a5b61c054872af31047197a57",
        "3cd1b46445af66b0428382cea7f5ca1b1c2356a37d6136a5c60a2bab9b07cb00c8ff80976f8cb148eb9db259768b1c85",
        "b9e3aae1f1419695b78313313d5b812b1c2f3253c07578480a2ac27b0b8c2254bb65f194b8e378233bc169da1fb76821",
        "2e7293e0a94176f3285169cd92632566e90ae22000e62b214abc35c5a7728eec23a3ec17671b48d2827bd7eaa2d3e8ca",
        "fd3101b0878709c5f00a1f634292dc82c7ab86f1461d36203bc33f7ff703197330cf45560b28a2ba49749720dc32c02c",
        "e0bf38127a3fc385541b60150d16a010",
    );
    const PRODUCTION_PUSH_SERVER_KEM_PK: &str = concat!(
        "78b3a6f832060b9c7bfb16c27cc8715604098932bd48e56f9c823933e442eb179e471161a79854a89a11dd0876447924",
        "8ea50ee1c09fe10467b3560fc63172609175ab58bdfada3ce03532d8337266d78afb32c6f029490958493ff1b735ea9c",
        "70413c9e926eaaf3c3f760b4bf836dbe98ca407b2af37b9da3dacf6bf0a19670744ed50d6d667e760704655a5f1e210f",
        "05a96ca443924e86ae62e612b93abdb9661306a41b26a033c7b10f63ab1b9852b577b3058b0c50b9e3ba58796bb6448f",
        "7b34c986e37ef65036f3008b3cb0791aba3a81cbb5436a87830a8a8f75947e4899a7f4ce1c24272649c733431753a424",
        "8f3660a2d7a1c821c8ec652ea9044ce3104d96f2be5473ac89d145afe21d6669a304360905026bab8868f4cac0900c96",
        "573c7b25b16968389c5035732639a762e435c45c4e2e0c61f19bb59b729316f08c3f6abccd16911c3886a0a49d108325",
        "1546143ab5a6b4483975a293f2058e1e7a85421a94c1e27a9e246f8514baa8221d8ab85a50c1af23c3c4e687b82d5553",
        "fbd310f387a8a6257cc6464c2294b5dbd707cba59c93001010a0c7f34924b882c9d5cb6846ea7da1762348c88b5f3011",
        "0bc86587a0a67c7a20070a0e8c278012b1ba0339c76b458b7d4676f5a53a1642cf61ac55cdc42809a74800a467e7460d",
        "109703ad526ef9973a389956678320edab0c7bc38357eac21af102c696018a3a88f9a98bced507b99578120579150365",
        "3291367efa761691aa76241cce8218c6a526a2f02fe744a6102814c236357da848239747ce727a9f0747b762c0d24b02",
        "e523b38a32a1873c23ef16b8f3d9b71d083aa88155f9368520d8b9df01c9f318c7c7a7b19c7790c8550b0d061bc8d4c3",
        "4fa020943a3ecfb98009275c8a5177e855b95b9a7c9be967b53c2f0d651ded90abd45277e6162b7a270765800310cc6e",
        "f6635a23e2c4c14a2abb74949069b0ad7b41788176047046d88a699038bb34b55763f75d4fd9911dc4c52551279fc884",
        "f6e19ac689a1c6aa7e90e2563daa4320e56af3864da2a58803b026aa03cdc5bac5d335aea02cc8d762bfc927a994d070",
        "3d2825e11a3b72ea70935ac465215f23e5bf8078420e5377e296480af12920621b68f54facc16ea8b4294eacc3371832",
        "f15ccf8be8bfecf6babd22469d107ddec5c71d639392d53a2a174fab6770095668c8f05beca187f30b420352b0191855",
        "86774c11cb5db5bb0ce820ac7d4240e58a4df7297b78c65cb611b66aa377f5723c89273cd06471d3788cdbc25d9b394a",
        "feba4549dc200c9a0250b7381d79883940c56d08146d853871392516d87755603eee15b3887575dd4b0351392996db27",
        "09552bf2e02c68b5cdd9c487fcbc4fa363b83307be5a9421377121252914c94a5c7cf52c8a5522dee97666382682aca7",
        "ae170efe6333dad45c86310c62d859edcc644a4344fd481954686b21e5660593b4a1c13738f14198e7c0d7e2cb7c7a1c",
        "4f70643499bdd88171db243d00b4a44c642f1633b093e556ab576fbfea45199474b6501590c43e459801490448868bab",
        "ae676db4301011e3b708fc178d4a9909c78f3b677769ea3a3a4ac28cf7c86685a2536b5c329246e40a3e81dbcf9cd171",
        "1b19e5be4dc6a29c6a7d03d0e3dae2b872226f7cae584b4afc087e5fa1ddf7f9a326b6600b9c82f1279ef612170cad28",
        "4fb0ae70d5d909a38b74aed7c9aeb95e",
    );
}

fn owned(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

impl MarmotDeployment {
    /// No deployment services: every list empty, every option unset, and the
    /// neutral keychain service name.
    pub fn neutral() -> Self {
        Self {
            recovery_operated_relays: Vec::new(),
            discovery_indexer_relays: Vec::new(),
            new_group_media_endpoints: Vec::new(),
            group_image_endpoint: None,
            profile_image_endpoint: None,
            open_ranking: None,
            moderation_label_namespace: None,
            keychain_service: NEUTRAL_KEYCHAIN_SERVICE_NAME.to_owned(),
            relay_event_limits: Vec::new(),
            push_server_kems: Vec::new(),
        }
    }

    /// White Noise's deployment: what MDK compiled in before these became
    /// configuration, less `cdn.hzrd149.com` (it now refuses uploads from
    /// unlisted pubkeys), plus its operated relays' event limit.
    pub fn white_noise() -> Self {
        Self {
            recovery_operated_relays: owned(white_noise::OPERATED_RELAYS),
            discovery_indexer_relays: owned(white_noise::DISCOVERY_INDEXERS),
            new_group_media_endpoints: owned(white_noise::MEDIA_SERVERS),
            group_image_endpoint: Some(white_noise::MEDIA_SERVERS[0].to_owned()),
            profile_image_endpoint: Some(white_noise::PROFILE_IMAGE_SERVER.to_owned()),
            open_ranking: Some(OpenRankingProvider {
                search_endpoint: white_noise::OPEN_RANKING_SEARCH.to_owned(),
                profile_relays: vec![white_noise::VERTEX_RELAY.to_owned()],
            }),
            moderation_label_namespace: Some(white_noise::MODERATION_LABEL_NAMESPACE.to_owned()),
            keychain_service: white_noise::KEYCHAIN_SERVICE.to_owned(),
            relay_event_limits: white_noise::OPERATED_RELAYS
                .iter()
                .map(|relay| RelayEventLimit {
                    relay: (*relay).to_owned(),
                    max_event_bytes: white_noise::OPERATED_RELAY_MAX_EVENT_BYTES,
                })
                .collect(),
            push_server_kems: white_noise::PUSH_SERVER_KEMS
                .iter()
                .map(|(server, kem_pk, key_id)| PushServerKem {
                    server_pubkey_hex: (*server).to_owned(),
                    server_kem_pk_hex: (*kem_pk).to_owned(),
                    server_key_id_hex: (*key_id).to_owned(),
                })
                .collect(),
        }
    }

    /// Trim every value and drop empty entries, so blank configuration means
    /// unset. An Open Ranking provider with no profile relay is disabled. A
    /// push-server key that is invalid or does not match its key id is
    /// dropped, and a server listed twice keeps its first key.
    pub fn normalize(mut self) -> Self {
        self.recovery_operated_relays = normalize_list(self.recovery_operated_relays);
        self.discovery_indexer_relays = normalize_list(self.discovery_indexer_relays);
        self.new_group_media_endpoints = normalize_list(self.new_group_media_endpoints);
        self.group_image_endpoint = trim_optional(self.group_image_endpoint);
        self.profile_image_endpoint = trim_optional(self.profile_image_endpoint);
        self.open_ranking = self.open_ranking.and_then(|provider| {
            let search_endpoint = provider.search_endpoint.trim().to_owned();
            let profile_relays = normalize_list(provider.profile_relays);
            (!search_endpoint.is_empty() && !profile_relays.is_empty()).then_some(
                OpenRankingProvider {
                    search_endpoint,
                    profile_relays,
                },
            )
        });
        self.moderation_label_namespace = trim_optional(self.moderation_label_namespace);
        self.keychain_service = match self.keychain_service.trim() {
            "" => NEUTRAL_KEYCHAIN_SERVICE_NAME.to_owned(),
            name => name.to_owned(),
        };
        self.relay_event_limits = normalize_event_limits(self.relay_event_limits);
        self.push_server_kems = normalize_push_server_kems(self.push_server_kems);
        self
    }

    /// This deployment's key for the push server `server_pubkey_hex` (in
    /// normalized form), if it lists one. Read from a normalized deployment.
    pub(crate) fn push_server_kem(
        &self,
        server_pubkey_hex: &str,
    ) -> Option<crate::PushServerKemConfig> {
        let entry = self
            .push_server_kems
            .iter()
            .find(|entry| entry.server_pubkey_hex == server_pubkey_hex)?;
        Some(crate::PushServerKemConfig {
            server_pubkey_hex: entry.server_pubkey_hex.clone(),
            server_kem_pk: hex::decode(&entry.server_kem_pk_hex).ok()?,
            server_key_id_hex: entry.server_key_id_hex.clone(),
            updated_at_ms: 0,
        })
    }

    /// [`Self::discovery_indexer_relays`] as transport endpoints.
    pub(crate) fn discovery_indexer_endpoints(&self) -> Vec<cgka_traits::TransportEndpoint> {
        self.discovery_indexer_relays
            .iter()
            .cloned()
            .map(cgka_traits::TransportEndpoint)
            .collect()
    }

    /// The group-image server for `requested`, else this deployment's. With
    /// neither, group images can't be uploaded or fetched: group state
    /// records no server, so there is nowhere to look.
    pub(crate) fn group_image_endpoint_for(
        &self,
        requested: Option<&str>,
    ) -> Result<String, crate::AppError> {
        requested
            .or(self.group_image_endpoint.as_deref())
            .map(str::to_owned)
            .ok_or_else(|| {
                crate::AppError::BlobStore("this deployment sets no group-image server".into())
            })
    }

    /// The profile-image upload server for `requested`, else this
    /// deployment's. With neither there is no upload; peers' avatars still
    /// load from the URL in their own profile.
    pub(crate) fn profile_image_endpoint_for(
        &self,
        requested: Option<&str>,
    ) -> Result<String, crate::AppError> {
        requested
            .or(self.profile_image_endpoint.as_deref())
            .map(str::to_owned)
            .ok_or_else(|| {
                crate::AppError::BlobStore("this deployment sets no profile-image server".into())
            })
    }
}

impl Default for MarmotDeployment {
    /// [`MarmotDeployment::neutral`]: a host names its services, White
    /// Noise's included ([`MarmotDeployment::white_noise`]).
    fn default() -> Self {
        Self::neutral()
    }
}

fn trim_optional(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Trimmed relays with a nonzero limit, one entry per relay: a relay listed
/// twice keeps the smaller limit.
fn normalize_event_limits(limits: Vec<RelayEventLimit>) -> Vec<RelayEventLimit> {
    let mut normalized: Vec<RelayEventLimit> = Vec::new();
    for limit in limits {
        let relay = limit.relay.trim().to_owned();
        if relay.is_empty() || limit.max_event_bytes == 0 {
            continue;
        }
        match normalized.iter_mut().find(|known| known.relay == relay) {
            Some(known) => known.max_event_bytes = known.max_event_bytes.min(limit.max_event_bytes),
            None => normalized.push(RelayEventLimit {
                relay,
                max_event_bytes: limit.max_event_bytes,
            }),
        }
    }
    normalized
}

/// Each valid key in canonical form, one per server. The key id is checked
/// against the key, as the server derives it.
fn normalize_push_server_kems(kems: Vec<PushServerKem>) -> Vec<PushServerKem> {
    let mut normalized: Vec<PushServerKem> = Vec::new();
    for kem in kems {
        let Some(kem) = canonical_push_server_kem(&kem) else {
            tracing::warn!(
                target: "marmot_app::deployment",
                method = "normalize_push_server_kems",
                "dropped a deployment push-server key that is invalid or does not match its key id"
            );
            continue;
        };
        if !normalized
            .iter()
            .any(|known| known.server_pubkey_hex == kem.server_pubkey_hex)
        {
            normalized.push(kem);
        }
    }
    normalized
}

fn canonical_push_server_kem(kem: &PushServerKem) -> Option<PushServerKem> {
    let kem_pk = hex::decode(kem.server_kem_pk_hex.trim()).ok()?;
    let (server_pubkey_hex, key_id) =
        crate::notifications::push_v2::validate_server_kem_public_key(
            kem.server_pubkey_hex.trim(),
            &kem_pk,
        )
        .ok()?;
    let key_id_hex = hex::encode(key_id);
    (key_id_hex == kem.server_key_id_hex.trim().to_ascii_lowercase()).then(|| PushServerKem {
        server_pubkey_hex,
        server_kem_pk_hex: hex::encode(&kem_pk),
        server_key_id_hex: key_id_hex,
    })
}

fn normalize_list(values: Vec<String>) -> Vec<String> {
    let mut normalized: Vec<String> = Vec::new();
    for value in values {
        let value = value.trim().to_owned();
        if !value.is_empty() && !normalized.contains(&value) {
            normalized.push(value);
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The preset must keep White Noise's behaviour: these are the values MDK
    /// compiled in before they became configuration. The recovery set decides
    /// each route's required relays, so any drift there would change which
    /// relays recovery waits on.
    #[test]
    fn white_noise_preset_keeps_the_values_mdk_compiled_in() {
        let deployment = MarmotDeployment::white_noise();
        assert_eq!(
            deployment.recovery_operated_relays,
            [
                "wss://relay.eu.whitenoise.chat",
                "wss://relay.us.whitenoise.chat"
            ]
        );
        assert_eq!(
            deployment.discovery_indexer_relays,
            [
                "wss://purplepag.es",
                "wss://relay.vertexlab.io",
                "wss://nos.lol",
                "wss://relay.ditto.pub",
                "wss://relay.primal.net",
            ]
        );
        assert_eq!(
            deployment.new_group_media_endpoints,
            ["https://blossom.divine.video", "https://blossom.ditto.pub",]
        );
        assert_eq!(
            deployment.group_image_endpoint.as_deref(),
            Some("https://blossom.divine.video")
        );
        assert_eq!(
            deployment.profile_image_endpoint.as_deref(),
            Some("https://blossom.primal.net")
        );
        assert_eq!(
            deployment.open_ranking,
            Some(OpenRankingProvider {
                search_endpoint: "https://ranking.vertexlab.io/search/pubkeys".into(),
                profile_relays: vec!["wss://relay.vertexlab.io".into()],
            })
        );
        assert_eq!(
            deployment.moderation_label_namespace.as_deref(),
            Some("chat.whitenoise.report")
        );
        assert_eq!(deployment.keychain_service, "com.marmot.whitenoise");
        assert_eq!(
            deployment.relay_event_limits,
            [
                RelayEventLimit {
                    relay: "wss://relay.eu.whitenoise.chat".into(),
                    max_event_bytes: 2 * 1024 * 1024,
                },
                RelayEventLimit {
                    relay: "wss://relay.us.whitenoise.chat".into(),
                    max_event_bytes: 2 * 1024 * 1024,
                },
            ]
        );
        // Staging's and production's keys.
        let servers: Vec<_> = deployment
            .push_server_kems
            .iter()
            .map(|kem| {
                (
                    kem.server_pubkey_hex.as_str(),
                    kem.server_key_id_hex.as_str(),
                )
            })
            .collect();
        assert_eq!(
            servers,
            [
                (STAGING_PUSH_SERVER, "ea65e141171a6db7"),
                (
                    "73a4996bd18de19f6ac5f6ad42f5f2671eba6e5b739ea9695f07b00b0693fc04",
                    "fb4f562a6e57f1a7"
                ),
            ]
        );
        // Normalizing keeps every key, so each matches its published key id.
        assert_eq!(deployment.clone().normalize(), deployment);
    }

    const STAGING_PUSH_SERVER: &str =
        "94186f72f66d09f94ca33599fda4b39cd8ac403769647658252dc48b8318f0c9";

    #[test]
    fn normalize_keeps_only_push_server_keys_that_match_their_key_id() {
        let staging = MarmotDeployment::white_noise().push_server_kems[0].clone();
        let shouted = PushServerKem {
            server_pubkey_hex: format!(" {} ", staging.server_pubkey_hex.to_uppercase()),
            server_kem_pk_hex: staging.server_kem_pk_hex.to_uppercase(),
            server_key_id_hex: staging.server_key_id_hex.to_uppercase(),
        };
        let wrong_id = PushServerKem {
            server_key_id_hex: "0000000000000000".into(),
            ..staging.clone()
        };
        let short_key = PushServerKem {
            server_kem_pk_hex: staging.server_kem_pk_hex[2..].to_owned(),
            ..staging.clone()
        };
        let deployment = MarmotDeployment {
            push_server_kems: vec![wrong_id, short_key, shouted, staging.clone()],
            ..MarmotDeployment::neutral()
        }
        .normalize();
        assert_eq!(
            deployment.push_server_kems,
            std::slice::from_ref(&staging),
            "a wrong key id or key is dropped and a repeat keeps the first"
        );
        let config = deployment
            .push_server_kem(STAGING_PUSH_SERVER)
            .expect("listed server");
        assert_eq!(
            hex::encode(&config.server_kem_pk),
            staging.server_kem_pk_hex
        );
        assert_eq!(config.server_key_id_hex, staging.server_key_id_hex);
        assert_eq!(
            MarmotDeployment::neutral().push_server_kem(STAGING_PUSH_SERVER),
            None
        );
    }

    #[test]
    fn neutral_configures_no_service() {
        let deployment = MarmotDeployment::neutral();
        assert!(deployment.recovery_operated_relays.is_empty());
        assert!(deployment.discovery_indexer_relays.is_empty());
        assert!(deployment.new_group_media_endpoints.is_empty());
        assert_eq!(deployment.group_image_endpoint, None);
        assert_eq!(deployment.profile_image_endpoint, None);
        assert_eq!(deployment.open_ranking, None);
        assert_eq!(deployment.moderation_label_namespace, None);
        assert_eq!(deployment.keychain_service, NEUTRAL_KEYCHAIN_SERVICE_NAME);
        assert!(deployment.relay_event_limits.is_empty());
        assert!(deployment.push_server_kems.is_empty());
    }

    #[test]
    fn normalize_treats_blank_values_as_unset() {
        let deployment = MarmotDeployment {
            discovery_indexer_relays: vec![" wss://a.example ".into(), "  ".into()],
            group_image_endpoint: Some("  ".into()),
            open_ranking: Some(OpenRankingProvider {
                search_endpoint: "https://rank.example".into(),
                profile_relays: vec![" ".into()],
            }),
            moderation_label_namespace: Some(" ns ".into()),
            ..MarmotDeployment::neutral()
        }
        .normalize();
        assert_eq!(deployment.discovery_indexer_relays, ["wss://a.example"]);
        assert_eq!(deployment.group_image_endpoint, None);
        assert_eq!(
            deployment.open_ranking, None,
            "no profile relay disables the tier"
        );
        assert_eq!(deployment.moderation_label_namespace.as_deref(), Some("ns"));
        let blank_keychain = MarmotDeployment {
            keychain_service: "  ".into(),
            ..MarmotDeployment::neutral()
        }
        .normalize();
        assert_eq!(
            blank_keychain.keychain_service,
            NEUTRAL_KEYCHAIN_SERVICE_NAME
        );
        let limit = |relay: &str, max_event_bytes| RelayEventLimit {
            relay: relay.into(),
            max_event_bytes,
        };
        let limits = MarmotDeployment {
            relay_event_limits: vec![
                limit(" wss://a.example ", 200),
                limit("  ", 100),
                limit("wss://b.example", 0),
                limit("wss://a.example", 150),
            ],
            ..MarmotDeployment::neutral()
        }
        .normalize();
        assert_eq!(
            limits.relay_event_limits,
            [limit("wss://a.example", 150)],
            "blank relays and zero limits are unset; a repeat keeps the smaller"
        );
    }

    #[test]
    fn unset_image_servers_are_refused_not_borrowed() {
        let neutral = MarmotDeployment::neutral();
        assert!(neutral.group_image_endpoint_for(None).is_err());
        assert!(neutral.profile_image_endpoint_for(None).is_err());
        assert_eq!(
            neutral
                .group_image_endpoint_for(Some("https://other.example"))
                .unwrap(),
            "https://other.example",
            "an explicit server still wins"
        );
        let white_noise = MarmotDeployment::white_noise();
        assert_eq!(
            white_noise.group_image_endpoint_for(None).unwrap(),
            "https://blossom.divine.video"
        );
        assert_eq!(
            white_noise.profile_image_endpoint_for(None).unwrap(),
            "https://blossom.primal.net"
        );
    }
}
