//! Sealed history deliveries (mdk#2628 4.2b, decision D60): one history
//! bundle sent to one sibling device through the device group, readable only
//! by that device.
//!
//! A delivery's content is one UTF-8 JSON object written without whitespace,
//! members in this order, base64 standard with padding, ending in exactly one
//! of `bundle` and `blossom` (4.2c, D77):
//!
//! ```text
//! {"v":1,"from":"<slot hex>","to":"<slot hex>","chat":"<MLS group id hex>","sealed":"<base64>","bundle":"<base64>"}
//! {"v":1,"from":"<slot hex>","to":"<slot hex>","chat":"<MLS group id hex>","sealed":"<base64>","blossom":["<server>"]}
//! ```
//!
//! `bundle` is the bundle's ciphertext (`history_bundle.rs`), inline;
//! `blossom` names one to [`MAX_BLOSSOM_SERVERS`] Blossom servers that hold
//! it as one blob, at its SHA-256. `sealed` is the bundle's key (32 bytes)
//! then that ciphertext's SHA-256 (32 bytes), sealed to `to`'s history key
//! with [`delivery_context`]. The context binds the purpose, both slots and
//! the chat, so a sealed value never opens for another purpose, sender,
//! receiver or chat. Every sibling reads a delivery; only `to` can open it.
//! A content is at most [`MAX_HISTORY_DELIVERY_CONTENT_BYTES`], which a
//! bundle of at most [`INLINE_BUNDLE_MAX_PLAINTEXT`] fits inline.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_traits::app_components::{
    DeviceSlotId, encode_component_vectors, validate_and_normalize_blob_endpoint_url_v2,
};
use zeroize::Zeroizing;

use crate::AppError;

/// A sealed history delivery.
pub(crate) const KIND_HISTORY_DELIVERY: u64 = 473;
/// The longest content a delivery carries, in bytes: the device-group
/// message budget small state uses.
pub(crate) const MAX_HISTORY_DELIVERY_CONTENT_BYTES: usize = 32_768;
/// The most plaintext a classical `0x0001` (X25519 history key) bundle sent
/// inline holds. Its ciphertext in base64, beside a 256-byte chat id, both
/// slots and the sealed key, stays within [`MAX_HISTORY_DELIVERY_CONTENT_BYTES`].
pub(crate) const INLINE_BUNDLE_MAX_PLAINTEXT: usize = 23_552;
/// The most plaintext a post-quantum bundle sent inline holds: ciphersuite
/// `0x0020`, whose history key is `MLKEM768-X25519` (`0x647a`) (22 KiB, `marmot#545`). Its 1,204-byte
/// `sealed` ciphertext (1,608 base64 chars), beside a 256-byte chat id and
/// both slots, fits within [`MAX_HISTORY_DELIVERY_CONTENT_BYTES`].
pub(crate) const INLINE_BUNDLE_MAX_PLAINTEXT_MLKEM768_X25519: usize = 22_528;

/// Standard padded base64 character length for `raw_len` bytes.
pub(crate) const fn base64_encoded_len(raw_len: usize) -> usize {
    raw_len.div_ceil(3) * 4
}

/// Initial inline bundle plaintext ceiling for the active device-group
/// ciphersuite. Dynamic checks against [`MAX_HISTORY_DELIVERY_CONTENT_BYTES`]
/// refine this against the actual `sealed` output length before publishing.
pub(crate) fn inline_bundle_max_plaintext_for_ciphersuite(ciphersuite: u16) -> usize {
    if marmot_session::is_post_quantum_ciphersuite_id(ciphersuite) {
        INLINE_BUNDLE_MAX_PLAINTEXT_MLKEM768_X25519
    } else {
        INLINE_BUNDLE_MAX_PLAINTEXT
    }
}

/// Largest inline bundle plaintext (assuming ChaCha20-Poly1305 16-byte tag)
/// whose canonical `kind 473` JSON with `sealed_len` and `chat_len` fits in
/// [`MAX_HISTORY_DELIVERY_CONTENT_BYTES`].
pub(crate) const fn inline_bundle_max_plaintext_for_sealed_len(
    sealed_len: usize,
    chat_len: usize,
) -> usize {
    // `{"v":1,"from":"<64>","to":"<64>","chat":"","sealed":"","bundle":""}`
    const INLINE_JSON_OVERHEAD_BYTES: usize = 187;
    const BUNDLE_AEAD_TAG_BYTES: usize = 16;
    let header_len = INLINE_JSON_OVERHEAD_BYTES
        .saturating_add(chat_len.saturating_mul(2))
        .saturating_add(base64_encoded_len(sealed_len));
    let remaining_b64 = MAX_HISTORY_DELIVERY_CONTENT_BYTES.saturating_sub(header_len);
    let max_ciphertext_len = (remaining_b64 / 4).saturating_mul(3);
    max_ciphertext_len.saturating_sub(BUNDLE_AEAD_TAG_BYTES)
}
/// The most inline bundles one chat's history is sent in. A longer history
/// goes through Blossom, so one link never floods the device group.
pub(crate) const MAX_INLINE_BUNDLES: usize = 8;
/// The most Blossom bundles one chat's history is sent in, at most 8 MiB of
/// plaintext each (D77). A longer history sends its newest bundles.
pub(crate) const MAX_BLOSSOM_BUNDLES: usize = 16;
/// The most Blossom servers a delivery names.
pub(crate) const MAX_BLOSSOM_SERVERS: usize = 4;
const DELIVERY_VERSION: u64 = 1;
/// The context's first part: what a sealed value is for.
const DELIVERY_PURPOSE: &[u8] = b"marmot history delivery v1";
/// The longest MLS group id a delivery names, as for bundles.
const MAX_CHAT_ID_BYTES: usize = 256;

/// One delivery: a bundle from the device at `from` to the device at `to`,
/// for the chat `chat`, with its key and hash in `sealed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HistoryDelivery {
    pub(crate) from: DeviceSlotId,
    pub(crate) to: DeviceSlotId,
    pub(crate) chat: Vec<u8>,
    pub(crate) sealed: Vec<u8>,
    pub(crate) bundle: DeliveredBundle,
}

/// How a delivery carries its bundle's ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DeliveredBundle {
    /// The ciphertext itself.
    Inline(Vec<u8>),
    /// The base URLs of the Blossom servers that hold it.
    Blossom(Vec<String>),
}

impl HistoryDelivery {
    /// The delivery's content, in the canonical form. A server URL is
    /// written as itself: a valid one needs no JSON escape.
    pub(crate) fn encode(&self) -> String {
        let carried = match &self.bundle {
            DeliveredBundle::Inline(bundle) => {
                format!(r#""bundle":"{}""#, BASE64_STANDARD.encode(bundle))
            }
            DeliveredBundle::Blossom(servers) => format!(
                r#""blossom":[{}]"#,
                servers
                    .iter()
                    .map(|server| format!(r#""{server}""#))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        };
        format!(
            r#"{{"v":{DELIVERY_VERSION},"from":"{}","to":"{}","chat":"{}","sealed":"{}",{carried}}}"#,
            hex::encode(self.from),
            hex::encode(self.to),
            hex::encode(&self.chat),
            BASE64_STANDARD.encode(&self.sealed),
        )
    }

    /// Decode a delivery's content, accepting only the canonical form within
    /// the size budget.
    pub(crate) fn decode(content: &str) -> Result<Self, AppError> {
        let invalid = || AppError::DeviceGroupRefused("history_delivery_format");
        if content.len() > MAX_HISTORY_DELIVERY_CONTENT_BYTES {
            return Err(invalid());
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            v: u64,
            from: String,
            to: String,
            chat: String,
            sealed: String,
            bundle: Option<String>,
            blossom: Option<Vec<String>>,
        }
        let wire: Wire = serde_json::from_str(content).map_err(|_| invalid())?;
        let slot = |hex_slot: &str| {
            hex::decode(hex_slot)
                .ok()
                .and_then(|bytes| DeviceSlotId::try_from(bytes).ok())
                .ok_or_else(invalid)
        };
        let base64 = |value: &str| BASE64_STANDARD.decode(value).map_err(|_| invalid());
        let bundle = match (wire.bundle, wire.blossom) {
            (Some(bundle), None) => DeliveredBundle::Inline(base64(&bundle)?),
            (None, Some(servers)) => DeliveredBundle::Blossom(servers),
            _ => return Err(invalid()),
        };
        let delivery = Self {
            from: slot(&wire.from)?,
            to: slot(&wire.to)?,
            chat: hex::decode(&wire.chat).map_err(|_| invalid())?,
            sealed: base64(&wire.sealed)?,
            bundle,
        };
        let carried = match &delivery.bundle {
            DeliveredBundle::Inline(bundle) => !bundle.is_empty(),
            DeliveredBundle::Blossom(servers) => blossom_servers_are_valid(servers),
        };
        if wire.v != DELIVERY_VERSION
            || delivery.chat.is_empty()
            || delivery.chat.len() > MAX_CHAT_ID_BYTES
            || !carried
            || delivery.encode() != content
        {
            return Err(invalid());
        }
        Ok(delivery)
    }
}

/// Whether `servers` may be named by a delivery: one to
/// [`MAX_BLOSSOM_SERVERS`] valid server URLs, none twice.
pub(crate) fn blossom_servers_are_valid(servers: &[String]) -> bool {
    (1..=MAX_BLOSSOM_SERVERS).contains(&servers.len())
        && servers.iter().all(|server| blossom_server_is_valid(server))
        && servers.iter().collect::<BTreeSet<_>>().len() == servers.len()
}

/// Whether `server` is a Blossom server URL a delivery may name: a base URL
/// an encrypted-media endpoint may carry, already normalized. Such a URL
/// holds no `"`, `\` or control character, so it needs no JSON escape.
pub(crate) fn blossom_server_is_valid(server: &str) -> bool {
    validate_and_normalize_blob_endpoint_url_v2(server).is_ok_and(|normalized| normalized == server)
}

/// The Blossom server a delivery names for an encrypted-media endpoint: its
/// base URL without the query a v1 endpoint may carry, which the Blossom
/// transport drops anyway. `None` when that is no server a delivery may name.
pub(crate) fn blossom_server_for_endpoint(base_url: &str) -> Option<String> {
    let mut url = url::Url::parse(base_url.trim()).ok()?;
    url.set_query(None);
    let server = validate_and_normalize_blob_endpoint_url_v2(url.as_str()).ok()?;
    blossom_server_is_valid(&server).then_some(server)
}

/// The context a delivery's key and hash are sealed with: the purpose, the
/// sending slot, the receiving slot and the chat's MLS group id, each a
/// length-prefixed vector.
pub(crate) fn delivery_context(from: &DeviceSlotId, to: &DeviceSlotId, chat: &[u8]) -> Vec<u8> {
    encode_component_vectors(&[DELIVERY_PURPOSE, from, to, chat])
}

/// What a delivery seals: the bundle's key, then its ciphertext's SHA-256.
pub(crate) fn sealed_plaintext(key: &[u8; 32], ciphertext_sha256: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut plaintext = Zeroizing::new(Vec::with_capacity(64));
    plaintext.extend_from_slice(key);
    plaintext.extend_from_slice(ciphertext_sha256);
    plaintext
}

/// The bundle's key and ciphertext hash from an opened sealed value, or none
/// unless it is exactly 64 bytes.
pub(crate) fn opened_key_and_hash(opened: &[u8]) -> Option<(Zeroizing<[u8; 32]>, [u8; 32])> {
    if opened.len() != 64 {
        return None;
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&opened[..32]);
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(&opened[32..]);
    Some((key, hash))
}

#[cfg(test)]
mod tests {
    use cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN;

    use super::*;

    fn delivery(chat_len: usize, bundle_len: usize) -> HistoryDelivery {
        HistoryDelivery {
            from: [1; 32],
            to: [2; 32],
            chat: vec![0xab; chat_len],
            // A sealed key and hash: kem output, then 64 bytes and a tag,
            // the ciphertext's length taking two bytes.
            sealed: vec![7; 1 + 32 + 2 + 64 + 16],
            bundle: DeliveredBundle::Inline(vec![9; bundle_len]),
        }
    }

    fn blossom(servers: &[&str]) -> HistoryDelivery {
        HistoryDelivery {
            bundle: DeliveredBundle::Blossom(servers.iter().map(|s| (*s).to_owned()).collect()),
            ..delivery(16, 1)
        }
    }

    #[test]
    fn a_delivery_round_trips_only_in_its_canonical_form() {
        let delivery = delivery(16, 100);
        let content = delivery.encode();
        assert!(content.starts_with(r#"{"v":1,"from":"0101"#));
        assert_eq!(HistoryDelivery::decode(&content).unwrap(), delivery);

        for altered in [
            content.replacen("\"v\":1", "\"v\":2", 1),
            content.replacen("{\"v\":1,", "{ \"v\":1,", 1),
            content.replacen("abab", "ABAB", 1),
            content.replacen("}", ",\"extra\":1}", 1),
            content.replacen("\"to\"", "\"To\"", 1),
        ] {
            assert!(HistoryDelivery::decode(&altered).is_err(), "{altered}");
        }
        // Members out of order.
        let reordered = format!(
            r#"{{"from":"{}","v":1,"to":"{}","chat":"{}","sealed":"{}","bundle":"{}"}}"#,
            hex::encode(delivery.from),
            hex::encode(delivery.to),
            hex::encode(&delivery.chat),
            BASE64_STANDARD.encode(&delivery.sealed),
            BASE64_STANDARD.encode([9; 100]),
        );
        assert!(HistoryDelivery::decode(&reordered).is_err());
    }

    #[test]
    fn a_delivery_carries_exactly_one_of_an_inline_bundle_and_blossom_servers() {
        let located = blossom(&["https://blossom.example/", "http://127.0.0.1:3000/"]);
        let content = located.encode();
        assert!(
            content
                .ends_with(r#","blossom":["https://blossom.example/","http://127.0.0.1:3000/"]}"#)
        );
        assert_eq!(HistoryDelivery::decode(&content).unwrap(), located);

        let inline = delivery(16, 1).encode();
        let bundle_member = &inline[inline.find(r#","bundle""#).unwrap()..inline.len() - 1];
        for altered in [
            // Both, or neither.
            content.replacen(",\"blossom\"", &format!("{bundle_member},\"blossom\""), 1),
            inline.replacen(bundle_member, "", 1),
            content.replacen(r#"["https"#, r#"[ "https"#, 1),
            content.replacen(r#""blossom":["#, r#""blossom":null,"x":["#, 1),
            content.replacen("example/", "example\\/", 1),
        ] {
            assert!(HistoryDelivery::decode(&altered).is_err(), "{altered}");
        }
    }

    #[test]
    fn a_delivery_names_one_to_four_distinct_normalized_server_urls() {
        let longest = format!("https://{}.example/", "a".repeat(63));
        let longest = format!(
            "{longest}{}",
            "p".repeat(ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN - longest.len())
        );
        assert_eq!(longest.len(), ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN);
        for accepted in [
            vec!["https://blossom.example/"],
            vec!["https://blossom.example/media/", "https://b.example:8443/"],
            vec![
                "https://a.example/",
                "https://b.example/",
                "https://c.example/",
                &longest,
            ],
        ] {
            let located = blossom(&accepted);
            assert!(located.encode().len() <= MAX_HISTORY_DELIVERY_CONTENT_BYTES);
            assert_eq!(HistoryDelivery::decode(&located.encode()).unwrap(), located);
        }
        let overlong = format!("{longest}p");
        for refused in [
            vec![],
            vec!["https://a.example/"; 2],
            vec![
                "https://a.example/",
                "https://b.example/",
                "https://c.example/",
                "https://d.example/",
                "https://e.example/",
            ],
            vec![overlong.as_str()],
            vec!["https://blossom.example"],
            vec!["https://Blossom.example/"],
            vec!["https://blossom.example/?q=1"],
            vec!["https://blossom.example/#f"],
            vec!["https://user:pass@blossom.example/"],
            vec![" https://blossom.example/"],
            vec!["wss://blossom.example/"],
            vec!["file:///blossom"],
            vec![""],
        ] {
            assert!(
                HistoryDelivery::decode(&blossom(&refused).encode()).is_err(),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_delivery_refuses_an_empty_or_overlong_chat_or_an_empty_bundle() {
        for refused in [delivery(0, 100), delivery(257, 100), delivery(16, 0)] {
            assert!(HistoryDelivery::decode(&refused.encode()).is_err());
        }
        assert!(HistoryDelivery::decode(&delivery(256, 100).encode()).is_ok());
    }

    #[test]
    fn the_largest_inline_bundle_fits_the_budget_beside_the_longest_chat_id() {
        // ChaCha20-Poly1305 adds a 16-byte tag.
        let largest = delivery(MAX_CHAT_ID_BYTES, INLINE_BUNDLE_MAX_PLAINTEXT + 16);
        let content = largest.encode();
        assert!(content.len() <= MAX_HISTORY_DELIVERY_CONTENT_BYTES);
        assert_eq!(HistoryDelivery::decode(&content).unwrap(), largest);

        let mut overlong = largest.encode();
        overlong.push_str(&" ".repeat(MAX_HISTORY_DELIVERY_CONTENT_BYTES));
        assert!(HistoryDelivery::decode(&overlong).is_err());
    }

    #[test]
    fn pq_mlkem768_22_kib_inline_bundle_with_1204_byte_sealed_fits_budget() {
        let pq_ceiling = INLINE_BUNDLE_MAX_PLAINTEXT_MLKEM768_X25519;
        assert_eq!(pq_ceiling, 22_528);
        #[cfg(feature = "pq-ciphersuites-experimental")]
        assert_eq!(
            inline_bundle_max_plaintext_for_ciphersuite(u16::from(
                cgka_engine::Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
            )),
            pq_ceiling
        );
        assert_eq!(
            inline_bundle_max_plaintext_for_ciphersuite(0x0001),
            INLINE_BUNDLE_MAX_PLAINTEXT
        );

        let pq_delivery = HistoryDelivery {
            from: [1; 32],
            to: [2; 32],
            chat: vec![0xaa; MAX_CHAT_ID_BYTES],
            sealed: vec![7; 1_204],
            bundle: DeliveredBundle::Inline(vec![8; pq_ceiling + 16]),
        };
        let encoded = pq_delivery.encode();
        assert!(encoded.len() <= MAX_HISTORY_DELIVERY_CONTENT_BYTES);
        assert_eq!(HistoryDelivery::decode(&encoded).unwrap(), pq_delivery);
        assert!(inline_bundle_max_plaintext_for_sealed_len(1_204, MAX_CHAT_ID_BYTES) >= pq_ceiling);

        // Oversized KEM sealed length dynamically shrinks below 22 KiB and reaches 0
        // when sealed alone saturates the 32 KiB envelope.
        let large_kem_max = inline_bundle_max_plaintext_for_sealed_len(10_000, MAX_CHAT_ID_BYTES);
        assert!(large_kem_max < pq_ceiling);
        let probe = HistoryDelivery {
            from: [1; 32],
            to: [2; 32],
            chat: vec![0xaa; MAX_CHAT_ID_BYTES],
            sealed: vec![7; 10_000],
            bundle: DeliveredBundle::Inline(vec![8; large_kem_max + 16]),
        };
        assert!(probe.encode().len() <= MAX_HISTORY_DELIVERY_CONTENT_BYTES);
        assert_eq!(
            inline_bundle_max_plaintext_for_sealed_len(25_000, MAX_CHAT_ID_BYTES),
            0
        );
    }

    #[test]
    fn a_server_is_named_without_the_query_a_v1_endpoint_may_carry() {
        for (endpoint, server) in [
            (
                "https://blossom.example/?x=1",
                Some("https://blossom.example/"),
            ),
            ("https://blossom.example", Some("https://blossom.example/")),
            (
                "https://blossom.example/media/",
                Some("https://blossom.example/media/"),
            ),
            ("https://user@blossom.example/", None),
            ("https://blossom.example/#part", None),
            ("ftp://blossom.example/", None),
            ("not a url", None),
        ] {
            assert_eq!(
                blossom_server_for_endpoint(endpoint).as_deref(),
                server,
                "{endpoint}"
            );
        }
    }

    #[test]
    fn the_context_binds_purpose_slots_and_chat() {
        let base = delivery_context(&[1; 32], &[2; 32], b"chat");
        assert_ne!(base, delivery_context(&[2; 32], &[1; 32], b"chat"));
        assert_ne!(base, delivery_context(&[1; 32], &[2; 32], b"chaT"));
        // Length prefixes keep the chat from running into a slot.
        assert_ne!(
            delivery_context(&[1; 32], &[2; 32], b"ab"),
            delivery_context(&[1; 32], &[2; 32], b"abc")
        );
        assert!(
            base.windows(DELIVERY_PURPOSE.len())
                .any(|w| w == DELIVERY_PURPOSE)
        );
    }

    #[test]
    fn an_opened_value_splits_into_key_and_hash_only_at_64_bytes() {
        let plaintext = sealed_plaintext(&[3; 32], &[4; 32]);
        let (key, hash) = opened_key_and_hash(&plaintext).unwrap();
        assert_eq!(*key, [3; 32]);
        assert_eq!(hash, [4; 32]);
        assert!(opened_key_and_hash(&plaintext[..63]).is_none());
        assert!(opened_key_and_hash(&[0; 65]).is_none());
    }
}
