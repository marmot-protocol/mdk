//! The one NIP-59 gift-wrap construction Marmot uses for every outbound wrap.
use crate::event::{NostrTransportEvent, decode_hex_array};
use crate::signer::{MarmotNostrSigner, SdkSigner};
use cgka_traits::error::PeelerError;
use nostr::nips::nip13::get_leading_zero_bits;
use nostr::nips::nip44;
use nostr::nips::nip59::{GiftWrapBuilder, GiftWrapSealBuilder, UnwrappedGift};
use nostr::prelude::{
    Event, EventBuilder, FinalizeEvent, FinalizeEventAsync, FinalizeUnsignedEvent, Keys, Kind,
    PublicKey, SecretKey, Tag, Timestamp, UnsignedEvent,
};
use sha2::{Digest, Sha256};
#[cfg(not(target_arch = "wasm32"))]
use std::collections::VecDeque;
#[cfg(target_arch = "wasm32")]
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Condvar, Mutex, OnceLock};
#[cfg(not(target_arch = "wasm32"))]
use std::task::{Context, Poll, Waker};

/// Maximum NIP-13 proof-of-work difficulty MDK will mine for an outbound
/// NIP-59 gift wrap. Covers common PoW inbox relays (16–22 bits) while
/// bounding CPU and battery work against hostile or excessive relay demands.
pub const MAX_GIFT_WRAP_POW_DIFFICULTY: u8 = 22;

/// Maximum concurrent NIP-13 mining workers active in this process so a large
/// invite wave cannot saturate mobile CPUs with dozens of simultaneous 22-bit
/// mining threads.
#[cfg(not(target_arch = "wasm32"))]
const MAX_CONCURRENT_POW_MINERS: usize = 2;

/// NIP-59 outer `created_at` randomization window: up to two days in the past.
const GIFT_WRAP_TIMESTAMP_TWEAK_SECS: u64 = 172_800;

/// Conservative upper bound on JSON bytes added to a kind-1059 event by a
/// NIP-13 `["nonce","<u64>","<u8>"]` tag (`,["nonce","",""]` = 16 bytes, plus
/// up to 20 decimal digits for a `u64` nonce, plus 1–2 digits for `difficulty`).
/// Exact `0` when `pow_difficulty == 0`.
pub(crate) fn pow_nonce_tag_max_overhead(pow_difficulty: u8) -> usize {
    if pow_difficulty == 0 {
        0
    } else {
        let diff_digits = if pow_difficulty >= 100 {
            3
        } else if pow_difficulty >= 10 {
            2
        } else {
            1
        };
        16 + 20 + diff_digits
    }
}

/// Gift-wrap `rumor` to `receiver` per NIP-59.
///
/// The kind-13 seal is NIP-44 encrypted to `receiver` and signed by `signer`;
/// the kind-1059 wrap is NIP-44 encrypted to `receiver`, carries one
/// `["p", receiver]` tag and is signed by a one-time key that is generated for
/// this wrap and dropped when it returns. Both `created_at` values are
/// randomized up to two days into the past. Welcomes, moderation reports and
/// MDK-private recovery share this path; do not build a second implementation.
/// Dispatch markers stay inside the authenticated rumor. Every caller emits
/// the same recipient-only outer tags, regardless of the encrypted message kind.
pub async fn gift_wrap_rumor(
    signer: Arc<dyn MarmotNostrSigner>,
    receiver: PublicKey,
    rumor: UnsignedEvent,
) -> Result<Event, PeelerError> {
    GiftWrapBuilder::new(receiver, rumor)
        .finalize_async(&SdkSigner(signer))
        .await
        .map_err(|e| PeelerError::WrapFailed(format!("NIP-59 gift wrap: {e}")))
}

/// Gift-wrap `rumor` to `receiver` per NIP-59, mining at least `pow_difficulty`
/// NIP-13 leading zero bits on the outer kind-1059 event when non-zero.
///
/// Fails closed if `pow_difficulty` exceeds [`MAX_GIFT_WRAP_POW_DIFFICULTY`].
/// When `pow_difficulty == 0`, no `nonce` tag is added and the output matches
/// [`gift_wrap_rumor`].
pub async fn gift_wrap_rumor_with_pow(
    signer: Arc<dyn MarmotNostrSigner>,
    receiver: PublicKey,
    rumor: UnsignedEvent,
    pow_difficulty: u8,
) -> Result<Event, PeelerError> {
    let (gift_wrap, _) = gift_wrap_rumor_with_seal(signer, receiver, rumor, pow_difficulty).await?;
    Ok(gift_wrap)
}

/// Like [`gift_wrap_rumor_with_pow`], also returning the signed kind-13 seal so
/// the inbox sealer can re-wrap it with higher NIP-13 PoW on a relay `pow:`
/// refusal without calling the account signer again.
pub(crate) async fn gift_wrap_rumor_with_seal(
    signer: Arc<dyn MarmotNostrSigner>,
    receiver: PublicKey,
    rumor: UnsignedEvent,
    pow_difficulty: u8,
) -> Result<(Event, Event), PeelerError> {
    validate_pow_difficulty(pow_difficulty)?;
    let seal = GiftWrapSealBuilder::new(rumor, receiver)
        .finalize_async(&SdkSigner(signer))
        .await
        .map_err(|e| PeelerError::WrapFailed(format!("NIP-59 gift wrap seal: {e}")))?;
    let gift_wrap = wrap_seal_with_pow(seal.clone(), receiver, pow_difficulty).await?;
    Ok((gift_wrap, seal))
}

/// Construct, NIP-44 seal, and gift-wrap an unsigned rumor under a fresh
/// ephemeral `kind 13` seal key `E2` and distinct fresh ephemeral `kind 1059`
/// key `E1 != E2`. Makes zero calls to any account or remote signer.
pub(crate) async fn gift_wrap_rumor_ephemeral_with_pow(
    rumor_kind: Kind,
    content: String,
    receiver: PublicKey,
    pow_difficulty: u8,
) -> Result<(Event, Event), PeelerError> {
    validate_pow_difficulty(pow_difficulty)?;
    let seal_keys = Keys::generate();
    let rumor_created_at =
        tweaked_timestamp_with_domain(b"marmot-nip59-rumor-timestamp-tweak\0", &seal_keys);
    let mut rumor = EventBuilder::new(rumor_kind, content)
        .custom_created_at(rumor_created_at)
        .finalize_unsigned(seal_keys.public_key());
    rumor.ensure_id();
    let seal_content = nip44::encrypt(
        seal_keys.secret_key(),
        &receiver,
        rumor.as_json(),
        nip44::Version::default(),
    )
    .map_err(|e| PeelerError::WrapFailed(format!("NIP-59 ephemeral seal encrypt: {e}")))?;
    let seal_created_at = tweaked_gift_wrap_timestamp(&seal_keys);
    let seal = EventBuilder::new(Kind::Seal, seal_content)
        .custom_created_at(seal_created_at)
        .finalize_unsigned(seal_keys.public_key())
        .finalize(&seal_keys)
        .map_err(|e| PeelerError::WrapFailed(format!("NIP-59 ephemeral seal sign: {e}")))?;
    let gift_wrap = wrap_seal_with_pow(seal.clone(), receiver, pow_difficulty).await?;
    Ok((gift_wrap, seal))
}

/// Unwrap and strictly authenticate a NIP-59 `kind 1059` gift wrap, enforcing
/// verified `kind 13` seal with empty `tags`, absent `sig` on the inner
/// unsigned rumor, and matching `rumor.pubkey == seal.pubkey`.
pub(crate) async fn extract_verified_rumor_async(
    signer: Arc<dyn MarmotNostrSigner>,
    gift_wrap: &Event,
) -> Result<UnwrappedGift, PeelerError> {
    if gift_wrap.kind != Kind::GiftWrap || gift_wrap.verify().is_err() {
        return Err(PeelerError::DecryptFailed);
    }
    let seal_json = signer
        .nip44_decrypt(&gift_wrap.pubkey, &gift_wrap.content)
        .await
        .map_err(|_| PeelerError::DecryptFailed)?;
    let seal = Event::from_json(&seal_json).map_err(|_| PeelerError::DecryptFailed)?;
    if seal.kind != Kind::Seal || seal.verify().is_err() {
        return Err(PeelerError::DecryptFailed);
    }
    if !seal.tags.is_empty() {
        return Err(PeelerError::Malformed(
            "NIP-59 kind 13 seal must carry empty tags".into(),
        ));
    }
    let rumor_json = signer
        .nip44_decrypt(&seal.pubkey, &seal.content)
        .await
        .map_err(|_| PeelerError::DecryptFailed)?;
    let has_sig = rumor_json_has_sig_field(&rumor_json).map_err(|_| PeelerError::DecryptFailed)?;
    if has_sig {
        return Err(PeelerError::Malformed(
            "NIP-59 rumor must not contain a sig field".into(),
        ));
    }
    let rumor = UnsignedEvent::from_json(&rumor_json).map_err(|_| PeelerError::DecryptFailed)?;
    if rumor.pubkey != seal.pubkey {
        return Err(PeelerError::DecryptFailed);
    }
    Ok(UnwrappedGift {
        sender: seal.pubkey,
        rumor,
    })
}

/// Encrypt and sign `seal` into a fresh NIP-59 kind-1059 gift wrap for
/// `receiver`, mining `pow_difficulty` NIP-13 bits when non-zero. Uses a fresh
/// one-time ephemeral key (`E1 != seal.pubkey`) and never touches the account signer.
pub(crate) async fn wrap_seal_with_pow(
    seal: Event,
    receiver: PublicKey,
    pow_difficulty: u8,
) -> Result<Event, PeelerError> {
    validate_pow_difficulty(pow_difficulty)?;
    let mut keys = Keys::generate();
    while keys.public_key() == seal.pubkey {
        keys = Keys::generate();
    }
    let content = nip44::encrypt(
        keys.secret_key(),
        &receiver,
        seal.as_json(),
        nip44::Version::default(),
    )
    .map_err(|e| PeelerError::WrapFailed(format!("NIP-59 gift wrap encrypt: {e}")))?;
    let created_at = tweaked_gift_wrap_timestamp(&keys);
    let unsigned = EventBuilder::new(Kind::GiftWrap, content)
        .tag(Tag::public_key(receiver))
        .custom_created_at(created_at)
        .finalize_unsigned(keys.public_key());
    let unsigned = if pow_difficulty == 0 {
        unsigned
    } else {
        mine_unsigned_event_async(unsigned, pow_difficulty).await?
    };
    unsigned
        .finalize(&keys)
        .map_err(|e| PeelerError::WrapFailed(format!("NIP-59 gift wrap sign: {e}")))
}

/// Effective NIP-13 proof-of-work difficulty carried by `event`: the lesser of
/// the committed target in its `nonce` tag and the actual leading zero bits of
/// its event id, or `0` when no valid `nonce` tag with a committed target is
/// present.
pub(crate) fn nip13_difficulty(event: &NostrTransportEvent) -> u8 {
    let committed = event
        .tags
        .iter()
        .find_map(|tag| {
            if tag.first().map(String::as_str) == Some("nonce") {
                tag.get(2)?.parse::<u8>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if committed == 0 {
        return 0;
    }
    let Ok(id_bytes) = decode_hex_array::<32>(&event.id) else {
        return 0;
    };
    get_leading_zero_bits(id_bytes).min(committed)
}

fn validate_pow_difficulty(pow_difficulty: u8) -> Result<(), PeelerError> {
    if pow_difficulty > MAX_GIFT_WRAP_POW_DIFFICULTY {
        return Err(PeelerError::WrapFailed(format!(
            "NIP-13 PoW difficulty {pow_difficulty} exceeds cap {MAX_GIFT_WRAP_POW_DIFFICULTY}"
        )));
    }
    Ok(())
}

/// Randomize a NIP-59 rumor `created_at` up to two days into the past
/// (`[base_secs.saturating_sub(172_799), base_secs]`), matching the NIP-59
/// seal and wrap window.
///
/// Use for rumors whose receivers do not enforce an exact creation-time
/// cutoff (such as `kind:1984` moderation reports and `kind:1159` group
/// recovery controls). Rumors whose receivers compare `created_at` against a
/// real-time cutoff (such as legacy `kind:444` Welcomes or device pairing)
/// must keep their un-fuzzed clock.
pub fn fuzzed_rumor_timestamp(base_secs: u64) -> Timestamp {
    let entropy = SecretKey::generate();
    tweaked_timestamp_from_secret(b"marmot-nip59-rumor-timestamp-tweak\0", &entropy, base_secs)
}

/// Randomize `created_at` up to two days into the past per NIP-59.
/// Derives the offset from the fresh one-time ephemeral secret key (never the
/// public key, which is visible on the wire) so observers cannot invert the
/// timestamp tweak to recover the real send time.
fn tweaked_gift_wrap_timestamp(ephemeral: &Keys) -> Timestamp {
    tweaked_timestamp_with_domain(b"marmot-nip59-timestamp-tweak\0", ephemeral)
}

fn tweaked_timestamp_with_domain(domain: &[u8], ephemeral: &Keys) -> Timestamp {
    tweaked_timestamp_from_secret(domain, ephemeral.secret_key(), Timestamp::now().as_secs())
}

fn tweaked_timestamp_from_secret(
    domain: &[u8],
    secret_key: &SecretKey,
    base_secs: u64,
) -> Timestamp {
    let secret = zeroize::Zeroizing::new(secret_key.secret_bytes());
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(secret.as_slice());
    let digest = hasher.finalize();
    let sample = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let offset = sample % GIFT_WRAP_TIMESTAMP_TWEAK_SECS;
    Timestamp::from_secs(base_secs.saturating_sub(offset))
}

async fn mine_unsigned_event_async(
    unsigned: UnsignedEvent,
    difficulty: u8,
) -> Result<UnsignedEvent, PeelerError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        CancellablePowFuture::spawn(unsigned, difficulty).await
    }
    #[cfg(target_arch = "wasm32")]
    {
        mine_unsigned_event(unsigned, difficulty, None)
            .ok_or_else(|| PeelerError::WrapFailed("NIP-13 PoW mining failed".into()))
    }
}

/// Mine NIP-13 PoW on `unsigned` with zero per-iteration heap allocations by
/// pre-serializing the NIP-01 canonical preimage prefix and suffix around the
/// decimal nonce value.
fn mine_unsigned_event(
    mut unsigned: UnsignedEvent,
    difficulty: u8,
    cancel: Option<&AtomicBool>,
) -> Option<UnsignedEvent> {
    let existing_tags: Vec<Vec<String>> = unsigned
        .tags
        .iter()
        .map(|tag| tag.as_slice().to_vec())
        .collect();
    let mut prefix = Vec::with_capacity(256);
    prefix.extend_from_slice(b"[0,\"");
    prefix.extend_from_slice(unsigned.pubkey.to_hex().as_bytes());
    prefix.extend_from_slice(b"\",");
    prefix.extend_from_slice(unsigned.created_at.as_secs().to_string().as_bytes());
    prefix.push(b',');
    prefix.extend_from_slice(u16::from(unsigned.kind).to_string().as_bytes());
    prefix.extend_from_slice(b",[");
    for tag in &existing_tags {
        serde_json::to_writer(&mut prefix, tag).ok()?;
        prefix.push(b',');
    }
    prefix.extend_from_slice(b"[\"nonce\",\"");

    let mut suffix = Vec::with_capacity(unsigned.content.len() + 32);
    suffix.extend_from_slice(b"\",\"");
    suffix.extend_from_slice(difficulty.to_string().as_bytes());
    suffix.extend_from_slice(b"\"]],");
    serde_json::to_writer(&mut suffix, &unsigned.content).ok()?;
    suffix.push(b']');

    let mut base_hasher = Sha256::new();
    base_hasher.update(&prefix);

    let mut nonce: u64 = 0;
    let mut digits = [0u8; 20];
    loop {
        if let Some(cancel) = cancel
            && nonce & 0xfff == 0
            && cancel.load(Ordering::Relaxed)
        {
            return None;
        }
        nonce = nonce.checked_add(1)?;
        let nonce_bytes = write_u64_decimal(nonce, &mut digits);
        let mut hasher = base_hasher.clone();
        hasher.update(nonce_bytes);
        hasher.update(&suffix);
        let digest = hasher.finalize();
        if get_leading_zero_bits(digest) >= difficulty {
            unsigned.tags.push(Tag::pow(u128::from(nonce), difficulty));
            let computed = unsigned.compute_id();
            if computed.as_bytes() != digest.as_slice() {
                return None;
            }
            unsigned.id = Some(computed);
            return Some(unsigned);
        }
    }
}

fn write_u64_decimal(mut value: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &buf[pos..];
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct PowJob {
    unsigned: UnsignedEvent,
    difficulty: u8,
    state: Arc<Mutex<PowSharedState>>,
    cancel: Arc<AtomicBool>,
}

/// Fixed-size worker pool (`MAX_CONCURRENT_POW_MINERS` threads total) with a
/// cancellable queue so concurrent Welcome waves never spawn unbounded waiting
/// OS threads.
#[cfg(not(target_arch = "wasm32"))]
struct PowWorkerPool {
    queue: Arc<(Mutex<VecDeque<PowJob>>, Condvar)>,
    workers_started: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl PowWorkerPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<PowWorkerPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let queue = Arc::new((Mutex::new(VecDeque::<PowJob>::new()), Condvar::new()));
            let mut workers_started = 0usize;
            for idx in 0..MAX_CONCURRENT_POW_MINERS {
                let worker_queue = Arc::clone(&queue);
                let spawned = std::thread::Builder::new()
                    .name(format!("mdk-nip13-pow-{idx}"))
                    .spawn(move || {
                        loop {
                            let job = {
                                let mut pending = worker_queue
                                    .0
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                loop {
                                    if let Some(job) = pending.pop_front() {
                                        break job;
                                    }
                                    pending = worker_queue
                                        .1
                                        .wait(pending)
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                }
                            };
                            if job.cancel.load(Ordering::Relaxed) {
                                continue;
                            }
                            let mined = mine_unsigned_event(
                                job.unsigned,
                                job.difficulty,
                                Some(&job.cancel),
                            )
                            .ok_or_else(|| {
                                PeelerError::WrapFailed("NIP-13 PoW mining cancelled".into())
                            });
                            let mut guard = job
                                .state
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            guard.result = Some(mined);
                            if let Some(waker) = guard.waker.take() {
                                waker.wake();
                            }
                        }
                    });
                if spawned.is_ok() {
                    workers_started += 1;
                }
            }
            Self {
                queue,
                workers_started,
            }
        })
    }

    fn enqueue(&self, job: PowJob) -> bool {
        if self.workers_started == 0 {
            return false;
        }
        let mut pending = self
            .queue
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.push_back(job);
        self.queue.1.notify_one();
        true
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct PowSharedState {
    result: Option<Result<UnsignedEvent, PeelerError>>,
    waker: Option<Waker>,
}

/// Runs NIP-13 mining on the fixed worker pool without requiring a Tokio
/// dependency, cancelling the job if the future is dropped.
#[cfg(not(target_arch = "wasm32"))]
struct CancellablePowFuture {
    state: Arc<Mutex<PowSharedState>>,
    cancel: Arc<AtomicBool>,
}

#[cfg(not(target_arch = "wasm32"))]
impl CancellablePowFuture {
    fn spawn(unsigned: UnsignedEvent, difficulty: u8) -> Self {
        let state = Arc::new(Mutex::new(PowSharedState {
            result: None,
            waker: None,
        }));
        let cancel = Arc::new(AtomicBool::new(false));
        let queued = PowWorkerPool::global().enqueue(PowJob {
            unsigned,
            difficulty,
            state: Arc::clone(&state),
            cancel: Arc::clone(&cancel),
        });
        if !queued {
            let mut guard = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.result = Some(Err(PeelerError::WrapFailed(
                "failed to start NIP-13 PoW worker pool".into(),
            )));
        }
        Self { state, cancel }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::future::Future for CancellablePowFuture {
    type Output = Result<UnsignedEvent, PeelerError>;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(result) = guard.result.take() {
            return Poll::Ready(result);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for CancellablePowFuture {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// Check whether `rumor_json` is a valid JSON object containing a top-level
/// `"sig"` key, without allocating a `serde_json::Value` tree. Non-object and
/// malformed JSON return `Err`, which callers map to `DecryptFailed`.
fn rumor_json_has_sig_field(rumor_json: &str) -> Result<bool, serde_json::Error> {
    struct IsSigKey(bool);

    impl<'de> serde::de::Deserialize<'de> for IsSigKey {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct KeyVisitor;

            impl serde::de::Visitor<'_> for KeyVisitor {
                type Value = IsSigKey;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object key")
                }

                fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                    Ok(IsSigKey(value == "sig"))
                }
            }

            deserializer.deserialize_str(KeyVisitor)
        }
    }

    struct TopLevelSigProbe(bool);

    impl<'de> serde::de::Deserialize<'de> for TopLevelSigProbe {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct ProbeVisitor;

            impl<'de> serde::de::Visitor<'de> for ProbeVisitor {
                type Value = TopLevelSigProbe;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut has_sig = false;
                    while let Some(IsSigKey(is_sig)) = map.next_key::<IsSigKey>()? {
                        has_sig |= is_sig;
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                    Ok(TopLevelSigProbe(has_sig))
                }
            }

            deserializer.deserialize_map(ProbeVisitor)
        }
    }

    serde_json::from_str::<TopLevelSigProbe>(rumor_json).map(|probe| probe.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn rumor_json_has_sig_field_matches_top_level_key_presence_semantics() {
        assert!(
            !rumor_json_has_sig_field(r#"{"kind":444,"content":"{\"sig\":\"nested\"}"}"#).unwrap()
        );
        assert!(!rumor_json_has_sig_field(r#"{"nested":{"sig":"nested"}}"#).unwrap());
        assert!(rumor_json_has_sig_field(r#"{"kind":444,"sig":"abc"}"#).unwrap());
        assert!(rumor_json_has_sig_field(r#"{"kind":444,"sig":null}"#).unwrap());
        assert!(rumor_json_has_sig_field(r#"{"kind":444,"\u0073ig":"escaped"}"#).unwrap());
        assert!(rumor_json_has_sig_field(r#"["sig"]"#).is_err());
        assert!(rumor_json_has_sig_field(r#"{"sig":"abc", invalid"#).is_err());
        assert!(rumor_json_has_sig_field(r#"{"kind":444} trailing"#).is_err());
    }

    #[test]
    fn fuzzed_rumor_timestamp_stays_within_nip59_window_and_saturates_at_zero() {
        const BASE: u64 = 1_700_000_321;
        let samples = (0..16)
            .map(|_| fuzzed_rumor_timestamp(BASE).as_secs())
            .collect::<Vec<_>>();
        for &ts in &samples {
            assert!(
                ts <= BASE && BASE - ts < GIFT_WRAP_TIMESTAMP_TWEAK_SECS,
                "fuzzed timestamp {ts} outside NIP-59 window for base {BASE}"
            );
        }
        assert!(samples.iter().any(|&ts| ts < BASE));
        assert!(samples.iter().copied().collect::<HashSet<_>>().len() > 1);
        assert_eq!(fuzzed_rumor_timestamp(0).as_secs(), 0);
        assert!(fuzzed_rumor_timestamp(60).as_secs() <= 60);
    }
}
