use std::fmt;
use std::sync::Arc;

use marmot_app::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3ClassicalSigner,
    AccountIdentityProofV3Request,
};
use nostr::prelude::{Event, PublicKey, UnsignedEvent};
use transport_nostr_peeler::{MarmotNostrSigner, MarmotSignerError, SignerFuture};

use crate::MarmotKitError;

#[uniffi::export(with_foreign)]
pub trait ExternalAccountSignerFfi: Send + Sync {
    /// Return the signer account public key as hex or npub.
    fn public_key(&self) -> Result<String, MarmotKitError>;

    /// Sign a serialized unsigned Nostr event and return the signed event JSON.
    ///
    /// MDK uses this for normal Nostr publishing, relay auth, push ownership,
    /// Blossom upload auth, and account identity proofs. Identity proofs are
    /// local, never-published `kind 450` (`0x8009`) and `kind 490` (`0x8011`)
    /// events; a signer that allowlists kinds must allow both.
    fn sign_event(&self, unsigned_event_json: String) -> Result<String, MarmotKitError>;

    /// NIP-04 encrypt/decrypt support for legacy Nostr surfaces.
    ///
    /// Current MDK protocol flows do not require NIP-04. Clients that cannot
    /// support it should return a clear unsupported signer error.
    fn nip04_encrypt(&self, public_key: String, content: String) -> Result<String, MarmotKitError>;
    fn nip04_decrypt(
        &self,
        public_key: String,
        encrypted_content: String,
    ) -> Result<String, MarmotKitError>;

    /// NIP-44 encrypt/decrypt support for gift-wrap and encrypted app data.
    fn nip44_encrypt(&self, public_key: String, content: String) -> Result<String, MarmotKitError>;
    fn nip44_decrypt(&self, public_key: String, payload: String) -> Result<String, MarmotKitError>;
}

/// Host callbacks MDK stopped waiting for that the host has not returned from,
/// at which one registration refuses further Blossom authorizations. MDK gives
/// up on a callback when a caller has a deadline (Blossom authorization,
/// onboarding repair, KeyPackage catch-up) or is dropped (a relay disconnect
/// during AUTH, a cancelled upload, a worker stop), and a callback running on
/// its blocking thread runs until the host returns. Without a cap, a host that
/// never answers would tie up another thread on every retried upload. Calls
/// never wait for a slot, so a stuck prompt does not hold up a callback the
/// host can answer, and a refused authorization fails at once. Every callback
/// still needs a thread from Tokio's shared blocking pool, so while that pool
/// is saturated any callback can wait for a thread.
///
/// Only Blossom authorizations are refused: an upload or delete retries them
/// and stops at the refusal. Every other signature reaches the host, so a
/// stuck upload never blocks a sticker, a Welcome seal, a KeyPackage or relay
/// AUTH. Decryption is never refused, because the inbox treats a failed
/// gift-wrap decryption as final and would drop an incoming Welcome for good.
const MAX_ABANDONED_CALLBACKS: usize = 8;

/// The Blossom authorization event kind (BUD-01), the only signature the
/// adapter refuses while the host owes [`MAX_ABANDONED_CALLBACKS`] callbacks.
const BLOSSOM_AUTHORIZATION_KIND: nostr::prelude::Kind = nostr::prelude::Kind::Custom(24242);

#[derive(Clone)]
pub(crate) struct ExternalAccountSignerAdapter {
    signer: Arc<dyn ExternalAccountSignerFfi>,
    /// Callbacks still running after their caller stopped waiting.
    abandoned: Arc<std::sync::atomic::AtomicUsize>,
}

/// Where one host callback stands, shared by its caller and its thread.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Callback {
    /// Queued for a blocking thread, or with the host.
    Running,
    /// Its caller stopped waiting; counted in `abandoned` until it returns.
    Abandoned,
    Returned,
}

/// One host callback's state and its registration's abandoned count.
#[derive(Clone)]
struct CallbackTrack {
    state: Arc<std::sync::Mutex<Callback>>,
    abandoned: Arc<std::sync::atomic::AtomicUsize>,
}

impl CallbackTrack {
    /// Whether the callback's caller is still waiting. Checked as the callback
    /// leaves the blocking pool's queue, so one whose caller gave up while it
    /// was queued never reaches the host.
    fn caller_waiting(&self) -> bool {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            == Callback::Running
    }

    /// Move from `Running` to `to`. Abandoning counts the callback; the host
    /// returning from an abandoned one uncounts it.
    fn settle(&self, to: Callback) {
        use std::sync::atomic::Ordering::SeqCst;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (*state, to) {
            (Callback::Running, Callback::Abandoned) => {
                self.abandoned.fetch_add(1, SeqCst);
            }
            (Callback::Abandoned, Callback::Returned) => {
                self.abandoned.fetch_sub(1, SeqCst);
            }
            (Callback::Running, Callback::Returned) => {}
            _ => return,
        }
        *state = to;
    }
}

/// Held by the caller: dropped before the host returns, it abandons the
/// callback.
struct CallerWait(CallbackTrack);

impl Drop for CallerWait {
    fn drop(&mut self) {
        self.0.settle(Callback::Abandoned);
    }
}

/// Held by the blocking thread: dropped once the host returns, or if the
/// callback never runs.
struct HostReturn(CallbackTrack);

impl Drop for HostReturn {
    fn drop(&mut self) {
        self.0.settle(Callback::Returned);
    }
}

impl ExternalAccountSignerAdapter {
    fn crypt<'a>(
        &'a self,
        public_key: &PublicKey,
        payload: &str,
        operation: impl FnOnce(
            &dyn ExternalAccountSignerFfi,
            String,
            String,
        ) -> Result<String, MarmotKitError>
        + Send
        + 'static,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        let public_key = public_key.to_hex();
        let payload = payload.to_owned();
        Box::pin(self.call(false, move |signer| operation(signer, public_key, payload)))
    }

    fn sign_proof(&self, unsigned_event_json: String) -> Result<Event, String> {
        let signed_event_json = self
            .signer
            .sign_event(unsigned_event_json)
            .map_err(callback_proof_signer_error)?;
        Event::from_json(signed_event_json).map_err(|err| err.to_string())
    }

    pub(crate) fn new(signer: Arc<dyn ExternalAccountSignerFfi>) -> Self {
        Self {
            signer,
            abandoned: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Run one host callback on a blocking thread. A `refusable` call fails at
    /// once, without reaching the host, while the host owes at least
    /// [`MAX_ABANDONED_CALLBACKS`] callbacks MDK stopped waiting for; such
    /// calls reach the host again once that count falls below the cap. The
    /// error carries [`marmot_app::EXTERNAL_SIGNER_UNANSWERED`].
    async fn call<T: Send + 'static>(
        &self,
        refusable: bool,
        callback: impl FnOnce(&dyn ExternalAccountSignerFfi) -> Result<T, MarmotKitError>
        + Send
        + 'static,
    ) -> Result<T, MarmotSignerError> {
        let owed = self.abandoned.load(std::sync::atomic::Ordering::SeqCst);
        if refusable && owed >= MAX_ABANDONED_CALLBACKS {
            tracing::warn!(
                target: "marmot_uniffi::external_signer",
                method = "sign_event",
                abandoned_callbacks = owed,
                "refused a Blossom authorization: the host has not returned earlier callbacks",
            );
            return Err(MarmotSignerError::from(format!(
                "external signer has not returned from earlier requests: {}",
                marmot_app::EXTERNAL_SIGNER_UNANSWERED
            )));
        }
        let track = CallbackTrack {
            state: Arc::new(std::sync::Mutex::new(Callback::Running)),
            abandoned: self.abandoned.clone(),
        };
        let wait = CallerWait(track.clone());
        let host_return = HostReturn(track);
        let signer = self.signer.clone();
        let result = tokio::task::spawn_blocking(move || {
            let returned = host_return;
            // A caller that gave up while this waited for a thread, as at a
            // Blossom deadline with the pool busy, gets no prompt for it. One
            // already with the host still has to return on its own.
            returned
                .0
                .caller_waiting()
                .then(|| callback(signer.as_ref()))
        })
        .await;
        drop(wait);
        match result.map_err(signer_error)? {
            Some(answer) => answer.map_err(callback_signer_error),
            None => Err(MarmotSignerError::from(
                "host callback cancelled before it reached the host",
            )),
        }
    }
}

impl fmt::Debug for ExternalAccountSignerAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalAccountSignerAdapter(..)")
    }
}

impl MarmotNostrSigner for ExternalAccountSignerAdapter {
    fn get_public_key(&self) -> SignerFuture<'_, Result<PublicKey, MarmotSignerError>> {
        Box::pin(async move {
            let public_key = self.call(false, |signer| signer.public_key()).await?;
            PublicKey::parse(&public_key).map_err(signer_error)
        })
    }

    fn sign_event(
        &self,
        unsigned: UnsignedEvent,
    ) -> SignerFuture<'_, Result<Event, MarmotSignerError>> {
        Box::pin(async move {
            let expected_id = unsigned
                .id
                .ok_or_else(|| MarmotSignerError::from("unsigned event id was not set"))?;
            let expected_pubkey = unsigned.pubkey;
            let refusable = unsigned.kind == BLOSSOM_AUTHORIZATION_KIND;
            let unsigned_json = unsigned.as_json();
            let event_json = self
                .call(refusable, move |signer| signer.sign_event(unsigned_json))
                .await?;
            let event = Event::from_json(event_json).map_err(signer_error)?;
            if event.id != expected_id || event.pubkey != expected_pubkey {
                return Err(MarmotSignerError::from(
                    "external signer returned a different event than requested",
                ));
            }
            event.verify().map_err(signer_error)?;
            Ok(event)
        })
    }

    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.crypt(public_key, content, |signer, peer, data| {
            signer.nip04_encrypt(peer, data)
        })
    }

    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        encrypted_content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.crypt(public_key, encrypted_content, |signer, peer, data| {
            signer.nip04_decrypt(peer, data)
        })
    }

    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.crypt(public_key, content, |signer, peer, data| {
            signer.nip44_encrypt(peer, data)
        })
    }

    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        payload: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.crypt(public_key, payload, |signer, peer, data| {
            signer.nip44_decrypt(peer, data)
        })
    }
}

impl AccountIdentityProofSigner for ExternalAccountSignerAdapter {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        // The proof is signed through the same foreign `sign_event` callback as
        // every other Nostr signature, so a cancelled Amber prompt must survive
        // as the typed rejection rather than a generic string. The trait method
        // is synchronous, so it cannot `spawn_blocking(...).await` like the
        // `NostrSigner` methods above — but it does not need to. The engine
        // builds this proof once, synchronously, inside `AccountDevice::open`,
        // which the app already runs under `blocking_app_task` (spawn_blocking),
        // so the interactive prompt runs on a blocking thread and never parks a
        // Tokio worker. We therefore only need to preserve the rejection type:
        // map it to the `EXTERNAL_SIGNER_REJECTED` sentinel — mirroring
        // `callback_signer_error` — so the app layer can recover
        // `AppError::ExternalSignerRejected` end to end.
        request.signature_from_signed_event(self.sign_proof(request.proof_event_json()?)?)
    }
}

impl AccountIdentityProofV3ClassicalSigner for ExternalAccountSignerAdapter {
    fn sign_account_identity_proof_v3(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        request.signature_from_signed_event(self.sign_proof(request.proof_event_json()?)?)
    }
}

fn callback_signer_error(error: MarmotKitError) -> MarmotSignerError {
    match error {
        MarmotKitError::ExternalSignerRejected => {
            MarmotSignerError::from(marmot_app::EXTERNAL_SIGNER_REJECTED)
        }
        // A host whose own prompt timed out reports the signer as unanswered;
        // keep the marker so Blossom stops instead of asking it again.
        unanswered @ MarmotKitError::ExternalSignerUnanswered { .. } => MarmotSignerError::from(
            format!("{unanswered}: {}", marmot_app::EXTERNAL_SIGNER_UNANSWERED),
        ),
        other => MarmotSignerError::from(other.to_string()),
    }
}

/// Preserve a cancelled proof prompt across the `String`-typed proof-signer
/// trait boundary. A rejected callback becomes the `EXTERNAL_SIGNER_REJECTED`
/// sentinel string so the app layer can map it back to the typed
/// `AppError::ExternalSignerRejected`, matching `callback_signer_error` on the
/// async signer paths.
fn callback_proof_signer_error(error: MarmotKitError) -> String {
    match error {
        MarmotKitError::ExternalSignerRejected => marmot_app::EXTERNAL_SIGNER_REJECTED.to_string(),
        unanswered @ MarmotKitError::ExternalSignerUnanswered { .. } => {
            format!("{unanswered}: {}", marmot_app::EXTERNAL_SIGNER_UNANSWERED)
        }
        other => other.to_string(),
    }
}

fn signer_error(error: impl ToString) -> MarmotSignerError {
    MarmotSignerError::from(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::thread::ThreadId;

    use nostr::prelude::{
        EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Keys, Kind, Timestamp, ToBech32,
    };

    use super::*;

    #[derive(Clone)]
    enum Reply {
        Json(String),
        Rejected,
        Unanswered,
    }

    struct Callback {
        method: &'static str,
        peer: Option<String>,
        payload: String,
        thread: ThreadId,
    }

    struct HostSigner {
        public_key: Mutex<String>,
        reply: Mutex<Reply>,
        calls: Mutex<Vec<Callback>>,
    }

    impl HostSigner {
        fn record(&self, method: &'static str, peer: Option<String>, payload: String) {
            self.calls.lock().unwrap().push(Callback {
                method,
                peer,
                payload,
                thread: std::thread::current().id(),
            });
        }

        fn crypt(
            &self,
            method: &'static str,
            peer: String,
            payload: String,
        ) -> Result<String, MarmotKitError> {
            self.record(method, Some(peer), payload);
            match &*self.reply.lock().unwrap() {
                Reply::Rejected => Err(MarmotKitError::ExternalSignerRejected),
                Reply::Unanswered => Err(MarmotKitError::ExternalSignerUnanswered {
                    account: "host".into(),
                }),
                Reply::Json(_) => Ok(format!("host-{method}-result")),
            }
        }

        fn assert_call(
            &self,
            method: &str,
            peer: Option<&str>,
            payload: &str,
            asynchronous_caller: Option<ThreadId>,
        ) {
            let calls = std::mem::take(&mut *self.calls.lock().unwrap());
            assert_eq!(calls.len(), 1, "one foreign operation per request");
            let call = &calls[0];
            assert_eq!(call.method, method);
            assert_eq!(call.peer.as_deref(), peer);
            assert_eq!(call.payload, payload);
            if let Some(caller) = asynchronous_caller {
                assert_ne!(
                    call.thread, caller,
                    "blocking foreign callback ran on the polling worker"
                );
            }
        }
    }

    impl ExternalAccountSignerFfi for HostSigner {
        fn public_key(&self) -> Result<String, MarmotKitError> {
            self.record("public_key", None, String::new());
            Ok(self.public_key.lock().unwrap().clone())
        }

        fn sign_event(&self, unsigned_event_json: String) -> Result<String, MarmotKitError> {
            self.record("sign_event", None, unsigned_event_json);
            match self.reply.lock().unwrap().clone() {
                Reply::Json(json) => Ok(json),
                Reply::Rejected => Err(MarmotKitError::ExternalSignerRejected),
                Reply::Unanswered => Err(MarmotKitError::ExternalSignerUnanswered {
                    account: "host".into(),
                }),
            }
        }

        fn nip04_encrypt(&self, peer: String, content: String) -> Result<String, MarmotKitError> {
            self.crypt("nip04_encrypt", peer, content)
        }

        fn nip04_decrypt(&self, peer: String, content: String) -> Result<String, MarmotKitError> {
            self.crypt("nip04_decrypt", peer, content)
        }

        fn nip44_encrypt(&self, peer: String, content: String) -> Result<String, MarmotKitError> {
            self.crypt("nip44_encrypt", peer, content)
        }

        fn nip44_decrypt(&self, peer: String, content: String) -> Result<String, MarmotKitError> {
            self.crypt("nip44_decrypt", peer, content)
        }
    }

    fn host(keys: &Keys, response: String) -> Arc<HostSigner> {
        Arc::new(HostSigner {
            public_key: Mutex::new(keys.public_key().to_bech32().unwrap()),
            reply: Mutex::new(Reply::Json(response)),
            calls: Mutex::new(Vec::new()),
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn foreign_signer_preserves_host_arguments_json_and_interactive_rejection() {
        let keys = Keys::parse(&"01".repeat(32)).unwrap();
        let mut unsigned = EventBuilder::new(Kind::TextNote, "binding request")
            .custom_created_at(Timestamp::from_secs(17))
            .finalize_unsigned(keys.public_key());
        unsigned.ensure_id();
        let signed = unsigned.clone().finalize(&keys).unwrap();
        let host = host(&keys, signed.as_json());
        let adapter = ExternalAccountSignerAdapter::new(host.clone());
        // Formatting cannot expose host identity/event state or open a signer prompt.
        assert_eq!(format!("{adapter:?}"), "ExternalAccountSignerAdapter(..)");
        assert!(host.calls.lock().unwrap().is_empty());
        let caller = std::thread::current().id();

        assert_eq!(adapter.get_public_key().await.unwrap(), keys.public_key());
        host.assert_call("public_key", None, "", Some(caller));
        *host.public_key.lock().unwrap() = keys.public_key().to_hex();
        assert_eq!(adapter.get_public_key().await.unwrap(), keys.public_key());
        host.assert_call("public_key", None, "", Some(caller));

        let returned = adapter.sign_event(unsigned.clone()).await.unwrap();
        assert_eq!(returned.id, signed.id);
        assert_eq!(returned.pubkey, keys.public_key());
        assert_eq!(returned.content, "binding request");
        host.assert_call("sign_event", None, &unsigned.as_json(), Some(caller));

        let mut no_id = unsigned.clone();
        no_id.id = None;
        assert_eq!(
            adapter.sign_event(no_id).await.unwrap_err().to_string(),
            "unsigned event id was not set"
        );
        assert!(
            host.calls.lock().unwrap().is_empty(),
            "invalid requests must not open a host prompt"
        );

        *host.reply.lock().unwrap() = Reply::Json("{".into());
        let malformed = adapter.sign_event(unsigned.clone()).await.unwrap_err();
        assert!(
            malformed
                .to_string()
                .contains("EOF while parsing an object"),
            "wrong malformed-JSON diagnostic: {malformed}"
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), Some(caller));

        *host.reply.lock().unwrap() = Reply::Rejected;
        assert_eq!(
            adapter
                .sign_event(unsigned.clone())
                .await
                .unwrap_err()
                .to_string(),
            marmot_app::EXTERNAL_SIGNER_REJECTED
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), Some(caller));

        // A host whose own prompt timed out keeps the unanswered marker, so a
        // Blossom authorization stops instead of asking it again.
        *host.reply.lock().unwrap() = Reply::Unanswered;
        let unanswered = adapter.sign_event(unsigned.clone()).await.unwrap_err();
        assert!(
            unanswered
                .to_string()
                .contains(marmot_app::EXTERNAL_SIGNER_UNANSWERED),
            "{unanswered}"
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), Some(caller));

        *host.reply.lock().unwrap() = Reply::Json(signed.as_json());
        let peer = Keys::parse(&"02".repeat(32)).unwrap().public_key();
        let hex = peer.to_hex();
        assert_eq!(
            adapter.nip04_encrypt(&peer, "plain04").await.unwrap(),
            "host-nip04_encrypt-result"
        );
        host.assert_call("nip04_encrypt", Some(&hex), "plain04", Some(caller));
        assert_eq!(
            adapter.nip04_decrypt(&peer, "cipher04").await.unwrap(),
            "host-nip04_decrypt-result"
        );
        host.assert_call("nip04_decrypt", Some(&hex), "cipher04", Some(caller));
        assert_eq!(
            adapter.nip44_encrypt(&peer, "plain44").await.unwrap(),
            "host-nip44_encrypt-result"
        );
        host.assert_call("nip44_encrypt", Some(&hex), "plain44", Some(caller));
        assert_eq!(
            adapter.nip44_decrypt(&peer, "cipher44").await.unwrap(),
            "host-nip44_decrypt-result"
        );
        host.assert_call("nip44_decrypt", Some(&hex), "cipher44", Some(caller));
        *host.reply.lock().unwrap() = Reply::Rejected;
        assert_eq!(
            adapter
                .nip44_decrypt(&peer, "rejected44")
                .await
                .unwrap_err()
                .to_string(),
            marmot_app::EXTERNAL_SIGNER_REJECTED
        );
        host.assert_call("nip44_decrypt", Some(&hex), "rejected44", Some(caller));
    }

    #[tokio::test]
    async fn foreign_signer_refuses_an_event_it_did_not_request_or_a_bad_signature() {
        let keys = Keys::parse(&"01".repeat(32)).unwrap();
        let other = Keys::parse(&"02".repeat(32)).unwrap();
        let request = |content: &str, signer: &Keys| {
            let mut unsigned = EventBuilder::new(Kind::TextNote, content)
                .custom_created_at(Timestamp::from_secs(17))
                .finalize_unsigned(signer.public_key());
            unsigned.ensure_id();
            unsigned
        };
        let unsigned = request("requested", &keys);
        let signed = unsigned.clone().finalize(&keys).unwrap();
        let altered = request("altered", &keys).finalize(&keys).unwrap();
        let other_account = request("requested", &other).finalize(&other).unwrap();
        // The requested id under another account's key: only the pubkey differs.
        let mut other_key = signed.clone();
        other_key.pubkey = other.public_key();
        let mut bad_signature = signed.clone();
        bad_signature.sig = altered.sig;

        let host = host(&keys, signed.as_json());
        let adapter = ExternalAccountSignerAdapter::new(host.clone());
        assert_eq!(adapter.sign_event(unsigned.clone()).await.unwrap(), signed);

        let different = "external signer returned a different event than requested";
        let invalid = bad_signature.verify().unwrap_err().to_string();
        for (returned, expected) in [
            (altered, different),
            (other_account, different),
            (other_key, different),
            (bad_signature, invalid.as_str()),
        ] {
            *host.reply.lock().unwrap() = Reply::Json(returned.as_json());
            let error = adapter.sign_event(unsigned.clone()).await.unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn foreign_proof_signer_preserves_requested_json_signature_and_rejection() {
        let keys = Keys::parse(&"03".repeat(32)).unwrap();
        let request = AccountIdentityProofRequest {
            account_identity: keys.public_key().to_bytes().to_vec(),
            mls_signature_public_key: vec![7; 32],
            ciphersuite: 1,
            signature_scheme: 0x0807,
            created_at: 1_700_000_000,
            protocol_profile: cgka_traits::group::ProtocolProfile::Current,
        };
        let unsigned = request.proof_event().unwrap();
        let signed = unsigned.clone().finalize(&keys).unwrap();
        let host = host(&keys, signed.as_json());
        let adapter = ExternalAccountSignerAdapter::new(host.clone());
        assert_eq!(
            adapter.sign_account_identity_proof(&request).unwrap(),
            signed.sig.to_bytes()
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), None);
        *host.reply.lock().unwrap() = Reply::Rejected;
        assert_eq!(
            adapter.sign_account_identity_proof(&request).unwrap_err(),
            marmot_app::EXTERNAL_SIGNER_REJECTED
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), None);
        *host.reply.lock().unwrap() = Reply::Unanswered;
        assert!(
            adapter
                .sign_account_identity_proof(&request)
                .unwrap_err()
                .ends_with(marmot_app::EXTERNAL_SIGNER_UNANSWERED)
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), None);
    }

    /// A host whose Blossom authorization prompts block until the test
    /// releases them, while it answers other signatures (with a rejection)
    /// and NIP-44 decryption at once.
    struct StuckHost {
        prompts: std::sync::atomic::AtomicUsize,
        other_signatures: std::sync::atomic::AtomicUsize,
        decrypted: std::sync::atomic::AtomicUsize,
        releases: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    fn stuck_host() -> (std::sync::mpsc::Sender<()>, Arc<StuckHost>) {
        let (release, releases) = std::sync::mpsc::channel();
        let host = Arc::new(StuckHost {
            prompts: std::sync::atomic::AtomicUsize::new(0),
            other_signatures: std::sync::atomic::AtomicUsize::new(0),
            decrypted: std::sync::atomic::AtomicUsize::new(0),
            releases: Mutex::new(releases),
        });
        (release, host)
    }

    impl ExternalAccountSignerFfi for StuckHost {
        fn public_key(&self) -> Result<String, MarmotKitError> {
            Err(MarmotKitError::ExternalSignerRejected)
        }

        fn sign_event(&self, unsigned_event_json: String) -> Result<String, MarmotKitError> {
            let unsigned = UnsignedEvent::from_json(unsigned_event_json).unwrap();
            if unsigned.kind != BLOSSOM_AUTHORIZATION_KIND {
                self.other_signatures
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Err(MarmotKitError::ExternalSignerRejected);
            }
            self.prompts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.releases.lock().unwrap().recv().unwrap();
            Err(MarmotKitError::ExternalSignerRejected)
        }

        fn nip04_encrypt(&self, _: String, _: String) -> Result<String, MarmotKitError> {
            Err(MarmotKitError::ExternalSignerRejected)
        }

        fn nip04_decrypt(&self, _: String, _: String) -> Result<String, MarmotKitError> {
            Err(MarmotKitError::ExternalSignerRejected)
        }

        fn nip44_encrypt(&self, _: String, _: String) -> Result<String, MarmotKitError> {
            Err(MarmotKitError::ExternalSignerRejected)
        }

        fn nip44_decrypt(&self, _: String, payload: String) -> Result<String, MarmotKitError> {
            self.decrypted
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(payload)
        }
    }

    /// Wait, at most ten seconds, until `done` holds.
    async fn eventually(done: impl Fn() -> bool) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !done() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the condition holds");
    }

    /// Stuck prompts never hold up a callback the host can answer. Once the
    /// host owes eight Blossom authorizations whose callers stopped waiting, a
    /// further one fails at once without reaching it, carrying the unanswered
    /// marker, while other signatures and decryption still reach the host (a
    /// sticker or an incoming Welcome is never refused); authorizations reach
    /// the host again once the count falls below eight.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stuck_prompts_neither_block_other_calls_nor_pile_up() {
        use std::sync::atomic::Ordering::SeqCst;
        let (release, host) = stuck_host();
        let adapter = ExternalAccountSignerAdapter::new(host.clone());
        let keys = Keys::generate();
        let peer = Keys::generate().public_key();
        let decrypt = || {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                adapter.nip44_decrypt(&peer, "payload"),
            )
        };
        let sign_kind = |kind| {
            let mut unsigned =
                EventBuilder::new(kind, "stuck").finalize_unsigned(keys.public_key());
            unsigned.ensure_id();
            let adapter = adapter.clone();
            tokio::spawn(async move { adapter.sign_event(unsigned).await })
        };
        let sign = || sign_kind(BLOSSOM_AUTHORIZATION_KIND);
        let callers = (0..8).map(|_| sign()).collect::<Vec<_>>();
        eventually(|| host.prompts.load(SeqCst) == 8).await;
        assert_eq!(decrypt().await.expect("not held up").unwrap(), "payload");

        // The callers give up, as a timed-out authorization does, and are gone.
        for caller in callers {
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
        }
        assert_eq!(adapter.abandoned.load(SeqCst), 8);
        let refused = tokio::time::timeout(std::time::Duration::from_secs(10), sign())
            .await
            .expect("refused at once")
            .unwrap()
            .unwrap_err();
        assert!(
            refused
                .to_string()
                .contains(marmot_app::EXTERNAL_SIGNER_UNANSWERED)
        );
        assert_eq!(
            host.prompts.load(SeqCst),
            8,
            "the refused signature never reached the host"
        );
        assert_eq!(decrypt().await.expect("answered").unwrap(), "payload");
        assert_eq!(
            host.decrypted.load(SeqCst),
            2,
            "decryption still reaches the host"
        );
        let other = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sign_kind(Kind::TextNote),
        )
        .await
        .expect("answered")
        .unwrap()
        .unwrap_err();
        assert_eq!(
            other.to_string(),
            marmot_app::EXTERNAL_SIGNER_REJECTED,
            "the host answered it"
        );
        assert_eq!(
            host.other_signatures.load(SeqCst),
            1,
            "a signature other than a Blossom authorization still reaches the host"
        );

        release.send(()).unwrap();
        eventually(|| adapter.abandoned.load(SeqCst) == 7).await;
        let resumed = sign();
        eventually(|| host.prompts.load(SeqCst) == 9).await;
        for _ in 0..8 {
            release.send(()).unwrap();
        }
        assert!(resumed.await.unwrap().is_err(), "the host rejected it");
        eventually(|| adapter.abandoned.load(SeqCst) == 0).await;
    }

    /// A callback still queued for a blocking thread when its caller stops
    /// waiting never reaches the host once a thread frees up, so the user is
    /// not prompted for an upload that already failed.
    #[test]
    fn a_callback_still_queued_when_its_caller_leaves_never_reaches_the_host() {
        use std::sync::atomic::Ordering::SeqCst;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (release, host) = stuck_host();
        let adapter = ExternalAccountSignerAdapter::new(host.clone());
        let keys = Keys::generate();
        let sign = || {
            let mut unsigned = EventBuilder::new(BLOSSOM_AUTHORIZATION_KIND, "queued")
                .finalize_unsigned(keys.public_key());
            unsigned.ensure_id();
            let adapter = adapter.clone();
            async move { adapter.sign_event(unsigned).await }
        };
        runtime.block_on(async {
            // The only blocking thread holds a prompt, so the next callback queues.
            let holding = tokio::spawn(sign());
            eventually(|| host.prompts.load(SeqCst) == 1).await;
            // One poll hands the callback to the full blocking pool; then the
            // caller is told it is queued and keeps waiting until aborted.
            let (is_queued, queued_now) = tokio::sync::oneshot::channel();
            let call = sign();
            let queued = tokio::spawn(async move {
                let mut call = std::pin::pin!(call);
                let first =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(call.as_mut().poll(cx))).await;
                assert!(first.is_pending(), "no thread is free to run it");
                is_queued.send(()).unwrap();
                call.await
            });
            queued_now.await.unwrap();
            queued.abort();
            assert!(queued.await.unwrap_err().is_cancelled());
            assert_eq!(adapter.abandoned.load(SeqCst), 1);

            release.send(()).unwrap();
            assert!(holding.await.unwrap().is_err(), "the host rejected it");
            eventually(|| adapter.abandoned.load(SeqCst) == 0 || host.prompts.load(SeqCst) > 1)
                .await;
            assert_eq!(
                host.prompts.load(SeqCst),
                1,
                "the queued callback never reached the host"
            );
            assert_eq!(adapter.abandoned.load(SeqCst), 0);
        });
        // Free a thread the host still holds if the queued callback got through.
        let _ = release.send(());
        runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    }

    #[test]
    fn foreign_v3_proof_signer_preserves_requested_json_signature_and_rejection() {
        let keys = Keys::parse(&"03".repeat(32)).unwrap();
        let request = AccountIdentityProofV3Request {
            account_identity: keys.public_key().to_bytes().to_vec(),
            mls_signature_public_key: vec![7; 32],
            ciphersuite: 1,
            signature_scheme: 0x0807,
            created_at: 1_796_000_000,
            pq_pubkey: [0x44; 1312],
        };
        let unsigned = request.proof_event().unwrap();
        let signed = unsigned.clone().finalize(&keys).unwrap();
        let host = host(&keys, signed.as_json());
        let adapter = ExternalAccountSignerAdapter::new(host.clone());
        assert_eq!(
            adapter.sign_account_identity_proof_v3(&request).unwrap(),
            signed.sig.to_bytes()
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), None);
        *host.reply.lock().unwrap() = Reply::Rejected;
        assert_eq!(
            adapter
                .sign_account_identity_proof_v3(&request)
                .unwrap_err(),
            marmot_app::EXTERNAL_SIGNER_REJECTED
        );
        host.assert_call("sign_event", None, &unsigned.as_json(), None);
    }
}
