use std::fmt;
use std::sync::{Arc, RwLock};

use cgka_traits::app_components::ML_DSA_44_PUBLIC_KEY_LEN;
use cgka_traits::app_components::ML_DSA_44_SIGNATURE_LEN;
use marmot_observability::{Observation, Outcome as TelemetryOutcome};
use marmot_session::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3ClassicalSigner,
    AccountIdentityProofV3Request, AccountIdentityProofV3Signer, EntropySource,
    MlDsa44ProofKeyPair,
};
use nostr::prelude::{Event, FinalizeEvent, PublicKey, Signature, UnsignedEvent};
use transport_nostr_peeler::{MarmotNostrSigner, MarmotSignerError, SignerFuture};

pub const EXTERNAL_SIGNER_REJECTED: &str = "external_signer_rejected";
/// Carried in a signer error when the signer never answered: a NIP-46 request
/// timed out, or a host adapter refused a call because the host still owes
/// earlier callbacks. Blossom authorization treats it as an unavailable
/// signer and stops instead of asking it again for the next server.
pub const EXTERNAL_SIGNER_UNANSWERED: &str = "external_signer_unanswered";

/// Host-provided signer for accounts whose Nostr secret never enters MDK.
///
/// This extends the standard Nostr signer surface with Marmot's MLS
/// account-identity proof signatures (`0x8009` `kind 450` and `0x8011` local
/// `kind 490`). Each proof signature is produced by signing a canonical
/// unpublished Nostr event, so Amber/NIP-55-style signers can participate
/// without exposing raw digest signing.
pub trait ExternalAccountSigner:
    MarmotNostrSigner + AccountIdentityProofSigner + AccountIdentityProofV3ClassicalSigner
{
}

impl<T> ExternalAccountSigner for T where
    T: MarmotNostrSigner + AccountIdentityProofSigner + AccountIdentityProofV3ClassicalSigner
{
}

#[derive(Clone)]
pub(crate) enum AccountSigner {
    Local(nostr::prelude::Keys),
    External(RegisteredExternalSigner),
}

impl AccountSigner {
    pub(crate) fn as_nostr_signer(&self) -> Arc<dyn MarmotNostrSigner> {
        match self {
            Self::Local(keys) => Arc::new(keys.clone()),
            Self::External(signer) => Arc::new(signer.clone()),
        }
    }

    pub(crate) fn as_proof_signer(&self) -> Arc<dyn AccountIdentityProofSigner> {
        match self {
            Self::Local(keys) => Arc::new(LocalAccountIdentityProofSigner { keys: keys.clone() }),
            Self::External(signer) => Arc::new(signer.clone()),
        }
    }

    pub(crate) fn as_classical_v3_signer(&self) -> Arc<dyn AccountIdentityProofV3ClassicalSigner> {
        match self {
            Self::Local(keys) => Arc::new(LocalAccountIdentityProofSigner { keys: keys.clone() }),
            Self::External(signer) => Arc::new(signer.clone()),
        }
    }

    pub(crate) fn as_v3_proof_signer(
        &self,
        pq_seed: [u8; 32],
        entropy: Arc<dyn EntropySource>,
    ) -> Arc<dyn AccountIdentityProofV3Signer> {
        Arc::new(HybridAccountIdentityProofV3Signer::new(
            self.as_classical_v3_signer(),
            pq_seed,
            entropy,
        ))
    }
}

pub(crate) struct HybridAccountIdentityProofV3Signer {
    classical: Arc<dyn AccountIdentityProofV3ClassicalSigner>,
    pq_keypair: MlDsa44ProofKeyPair,
    entropy: Arc<dyn EntropySource>,
}

impl HybridAccountIdentityProofV3Signer {
    pub(crate) fn new(
        classical: Arc<dyn AccountIdentityProofV3ClassicalSigner>,
        pq_seed: [u8; 32],
        entropy: Arc<dyn EntropySource>,
    ) -> Self {
        Self {
            classical,
            pq_keypair: MlDsa44ProofKeyPair::from_seed(pq_seed),
            entropy,
        }
    }
}

impl fmt::Debug for HybridAccountIdentityProofV3Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridAccountIdentityProofV3Signer")
            .finish_non_exhaustive()
    }
}

impl AccountIdentityProofV3Signer for HybridAccountIdentityProofV3Signer {
    fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
        self.pq_keypair.public_key()
    }

    fn sign_classical_v3_proof(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        self.classical.sign_account_identity_proof_v3(request)
    }

    fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
        self.pq_keypair.sign_hedged(tbs, self.entropy.as_ref())
    }
}

impl fmt::Debug for AccountSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(_) => f.write_str("AccountSigner::Local(..)"),
            Self::External(_) => f.write_str("AccountSigner::External(..)"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct LocalAccountIdentityProofSigner {
    keys: nostr::prelude::Keys,
}

impl AccountIdentityProofSigner for LocalAccountIdentityProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match local Nostr key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

impl AccountIdentityProofV3ClassicalSigner for LocalAccountIdentityProofSigner {
    fn sign_account_identity_proof_v3(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match local Nostr key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

/// The span of one remote-signer call, if the account worker's task makes it.
fn worker_call() -> Option<Observation> {
    crate::runtime::observe_on_account_worker(
        crate::RuntimePerformanceOperation::WorkerRemoteSignerCall,
    )
}

fn finish_call<T, E>(call: Option<Observation>, result: &Result<T, E>) {
    if let Some(call) = call {
        call.finish(if result.is_ok() {
            TelemetryOutcome::Success
        } else {
            TelemetryOutcome::Failure
        });
    }
}

#[derive(Clone)]
pub(crate) struct RegisteredExternalSigner {
    public_key: PublicKey,
    signer: Arc<RwLock<Option<Arc<dyn ExternalAccountSigner>>>>,
}

impl RegisteredExternalSigner {
    pub(crate) fn new(public_key: PublicKey, signer: Arc<dyn ExternalAccountSigner>) -> Self {
        Self {
            public_key,
            signer: Arc::new(RwLock::new(Some(signer))),
        }
    }

    /// Existing SDK clients, workers, and proof contexts keep this same pinned
    /// per-account slot when the host restores/replaces its transport callback.
    pub(crate) fn replace(
        &self,
        signer: Arc<dyn ExternalAccountSigner>,
    ) -> Option<Arc<dyn ExternalAccountSigner>> {
        self.signer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace(signer)
    }

    pub(super) fn restore_if(
        &self,
        signer: &Arc<dyn ExternalAccountSigner>,
        previous: Option<Arc<dyn ExternalAccountSigner>>,
    ) {
        let mut current = self
            .signer
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, signer))
        {
            *current = previous;
        }
    }

    pub(super) fn has_signer(&self) -> bool {
        self.signer
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    fn signer(&self) -> Result<Arc<dyn ExternalAccountSigner>, &'static str> {
        self.signer
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .ok_or("external signer unavailable")
    }

    pub(crate) fn account_signer(&self) -> AccountSigner {
        AccountSigner::External(self.clone())
    }
}

impl fmt::Debug for RegisteredExternalSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredExternalSigner")
            .field("public_key", &self.public_key.to_hex())
            .finish_non_exhaustive()
    }
}

impl MarmotNostrSigner for RegisteredExternalSigner {
    fn get_public_key(&self) -> SignerFuture<'_, Result<PublicKey, MarmotSignerError>> {
        let public_key = self.public_key;
        Box::pin(async move { Ok(public_key) })
    }

    fn sign_event(
        &self,
        unsigned: UnsignedEvent,
    ) -> SignerFuture<'_, Result<Event, MarmotSignerError>> {
        let public_key = self.public_key;
        let signer = self.signer();
        let call = worker_call();
        Box::pin(async move {
            let expected_id = unsigned
                .id
                .ok_or_else(|| MarmotSignerError::from("unsigned event id was not set"))?;
            let event = signer?.sign_event(unsigned).await;
            finish_call(call, &event);
            let event = event?;
            if event.pubkey != public_key || event.id != expected_id {
                return Err(MarmotSignerError::from(
                    "external signer returned a different event than requested",
                ));
            }
            event
                .verify()
                .map_err(|err| MarmotSignerError::from(err.to_string()))?;
            Ok(event)
        })
    }

    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        let signer = self.signer();
        let call = worker_call();
        Box::pin(async move {
            let result = signer?.nip04_encrypt(public_key, content).await;
            finish_call(call, &result);
            result
        })
    }

    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        encrypted_content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        let signer = self.signer();
        let call = worker_call();
        Box::pin(async move {
            let result = signer?.nip04_decrypt(public_key, encrypted_content).await;
            finish_call(call, &result);
            result
        })
    }

    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        let signer = self.signer();
        let call = worker_call();
        Box::pin(async move {
            let result = signer?.nip44_encrypt(public_key, content).await;
            finish_call(call, &result);
            result
        })
    }

    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        payload: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        let signer = self.signer();
        let call = worker_call();
        Box::pin(async move {
            let result = signer?.nip44_decrypt(public_key, payload).await;
            finish_call(call, &result);
            result
        })
    }
}

fn verify_registered_proof_signature(
    public_key: &PublicKey,
    account_identity: &[u8],
    proof_event: UnsignedEvent,
    signature: [u8; 64],
) -> Result<[u8; 64], String> {
    if public_key.to_bytes().as_slice() != account_identity {
        return Err("request account identity does not match registered external signer".into());
    }
    let signature_value = Signature::from_slice(&signature).map_err(|err| err.to_string())?;
    proof_event
        .add_signature(signature_value)
        .map_err(|err| err.to_string())?;
    Ok(signature)
}

impl AccountIdentityProofSigner for RegisteredExternalSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.public_key.to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err(
                "request account identity does not match registered external signer".into(),
            );
        }
        let signer = self.signer()?;
        let call = worker_call();
        let signature = signer.sign_account_identity_proof(request);
        finish_call(call, &signature);
        let signature = signature?;
        verify_registered_proof_signature(
            &self.public_key,
            &request.account_identity,
            request.proof_event()?,
            signature,
        )
    }
}

impl AccountIdentityProofV3ClassicalSigner for RegisteredExternalSigner {
    fn sign_account_identity_proof_v3(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        if self.public_key.to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err(
                "request account identity does not match registered external signer".into(),
            );
        }
        let signer = self.signer()?;
        let call = worker_call();
        let signature = signer.sign_account_identity_proof_v3(request);
        finish_call(call, &signature);
        let signature = signature?;
        verify_registered_proof_signature(
            &self.public_key,
            &request.account_identity,
            request.proof_event()?,
            signature,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::nips::nip59::GiftWrapSealBuilder;
    use nostr::prelude::{EventBuilder, FinalizeEventAsync, FinalizeUnsignedEvent, Kind, RelayUrl};
    use nostr_sdk::authenticator::{Authenticator, SignerAuthenticator};
    use transport_nostr_peeler::SdkSigner;

    #[derive(Clone, Debug)]
    struct TestExternalSigner {
        keys: nostr::prelude::Keys,
    }

    impl MarmotNostrSigner for TestExternalSigner {
        fn get_public_key(&self) -> SignerFuture<'_, Result<PublicKey, MarmotSignerError>> {
            MarmotNostrSigner::get_public_key(&self.keys)
        }

        fn sign_event(
            &self,
            unsigned: UnsignedEvent,
        ) -> SignerFuture<'_, Result<Event, MarmotSignerError>> {
            MarmotNostrSigner::sign_event(&self.keys, unsigned)
        }

        fn nip04_encrypt<'a>(
            &'a self,
            public_key: &'a PublicKey,
            content: &'a str,
        ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
            MarmotNostrSigner::nip04_encrypt(&self.keys, public_key, content)
        }

        fn nip04_decrypt<'a>(
            &'a self,
            public_key: &'a PublicKey,
            encrypted_content: &'a str,
        ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
            MarmotNostrSigner::nip04_decrypt(&self.keys, public_key, encrypted_content)
        }

        fn nip44_encrypt<'a>(
            &'a self,
            public_key: &'a PublicKey,
            content: &'a str,
        ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
            MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
        }

        fn nip44_decrypt<'a>(
            &'a self,
            public_key: &'a PublicKey,
            payload: &'a str,
        ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
            MarmotNostrSigner::nip44_decrypt(&self.keys, public_key, payload)
        }
    }

    impl AccountIdentityProofSigner for TestExternalSigner {
        fn sign_account_identity_proof(
            &self,
            request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            let event = request
                .proof_event()
                .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
            request.signature_from_signed_event(event)
        }
    }

    impl AccountIdentityProofV3ClassicalSigner for TestExternalSigner {
        fn sign_account_identity_proof_v3(
            &self,
            request: &AccountIdentityProofV3Request,
        ) -> Result<[u8; 64], String> {
            let event = request
                .proof_event()
                .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
            request.signature_from_signed_event(event)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn account_signer_uses_registered_public_key_for_external_accounts() {
        use nostr::prelude::{EventBuilder, Kind};

        let registered_keys = nostr::prelude::Keys::generate();
        let stale_callback_keys = nostr::prelude::Keys::generate();
        let registered = RegisteredExternalSigner::new(
            registered_keys.public_key(),
            Arc::new(TestExternalSigner {
                keys: stale_callback_keys,
            }),
        );

        let signer = registered.account_signer().as_nostr_signer();

        assert_eq!(
            signer.get_public_key().await.unwrap(),
            registered_keys.public_key()
        );

        let mut unsigned = EventBuilder::new(Kind::TextNote, "hello")
            .finalize_unsigned(registered_keys.public_key());
        unsigned.ensure_id();
        assert!(
            signer.sign_event(unsigned).await.is_err(),
            "registered external signer must reject events signed by a stale callback key"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registered_external_signer_seals_welcomes_and_authenticates() {
        let keys = nostr::prelude::Keys::generate();
        let receiver = nostr::prelude::Keys::generate();
        let registered = RegisteredExternalSigner::new(
            keys.public_key(),
            Arc::new(TestExternalSigner { keys: keys.clone() }),
        );
        let signer = Arc::new(registered) as Arc<dyn MarmotNostrSigner>;
        let sdk_signer = SdkSigner(signer);
        let rumor = EventBuilder::new(Kind::TextNote, "welcome fixture")
            .finalize_unsigned(keys.public_key());
        let seal = GiftWrapSealBuilder::new(rumor, receiver.public_key())
            .finalize_async(&sdk_signer)
            .await
            .expect("registered external signer seals a Welcome rumor");
        seal.verify()
            .expect("sealed event has the requested id and signature");
        assert_eq!(seal.pubkey, keys.public_key());

        let relay = RelayUrl::parse("wss://relay.example").unwrap();
        let auth = SignerAuthenticator::new(sdk_signer)
            .make_auth_event(&relay, "challenge")
            .await
            .expect("registered external signer signs NIP-42 AUTH");
        auth.verify()
            .expect("AUTH has the requested id and signature");
        assert_eq!(auth.pubkey, keys.public_key());
    }
}
