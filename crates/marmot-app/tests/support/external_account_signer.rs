use super::TestExternalAccountSigner;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3ClassicalSigner,
    AccountIdentityProofV3Request,
};
use nostr::prelude::{Event, FinalizeEvent, PublicKey, UnsignedEvent};
use transport_nostr_peeler::{MarmotNostrSigner, MarmotSignerError, SignerFuture};

impl MarmotNostrSigner for TestExternalAccountSigner {
    fn get_public_key(&self) -> SignerFuture<'_, Result<PublicKey, MarmotSignerError>> {
        self.signing_keys().get_public_key()
    }

    fn sign_event(
        &self,
        unsigned: UnsignedEvent,
    ) -> SignerFuture<'_, Result<Event, MarmotSignerError>> {
        self.signing_keys().sign_event(unsigned)
    }

    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.signing_keys().nip04_encrypt(public_key, content)
    }

    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        payload: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.signing_keys().nip04_decrypt(public_key, payload)
    }

    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.encrypt_nip44(public_key, content)
    }

    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        payload: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.signing_keys().nip44_decrypt(public_key, payload)
    }
}

impl AccountIdentityProofSigner for TestExternalAccountSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        let keys = self.signing_keys();
        if keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match test signer".into());
        }
        let event = request
            .proof_event()?
            .finalize(keys)
            .map_err(|err| err.to_string())?;
        request.signature_from_signed_event(event)
    }
}

impl AccountIdentityProofV3ClassicalSigner for TestExternalAccountSigner {
    fn sign_account_identity_proof_v3(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match test signer".into());
        }
        let event = request
            .proof_event()?
            .finalize(&self.keys)
            .map_err(|err| err.to_string())?;
        request.signature_from_signed_event(event)
    }
}
