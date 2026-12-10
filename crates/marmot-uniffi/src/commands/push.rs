//! Native-push registration and group push-debug commands.

use crate::Marmot;
use crate::conversions::{
    GroupPushDebugInfoFfi, PushPlatformFfi, PushRegistrationFfi, PushRegistrationShareOutcomeFfi,
    PushRegistrationSyncResultFfi, PushServerKemConfigFfi, group_id_from_hex,
};
use crate::errors::MarmotKitError;

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    pub fn push_registration(
        &self,
        account_ref: String,
    ) -> Result<Option<PushRegistrationFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .push_registration(&account_ref)?
            .map(Into::into))
    }

    pub async fn upsert_push_registration(
        &self,
        account_ref: String,
        platform: PushPlatformFfi,
        raw_token: String,
        server_pubkey_hex: String,
        relay_hint: Option<String>,
    ) -> Result<PushRegistrationSyncResultFfi, MarmotKitError> {
        let raw_token = zeroize::Zeroizing::new(raw_token);
        Ok(self
            .runtime
            .upsert_push_registration(
                &account_ref,
                platform.into(),
                &raw_token,
                &server_pubkey_hex,
                relay_hint,
            )
            .await?
            .into())
    }

    pub fn push_server_kem_config(
        &self,
        account_ref: String,
        server_pubkey_hex: String,
    ) -> Result<Option<PushServerKemConfigFfi>, MarmotKitError> {
        Ok(self
            .runtime
            .push_server_kem_config(&account_ref, &server_pubkey_hex)?
            .map(Into::into))
    }

    pub async fn set_push_server_kem_public_key(
        &self,
        account_ref: String,
        server_pubkey_hex: String,
        server_kem_pk: Vec<u8>,
    ) -> Result<PushServerKemConfigFfi, MarmotKitError> {
        Ok(self
            .runtime
            .set_push_server_kem_public_key(&account_ref, &server_pubkey_hex, &server_kem_pk)
            .await?
            .into())
    }

    pub async fn upsert_push_registration_v2(
        &self,
        account_ref: String,
        platform: PushPlatformFfi,
        raw_token: String,
        server_pubkey_hex: String,
        server_kem_pk: Option<Vec<u8>>,
        relay_hint: Option<String>,
    ) -> Result<PushRegistrationSyncResultFfi, MarmotKitError> {
        let raw_token = zeroize::Zeroizing::new(raw_token);
        Ok(self
            .runtime
            .upsert_push_registration_v2(
                &account_ref,
                platform.into(),
                &raw_token,
                &server_pubkey_hex,
                server_kem_pk.as_deref(),
                relay_hint,
            )
            .await?
            .into())
    }

    pub async fn clear_push_registration(
        &self,
        account_ref: String,
    ) -> Result<PushRegistrationShareOutcomeFfi, MarmotKitError> {
        Ok(self
            .runtime
            .clear_push_registration(&account_ref)
            .await?
            .into())
    }

    pub async fn group_push_debug_info(
        &self,
        account_ref: String,
        group_id_hex: String,
    ) -> Result<GroupPushDebugInfoFfi, MarmotKitError> {
        let group_id = group_id_from_hex(&group_id_hex)?;
        Ok(self
            .runtime
            .group_push_debug_info(&account_ref, &group_id)
            .await?
            .into())
    }
}
