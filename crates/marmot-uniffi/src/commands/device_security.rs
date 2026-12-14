//! A device-group security screen's details (marmot#562).

use crate::Marmot;
use crate::conversions::DeviceSecurityStatusFfi;
use crate::errors::MarmotKitError;

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl Marmot {
    /// What a device-group security screen shows: the device group this
    /// device trusts (its ciphersuite, required app components, and the
    /// account post-quantum key each roster device's leaf carries), this
    /// device's own account post-quantum key, and each of its KeyPackage
    /// slots, primary first. Keys are SHA-256 hashes; nothing secret is
    /// read. Refused with `DeviceGroupRefused("roster_unavailable")` when the
    /// roster cannot be read. Refresh on `LinkedDevicesChanged`.
    pub async fn device_security_status(
        &self,
        account_ref: String,
    ) -> Result<DeviceSecurityStatusFfi, MarmotKitError> {
        Ok(self
            .runtime
            .device_security_status(&account_ref)
            .await?
            .into())
    }
}
