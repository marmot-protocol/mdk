//! Push coexistence before a new group defaults to `{0x8011}` without `0x8009`
//! (`app-components/account-identity-proof-v3.md`, "Push-notification
//! readiness note").
//!
//! Requiring `0x8011` forbids `marmot-push-v1` in that group. The engine
//! requires `{0x8011}` whenever the creator and every founding KeyPackage carry
//! `0x8011`. Until the host opts into push-v2-only groups
//! (`MarmotAppConfig::require_push_v2_only`), this client pins `{0x8009}`
//! whenever every founding member also carries `0x8009`, so push v1 and push
//! v2 both keep working. The leaves still carry `0x8011`, so an admin can
//! require it later with one commit. A post-quantum group is push-v2-only
//! whatever it requires, so a create in a post-quantum suite is never pinned
//! and takes the engine default (mdk#4235). Chat creates only: an account's
//! device group takes the engine default and requires `0x8011` when every
//! linked device carries it.
//!
//! A post-quantum group takes push v2 only, so it can deliver this device's
//! token only once this device holds its push server's `marmot-push-v2` key.
//! While it is registered with a server it holds no key for, it founds new
//! groups on a classical suite and its automatic upgrades wait
//! ([`AppClient::post_quantum_push_hold`], mdk#4236), rather than trade working
//! push for post-quantum.

use cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID;
use cgka_traits::capabilities::Feature;
use cgka_traits::engine::CreateGroupRequest;
use marmot_session::KeyPackageMetadata;

use super::AppClient;
use crate::AppError;

const TRACE_TARGET: &str = "marmot_app::client::push_v2_readiness";

/// Hold reason: this device is registered with a push server whose
/// `marmot-push-v2` key it does not hold.
const PUSH_V2_SERVER_KEM_MISSING: &str = "push_v2_server_kem_missing";
/// Hold reason: this device's push registration could not be read.
const PUSH_V2_READINESS_UNREADABLE: &str = "push_v2_readiness_unreadable";

/// The optional feature that pins `0x8009` as the group's account proof.
pub(crate) const ACCOUNT_IDENTITY_PROOF_V2_FEATURE: Feature = Feature("account-identity-proof-v2");
/// The optional feature that pins `0x8011` as the group's account proof.
pub(crate) const ACCOUNT_IDENTITY_PROOF_V3_FEATURE: Feature = Feature("account-identity-proof-v3");

/// What the founding members' proofs and push support say about a new group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CreatePushV2Readiness {
    /// The creator and every founding KeyPackage carry `0x8009`.
    pub(crate) all_carry_v2: bool,
    /// The creator and every founding KeyPackage carry `0x8011`.
    pub(crate) all_carry_v3: bool,
    /// Founding KeyPackages that do not advertise `0xf2e3`.
    pub(crate) members_missing_push_v2: usize,
    /// This client advertises `0xf2e3`.
    pub(crate) local_advertises_push_v2: bool,
}

impl CreatePushV2Readiness {
    /// `creator_proofs` is `(carries 0x8009, carries 0x8011)` for the chosen
    /// ciphersuite; `members` are the founding KeyPackages, siblings included.
    pub(crate) fn evaluate(
        creator_proofs: (bool, bool),
        local_advertises_push_v2: bool,
        members: &[KeyPackageMetadata],
    ) -> Self {
        Self {
            all_carry_v2: creator_proofs.0
                && members.iter().all(|member| {
                    member
                        .app_components
                        .contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)
                }),
            all_carry_v3: creator_proofs.1 && members.iter().all(|m| m.pq_pubkey.is_some()),
            members_missing_push_v2: members
                .iter()
                .filter(|member| !member.push_v2_advertised)
                .count(),
            local_advertises_push_v2,
        }
    }

    /// Whether the group should be pinned to `{0x8009}` so push v1 keeps
    /// working: the engine would default to `{0x8011}`, the host has not opted
    /// into push-v2-only groups, and every founding member can carry `0x8009`.
    pub(crate) fn keeps_v2_requirement(&self, require_push_v2_only: bool) -> bool {
        self.all_carry_v3 && self.all_carry_v2 && !require_push_v2_only
    }

    /// Whether the group will require `{0x8011}`, and so push v2 only, while a
    /// founding leaf (or this client) does not advertise `0xf2e3`.
    pub(crate) fn push_v2_only_before_push_v2(&self, require_push_v2_only: bool) -> bool {
        self.all_carry_v3
            && !self.keeps_v2_requirement(require_push_v2_only)
            && (!self.local_advertises_push_v2 || self.members_missing_push_v2 > 0)
    }
}

impl AppClient {
    /// Why this device holds post-quantum groups back, if it does: native
    /// push is on and registered with a server this device has no
    /// `marmot-push-v2` key for, pinned or from the deployment. A registration
    /// that cannot be read holds too, since the hold is what keeps push
    /// working.
    pub(crate) fn post_quantum_push_hold(&self) -> Option<&'static str> {
        match self.push_v2_server_kem_missing() {
            Ok(false) => None,
            Ok(true) => Some(PUSH_V2_SERVER_KEM_MISSING),
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "post_quantum_push_hold",
                    error_kind = error.privacy_safe_kind(),
                    "push readiness unreadable; post-quantum groups held"
                );
                Some(PUSH_V2_READINESS_UNREADABLE)
            }
        }
    }

    fn push_v2_server_kem_missing(&self) -> Result<bool, AppError> {
        let label = &self.state.label;
        if !self.app.notification_settings(label)?.native_push_enabled {
            return Ok(false);
        }
        let Some(stored) = self.app.stored_push_registration(label)? else {
            return Ok(false);
        };
        Ok(self
            .app
            .push_server_kem_config(label, &stored.registration.server_pubkey_hex)?
            .is_none())
    }

    /// Pin `{0x8009}` for a founding create in the classical `ciphersuite`
    /// whose founding KeyPackages are `members` when the engine would
    /// otherwise require `{0x8011}` and so forbid push v1 (see the module
    /// docs), and warn when
    /// the group will be push-v2-only before every founding leaf supports it.
    pub(crate) fn apply_push_v2_readiness(
        &self,
        request: &mut CreateGroupRequest,
        ciphersuite: u16,
        members: &[KeyPackageMetadata],
    ) -> Result<(), AppError> {
        let readiness = CreatePushV2Readiness::evaluate(
            self.runtime.own_account_proof_set(ciphersuite)?,
            self.runtime.advertises_push_v2(),
            members,
        );
        // A post-quantum group cannot use push v1, so pinning `0x8009` there
        // would buy nothing.
        let require_push_v2_only = self.app.require_push_v2_only()
            || marmot_session::is_post_quantum_ciphersuite_id(ciphersuite);
        if readiness.push_v2_only_before_push_v2(require_push_v2_only) {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "apply_push_v2_readiness",
                members_missing_push_v2 = readiness.members_missing_push_v2,
                local_advertises_push_v2 = readiness.local_advertises_push_v2,
                "a new 0x8011-only group is push-v2-only before every founding leaf advertises marmot-push-v2"
            );
        }
        if readiness.keeps_v2_requirement(require_push_v2_only)
            && !request
                .required_features
                .contains(&ACCOUNT_IDENTITY_PROOF_V2_FEATURE)
        {
            request
                .required_features
                .push(ACCOUNT_IDENTITY_PROOF_V2_FEATURE);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID;
    use cgka_traits::group::ProtocolProfile;

    fn member(v2: bool, v3: bool, push_v2: bool) -> KeyPackageMetadata {
        let mut app_components = Vec::new();
        if v2 {
            app_components.push(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
        }
        if v3 {
            app_components.push(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
        }
        KeyPackageMetadata {
            key_package_ref_hex: String::new(),
            credential_identity_hex: String::new(),
            protocol_profile: ProtocolProfile::Current,
            not_before: 0,
            not_after: 0,
            ciphersuite: 1,
            advertised_ciphersuites: vec![1],
            mls_extensions: Vec::new(),
            mls_proposals: Vec::new(),
            app_components,
            leaf_signature_key: Vec::new(),
            last_resort: false,
            welcome_wrap_key: None,
            pq_pubkey: v3.then(|| vec![0x11; 1312]),
            push_v2_advertised: push_v2,
        }
    }

    #[test]
    fn dual_proof_groups_keep_0x8009_until_the_host_requires_push_v2_only() {
        let dual = (true, true);
        // Everyone dual and push-v2 ready: `{0x8009}` keeps push v1 working,
        // until the host opts into push-v2-only groups.
        let ready = CreatePushV2Readiness::evaluate(dual, true, &[member(true, true, true)]);
        assert!(ready.keeps_v2_requirement(false));
        assert!(!ready.keeps_v2_requirement(true));
        assert!(!ready.push_v2_only_before_push_v2(false));
        assert!(!ready.push_v2_only_before_push_v2(true));

        // A founding member without 0xf2e3 in a push-v2-only group: warn.
        let invitee = CreatePushV2Readiness::evaluate(
            dual,
            true,
            &[member(true, true, true), member(true, true, false)],
        );
        assert!(invitee.keeps_v2_requirement(false));
        assert!(invitee.push_v2_only_before_push_v2(true));
        assert_eq!(invitee.members_missing_push_v2, 1);

        // This client without 0xf2e3 in a push-v2-only group: warn.
        let local = CreatePushV2Readiness::evaluate(dual, false, &[member(true, true, true)]);
        assert!(local.push_v2_only_before_push_v2(true));

        // A V3-only member cannot be pinned to `{0x8009}`: warn, do not pin.
        let v3_only = CreatePushV2Readiness::evaluate(dual, true, &[member(false, true, false)]);
        assert!(!v3_only.keeps_v2_requirement(false));
        assert!(v3_only.push_v2_only_before_push_v2(false));

        // A V2-only member already makes the engine choose `{0x8009}`.
        let v2_only = CreatePushV2Readiness::evaluate(dual, false, &[member(true, false, false)]);
        assert!(!v2_only.all_carry_v3);
        assert!(!v2_only.keeps_v2_requirement(false));
        assert!(!v2_only.push_v2_only_before_push_v2(true));

        // A creator without 0x8011 never defaults to `{0x8011}`.
        let creator_v2 =
            CreatePushV2Readiness::evaluate((true, false), false, &[member(true, true, true)]);
        assert!(!creator_v2.keeps_v2_requirement(false));

        // A solo group follows the creator alone.
        let solo = CreatePushV2Readiness::evaluate(dual, true, &[]);
        assert!(solo.keeps_v2_requirement(false));
        assert!(!solo.keeps_v2_requirement(true));
    }
}
