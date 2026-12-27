//! Session-forwarded state queries, cryptographic/history/recovery helpers,
//! hydration and rejoin forwards, transport activation, and ratchet-tree
//! custody accessors.

use super::*;

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    pub fn group_record(&self, group_id: &GroupId) -> AccountResult<Group> {
        Ok(self.session.group_record(group_id)?)
    }

    /// Undecryptable objects retained while stuck at the group's current
    /// epoch; see `Engine::deferred_stall_evidence`.
    pub fn deferred_stall_evidence(
        &mut self,
        group_id: &GroupId,
        limit: usize,
    ) -> AccountResult<cgka_traits::DeferredStallEvidence> {
        Ok(self.session.deferred_stall_evidence(group_id, limit)?)
    }

    /// Undecryptable objects retained since `min_epoch` up to the group's
    /// current epoch; see `Engine::deferred_stall_evidence_since`.
    pub fn deferred_stall_evidence_since(
        &mut self,
        group_id: &GroupId,
        min_epoch: EpochId,
        limit: usize,
    ) -> AccountResult<cgka_traits::DeferredStallEvidence> {
        Ok(self
            .session
            .deferred_stall_evidence_since(group_id, min_epoch, limit)?)
    }

    pub fn epoch_state(&self, group_id: &GroupId) -> Option<cgka_traits::EpochState> {
        self.session.epoch_state(group_id)
    }

    pub fn disband_request(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<cgka_traits::DisbandRequest>> {
        Ok(self.session.disband_request(group_id)?)
    }

    pub fn reinit_successor(
        &self,
        predecessor_group_id: &GroupId,
    ) -> AccountResult<Option<cgka_traits::GroupReInitLineageEdge>> {
        Ok(self.session.reinit_successor(predecessor_group_id)?)
    }

    pub fn disbanding_in_progress(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.disbanding_in_progress(group_id)?)
    }

    pub fn disbanding_support_blockers(&self, group_id: &GroupId) -> AccountResult<Vec<MemberId>> {
        Ok(self.session.disbanding_support_blockers(group_id)?)
    }

    /// Why this device cannot turn on `marmot.group.account-devices.v1` in
    /// `group_id` now, or `None` when it can. The send intent repeats the
    /// check when its Commit is prepared.
    pub fn account_devices_activation_refusal(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<cgka_traits::error::AccountDevicesActivationRefusal>> {
        Ok(self.session.account_devices_activation_refusal(group_id)?)
    }

    /// Each account whose devices hold account-devices activation back, with
    /// one reason each. Every blocking account: the caller decides who may
    /// see which. See
    /// [`cgka_engine::engine::Engine::account_devices_activation_blockers`].
    pub fn account_devices_activation_blockers(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<
        Vec<(
            MemberId,
            cgka_traits::error::AccountDevicesActivationRefusal,
        )>,
    > {
        Ok(self.session.account_devices_activation_blockers(group_id)?)
    }

    /// Why a same-account Add of `sibling` to `group_id` would be refused
    /// now, or `None`, without spending its KeyPackage. The send repeats the
    /// checks. See [`cgka_engine::engine::Engine::sibling_add_refusal`].
    pub fn sibling_add_refusal(
        &self,
        group_id: &GroupId,
        sibling: &cgka_traits::engine::SiblingKeyPackage,
    ) -> AccountResult<Option<cgka_traits::error::SiblingAddRefusal>> {
        Ok(self.session.sibling_add_refusal(group_id, sibling)?)
    }

    /// Why `group_id` takes no same-account Add of any sibling now, or
    /// `None`. See [`cgka_engine::engine::Engine::chat_sibling_add_refusal`].
    pub fn chat_sibling_add_refusal(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Option<cgka_traits::error::SiblingAddRefusal>> {
        Ok(self.session.chat_sibling_add_refusal(group_id)?)
    }

    pub fn acknowledge_disband_failure(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.acknowledge_disband_failure(group_id)?)
    }

    pub fn new_protocol_profile(&self) -> cgka_traits::group::ProtocolProfile {
        self.session.new_protocol_profile()
    }

    pub fn live_group_ids(&self) -> AccountResult<Vec<GroupId>> {
        Ok(self.session.live_group_ids()?)
    }

    /// Stored groups that failed session-open hydration and were skipped
    /// (mdk#151 / #417), paired with their coarse quarantine reason.
    /// Backs the application's per-group recovery surface (mdk#426).
    pub fn quarantined_groups(&self) -> Vec<(GroupId, GroupHydrationQuarantineReason)> {
        self.session.quarantined_groups()
    }

    /// Number of currently quarantined groups without cloning their identities.
    pub fn quarantined_group_count(&self) -> usize {
        self.session.quarantined_group_count()
    }

    /// Re-attempt hydration of a single quarantined group. `Ok(true)` if it
    /// recovered and is now live, `Ok(false)` if still unhealthy. Errors with
    /// `UnknownGroup` if the id is not currently quarantined.
    pub fn retry_hydrate_quarantined_group(&mut self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.retry_hydrate_quarantined_group(group_id)?)
    }

    pub fn admin_pubkeys(&self, group_id: &GroupId) -> AccountResult<Vec<[u8; 32]>> {
        Ok(self.session.admin_pubkeys(group_id)?)
    }

    /// See [`cgka_engine::engine::Engine::member_add_leaf_not_afters`].
    pub fn member_add_leaf_not_afters(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<std::collections::HashMap<MemberId, u64>> {
        Ok(self.session.member_add_leaf_not_afters(group_id)?)
    }

    /// Which roster slot the leaf at `leaf_index` belongs to, read from its
    /// device tag against the device group's current `roster`. `None` when
    /// `epoch` is not the group's current epoch or no leaf sits at that
    /// index. See [`cgka_engine::engine::Engine::member_device_tag_claim`].
    pub fn member_device_tag_claim(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
        leaf_index: u32,
        roster: &DeviceRosterV1,
    ) -> AccountResult<Option<DeviceTagClaim>> {
        Ok(self
            .session
            .member_device_tag_claim(group_id, epoch, leaf_index, roster)?)
    }

    /// Which roster slot the leaf at `leaf_index` belonged to at `epoch`,
    /// read as [`Self::member_device_tag_claim`] does, but a past epoch from
    /// its own retained anchor. `None` when `epoch` is neither current nor
    /// retained, or no leaf sat at that index. See
    /// [`cgka_engine::engine::Engine::member_device_tag_claim_at`].
    pub fn member_device_tag_claim_at(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
        leaf_index: u32,
        roster: &DeviceRosterV1,
    ) -> AccountResult<Option<DeviceTagClaim>> {
        Ok(self
            .session
            .member_device_tag_claim_at(group_id, epoch, leaf_index, roster)?)
    }

    /// This account's other leaves in `group_id`, by signature key, with the
    /// roster slot each one's device tag reads as against the device group's
    /// current `roster`. See
    /// [`cgka_engine::engine::Engine::own_account_leaf_claims`].
    pub fn own_account_leaf_claims(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
    ) -> AccountResult<Vec<(Vec<u8>, DeviceTagClaim)>> {
        Ok(self.session.own_account_leaf_claims(group_id, roster)?)
    }

    /// The slots of `roster`, `group_id`'s current roster, whose link that
    /// device group's current tree shows made. See
    /// [`cgka_engine::engine::Engine::made_device_links`].
    pub fn made_device_links(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
    ) -> AccountResult<std::collections::BTreeSet<cgka_traits::app_components::DeviceSlotId>> {
        Ok(self.session.made_device_links(group_id, roster)?)
    }

    /// This account's leaves in `group_id` of its device in `slot`, each
    /// with the lifetime of the KeyPackage its Add built it from while it is
    /// still that leaf (mdk#3042). See
    /// [`cgka_engine::engine::Engine::own_device_leaves`].
    pub fn own_device_leaves(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &cgka_traits::app_components::DeviceSlotId,
        tag_signature_key: Option<&[u8]>,
    ) -> AccountResult<Vec<cgka_traits::app_components::OwnDeviceLeaf>> {
        Ok(self
            .session
            .own_device_leaves(group_id, roster, slot, tag_signature_key)?)
    }

    /// This account's other leaves in `group_id`, by signature key with the
    /// slot their device tag reads as under `leaf_tag_key`, verified by one
    /// of `keys`: tag signature keys this device remembers a roster listing.
    /// See [`cgka_engine::engine::Engine::own_account_leaves_tagged_by`].
    pub fn own_account_leaves_tagged_by(
        &self,
        group_id: &GroupId,
        leaf_tag_key: &[u8; 32],
        keys: &[RosterTagKey],
    ) -> AccountResult<Vec<(Vec<u8>, cgka_traits::app_components::DeviceSlotId)>> {
        Ok(self
            .session
            .own_account_leaves_tagged_by(group_id, leaf_tag_key, keys)?)
    }

    pub fn app_component(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> AccountResult<Option<Vec<u8>>> {
        Ok(self.session.app_component(group_id, component_id)?)
    }

    /// Batched [`Self::app_component`]: one engine state load answers every id.
    pub fn app_components(
        &self,
        group_id: &GroupId,
        component_ids: &[AppComponentId],
    ) -> AccountResult<Vec<Option<Vec<u8>>>> {
        Ok(self.session.app_components(group_id, component_ids)?)
    }

    /// Every application-owned component the group holds, in id order: what
    /// [`Self::app_component`] answers for each app-owned id, from one load
    /// (mdk#3273).
    pub fn app_owned_components(
        &self,
        group_id: &GroupId,
    ) -> AccountResult<Vec<(AppComponentId, Vec<u8>)>> {
        Ok(self.session.app_owned_components(group_id)?)
    }

    /// Where each group's published answers stand, in order (mdk#3273). The
    /// account-wide maintenance pause, which [`Self::maintenance_status`]
    /// projects, is not in it: read [`Self::maintenance_is_paused`].
    pub fn group_change_generations<'a>(
        &self,
        group_ids: impl IntoIterator<Item = &'a GroupId>,
    ) -> Vec<cgka_engine::change_generation::GroupChangeGeneration> {
        self.session.group_change_generations(group_ids)
    }

    pub fn safe_export_secret(
        &mut self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> AccountResult<cgka_traits::SecretBytes> {
        Ok(self.session.safe_export_secret(group_id, component_id)?)
    }

    pub fn exporter_secret(
        &self,
        group_id: &GroupId,
        label: &str,
        length: usize,
    ) -> AccountResult<cgka_traits::SecretBytes> {
        Ok(self.session.exporter_secret(group_id, label, length)?)
    }

    pub fn epoch_pin(&self, group_id: &GroupId) -> AccountResult<cgka_traits::EpochPin> {
        Ok(self.session.epoch_pin(group_id)?)
    }

    pub fn exporter_secret_with_epoch(
        &self,
        group_id: &GroupId,
        label: &str,
        length: usize,
    ) -> AccountResult<(EpochId, cgka_traits::SecretBytes)> {
        Ok(self
            .session
            .exporter_secret_with_epoch(group_id, label, length)?)
    }

    /// Encrypted-media exporter secret of a past epoch, derived from its
    /// retained anchor; `Ok(None)` when no usable anchor remains.
    pub fn retained_encrypted_media_exporter_secret(
        &self,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> AccountResult<Option<cgka_traits::SecretBytes>> {
        Ok(self
            .session
            .retained_encrypted_media_exporter_secret(group_id, epoch)?)
    }

    pub fn safe_export_secret_with_epoch(
        &mut self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> AccountResult<(EpochId, cgka_traits::SecretBytes)> {
        Ok(self
            .session
            .safe_export_secret_with_epoch(group_id, component_id)?)
    }

    pub fn current_safe_export_epoch(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> AccountResult<EpochId> {
        Ok(self
            .session
            .current_safe_export_epoch(group_id, component_id)?)
    }

    /// The one view of the session lent to code the host hands it to, such
    /// as the publication-progress observer and conversation-window captures.
    pub fn group_authority_view(&self) -> GroupAuthorityView<'_> {
        self.session.group_authority_view()
    }

    pub fn self_id(&self) -> MemberId {
        self.session.self_id()
    }

    /// This device's MLS signature key (`CgkaEngine::own_signature_key`).
    pub fn own_signature_key(&self) -> Vec<u8> {
        self.session.own_signature_key()
    }

    /// Configured ciphersuite ids for this device, starting with primary (`0x0001`).
    pub fn supported_ciphersuite_ids(&self) -> Vec<u16> {
        self.session.supported_ciphersuite_ids()
    }

    /// Configured non-primary ciphersuite ids (`cs != 0x0001`).
    pub fn secondary_ciphersuite_ids(&self) -> Vec<u16> {
        self.session.secondary_ciphersuite_ids()
    }

    /// Every MLS signature public key this device holds or has held across any
    /// signature scheme.
    pub fn own_signature_keys(&self) -> AccountResult<Vec<Vec<u8>>> {
        Ok(self.session.own_signature_keys()?)
    }

    /// Whether this device's own leaf in `group_id` advertises `ciphersuite`.
    pub fn own_leaf_advertises_ciphersuite_id(
        &self,
        group_id: &GroupId,
        ciphersuite: u16,
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .own_leaf_advertises_ciphersuite_id(group_id, ciphersuite)?)
    }

    /// Whether the live leaf belonging to `slot` in device group `group_id`
    /// advertises `ciphersuite` in `capabilities.ciphersuites`.
    pub fn sibling_leaf_advertises_ciphersuite_id(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
        ciphersuite: u16,
    ) -> AccountResult<bool> {
        Ok(self.session.sibling_leaf_advertises_ciphersuite_id(
            group_id,
            roster,
            slot,
            ciphersuite,
        )?)
    }

    /// Ciphersuite ids advertised by the live leaf belonging to `slot` in
    /// device group `group_id`.
    pub fn sibling_leaf_advertised_ciphersuites(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &DeviceSlotId,
    ) -> AccountResult<Vec<u16>> {
        Ok(self
            .session
            .sibling_leaf_advertised_ciphersuites(group_id, roster, slot)?)
    }

    /// Live MLS ciphersuite id for `group_id`.
    pub fn group_ciphersuite_id(&self, group_id: &GroupId) -> SessionResult<u16> {
        self.session.group_ciphersuite_id(group_id)
    }

    /// Public MLS leaf signature key bytes for `ciphersuite`.
    pub fn own_signature_key_for_ciphersuite(&self, ciphersuite: u16) -> SessionResult<Vec<u8>> {
        self.session.own_signature_key_for_ciphersuite(ciphersuite)
    }

    /// Whether the local engine currently holds valid `(0x8009, 0x8011)` account
    /// proof material for `ciphersuite`.
    pub fn own_account_proof_set(&self, ciphersuite: u16) -> SessionResult<(bool, bool)> {
        self.session.own_account_proof_set(ciphersuite)
    }

    /// Whether freshly minted KeyPackages and replacement leaves advertise
    /// `marmot-push-v2` (`0xf2e3`).
    pub fn advertises_push_v2(&self) -> bool {
        self.session.advertises_push_v2()
    }

    /// The account `ML-DSA-44` public key this device's `0x8011` proof for
    /// `ciphersuite` carries, when it holds one.
    pub fn own_account_pq_pubkey(
        &self,
        ciphersuite: u16,
    ) -> SessionResult<Option<[u8; cgka_traits::app_components::ML_DSA_44_PUBLIC_KEY_LEN]>> {
        self.session.own_account_pq_pubkey(ciphersuite)
    }

    /// Adopt the account `ML-DSA-44` key `signer` holds (mdk#4174). See
    /// [`AccountDeviceSession::replace_account_identity_proof_v3_signer`].
    pub fn replace_account_identity_proof_v3_signer(
        &mut self,
        signer: &dyn crate::AccountIdentityProofV3Signer,
    ) -> SessionResult<()> {
        self.session
            .replace_account_identity_proof_v3_signer(signer)
    }

    /// Summarize non-blank leaves in `group_id`'s canonical ratchet tree for
    /// PQ key consistency, proof carriage, and `0xf2e3` push-v2 readiness.
    pub fn group_member_pq_keys(
        &self,
        group_id: &GroupId,
        roster: Option<&DeviceRosterV1>,
    ) -> AccountResult<Vec<crate::GroupLeafPqKeyInfo>> {
        Ok(self.session.group_member_pq_keys(group_id, roster)?)
    }

    /// Pin original trust and destination expectation before a move Confirm.
    pub fn prepare_device_group_move(
        &mut self,
        expectation: &cgka_traits::storage::DeviceGroupWelcomeExpectation,
        own_slot: [u8; 32],
        now: u64,
    ) -> crate::session::SessionResult<bool> {
        self.session
            .prepare_device_group_move(expectation, own_slot, now)
    }

    /// Apply the present selected Made cut on the session's own connection.
    pub fn record_device_group_move_made(
        &mut self,
        destination: &GroupId,
        now: u64,
    ) -> crate::session::SessionResult<bool> {
        self.session.record_device_group_move_made(destination, now)
    }

    /// See `CgkaEngine::expect_device_group_welcome`.
    pub fn expect_device_group_welcome(
        &mut self,
        expectation: &DeviceGroupWelcomeExpectation,
    ) -> SessionResult<()> {
        Ok(self.session.expect_device_group_welcome(expectation)?)
    }

    /// The public half of this device's history key (mdk#2628 4.1),
    /// generated and stored on first use. This device's own roster entry
    /// carries it; see [`cgka_engine::engine::Engine::history_public_key`].
    pub fn history_public_key(&self) -> SessionResult<Vec<u8>> {
        self.session.history_public_key()
    }

    /// See [`cgka_engine::engine::Engine::history_public_key_for_ciphersuite`].
    pub fn history_public_key_for_ciphersuite(&self, ciphersuite: u16) -> SessionResult<Vec<u8>> {
        self.session.history_public_key_for_ciphersuite(ciphersuite)
    }

    /// `plaintext` sealed to a sibling's history key, as its roster entry
    /// holds it, for `context`; `None` when that key is not one this device
    /// can seal to. See [`cgka_engine::history_key`].
    pub fn seal_history(
        &self,
        recipient_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        self.session
            .seal_history(recipient_public_key, context, plaintext)
    }

    /// See [`cgka_engine::engine::Engine::seal_history_for_ciphersuite`].
    pub fn seal_history_for_ciphersuite(
        &self,
        recipient_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
        ciphersuite: u16,
    ) -> SessionResult<Option<Vec<u8>>> {
        self.session.seal_history_for_ciphersuite(
            recipient_public_key,
            context,
            plaintext,
            ciphersuite,
        )
    }

    /// `sealed` opened with this device's history key for `context`;
    /// `None` when it does not open or this device has no history key yet.
    pub fn open_history(
        &self,
        context: &[u8],
        sealed: &[u8],
    ) -> SessionResult<Option<cgka_traits::SecretBytes>> {
        self.session.open_history(context, sealed)
    }

    /// See [`cgka_engine::engine::Engine::open_history_for_ciphersuite`].
    pub fn open_history_for_ciphersuite(
        &self,
        context: &[u8],
        sealed: &[u8],
        ciphersuite: u16,
    ) -> SessionResult<Option<cgka_traits::SecretBytes>> {
        self.session
            .open_history_for_ciphersuite(context, sealed, ciphersuite)
    }

    /// The raw 32-byte legacy v1 recovery public key `entropy` derives
    /// (mdk#2628 4.4a); nothing is stored. See [`cgka_engine::recovery_key`].
    pub fn recovery_public_key_v1(
        &self,
        entropy: &[u8; crate::RECOVERY_V1_ENTROPY_LEN],
    ) -> SessionResult<Vec<u8>> {
        self.session.recovery_public_key_v1(entropy)
    }

    /// The tagged Recovery Key v2 public key `entropy` derives under the
    /// default suite `(0x647a, 0x0002, 0x0003)`; nothing is stored. See
    /// [`cgka_engine::recovery_key`].
    pub fn recovery_public_key_v2(
        &self,
        entropy: &[u8; crate::RECOVERY_V2_ENTROPY_LEN],
    ) -> SessionResult<Vec<u8>> {
        self.session.recovery_public_key_v2(entropy)
    }

    /// `plaintext` sealed to a recovery key's public half, as the roster's
    /// account entry holds it, for `context`; `None` when that key is not
    /// one this device can seal to.
    pub fn seal_to_recovery_key(
        &self,
        recovery_public_key: &[u8],
        context: &[u8],
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        self.session
            .seal_to_recovery_key(recovery_public_key, context, plaintext)
    }

    /// `sealed` opened with the legacy v1 recovery key `entropy` derives, for
    /// `context`; `None` when it does not open.
    pub fn open_with_recovery_key_v1(
        &self,
        entropy: &[u8; crate::RECOVERY_V1_ENTROPY_LEN],
        context: &[u8],
        sealed: &[u8],
    ) -> SessionResult<Option<cgka_traits::SecretBytes>> {
        self.session
            .open_with_recovery_key_v1(entropy, context, sealed)
    }

    /// `sealed` opened with the Recovery Key v2 key `entropy` derives under
    /// the default suite, for `context`; `None` when it does not open.
    pub fn open_with_recovery_key_v2(
        &self,
        entropy: &[u8; crate::RECOVERY_V2_ENTROPY_LEN],
        context: &[u8],
        sealed: &[u8],
    ) -> SessionResult<Option<cgka_traits::SecretBytes>> {
        self.session
            .open_with_recovery_key_v2(entropy, context, sealed)
    }

    /// See `CgkaEngine::withdraw_device_group_welcome`.
    pub fn withdraw_device_group_welcome(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        Ok(self.session.withdraw_device_group_welcome(group_id)?)
    }

    pub fn open_timings(&self) -> &SessionOpenTimings {
        self.session.open_timings()
    }

    pub fn unhydrated_group_ids(&self) -> Vec<GroupId> {
        self.session.unhydrated_group_ids()
    }

    pub fn has_pending_deferred_reinit_welcomes(&self) -> bool {
        self.session.has_pending_deferred_reinit_welcomes()
    }

    pub fn reevaluate_pending_reinit_welcomes(&mut self) -> SessionResult<usize> {
        self.session.reevaluate_pending_reinit_welcomes()
    }

    pub fn ensure_group_hydrated(&mut self, group_id: &GroupId) -> SessionResult<bool> {
        self.session.ensure_group_hydrated(group_id)
    }

    pub fn hydrate_next_groups(
        &mut self,
        order: &[GroupId],
        budget: usize,
    ) -> SessionResult<HydrationProgress> {
        self.session.hydrate_next_groups(order, budget)
    }

    pub fn key_package_metadata(
        &self,
        key_package: &KeyPackage,
    ) -> Result<KeyPackageMetadata, EngineError> {
        self.session.key_package_metadata(key_package)
    }

    pub fn invite_key_package_requirements(
        &self,
        group_id: &GroupId,
    ) -> Result<KeyPackageRequirements, EngineError> {
        self.session.invite_key_package_requirements(group_id)
    }

    /// Whether the device group's leaf of this account's device in `slot`
    /// advertises what `requirements` asks of a KeyPackage. See
    /// [`cgka_engine::Engine::sibling_leaf_supports`].
    pub fn sibling_leaf_supports(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        slot: &cgka_traits::app_components::DeviceSlotId,
        requirements: &KeyPackageRequirements,
    ) -> Result<bool, EngineError> {
        self.session
            .sibling_leaf_supports(group_id, roster, slot, requirements)
    }

    pub fn create_key_package_requirements(
        &self,
        request: &CreateGroupRequest,
    ) -> Result<KeyPackageRequirements, EngineError> {
        self.session.create_key_package_requirements(request)
    }

    /// See [`cgka_engine::Engine::create_key_package_requirements_for_ciphersuite`].
    pub fn create_key_package_requirements_for_ciphersuite(
        &self,
        request: &CreateGroupRequest,
        ciphersuite: u16,
    ) -> Result<KeyPackageRequirements, EngineError> {
        self.session
            .create_key_package_requirements_for_ciphersuite(request, ciphersuite)
    }

    pub fn maintenance_obligations_for_group(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<MaintenanceObligation>> {
        self.session.maintenance_obligations_for_group(group_id)
    }

    pub fn canonical_group_membership(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<CanonicalGroupMembership> {
        self.session.canonical_group_membership(group_id)
    }

    pub fn group_push_v2_context(&self, group_id: &GroupId) -> SessionResult<GroupPushV2Context> {
        self.session.group_push_v2_context(group_id)
    }

    pub fn sign_push_record_v2(
        &self,
        group_id: &GroupId,
        platform: u8,
        server_pubkey: [u8; 32],
        token_fingerprint: [u8; 12],
        owner_ts: u64,
        payload: cgka_traits::PushSignedRecordV2Payload<'_>,
    ) -> SessionResult<SignedPushRecordV2> {
        self.session.sign_push_record_v2(
            group_id,
            platform,
            server_pubkey,
            token_fingerprint,
            owner_ts,
            payload,
        )
    }

    pub fn verify_push_record_v2(
        &self,
        group_id: &GroupId,
        input: &PushRecordV2VerificationInput<'_>,
        signature: &[u8],
    ) -> SessionResult<Option<VerifiedPushRecordV2>> {
        self.session
            .verify_push_record_v2(group_id, input, signature)
    }

    pub fn leave_in_progress(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        self.session.leave_in_progress(group_id)
    }

    pub fn outbound_fanouts(&self) -> SessionResult<Vec<OutboundFanout>> {
        self.session.outbound_fanouts()
    }

    pub fn outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<OutboundFanout>> {
        self.session.outbound_fanouts_for_group(group_id)
    }

    /// Groups holding a stored frozen fanout, including unhydrated ones (mdk#2762).
    pub fn outbound_fanout_group_ids(&self) -> SessionResult<Vec<GroupId>> {
        self.session.outbound_fanout_group_ids()
    }

    pub fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> SessionResult<()> {
        self.session.put_outbound_fanout(fanout)
    }

    /// Whether any stored Welcome is a rejoin offer, which maintenance
    /// retries while it lasts (mdk#3265).
    pub fn has_rejoin_offers(&self) -> SessionResult<bool> {
        self.session.has_rejoin_offers()
    }

    pub fn has_retryable_rejoin_offers(&self) -> SessionResult<bool> {
        self.session.has_retryable_rejoin_offers()
    }

    pub async fn retry_rejoins_after_trusted_removal(&mut self) -> SessionResult<bool> {
        self.session.retry_rejoins_after_trusted_removal().await
    }

    pub fn pending_group_rejoins_for(
        &self,
        group_id: &GroupId,
    ) -> SessionResult<Vec<cgka_traits::welcome::PendingWelcome>> {
        self.session.pending_group_rejoins_for(group_id)
    }

    /// Every stored Welcome that offers a re-join, without its consent token
    /// ([`cgka_engine::Engine::stored_rejoin_welcomes`]).
    pub fn stored_rejoin_welcomes(
        &self,
    ) -> SessionResult<Vec<cgka_traits::welcome::PendingWelcome>> {
        self.session.stored_rejoin_welcomes()
    }

    /// The offers among `candidates` whose group's MLS state loads, and
    /// whether any was left out on a failure that can clear with no write
    /// ([`cgka_engine::Engine::rejoin_offers`]).
    pub fn rejoin_offers(
        &self,
        candidates: Vec<cgka_traits::welcome::PendingWelcome>,
    ) -> cgka_engine::group_lifecycle::RejoinOffers {
        self.session.rejoin_offers(candidates)
    }

    pub async fn retry_rejoins_after_trusted_removal_with_ratchet_trees<F>(
        &mut self,
        resolve: F,
    ) -> AccountResult<bool>
    where
        F: FnMut(
            &TransportMessage,
            &cgka_traits::ingest::PeeledMessage,
            Option<&RatchetTreeFetchInspection>,
        ) -> AccountResult<RejoinRatchetTreeResolution>,
    {
        self.session
            .retry_rejoins_after_trusted_removal_with_ratchet_trees(resolve)
            .await
    }

    pub async fn prepare_confirm_group_rejoin(
        &self,
        welcome_id: &cgka_traits::MessageId,
        token: &[u8],
    ) -> AccountResult<(TransportMessage, cgka_traits::ingest::PeeledMessage)> {
        Ok(self
            .session
            .prepare_confirm_group_rejoin(welcome_id, token)
            .await?)
    }

    pub async fn confirm_group_rejoin_with_ratchet_tree(
        &mut self,
        welcome_id: &cgka_traits::MessageId,
        token: &[u8],
        peeled: cgka_traits::ingest::PeeledMessage,
        ratchet_tree: Option<&[u8]>,
    ) -> AccountResult<GroupId> {
        Ok(self
            .session
            .confirm_group_rejoin_with_ratchet_tree(welcome_id, token, peeled, ratchet_tree)
            .await?)
    }

    pub fn retire_expired_rejoin_offer(
        &mut self,
        welcome_id: &cgka_traits::MessageId,
    ) -> AccountResult<()> {
        Ok(self.session.retire_expired_rejoin_offer(welcome_id)?)
    }

    pub fn reject_rejoin_offer_delivery_only(
        &mut self,
        welcome_id: &cgka_traits::MessageId,
    ) -> AccountResult<()> {
        Ok(self.session.reject_rejoin_offer_delivery_only(welcome_id)?)
    }

    pub fn inspect_welcome_for_ratchet_tree_fetch(
        &self,
        msg: &TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
    ) -> AccountResult<RatchetTreeFetchInspection> {
        Ok(self
            .session
            .inspect_welcome_for_ratchet_tree_fetch(msg, peeled)?)
    }

    pub fn inspect_rejoin_welcome_for_ratchet_tree_fetch(
        &self,
        msg: &TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
    ) -> AccountResult<RatchetTreeFetchInspection> {
        Ok(self
            .session
            .inspect_rejoin_welcome_for_ratchet_tree_fetch(msg, peeled)?)
    }

    pub async fn confirm_group_rejoin(
        &mut self,
        welcome_id: &cgka_traits::MessageId,
        token: &[u8],
    ) -> SessionResult<GroupId> {
        self.session.confirm_group_rejoin(welcome_id, token).await
    }

    pub fn decline_group_rejoin(
        &mut self,
        welcome_id: &cgka_traits::MessageId,
    ) -> SessionResult<()> {
        self.session.decline_group_rejoin(welcome_id)
    }

    pub fn reinvite_recovery_records(
        &self,
    ) -> SessionResult<Vec<cgka_traits::storage::OwnCommitIntent>> {
        self.session.reinvite_recovery_records()
    }

    pub fn pending_reinvites(&self) -> SessionResult<Vec<cgka_traits::storage::OwnCommitIntent>> {
        self.session.pending_reinvites()
    }

    pub fn reserve_reinvite_lookup(
        &mut self,
        commit_id: &cgka_traits::MessageId,
        now_ms: u64,
    ) -> SessionResult<bool> {
        self.session.reserve_reinvite_lookup(commit_id, now_ms)
    }

    pub fn reissue_invite_with_key_packages(
        &mut self,
        commit_id: &cgka_traits::MessageId,
        packages: Vec<KeyPackage>,
    ) -> SessionResult<Option<SupersededIntentReport>> {
        self.session
            .reissue_invite_with_key_packages(commit_id, packages)
    }

    pub async fn activate_transport(&self, since: Option<Timestamp>) -> AccountResult<()> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "activate_transport",
            inbox_endpoint_count = self.routing.local_inbox_endpoints().len(),
            group_subscription_count = self.routing.group_subscriptions().len(),
            "activating account transport"
        );
        self.adapter
            .activate_account(TransportAccountActivation {
                account_id: self.session.self_id(),
                inbox_endpoints: self.routing.local_inbox_endpoints(),
                group_subscriptions: self.routing.group_subscriptions(),
                since,
            })
            .await?;
        Ok(())
    }

    pub async fn sync_transport_groups(&self, since: Option<Timestamp>) -> AccountResult<()> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "sync_transport_groups",
            group_subscription_count = self.routing.group_subscriptions().len(),
            "syncing account group subscriptions"
        );
        self.adapter
            .sync_account_groups(TransportGroupSync {
                account_id: self.session.self_id(),
                group_subscriptions: self.routing.group_subscriptions(),
                since,
            })
            .await?;
        Ok(())
    }

    pub fn has_pending_convergence_inputs(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.has_pending_convergence_inputs(group_id)?)
    }

    /// Whether this group's convergence pass parked after repeated failures
    /// and waits for new input or an explicit retry (mdk#2684).
    pub fn convergence_pass_parked(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.convergence_pass_parked(group_id)?)
    }

    /// Let a failed convergence pass make its next attempt now (mdk#2684).
    pub fn retry_failed_convergence_pass(&mut self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.retry_failed_convergence_pass(group_id)?)
    }

    pub fn has_queued_outbound_intents(&self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.has_queued_outbound_intents(group_id)?)
    }

    /// The wall-clock time this runtime's time-dependent answers, such as
    /// [`Self::undelivered_commit_until`], are computed against.
    pub fn wall_clock_now(&self) -> Timestamp {
        self.wall_clock.now()
    }

    pub fn prepare_convergence_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> AccountResult<Option<u64>> {
        Ok(self.session.prepare_convergence_cutoff_delay_ms(group_id)?)
    }

    pub fn deferred_peel_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> AccountResult<Option<u64>> {
        Ok(self.session.deferred_peel_cutoff_delay_ms(group_id)?)
    }

    /// Whether this group's durable leave request owes its next step;
    /// schedulers must keep a wakeup armed while this holds.
    pub fn leave_redrive_owed(&mut self, group_id: &GroupId) -> AccountResult<bool> {
        Ok(self.session.leave_redrive_owed(group_id)?)
    }

    /// Cancel this group's blocked leave on this device; see
    /// `Engine::cancel_leave`.
    pub fn cancel_leave(&mut self, group_id: &GroupId) -> AccountResult<()> {
        Ok(self.session.cancel_leave(group_id)?)
    }

    /// Dismiss a reinitialized group's stalled wait for its successor on this
    /// device: erase its resumption secret and unused `ReInit` offers now
    /// instead of at the abandonment deadline; see
    /// `Engine::dismiss_reinit_predecessor`.
    pub fn dismiss_reinit_predecessor(&mut self, old_group_id: &GroupId) -> AccountResult<()> {
        Ok(self.session.dismiss_reinit_predecessor(old_group_id)?)
    }

    /// Milliseconds until a scheduled SelfRemove auto-commit for this group is
    /// due; schedulers must keep a wakeup armed while this is `Some`.
    pub fn scheduled_self_remove_auto_commit_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> AccountResult<Option<u64>> {
        Ok(self
            .session
            .scheduled_self_remove_auto_commit_delay_ms(group_id)?)
    }

    pub fn members(&self, group_id: &GroupId) -> AccountResult<Vec<Member>> {
        Ok(self.session.members(group_id)?)
    }

    pub fn own_leaf_index(&self, group_id: &GroupId) -> AccountResult<u32> {
        Ok(self.session.own_leaf_index(group_id)?)
    }

    pub fn key_package_supports_ratchet_tree_reference(
        &self,
        kp: &KeyPackage,
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .key_package_supports_ratchet_tree_reference(kp)?)
    }

    /// See `Engine::private_key_package_supports_ratchet_tree_reference`.
    pub fn private_key_package_supports_ratchet_tree_reference(
        &self,
        kp: &KeyPackage,
    ) -> AccountResult<bool> {
        Ok(self
            .session
            .private_key_package_supports_ratchet_tree_reference(kp)?)
    }

    pub fn measure_inline_invite_welcomes(
        &self,
        group_id: &GroupId,
        key_packages: Vec<KeyPackage>,
        initial_admins: Vec<MemberId>,
    ) -> AccountResult<(Vec<OutboundWelcome>, bool)> {
        Ok(self
            .session
            .measure_inline_invite_welcomes(group_id, key_packages, initial_admins)?)
    }

    pub fn measure_inline_sibling_add_welcome(
        &self,
        group_id: &GroupId,
        siblings: &[cgka_traits::engine::SiblingKeyPackage],
        forwarded: cgka_traits::engine::ForwardedInvitation,
    ) -> AccountResult<(usize, bool)> {
        Ok(self
            .session
            .measure_inline_sibling_add_welcome(group_id, siblings, forwarded)?)
    }

    pub fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        let pow = welcome_pow::target_welcome_pow_difficulty(
            &self.adapter,
            &self.routing,
            &welcome.recipient,
        );
        self.session.sealed_welcome_len_with_pow(welcome, pow)
    }

    pub async fn warm_size_check_limits_for_group_and_recipients(
        &self,
        group_id: Option<&GroupId>,
        recipients: &[MemberId],
    ) {
        self.warm_size_check_limits(group_id, recipients).await;
    }

    /// Check whether any measured `OutboundWelcome` would exceed its recipient's
    /// known inbox relay event-size limits (warming relay limits first).
    pub async fn welcome_oversized_for_relays(
        &self,
        recipients: &[MemberId],
        welcomes: &[OutboundWelcome],
    ) -> Option<cgka_traits::EventSizeClass> {
        let welcome_check = self.prepare_welcome_size_check(recipients).await;
        welcome_check
            .sizes(&self.routing)
            .oversized_welcome(welcomes)
    }

    pub fn record_staged_ratchet_tree_attempted_locators(
        &self,
        blob_sha256: &[u8; 32],
        attempted_locators: &[RatchetTreeLocator],
    ) -> AccountResult<()> {
        Ok(self
            .session
            .record_staged_ratchet_tree_attempted_locators(blob_sha256, attempted_locators)?)
    }

    pub fn attach_staged_ratchet_tree_locators(
        &self,
        blob_sha256: &[u8; 32],
        locators: &[RatchetTreeLocator],
    ) -> AccountResult<()> {
        Ok(self
            .session
            .attach_staged_ratchet_tree_locators(blob_sha256, locators)?)
    }

    pub fn outbound_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
    ) -> AccountResult<Option<OutboundRatchetTreeBlob>> {
        Ok(self.session.outbound_ratchet_tree_blob(blob_sha256)?)
    }

    pub fn outbound_ratchet_tree_blob_for_commit(
        &self,
        group_id: &GroupId,
        commit_id: &cgka_traits::MessageId,
    ) -> AccountResult<Option<OutboundRatchetTreeBlob>> {
        Ok(self
            .session
            .outbound_ratchet_tree_blob_for_commit(group_id, commit_id)?)
    }

    pub fn list_outbound_ratchet_tree_blobs(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> AccountResult<Vec<OutboundRatchetTreeBlob>> {
        Ok(self
            .session
            .list_outbound_ratchet_tree_blobs(group_id, state)?)
    }

    pub fn list_outbound_ratchet_tree_blob_metadata(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> AccountResult<Vec<OutboundRatchetTreeBlobMetadata>> {
        Ok(self
            .session
            .list_outbound_ratchet_tree_blob_metadata(group_id, state)?)
    }

    pub fn condemn_ratchet_tree_blob_by_sha256(
        &self,
        blob_sha256: &[u8; 32],
        reason: &str,
        cancel_active_custody: bool,
    ) -> AccountResult<()> {
        Ok(self.session.condemn_ratchet_tree_blob_by_sha256(
            blob_sha256,
            reason,
            cancel_active_custody,
        )?)
    }

    pub fn condemn_ratchet_tree_blob_by_commit(
        &self,
        group_id: &GroupId,
        commit_id: &cgka_traits::MessageId,
        reason: &str,
        cancel_active_custody: bool,
    ) -> AccountResult<()> {
        Ok(self.session.condemn_ratchet_tree_blob_by_commit(
            group_id,
            commit_id,
            reason,
            cancel_active_custody,
        )?)
    }

    pub fn record_ratchet_tree_blob_verification(
        &self,
        blob_sha256: &[u8; 32],
        verified_at: u64,
    ) -> AccountResult<()> {
        Ok(self
            .session
            .record_ratchet_tree_blob_verification(blob_sha256, verified_at)?)
    }

    pub fn schedule_ratchet_tree_blob_retry(
        &self,
        blob_sha256: &[u8; 32],
        repair_attempts: u32,
        next_retry_at: u64,
    ) -> AccountResult<()> {
        Ok(self.session.schedule_ratchet_tree_blob_retry(
            blob_sha256,
            repair_attempts,
            next_retry_at,
        )?)
    }

    pub fn finish_or_retry_ratchet_tree_blob_delete(
        &self,
        blob_sha256: &[u8; 32],
        remaining_locators: &[RatchetTreeLocator],
        delete_attempts: u32,
        next_retry_at: Option<u64>,
    ) -> AccountResult<()> {
        Ok(self.session.finish_or_retry_ratchet_tree_blob_delete(
            blob_sha256,
            remaining_locators,
            delete_attempts,
            next_retry_at,
        )?)
    }

    pub fn reconcile_ratchet_tree_custody(
        &self,
        now: u64,
    ) -> AccountResult<RatchetTreeCustodyReconcileSummary> {
        Ok(self.session.reconcile_ratchet_tree_custody(now)?)
    }

    pub fn list_expired_ratchet_tree_invitations(
        &self,
        group_id: Option<&GroupId>,
    ) -> AccountResult<Vec<RatchetTreeInviteCustodyRecord>> {
        Ok(self
            .session
            .list_expired_ratchet_tree_invitations(group_id)?)
    }

    pub fn ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
    ) -> AccountResult<Option<RatchetTreeInviteCustodyRecord>> {
        Ok(self.session.ratchet_tree_invite_custody(custody_id)?)
    }

    pub fn list_ratchet_tree_invite_custody(
        &self,
        group_id: Option<&GroupId>,
        state: Option<RatchetTreeInviteCustodyState>,
    ) -> AccountResult<Vec<RatchetTreeInviteCustodyRecord>> {
        Ok(self
            .session
            .list_ratchet_tree_invite_custody(group_id, state)?)
    }

    pub fn dismiss_expired_ratchet_tree_invitation(&self, custody_id: &str) -> AccountResult<()> {
        Ok(self
            .session
            .dismiss_expired_ratchet_tree_invitation(custody_id)?)
    }

    pub fn ratchet_tree_custody_policy(&self) -> RatchetTreeCustodyPolicy {
        self.session.ratchet_tree_custody_policy()
    }

    pub fn set_ratchet_tree_custody_policy(&mut self, policy: RatchetTreeCustodyPolicy) {
        self.session.set_ratchet_tree_custody_policy(policy);
    }
}
