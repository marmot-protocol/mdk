//! KeyPackage lifecycle: catch-up planning, preparation, publication,
//! rotation, retry, expiry sweeps, and slot withdrawal.

use super::*;

/// Controls whether KeyPackage publication may stage fresh private material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyPackagePreparationMode {
    /// Reuse a usable staged replacement, or stage fresh private material if
    /// none is staged or the staged replacement is obsolete.
    PrepareIfNeeded,
    /// Publish only an already-staged, non-obsolete replacement; return
    /// `Ok(None)` without staging fresh private material otherwise.
    PreparedOnly,
}

/// Result of evaluating KeyPackage catch-up readiness and its earliest future
/// timed deadline across all supported ciphersuites from a single wall-clock
/// sample and lifecycle snapshot (mdk#2923, mdk#3265).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyPackageCatchUpPlan {
    /// Whether at least one active eligible suite owes a catch-up sync now.
    pub owed: bool,
    /// Earliest strictly future time at which an eligible suite will next
    /// become due by time alone (`refresh_at`, publication + 7 days,
    /// `current_not_after`, or a dwelling secondary suite's dwell end).
    pub next_due: Option<Timestamp>,
    /// `true` when at least one secondary suite's device-group leaf could not
    /// be read (for example an unhydrated device group), so callers must keep
    /// any earlier already-armed deadline and arm a bounded retry alongside
    /// `next_due`.
    pub incomplete: bool,
}

/// Single-snapshot result of evaluating KeyPackage catch-up readiness and
/// timed deadlines across all supported ciphersuites (mdk#2923, mdk#3265).
struct KeyPackageCatchUpPlanSnapshot {
    owed: bool,
    earliest_future: Option<Timestamp>,
    earliest_any: Option<Timestamp>,
    incomplete: bool,
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    fn derive_suite_slot_hex(primary_slot_hex: &str, ciphersuite: u16) -> AccountResult<String> {
        let bytes = hex::decode(primary_slot_hex)
            .ok()
            .filter(|bytes| bytes.len() == 32 && primary_slot_hex == hex::encode(bytes.as_slice()));
        let Some(slot_id) = bytes.and_then(|bytes| DeviceSlotId::try_from(bytes).ok()) else {
            return Err(KeyPackagePublishError::unexposed(
                "primary key package slot is unavailable or not canonical hex",
            )
            .into());
        };
        Ok(hex::encode(derive_suite_slot(&slot_id, ciphersuite)))
    }

    fn primary_lifecycle_advertises_ciphersuite(
        &self,
        primary: Option<&KeyPackageLifecycleState>,
        ciphersuite: u16,
    ) -> bool {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            return true;
        }
        let Some(primary) = primary else {
            return false;
        };
        !primary.stable_slot_id.is_empty()
            && primary.authored_event_id.is_some()
            && !self.current_publication_superseded_for(DEFAULT_CIPHERSUITE_ID, primary)
            && primary.current_key_package.as_ref().is_some_and(|kp| {
                self.session
                    .key_package_metadata(kp)
                    .is_ok_and(|meta| meta.advertised_ciphersuites.contains(&ciphersuite))
            })
    }

    fn primary_advertises_ciphersuite(&self, ciphersuite: u16) -> AccountResult<bool> {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            return Ok(true);
        }
        let primary = self
            .session
            .key_package_lifecycle_for(DEFAULT_CIPHERSUITE_ID)?;
        Ok(self.primary_lifecycle_advertises_ciphersuite(primary.as_ref(), ciphersuite))
    }

    pub(super) fn secondary_publish_permitted(&mut self, ciphersuite: u16) -> AccountResult<bool> {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            return Ok(true);
        }
        Ok(self.primary_advertises_ciphersuite(ciphersuite)?
            && self.secondary_ciphersuite_advertised_in_device_group(ciphersuite)?)
    }

    fn ensure_key_package_slot_ready_for_publish(
        &mut self,
        ciphersuite: u16,
        key_package_ref: &[u8],
    ) -> AccountResult<()> {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            self.ensure_key_package_announced(key_package_ref)
        } else if self.secondary_publish_permitted(ciphersuite)? {
            Ok(())
        } else {
            Err(AccountError::KeyPackageAnnouncementPending)
        }
    }

    fn key_package_slot_ready_for_fanout(
        &mut self,
        ciphersuite: u16,
        key_package_ref: &[u8],
    ) -> AccountResult<bool> {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            self.key_package_announced(key_package_ref)
        } else {
            self.secondary_publish_permitted(ciphersuite)
        }
    }

    /// Why [`Self::republish_key_package`] publishes a fresh KeyPackage
    /// instead of the current one, if it does for a reason the current
    /// lifecycle shows.
    pub(super) fn current_key_package_republish_fallback_for(
        &self,
        ciphersuite: u16,
        lifecycle: &KeyPackageLifecycleState,
    ) -> Option<&'static str> {
        current_key_package_republish_blocker(lifecycle, self.wall_clock.now())
            .or_else(|| {
                lifecycle
                    .current_key_package
                    .as_ref()
                    .is_some_and(|current| {
                        !self.advertises_current_capabilities_for(ciphersuite, current)
                    })
                    .then_some("advertised_capabilities_changed")
            })
            .or_else(|| {
                self.current_publication_superseded_for(ciphersuite, lifecycle)
                    .then_some("slot_publication_superseded")
            })
            .or_else(|| {
                lifecycle
                    .current_key_package_ref
                    .as_deref()
                    .is_some_and(|kp_ref| self.key_package_wrap_key_predates_group_forget(kp_ref))
                    .then_some("wrap_key_predates_group_forget")
            })
    }

    pub(super) fn current_key_package_republish_fallback(
        &self,
        lifecycle: &KeyPackageLifecycleState,
    ) -> Option<&'static str> {
        self.current_key_package_republish_fallback_for(DEFAULT_CIPHERSUITE_ID, lifecycle)
    }

    /// Re-send the exact current durable authored KeyPackage event to the
    /// current authoritative publication targets without staging a replacement.
    ///
    /// When no usable current package or signed artifact exists, this falls back to
    /// [`Self::publish_fresh_key_package`].
    pub async fn republish_key_package(&mut self) -> AccountResult<KeyPackage> {
        self.republish_key_package_for(DEFAULT_CIPHERSUITE_ID).await
    }

    /// Re-send the exact current durable authored KeyPackage event for
    /// `ciphersuite`, falling back to [`Self::publish_fresh_key_package_for`].
    pub async fn republish_key_package_for(
        &mut self,
        ciphersuite: u16,
    ) -> AccountResult<KeyPackage> {
        self.ensure_key_package_slot_not_withdrawn()?;
        let Some(mut lifecycle) = self.session.key_package_lifecycle_for(ciphersuite)? else {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "republish_key_package",
                ciphersuite,
                fallback_reason = "no_lifecycle_state",
                "no republishable current key package artifact; falling back to fresh publication"
            );
            return self.publish_fresh_key_package_for(ciphersuite).await;
        };
        if lifecycle.pending_replacement.is_some() {
            return Err(AccountError::KeyPackageRotationInProgress);
        }
        if lifecycle.stable_slot_id.is_empty() {
            return Err(KeyPackagePublishError::unexposed(
                "key package lifecycle is migration-blocked because the stable replaceable-event slot is unavailable",
            )
            .into());
        }
        if let Some(fallback_reason) =
            self.current_key_package_republish_fallback_for(ciphersuite, &lifecycle)
        {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "republish_key_package",
                ciphersuite,
                fallback_reason,
                "no republishable current key package artifact; falling back to fresh publication"
            );
            return self.publish_fresh_key_package_for(ciphersuite).await;
        }

        tracing::debug!(
            target: TRACE_TARGET,
            method = "republish_key_package",
            ciphersuite,
            endpoint_count = self.routing.key_package_endpoints().len(),
            "republishing current key package"
        );

        let endpoints = self.routing.key_package_endpoints();
        merge_republish_publication_targets(&mut lifecycle.publication_targets, &endpoints);
        if endpoints.is_empty() {
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
            return Err(KeyPackagePublishError::unexposed(
                "no KeyPackage publication endpoints are configured",
            )
            .into());
        }

        let artifact = lifecycle
            .authored_signed_event
            .as_ref()
            .expect("checked by republish blocker");
        let key_package = lifecycle
            .current_key_package
            .as_ref()
            .expect("checked by republish blocker");
        self.ensure_key_package_slot_ready_for_publish(
            ciphersuite,
            lifecycle
                .current_key_package_ref
                .as_deref()
                .expect("checked by republish blocker"),
        )?;

        lifecycle.phase = cgka_traits::MaintenancePhase::Fanout;
        self.session
            .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
        let publication = KeyPackagePublication {
            account_id: self.session.self_id(),
            key_package: key_package.clone(),
            slot_id: lifecycle.stable_slot_id.clone(),
            created_at: artifact.created_at,
            endpoints,
        };
        match self
            .key_packages
            .publish_prepared_key_package(&publication, artifact)
            .await
        {
            Ok(receipt) => {
                note_key_package_attempt(
                    &mut lifecycle.publication_targets,
                    &publication.endpoints,
                    Some(&receipt),
                    self.wall_clock.now(),
                );
                if receipt.accepted.is_empty() {
                    lifecycle.phase = cgka_traits::MaintenancePhase::Retry;
                    self.session
                        .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
                    return Err(KeyPackagePublishError::exposed(
                        "no KeyPackage relay acknowledged the republication",
                    )
                    .into());
                }
                lifecycle.phase = publication_phase(&lifecycle.publication_targets);
                self.session
                    .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
                Ok(publication.key_package)
            }
            Err(error) if error.artifact_unusable && may_replace_unusable_artifact(&lifecycle) => {
                self.replace_unusable_current_artifact_for(ciphersuite, &mut lifecycle)?;
                self.publish_fresh_key_package_for(ciphersuite).await
            }
            Err(error) => {
                note_key_package_attempt(
                    &mut lifecycle.publication_targets,
                    &publication.endpoints,
                    None,
                    self.wall_clock.now(),
                );
                lifecycle.phase = if error.externally_exposed {
                    cgka_traits::MaintenancePhase::Fanout
                } else {
                    cgka_traits::MaintenancePhase::Retry
                };
                self.session
                    .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
                Err(error.into())
            }
        }
    }

    /// The publisher refused the current signed event as unusable, so it is
    /// never resent. Make the current KeyPackage due for replacement now; the
    /// replacement is a freshly signed event in the same slot (D8).
    fn replace_unusable_current_artifact_for(
        &mut self,
        ciphersuite: u16,
        lifecycle: &mut KeyPackageLifecycleState,
    ) -> AccountResult<()> {
        tracing::info!(
            target: TRACE_TARGET,
            method = "replace_unusable_current_artifact",
            ciphersuite,
            "replacing a current key package the publisher can no longer send"
        );
        lifecycle.unusable_artifact_replaced_by = Some(KEY_PACKAGE_SIGNING_BUILD.into());
        lifecycle.refresh_at = Some(self.wall_clock.now());
        lifecycle.phase = cgka_traits::MaintenancePhase::Retry;
        self.session
            .put_key_package_lifecycle_for(ciphersuite, lifecycle)?;
        Ok(())
    }

    /// Stage the exact next KeyPackage and authored publication bytes without
    /// performing any network I/O.
    ///
    /// This is the durable local-readiness boundary for generated accounts:
    /// callers may return the identity only after this succeeds, then resume
    /// [`Self::publish_fresh_key_package`] later with the same persisted
    /// private material and signed artifact.
    pub async fn prepare_fresh_key_package(
        &mut self,
        endpoints: Vec<TransportEndpoint>,
    ) -> AccountResult<KeyPackage> {
        self.prepare_fresh_key_package_for(DEFAULT_CIPHERSUITE_ID, endpoints)
            .await
    }

    /// Stage the exact next KeyPackage and authored publication bytes for
    /// `ciphersuite` without performing any network I/O.
    pub async fn prepare_fresh_key_package_for(
        &mut self,
        ciphersuite: u16,
        endpoints: Vec<TransportEndpoint>,
    ) -> AccountResult<KeyPackage> {
        Ok(self
            .prepare_key_package_replacement_for(
                ciphersuite,
                endpoints,
                false,
                KeyPackagePreparationMode::PrepareIfNeeded,
            )
            .await?
            .expect("PrepareIfNeeded always stages a KeyPackage"))
    }

    /// [`Self::prepare_fresh_key_package`]. With `supersede_pending`, a
    /// pending replacement the publisher refused as unusable is superseded by
    /// a newly generated one even when its generator revision is current, and
    /// this build's one such replacement is spent.
    pub(super) async fn prepare_key_package_replacement(
        &mut self,
        endpoints: Vec<TransportEndpoint>,
        supersede_pending: bool,
    ) -> AccountResult<KeyPackage> {
        Ok(self
            .prepare_key_package_replacement_for(
                DEFAULT_CIPHERSUITE_ID,
                endpoints,
                supersede_pending,
                KeyPackagePreparationMode::PrepareIfNeeded,
            )
            .await?
            .expect("PrepareIfNeeded always stages a KeyPackage"))
    }

    async fn prepare_key_package_replacement_for(
        &mut self,
        ciphersuite: u16,
        endpoints: Vec<TransportEndpoint>,
        supersede_pending: bool,
        mode: KeyPackagePreparationMode,
    ) -> AccountResult<Option<KeyPackage>> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "prepare_fresh_key_package",
            ciphersuite,
            endpoint_count = endpoints.len(),
            "preparing fresh key package for later publication"
        );
        self.ensure_key_package_slot_not_withdrawn()?;
        let now = self.wall_clock.now();
        if mode == KeyPackagePreparationMode::PreparedOnly
            && !self.has_prepared_replacement_at(ciphersuite, now)?
        {
            return Ok(None);
        }
        // A KeyPackage staged while this device's tag signature key is due
        // would go out untagged once the key is set (mdk#2628 3.1d), so it
        // waits for the key, as publication waits for its announcement.
        if !self.device_tag_key_settled()? {
            return Err(AccountError::KeyPackageAnnouncementPending);
        }
        let (mut lifecycle, primary_slot_withdrawn_at) = if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            let lifecycle = match self.session.key_package_lifecycle_for(ciphersuite)? {
                Some(state) => state,
                None => {
                    let stable_slot_id = self
                        .key_packages
                        .legacy_slot_id(&self.session.self_id())?
                        .ok_or_else(|| {
                            KeyPackagePublishError::unexposed(
                                "key package slot is uninitialized; provision a durable slot before publication",
                            )
                        })?;
                    KeyPackageLifecycleState::slot_only(stable_slot_id)
                }
            };
            (lifecycle, None)
        } else {
            if !self.secondary_publish_permitted(ciphersuite)? {
                return Err(AccountError::KeyPackageAnnouncementPending);
            }
            let primary = self
                .session
                .key_package_lifecycle_for(DEFAULT_CIPHERSUITE_ID)?
                .ok_or(AccountError::KeyPackageAnnouncementPending)?;
            let expected_slot = Self::derive_suite_slot_hex(&primary.stable_slot_id, ciphersuite)?;
            let lifecycle = match self.session.key_package_lifecycle_for(ciphersuite)? {
                Some(mut state) => {
                    if state.stable_slot_id.is_empty() {
                        state.stable_slot_id = expected_slot;
                    } else if state.stable_slot_id != expected_slot {
                        return Err(KeyPackagePublishError::unexposed(
                            "secondary key package lifecycle slot does not match derived slot",
                        )
                        .into());
                    }
                    state
                }
                None => KeyPackageLifecycleState::slot_only(expected_slot),
            };
            (lifecycle, effective_slot_withdrawn_at(&primary))
        };
        if lifecycle.stable_slot_id.is_empty() {
            return Err(KeyPackagePublishError::unexposed(
                "key package lifecycle is migration-blocked because the stable replaceable-event slot is unavailable",
            )
            .into());
        }

        if supersede_pending
            || lifecycle
                .pending_replacement
                .as_ref()
                .is_none_or(|pending| {
                    self.pending_replacement_obsolete_for(ciphersuite, &lifecycle, pending, now)
                })
        {
            if mode == KeyPackagePreparationMode::PreparedOnly {
                return Ok(None);
            }
            if endpoints.is_empty() {
                return Err(KeyPackagePublishError::unexposed(
                    "no KeyPackage publication endpoints are configured",
                )
                .into());
            }
            // Newer than every publication in the slot, a foreign one
            // included, and than its withdrawal: relays drop anything up to
            // that.
            let superseded_through = self.slot_superseded_through_signable_for(ciphersuite, now);
            let created_at = Timestamp(
                slot_authorship_floor(&lifecycle)
                    .into_iter()
                    .chain(primary_slot_withdrawn_at)
                    .chain(superseded_through)
                    .max()
                    .map(|previous| previous.0.saturating_add(1))
                    .unwrap_or(now.0)
                    .max(now.0),
            );
            if created_at.0 > now.0.saturating_add(KEY_PACKAGE_MAX_FUTURE_SKEW_SECS) {
                lifecycle.phase = cgka_traits::MaintenancePhase::ClockSkewBlocked;
                self.session
                    .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
                return Err(AccountError::ClockSkewBlocked);
            }
            let refresh_after = self
                .entropy
                .sample_inclusive(KEY_PACKAGE_REFRESH_MIN_SECS, KEY_PACKAGE_REFRESH_MAX_SECS);
            if supersede_pending {
                // Recorded with the replacement it pays for, so a restart
                // between the two can neither repeat nor lose it.
                lifecycle.unusable_artifact_replaced_by = Some(KEY_PACKAGE_SIGNING_BUILD.into());
            }
            self.session.stage_key_package_replacement_for(
                ciphersuite,
                &mut lifecycle,
                created_at,
                refresh_after,
                endpoints.into_iter().map(new_fanout_target).collect(),
            )?;
        } else if let Some(pending) = lifecycle.pending_replacement.as_mut()
            && merge_republish_publication_targets(&mut pending.targets, &endpoints)
        {
            // Keep the exact durable signed KeyPackage and private material
            // when the account's write relays change before promotion (mdk#3747).
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
        }

        if let Some(pending) = lifecycle.pending_replacement.as_mut()
            && pending.signed_event.is_none()
        {
            let active_endpoints = active_pending_endpoints(&pending.targets)?;
            let publication = KeyPackagePublication {
                account_id: self.session.self_id(),
                key_package: pending.key_package.clone(),
                slot_id: lifecycle.stable_slot_id.clone(),
                created_at: pending.authored_created_at,
                endpoints: active_endpoints,
            };
            pending.signed_event = Some(self.key_packages.prepare_key_package(publication).await?);
            // Exact signed bytes are durable before the first network call.
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
        }

        Ok(Some(
            lifecycle
                .pending_replacement
                .expect("prepared replacement exists")
                .key_package,
        ))
    }

    pub async fn publish_fresh_key_package(&mut self) -> AccountResult<KeyPackage> {
        self.publish_fresh_key_package_for(DEFAULT_CIPHERSUITE_ID)
            .await
    }

    /// Retry publication of an already-staged, non-obsolete primary KeyPackage
    /// replacement without staging fresh private material. Returns `Ok(None)`
    /// when no usable prepared replacement is staged (including if it expired
    /// before preparation ran).
    pub async fn publish_prepared_key_package(&mut self) -> AccountResult<Option<KeyPackage>> {
        self.publish_prepared_key_package_for(DEFAULT_CIPHERSUITE_ID)
            .await
    }

    /// Stage and publish a fresh KeyPackage for `ciphersuite` into its slot.
    pub async fn publish_fresh_key_package_for(
        &mut self,
        ciphersuite: u16,
    ) -> AccountResult<KeyPackage> {
        Ok(self
            .publish_key_package_for_mode(ciphersuite, KeyPackagePreparationMode::PrepareIfNeeded)
            .await?
            .expect("PrepareIfNeeded always prepares a KeyPackage"))
    }

    /// Retry publication of an already-staged, non-obsolete KeyPackage
    /// replacement for `ciphersuite` without staging fresh private material.
    /// Returns `Ok(None)` when no usable prepared replacement is staged.
    pub async fn publish_prepared_key_package_for(
        &mut self,
        ciphersuite: u16,
    ) -> AccountResult<Option<KeyPackage>> {
        self.publish_key_package_for_mode(ciphersuite, KeyPackagePreparationMode::PreparedOnly)
            .await
    }

    pub(super) async fn publish_key_package_for_mode(
        &mut self,
        ciphersuite: u16,
        mode: KeyPackagePreparationMode,
    ) -> AccountResult<Option<KeyPackage>> {
        tracing::debug!(
            target: TRACE_TARGET,
            method = "publish_fresh_key_package",
            ciphersuite,
            endpoint_count = self.routing.key_package_endpoints().len(),
            "publishing fresh key package"
        );
        let endpoints = self.routing.key_package_endpoints();
        let mut supersede_pending = false;
        let mut lifecycle = loop {
            if self
                .prepare_key_package_replacement_for(
                    ciphersuite,
                    endpoints.clone(),
                    supersede_pending,
                    mode,
                )
                .await?
                .is_none()
            {
                return Ok(None);
            }
            let mut lifecycle = self
                .session
                .key_package_lifecycle_for(ciphersuite)?
                .expect("prepared lifecycle is durable");
            // Promotion clears the marker, so move an old record's marker first.
            lifecycle.migrate_legacy_consumption_marker();

            let pending = lifecycle
                .pending_replacement
                .as_mut()
                .expect("pending replacement exists");
            // An asynchronous signer may have returned after the package expired.
            // The next preparation replaces it and runs the announcement gate again.
            if pending.not_after <= self.wall_clock.now() {
                return Err(KeyPackagePublishError::unexposed(
                    "the prepared KeyPackage expired before publication",
                )
                .into());
            }
            // Primary waits for its roster announcement; secondary waits for
            // primary advertisement and device-group leaf capability advertisement.
            self.ensure_key_package_slot_ready_for_publish(ciphersuite, &pending.key_package_ref)?;
            let artifact = pending
                .signed_event
                .as_ref()
                .expect("prepared replacement has an exact signed event");
            let attempt_endpoints = active_pending_endpoints(&pending.targets)?;
            let publication = KeyPackagePublication {
                account_id: self.session.self_id(),
                key_package: pending.key_package.clone(),
                slot_id: lifecycle.stable_slot_id.clone(),
                created_at: artifact.created_at,
                endpoints: attempt_endpoints,
            };
            let result = self
                .key_packages
                .publish_prepared_key_package(&publication, artifact)
                .await;
            // The publisher will never send these signed bytes, for example
            // because an earlier build signed them under rules this one no
            // longer accepts (D8). Supersede the replacement with one signed
            // now; the old one stays retained with its event id, since an
            // earlier build may have sent it. A build does this at most once,
            // so a publisher that refuses its own artifacts cannot mint a
            // bundle per attempt. Paused maintenance only finishes prepared
            // work, so it leaves the replacement for resume.
            if result.as_ref().is_err_and(|error| error.artifact_unusable)
                && mode == KeyPackagePreparationMode::PrepareIfNeeded
                && !self.maintenance_is_paused()
                && may_replace_unusable_artifact(&lifecycle)
            {
                tracing::info!(
                    target: TRACE_TARGET,
                    method = "publish_fresh_key_package",
                    ciphersuite,
                    "superseding a key package replacement the publisher can no longer send"
                );
                supersede_pending = true;
                continue;
            }
            let failure = match &result {
                Ok(receipt) if receipt.accepted.is_empty() => Some("ambiguous_exposure"),
                Ok(_) => None,
                Err(error) if error.artifact_unusable => Some(KEY_PACKAGE_ARTIFACT_UNUSABLE),
                Err(error) if error.externally_exposed => Some("ambiguous_exposure"),
                Err(_) => Some("publish_failed"),
            };
            let pending = lifecycle
                .pending_replacement
                .as_mut()
                .expect("pending replacement exists");
            if let Some(code) = failure {
                pending.attempt_count = pending.attempt_count.saturating_add(1);
                pending.last_failure_code = Some(code.into());
            }
            note_key_package_attempt(
                &mut pending.targets,
                &publication.endpoints,
                result.as_ref().ok(),
                self.wall_clock.now(),
            );
            if failure.is_none() {
                break lifecycle;
            }
            lifecycle.phase = MaintenancePhase::Retry;
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
            return Err(result
                .err()
                .unwrap_or_else(|| {
                    KeyPackagePublishError::exposed(
                        "no KeyPackage relay acknowledged the replacement",
                    )
                })
                .into());
        };

        let replacement = lifecycle
            .pending_replacement
            .take()
            .expect("published replacement exists");
        let artifact = replacement
            .signed_event
            .expect("published replacement has an exact signed event");
        let previous_was_consumed = lifecycle.current_key_package_ref.is_some()
            && lifecycle.current_key_package_ref == lifecycle.last_consumed_key_package_ref;
        // Inviters may still hold a replaced publication, so its private
        // material outlives this confirmed replacement by the grace period,
        // consumed or not (mdk#2344). That includes unconsumed pending
        // replacements superseded before any was confirmed; a consumed one
        // keeps the grace period it started when it was superseded.
        let confirmed_at = self.wall_clock.now();
        let mut retired = Vec::new();
        lifecycle.retained_private_material.retain_mut(|material| {
            if material.awaiting_confirmed_replacement {
                material.awaiting_confirmed_replacement = false;
                if !material.consumed {
                    material.replaced_at = confirmed_at;
                }
            }
            if material.delete_at() <= confirmed_at {
                retired.push(material.key_package.clone());
                return false;
            }
            true
        });
        if let Some(key_package) = lifecycle.current_key_package.take() {
            match (
                lifecycle.current_key_package_ref.take(),
                lifecycle.current_not_after,
            ) {
                (_, Some(not_after)) if not_after <= confirmed_at => retired.push(key_package),
                (Some(key_package_ref), Some(not_after)) => lifecycle
                    .retained_private_material
                    .push(RetainedKeyPackagePrivateMaterial {
                        key_package,
                        key_package_ref,
                        not_after,
                        replaced_at: confirmed_at,
                        consumed: previous_was_consumed,
                        authored_event_id: lifecycle.authored_event_id.take(),
                        awaiting_confirmed_replacement: false,
                    }),
                // Without a lifetime there is no deletion bound to retain it
                // under.
                _ if previous_was_consumed => retired.push(key_package),
                _ => {}
            }
        }
        lifecycle.current_key_package = Some(replacement.key_package.clone());
        lifecycle.current_key_package_ref = Some(replacement.key_package_ref);
        lifecycle.current_not_before = Some(replacement.not_before);
        lifecycle.current_not_after = Some(replacement.not_after);
        lifecycle.authored_event_id = Some(artifact.id.clone());
        lifecycle.authored_event_created_at = Some(artifact.created_at);
        if !withdrawn_with_slot(&lifecycle, artifact.created_at) {
            lifecycle.slot_withdrawn_at = None;
            lifecycle.slot_withdrawal_pending_at = None;
        }
        self.note_slot_publication_for(ciphersuite, artifact.created_at);
        lifecycle.authored_signed_event = Some(artifact);
        lifecycle.publication_targets = replacement.targets;
        lifecycle.refresh_at = Some(replacement.refresh_at);
        lifecycle.phase = publication_phase(&lifecycle.publication_targets);
        lifecycle.upgrade_rotation_recorded = true;
        lifecycle.generation_revision = replacement.generation_revision;
        // A Welcome can consume the replacement before its acknowledgement,
        // which makes the new current package due for replacement in turn.
        lifecycle.last_consumed_key_package_ref = replacement
            .consumed_at
            .and_then(|_| lifecycle.current_key_package_ref.clone());
        lifecycle.last_consumed_at = replacement.consumed_at;
        self.session
            .promote_key_package_lifecycle_for(ciphersuite, &retired, &lifecycle)?;
        self.consumed_key_package_replacement_due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(suite, _), _| *suite != ciphersuite);
        Ok(Some(replacement.key_package))
    }

    pub fn key_package_maintenance_status(
        &self,
    ) -> AccountResult<Option<KeyPackageLifecycleState>> {
        self.key_package_maintenance_status_for(DEFAULT_CIPHERSUITE_ID)
    }

    pub fn key_package_maintenance_status_for(
        &self,
        ciphersuite: u16,
    ) -> AccountResult<Option<KeyPackageLifecycleState>> {
        Ok(self.session.key_package_lifecycle_for(ciphersuite)?)
    }

    pub fn durably_owned_key_packages(&self) -> AccountResult<Vec<KeyPackage>> {
        Ok(self.session.durably_owned_key_packages()?)
    }

    /// [`Self::durably_owned_key_packages`] with how long the list holds while
    /// nothing writes (mdk#3273).
    pub fn durably_owned_key_packages_with_validity(
        &self,
    ) -> AccountResult<cgka_engine::key_package::OwnedKeyPackages> {
        Ok(self.session.durably_owned_key_packages_with_validity()?)
    }

    /// Whether `ciphersuite` already has a non-obsolete prepared replacement
    /// staged for publication retry, so retrying its exact bytes does not
    /// prepare fresh private material while maintenance is paused.
    pub fn has_prepared_key_package_replacement_for(
        &self,
        ciphersuite: u16,
    ) -> AccountResult<bool> {
        self.has_prepared_replacement_at(ciphersuite, self.wall_clock.now())
    }

    fn has_prepared_replacement_at(&self, ciphersuite: u16, now: Timestamp) -> AccountResult<bool> {
        Ok(self
            .session
            .key_package_lifecycle_for(ciphersuite)?
            .is_some_and(|lifecycle| {
                lifecycle
                    .pending_replacement
                    .as_ref()
                    .is_some_and(|pending| {
                        !self.pending_replacement_obsolete_for(
                            ciphersuite,
                            &lifecycle,
                            pending,
                            now,
                        )
                    })
            }))
    }

    /// Whether account activation owes a generator-policy upgrade. A pending
    /// replacement owns the work until ACK; its revision prevents regenerating
    /// on every retry while the acknowledged current revision is still old.
    pub fn key_package_generation_upgrade_due(&self) -> AccountResult<bool> {
        let lifecycles = self.session.key_package_lifecycles()?;
        for ciphersuite in self.session.supported_ciphersuite_ids() {
            if let Some(lifecycle) = lifecycles.get(&ciphersuite) {
                let due = lifecycle.pending_replacement.as_ref().map_or_else(
                    || {
                        lifecycle.current_key_package.is_some()
                            && lifecycle.generation_revision < KEY_PACKAGE_GENERATION_REVISION
                    },
                    |pending| pending.generation_revision < KEY_PACKAGE_GENERATION_REVISION,
                );
                if due {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether account activation should replace the acknowledged primary
    /// KeyPackage because it leaves out a ciphersuite this device operates,
    /// as one from a build that ran only `0x0001` does. The other suites'
    /// KeyPackages wait for the primary to advertise them, so a device with
    /// no device group would otherwise stay unreachable in them until the
    /// next maintenance pass. A device with a device group is left to
    /// maintenance: its new suite's first KeyPackage waits for siblings to
    /// learn the suite anyway, and replacing the primary at once would put
    /// an announcement Commit into the device group while siblings that
    /// upgraded at the same time do the same. A pending replacement already
    /// owns the work.
    pub fn primary_key_package_refresh_due_on_open(&self) -> AccountResult<bool> {
        if self.key_package_announcement_group.is_some() {
            return Ok(false);
        }
        let Some(lifecycle) = self
            .session
            .key_package_lifecycle_for(DEFAULT_CIPHERSUITE_ID)?
        else {
            return Ok(false);
        };
        let Some(current) = lifecycle
            .current_key_package
            .as_ref()
            .filter(|_| lifecycle.pending_replacement.is_none())
        else {
            return Ok(false);
        };
        let Ok(metadata) = self.session.key_package_metadata(current) else {
            return Ok(false);
        };
        Ok(self
            .session
            .supported_ciphersuite_ids()
            .into_iter()
            .any(|suite| !metadata.advertised_ciphersuites.contains(&suite)))
    }

    /// When a consumed current KeyPackage for `ciphersuite` becomes due for
    /// automatic replacement after its post-Welcome jitter window, or `None`
    /// when the current package has not been consumed.
    pub(super) fn consumed_key_package_replacement_due_at(
        &self,
        ciphersuite: u16,
        lifecycle: &KeyPackageLifecycleState,
        now: Timestamp,
    ) -> Option<Timestamp> {
        let current_ref = lifecycle.current_key_package_ref.as_ref()?;
        if lifecycle.last_consumed_key_package_ref.as_ref() != Some(current_ref) {
            return None;
        }
        if self.maintenance_timing.contention_jitter_max.is_zero() {
            return Some(now);
        }
        let key = (ciphersuite, current_ref.clone());
        let mut due_map = self
            .consumed_key_package_replacement_due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&due_at) = due_map.get(&key) {
            return Some(due_at);
        }
        due_map.retain(|(suite, _), _| *suite != ciphersuite);
        let base = lifecycle
            .last_consumed_at
            .map_or(now, |consumed_at| consumed_at.min(now));
        let delay = self.entropy.sample_inclusive(
            KEY_PACKAGE_CONSUMED_REPLACEMENT_JITTER_MIN_SECS,
            KEY_PACKAGE_CONSUMED_REPLACEMENT_JITTER_MAX_SECS,
        );
        let due_at = Timestamp(base.0.saturating_add(delay));
        due_map.insert(key, due_at);
        Some(due_at)
    }

    fn lifecycle_needs_key_package_preparation_for(
        &self,
        ciphersuite: u16,
        lifecycle: Option<&KeyPackageLifecycleState>,
        now: Timestamp,
    ) -> bool {
        match lifecycle {
            None => true,
            Some(lifecycle) => match lifecycle.pending_replacement.as_ref() {
                Some(pending) => {
                    self.pending_replacement_obsolete_for(ciphersuite, lifecycle, pending, now)
                        || pending.signed_event.is_none()
                }
                None => {
                    self.consumed_key_package_replacement_due_at(ciphersuite, lifecycle, now)
                        .is_some_and(|due_at| due_at <= now)
                        || self.current_key_package_replacement_due_for(ciphersuite, lifecycle, now)
                }
            },
        }
    }

    /// Whether the KeyPackage slot for `ciphersuite` needs a fresh replacement
    /// staged or an unsigned pending replacement signed before it can be
    /// announced or published, regardless of whether writable routes are
    /// currently configured.
    pub(super) fn key_package_preparation_due_for(&self, ciphersuite: u16) -> AccountResult<bool> {
        if !self.primary_advertises_ciphersuite(ciphersuite)? {
            return Ok(false);
        }
        let now = self.wall_clock.now();
        let lifecycle = self.session.key_package_lifecycle_for(ciphersuite)?;
        Ok(self.lifecycle_needs_key_package_preparation_for(ciphersuite, lifecycle.as_ref(), now))
    }

    pub fn key_package_network_maintenance_due(&self) -> AccountResult<bool> {
        for ciphersuite in self.session.supported_ciphersuite_ids() {
            if self.key_package_network_maintenance_due_for(ciphersuite)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn key_package_network_maintenance_due_for(&self, ciphersuite: u16) -> AccountResult<bool> {
        if self.key_package_slot_withdrawn {
            return Ok(false);
        }
        if !self.primary_advertises_ciphersuite(ciphersuite)? {
            return Ok(false);
        }
        let current_endpoints = self.routing.key_package_endpoints();
        if current_endpoints.is_empty() {
            return Ok(false);
        }
        let now = self.wall_clock.now();
        let lifecycle = self.session.key_package_lifecycle_for(ciphersuite)?;
        Ok(
            self.lifecycle_needs_key_package_preparation_for(ciphersuite, lifecycle.as_ref(), now)
                || lifecycle
                    .and_then(|lifecycle| lifecycle.pending_replacement)
                    .is_some_and(|pending| {
                        pending_targets_need_publish(&pending.targets, &current_endpoints, now)
                    }),
        )
    }

    /// Whether the current KeyPackage is due for replacement for any reason
    /// other than a Welcome consuming it: there is none, it has expired, its
    /// weekly refresh is due, the generator policy changed, the capabilities
    /// this client supports changed (`foundation/key-packages.md`, "Refreshing
    /// a slot"), its `0x8014` wrap key predates a local group forget, or the
    /// slot was withdrawn at sign-out or served a foreign publication at least
    /// as new.
    pub(super) fn current_key_package_replacement_due_for(
        &self,
        ciphersuite: u16,
        lifecycle: &KeyPackageLifecycleState,
        now: Timestamp,
    ) -> bool {
        let Some(current) = lifecycle.current_key_package.as_ref() else {
            return true;
        };
        lifecycle.current_key_package_ref.is_none()
            || lifecycle
                .current_not_after
                .is_some_and(|deadline| deadline <= now)
            || key_package_refresh_due(lifecycle, now)
            || self.current_publication_superseded_for(ciphersuite, lifecycle)
            || !lifecycle.upgrade_rotation_recorded
            || lifecycle.generation_revision < KEY_PACKAGE_GENERATION_REVISION
            || !self.advertises_current_capabilities_for(ciphersuite, current)
            || lifecycle
                .current_key_package_ref
                .as_deref()
                .is_some_and(|kp_ref| self.key_package_wrap_key_predates_group_forget(kp_ref))
    }

    /// Whether `pending` must be replaced before it is published: expired,
    /// built by an older generator revision, superseded in the slot (staged
    /// before its withdrawal, or no newer than a foreign publication found
    /// there), its `0x8014` wrap key predates a local group forget, or built
    /// without the capabilities this device now advertises, such as a device
    /// tag once this device tags (mdk#2628 3.1d).
    pub(super) fn pending_replacement_obsolete_for(
        &self,
        ciphersuite: u16,
        lifecycle: &KeyPackageLifecycleState,
        pending: &PendingKeyPackageReplacement,
        now: Timestamp,
    ) -> bool {
        pending.not_after <= now
            || pending.generation_revision < KEY_PACKAGE_GENERATION_REVISION
            || self.slot_publication_superseded_for(
                ciphersuite,
                lifecycle,
                pending.authored_created_at,
            )
            || !self.advertises_current_capabilities_for(ciphersuite, &pending.key_package)
            || self.key_package_wrap_key_predates_group_forget(&pending.key_package_ref)
    }

    pub(super) fn pending_replacement_obsolete(
        &self,
        lifecycle: &KeyPackageLifecycleState,
        pending: &PendingKeyPackageReplacement,
        now: Timestamp,
    ) -> bool {
        self.pending_replacement_obsolete_for(DEFAULT_CIPHERSUITE_ID, lifecycle, pending, now)
    }

    /// Whether `key_package` advertises what one built now for `ciphersuite`
    /// would. A package this device cannot read is left to the other
    /// replacement triggers, so it cannot cause a replacement on every
    /// maintenance tick.
    fn advertises_current_capabilities_for(
        &self,
        ciphersuite: u16,
        key_package: &KeyPackage,
    ) -> bool {
        self.session
            .key_package_advertises_current_capabilities_for(ciphersuite, key_package)
            .unwrap_or(true)
    }

    fn key_package_wrap_key_predates_group_forget(&self, key_package_ref: &[u8]) -> bool {
        use cgka_traits::storage::{GroupStorage as _, KeyPackageBundleStorage as _};
        let cutoff = match self.session.storage.max_group_local_reset_cutoff() {
            Ok(Some(cutoff)) => cutoff,
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "key_package_wrap_key_predates_group_forget",
                    error_kind = cgka_traits::EngineError::Storage(error).privacy_safe_kind(),
                    "failed to read local group reset cutoff while checking KeyPackage staleness"
                );
                return false;
            }
        };
        let wrap_key = match self.session.storage.welcome_wrap_key(key_package_ref) {
            Ok(Some(wrap_key)) => wrap_key,
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "key_package_wrap_key_predates_group_forget",
                    error_kind = cgka_traits::EngineError::Storage(error).privacy_safe_kind(),
                    "failed to read 0x8014 wrap key while checking KeyPackage staleness"
                );
                return false;
            }
        };
        wrap_key.created_at <= cutoff
    }

    pub fn key_package_has_pending_fanout(&self) -> AccountResult<bool> {
        for ciphersuite in self.session.supported_ciphersuite_ids() {
            if self.key_package_has_pending_fanout_for(ciphersuite)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn lifecycle_has_pending_fanout_for(
        &self,
        ciphersuite: u16,
        lifecycle: &KeyPackageLifecycleState,
        now: Timestamp,
        current_endpoints: &[TransportEndpoint],
    ) -> bool {
        let replacement_due =
            self.current_key_package_replacement_due_for(ciphersuite, lifecycle, now);
        !self.current_publication_superseded_for(ciphersuite, lifecycle)
            && !lifecycle
                .current_not_after
                .is_some_and(|deadline| deadline <= now)
            && !lifecycle
                .last_consumed_key_package_ref
                .as_ref()
                .is_some_and(|consumed| {
                    lifecycle.current_key_package_ref.as_ref() == Some(consumed)
                })
            && lifecycle.generation_revision >= KEY_PACKAGE_GENERATION_REVISION
            && lifecycle.authored_signed_event.is_some()
            && lifecycle.publication_targets.iter().any(|target| {
                current_endpoints.contains(&target.endpoint)
                    && target.state != TransportFanoutAttemptState::Accepted
                    && !(replacement_due && is_stale_key_package_replay(target))
            })
    }

    pub fn key_package_has_pending_fanout_for(&self, ciphersuite: u16) -> AccountResult<bool> {
        if self.key_package_slot_withdrawn {
            return Ok(false);
        }
        if !self.primary_advertises_ciphersuite(ciphersuite)? {
            return Ok(false);
        }
        let now = self.wall_clock.now();
        let current_endpoints = self.routing.key_package_endpoints();
        // Withdrawal, supersession, expiry and consumption all require replacement.
        Ok(self
            .session
            .key_package_lifecycle_for(ciphersuite)?
            .is_some_and(|lifecycle| {
                self.lifecycle_has_pending_fanout_for(
                    ciphersuite,
                    &lifecycle,
                    now,
                    &current_endpoints,
                )
            }))
    }

    pub(super) fn slot_has_published_or_signed_pending(state: &KeyPackageLifecycleState) -> bool {
        state.authored_event_id.is_some()
            || state
                .pending_replacement
                .as_ref()
                .is_some_and(|pending| pending.signed_event.is_some())
    }

    fn slot_withdrawal_already_covers_latest(state: &KeyPackageLifecycleState) -> bool {
        let latest = state
            .authored_event_created_at
            .into_iter()
            .chain(
                state
                    .pending_replacement
                    .as_ref()
                    .filter(|pending| pending.signed_event.is_some())
                    .map(|pending| pending.authored_created_at),
            )
            .max();
        state
            .slot_withdrawn_at
            .is_some_and(|withdrawn| latest.is_none_or(|published| withdrawn >= published))
    }

    pub(super) fn collect_slot_withdrawal_endpoints(
        &self,
        state: &KeyPackageLifecycleState,
    ) -> Vec<TransportEndpoint> {
        let mut endpoints = self.routing.key_package_endpoints();
        for target in state.publication_targets.iter().chain(
            state
                .pending_replacement
                .iter()
                .flat_map(|pending| &pending.targets),
        ) {
            if !endpoints.contains(&target.endpoint) {
                endpoints.push(target.endpoint.clone());
            }
        }
        endpoints
    }

    pub(super) fn disabled_secondary_slot_needs_withdrawal(
        active: &[u16],
        cs: u16,
        state: &KeyPackageLifecycleState,
    ) -> bool {
        cs != DEFAULT_CIPHERSUITE_ID
            && !active.contains(&cs)
            && !state.stable_slot_id.is_empty()
            && Self::slot_has_published_or_signed_pending(state)
            && !Self::slot_withdrawal_already_covers_latest(state)
    }

    fn disabled_secondary_slots_needing_withdrawal(
        &self,
    ) -> AccountResult<Vec<(u16, KeyPackageLifecycleState)>> {
        let active = self.session.supported_ciphersuite_ids();
        Ok(self
            .session
            .key_package_lifecycles()?
            .into_iter()
            .filter(|(cs, state)| {
                Self::disabled_secondary_slot_needs_withdrawal(&active, *cs, state)
            })
            .collect())
    }

    /// Ask relays to stop serving any derived secondary slot whose ciphersuite
    /// is no longer locally configured (`foundation/key-packages.md`, "Stopping
    /// publication"). Best-effort per slot: `slot_withdrawal_pending_at` is
    /// persisted before awaiting relays and retained across ambiguous failures
    /// so re-enabling the suite always publishes strictly newer than any
    /// deletion a relay may have applied, while confirmed `slot_withdrawn_at`
    /// stays unset until at least one relay accepts so disabled retries
    /// continue with backoff.
    pub(super) async fn withdraw_disabled_secondary_slots(&mut self) -> AccountResult<()> {
        if self.maintenance_is_paused() || self.key_package_slot_withdrawn {
            return Ok(());
        }
        let entries = self.disabled_secondary_slots_needing_withdrawal()?;
        if entries.is_empty() {
            return Ok(());
        }
        let now = self.wall_clock.now();
        for (ciphersuite, previous) in entries {
            if self
                .disabled_secondary_withdrawal_retry
                .get(&ciphersuite)
                .is_some_and(|(_, retry_at)| *retry_at > now)
            {
                continue;
            }
            let endpoints = self.collect_slot_withdrawal_endpoints(&previous);
            if endpoints.is_empty() {
                continue;
            }
            let created_at = slot_authorship_floor(&previous).map_or(now, |at| now.max(at));
            let mut pending = previous;
            pending.slot_withdrawal_pending_at = Some(created_at);
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &pending)?;
            let withdrawal = KeyPackageSlotWithdrawal {
                account_id: self.session.self_id(),
                slot_id: pending.stable_slot_id.clone(),
                created_at,
                endpoints,
            };
            let endpoint_count = withdrawal.endpoints.len();
            match self
                .key_packages
                .withdraw_key_package_slot(&withdrawal)
                .await
            {
                Ok(receipt) if !receipt.accepted.is_empty() => {
                    pending.slot_withdrawn_at = Some(created_at);
                    pending.slot_withdrawal_pending_at = None;
                    self.session
                        .put_key_package_lifecycle_for(ciphersuite, &pending)?;
                    self.disabled_secondary_withdrawal_retry
                        .remove(&ciphersuite);
                    tracing::info!(
                        target: TRACE_TARGET,
                        method = "withdraw_disabled_secondary_slots",
                        ciphersuite,
                        endpoint_count,
                        accepted_count = receipt.accepted.len(),
                        "withdrew a disabled secondary ciphersuite's key package slot"
                    );
                }
                Ok(_) | Err(_) => {
                    let attempts = self
                        .disabled_secondary_withdrawal_retry
                        .get(&ciphersuite)
                        .map_or(1, |(prev, _)| prev.saturating_add(1));
                    let delay_secs =
                        exponential_retry_delay_ms(30_000, 3_600_000, attempts).div_ceil(1_000);
                    self.disabled_secondary_withdrawal_retry.insert(
                        ciphersuite,
                        (attempts, Timestamp(now.0.saturating_add(delay_secs))),
                    );
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "withdraw_disabled_secondary_slots",
                        ciphersuite,
                        endpoint_count,
                        "no endpoint accepted a disabled secondary key package slot withdrawal; retrying"
                    );
                }
            }
        }
        Ok(())
    }

    /// Ask the relays to stop serving all of this device's active slots before
    /// it signs out (`foundation/key-packages.md`, "Stopping publication"). Each
    /// withdrawal is recorded before its request goes out, so the next runtime
    /// for the account republishes, and is rolled back if no endpoint accepts it.
    ///
    /// Returns how many endpoints accepted withdrawals across slots, or 0 when
    /// this device never published into any slot. Whatever the outcome, this
    /// runtime publishes no KeyPackage afterwards: the device is signing out.
    pub async fn withdraw_key_package_slot(&mut self) -> AccountResult<usize> {
        self.key_package_slot_withdrawn = true;
        let active = self.session.supported_ciphersuite_ids();
        let now = self.wall_clock.now();
        let mut work = Vec::new();
        for (ciphersuite, previous) in self.session.key_package_lifecycles()? {
            if previous.stable_slot_id.is_empty()
                || !Self::slot_has_published_or_signed_pending(&previous)
            {
                continue;
            }
            if !active.contains(&ciphersuite)
                && Self::slot_withdrawal_already_covers_latest(&previous)
            {
                continue;
            }
            let created_at = slot_authorship_floor(&previous).map_or(now, |at| now.max(at));
            let endpoints = self.collect_slot_withdrawal_endpoints(&previous);
            if endpoints.is_empty() {
                return Err(KeyPackagePublishError::unexposed(
                    "no KeyPackage publication endpoints are configured",
                )
                .into());
            }
            work.push((ciphersuite, previous, created_at, endpoints));
        }
        let mut total_accepted = 0usize;
        let mut first_error = None;
        for (ciphersuite, previous, created_at, endpoints) in work {
            let mut withdrawn = previous.clone();
            withdrawn.slot_withdrawn_at = Some(created_at);
            withdrawn.slot_withdrawal_pending_at = None;
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &withdrawn)?;
            let withdrawal = KeyPackageSlotWithdrawal {
                account_id: self.session.self_id(),
                slot_id: previous.stable_slot_id.clone(),
                created_at,
                endpoints,
            };
            let endpoint_count = withdrawal.endpoints.len();
            let error = match self
                .key_packages
                .withdraw_key_package_slot(&withdrawal)
                .await
            {
                Ok(receipt) if !receipt.accepted.is_empty() => {
                    tracing::info!(
                        target: TRACE_TARGET,
                        method = "withdraw_key_package_slot",
                        ciphersuite,
                        endpoint_count,
                        accepted_count = receipt.accepted.len(),
                        "withdrew this device's key package slot"
                    );
                    total_accepted += receipt.accepted.len();
                    continue;
                }
                Ok(_) => KeyPackagePublishError::unexposed(
                    "no KeyPackage relay accepted the slot withdrawal",
                ),
                Err(error) => error,
            };
            // Nothing confirms this withdrawal, so that slot stays as it was,
            // and the account's next runtime keeps it fresh.
            self.session
                .put_key_package_lifecycle_for(ciphersuite, &previous)?;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "withdraw_key_package_slot",
                ciphersuite,
                endpoint_count,
                "no endpoint accepted the key package slot withdrawal"
            );
            first_error.get_or_insert(error);
        }
        if let Some(error) = first_error {
            return Err(error.into());
        }
        Ok(total_accepted)
    }

    fn ensure_key_package_slot_not_withdrawn(&self) -> AccountResult<()> {
        if self.key_package_slot_withdrawn {
            return Err(KeyPackagePublishError::unexposed(
                "this device's KeyPackage slot was withdrawn for sign-out",
            )
            .into());
        }
        Ok(())
    }

    pub(super) async fn retry_key_package_fanout_for(
        &mut self,
        ciphersuite: u16,
    ) -> AccountResult<()> {
        let Some(mut lifecycle) = self.session.key_package_lifecycle_for(ciphersuite)? else {
            return Ok(());
        };
        if lifecycle.pending_replacement.is_some()
            || self.current_publication_superseded_for(ciphersuite, &lifecycle)
            || self.key_package_slot_withdrawn
        {
            return Ok(());
        }
        let Some(artifact) = lifecycle.authored_signed_event.as_ref() else {
            return Ok(());
        };
        let now = self.wall_clock.now();
        if lifecycle
            .current_not_after
            .is_some_and(|deadline| deadline <= now)
        {
            return Ok(());
        }
        let current_endpoints = self.routing.key_package_endpoints();
        for target in &mut lifecycle.publication_targets {
            if current_endpoints.contains(&target.endpoint) {
                reauthorize_fanout_target(target);
            }
        }
        let replacement_due =
            self.current_key_package_replacement_due_for(ciphersuite, &lifecycle, now);
        let endpoints = lifecycle
            .publication_targets
            .iter()
            .filter(|target| {
                current_endpoints.contains(&target.endpoint)
                    && !(replacement_due && is_stale_key_package_replay(target))
                    && transport_fanout_target_retry_due(target, now)
            })
            .map(|target| target.endpoint.clone())
            .collect::<Vec<_>>();
        if endpoints.is_empty() {
            return Ok(());
        }
        let Some(key_package) = lifecycle.current_key_package.clone() else {
            return Ok(());
        };
        if !self.key_package_slot_ready_for_fanout(
            ciphersuite,
            lifecycle
                .current_key_package_ref
                .as_deref()
                .unwrap_or_default(),
        )? {
            return Ok(());
        }
        lifecycle.phase = cgka_traits::MaintenancePhase::Fanout;
        self.session
            .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
        let publication = KeyPackagePublication {
            account_id: self.session.self_id(),
            key_package,
            slot_id: lifecycle.stable_slot_id.clone(),
            created_at: artifact.created_at,
            endpoints,
        };
        let result = self
            .key_packages
            .publish_prepared_key_package(&publication, artifact)
            .await;
        // Back off as for any failure in case the replacement cannot
        // be staged, so this does not repeat every tick.
        note_key_package_attempt(
            &mut lifecycle.publication_targets,
            &publication.endpoints,
            result.as_ref().ok(),
            self.wall_clock.now(),
        );
        match result {
            Ok(_) => {
                lifecycle.phase = if lifecycle.publication_targets.iter().all(|target| {
                    !current_endpoints.contains(&target.endpoint)
                        || target.state == TransportFanoutAttemptState::Accepted
                }) {
                    cgka_traits::MaintenancePhase::Complete
                } else {
                    cgka_traits::MaintenancePhase::Fanout
                };
                self.session
                    .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
                Ok(())
            }
            // Paused maintenance only finishes prepared work, so it leaves the
            // replacement for resume and backs off as for any failure.
            Err(error)
                if error.artifact_unusable
                    && !self.maintenance_is_paused()
                    && may_replace_unusable_artifact(&lifecycle) =>
            {
                self.replace_unusable_current_artifact_for(ciphersuite, &mut lifecycle)?;
                Err(error.into())
            }
            Err(error) => {
                self.session
                    .put_key_package_lifecycle_for(ciphersuite, &lifecycle)?;
                Err(error.into())
            }
        }
    }

    pub(super) fn ciphersuite_ready_for_lifecycle_schedule(
        &self,
        primary: Option<&KeyPackageLifecycleState>,
        ciphersuite: u16,
    ) -> bool {
        if ciphersuite == DEFAULT_CIPHERSUITE_ID {
            return true;
        }
        if !self.primary_lifecycle_advertises_ciphersuite(primary, ciphersuite) {
            return false;
        }
        self.key_package_announcement_group
            .as_ref()
            .is_none_or(|group| self.secondary_advertisement_settled(group, ciphersuite))
    }

    /// Evaluate KeyPackage catch-up readiness and the earliest future time at
    /// which catch-up will next become due by time alone from one wall-clock
    /// sample and one lifecycle snapshot (mdk#2923, mdk#3265).
    ///
    /// Includes:
    /// - `refresh_at`, publication + 7 days, and `current_not_after` for active
    ///   ready suites that are neither consumed nor holding a pending
    ///   replacement (so an old consumed or pending suite never masks a future
    ///   eligible suite's deadline);
    /// - `secondary_advertisement_dwell_ends` for secondary suites whose
    ///   primary already advertises them and whose first-publication dwell is
    ///   still elapsing.
    pub fn key_package_maintenance_catch_up_plan(&self) -> AccountResult<KeyPackageCatchUpPlan> {
        let plan = self.key_package_maintenance_catch_up_plan_inner()?;
        Ok(KeyPackageCatchUpPlan {
            owed: plan.owed,
            next_due: plan.earliest_future,
            incomplete: plan.incomplete,
        })
    }

    fn key_package_maintenance_catch_up_plan_inner(
        &self,
    ) -> AccountResult<KeyPackageCatchUpPlanSnapshot> {
        let now = self.wall_clock.now();
        let lifecycles = self.session.key_package_lifecycles()?;
        let primary = lifecycles.get(&DEFAULT_CIPHERSUITE_ID);
        let mut owed = false;
        let mut earliest_future = None::<Timestamp>;
        let mut earliest_any = None::<Timestamp>;
        let mut incomplete = false;
        for ciphersuite in self.session.supported_ciphersuite_ids() {
            let lifecycle = lifecycles.get(&ciphersuite);
            // Exclude suites with a pending replacement, suites whose current
            // KeyPackage is already consumed (handled by normal maintenance
            // jitter), and slot-only records with no published package
            // (`None == None`, so newly created relayless accounts do not loop
            // catch-up syncs) before adding any dwell deadline (mdk#3265).
            if let Some(lifecycle) = lifecycle
                && (lifecycle.pending_replacement.is_some()
                    || lifecycle.last_consumed_key_package_ref == lifecycle.current_key_package_ref)
            {
                continue;
            }
            if ciphersuite != DEFAULT_CIPHERSUITE_ID {
                if !self.primary_lifecycle_advertises_ciphersuite(primary, ciphersuite) {
                    continue;
                }
                if let Some(group_id) = self.key_package_announcement_group.as_ref() {
                    let (advertised, dwell_ends) = match self.secondary_advertisement_dwell_status(
                        group_id,
                        ciphersuite,
                        lifecycle,
                        now,
                    ) {
                        Ok(status) => status,
                        Err(_) => {
                            // Do not let a secondary device-group leaf read error
                            // hide catch-up already owed by the primary suite or
                            // overwrite an earlier already-armed deadline; report
                            // the scan as incomplete so the worker keeps earlier
                            // deadlines and arms a bounded retry (mdk#3265).
                            incomplete = true;
                            continue;
                        }
                    };
                    if !advertised {
                        continue;
                    }
                    if let Some(dwell_ends) = dwell_ends {
                        earliest_future =
                            Some(earliest_future.map_or(dwell_ends, |prev| prev.min(dwell_ends)));
                        earliest_any =
                            Some(earliest_any.map_or(dwell_ends, |prev| prev.min(dwell_ends)));
                        continue;
                    }
                }
            }
            match lifecycle {
                None => owed = true,
                Some(lifecycle) => {
                    let suite_due = [
                        key_package_refresh_next_due(lifecycle),
                        lifecycle.current_not_after,
                    ]
                    .into_iter()
                    .flatten()
                    .min_by_key(|at| at.0);
                    if let Some(at) = suite_due {
                        earliest_any = Some(earliest_any.map_or(at, |prev| prev.min(at)));
                    }
                    if self.current_key_package_replacement_due_for(ciphersuite, lifecycle, now) {
                        owed = true;
                    } else if let Some(at) = suite_due {
                        earliest_future = Some(earliest_future.map_or(at, |prev| prev.min(at)));
                    }
                }
            }
        }
        Ok(KeyPackageCatchUpPlanSnapshot {
            owed,
            earliest_future,
            earliest_any,
            incomplete,
        })
    }

    pub fn key_package_maintenance_requires_catch_up(&self) -> AccountResult<bool> {
        Ok(self.key_package_maintenance_catch_up_plan_inner()?.owed)
    }

    /// When the current KeyPackage's refresh or secondary-suite dwell next
    /// comes due by time alone: `refresh_at`, a week after its publication,
    /// `current_not_after`, or a dwelling secondary suite's dwell end,
    /// earliest across active eligible suites (including already-elapsed
    /// refresh/expiry deadlines, excluding consumed or pending-replacement
    /// suites). `None` with no timed catch-up work (mdk#2923, mdk#3265).
    pub fn key_package_maintenance_next_due(&self) -> AccountResult<Option<Timestamp>> {
        Ok(self
            .key_package_maintenance_catch_up_plan_inner()?
            .earliest_any)
    }

    /// Delete expired private init-key material across all persisted suites
    /// (active and disabled) even when network maintenance is paused or
    /// transport cursor persistence is frozen.
    pub fn sweep_expired_key_package_private_material(&mut self) -> AccountResult<usize> {
        let now = self.wall_clock.now();
        let mut total_deleted = 0usize;
        for (ciphersuite, mut lifecycle) in self.session.key_package_lifecycles()? {
            let mut retired: Vec<(Option<Vec<u8>>, KeyPackage)> = Vec::new();
            if lifecycle
                .current_not_after
                .is_some_and(|deadline| deadline <= now)
                && let Some(expired) = lifecycle.current_key_package.take()
            {
                let expired_ref = lifecycle.current_key_package_ref.take();
                lifecycle.current_not_before = None;
                lifecycle.current_not_after = None;
                lifecycle.authored_signed_event = None;
                lifecycle.publication_targets.clear();
                lifecycle.refresh_at = None;
                lifecycle.phase = cgka_traits::MaintenancePhase::Retry;
                retired.push((expired_ref, expired));
            }
            if lifecycle
                .pending_replacement
                .as_ref()
                .is_some_and(|pending| pending.not_after <= now)
                && let Some(expired) = lifecycle.pending_replacement.take()
            {
                lifecycle.phase = cgka_traits::MaintenancePhase::Failed;
                retired.push((Some(expired.key_package_ref), expired.key_package));
            }
            let marker_migrated = lifecycle.migrate_legacy_consumption_marker();
            retired.extend(
                lifecycle
                    .retained_private_material
                    .extract_if(.., |material| material.delete_at() <= now)
                    .map(|material| (Some(material.key_package_ref), material.key_package)),
            );
            let deleted = retired.len();
            if deleted > 0 || marker_migrated {
                self.session.retire_key_package_lifecycle_material(
                    ciphersuite,
                    &retired,
                    &lifecycle,
                )?;
                total_deleted += deleted;
            }
        }
        if cgka_traits::StorageProvider::private_key_package_storage(&self.session.storage)
            .is_some()
        {
            match self
                .session
                .engine
                .discard_private_key_packages(now.0, None)
            {
                Ok(discarded) => {
                    total_deleted = total_deleted.saturating_add(discarded);
                }
                Err(error) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "sweep_expired_key_package_private_material",
                        error_kind = error.privacy_safe_kind(),
                        "failed to sweep expired private KeyPackage material; retrying on next pass"
                    );
                }
            }
        }
        if total_deleted > 0 {
            let mut activity = self.activity();
            activity.retired_key_packages = activity
                .retired_key_packages
                .saturating_add(total_deleted as u64);
        }
        Ok(total_deleted)
    }
}

/// Whether this build may still replace a KeyPackage whose signed bytes the
/// publisher refused as unusable; see
/// [`KeyPackageLifecycleState::unusable_artifact_replaced_by`].
fn may_replace_unusable_artifact(lifecycle: &KeyPackageLifecycleState) -> bool {
    lifecycle.unusable_artifact_replaced_by.as_deref() != Some(KEY_PACKAGE_SIGNING_BUILD)
}

/// The weekly refresh: due at the sampled `refresh_at`, and never later than
/// [`KEY_PACKAGE_REFRESH_MAX_SECS`] after publication. The second bound also
/// covers a record whose `refresh_at` was scheduled under the earlier 84-day
/// lifetime.
pub(super) fn effective_slot_withdrawn_at(
    lifecycle: &KeyPackageLifecycleState,
) -> Option<Timestamp> {
    lifecycle
        .slot_withdrawn_at
        .into_iter()
        .chain(lifecycle.slot_withdrawal_pending_at)
        .max()
}

fn slot_authorship_floor(lifecycle: &KeyPackageLifecycleState) -> Option<Timestamp> {
    lifecycle
        .authored_event_created_at
        .into_iter()
        .chain(
            lifecycle
                .pending_replacement
                .as_ref()
                .map(|pending| pending.authored_created_at),
        )
        .chain(effective_slot_withdrawn_at(lifecycle))
        .max()
}

/// Whether a publication authored at `created_at` went with the slot's
/// withdrawal (either confirmed or pending intent): relays or newer replacements
/// must clear that floor.
pub(super) fn withdrawn_with_slot(
    lifecycle: &KeyPackageLifecycleState,
    created_at: Timestamp,
) -> bool {
    effective_slot_withdrawn_at(lifecycle).is_some_and(|withdrawn_at| created_at <= withdrawn_at)
}

/// When the current KeyPackage's refresh comes due by time alone: its
/// `refresh_at`, or a week after its publication, whichever is first. The one
/// source for both the due check and the worker's deadline (mdk#2923).
pub(super) fn key_package_refresh_next_due(
    lifecycle: &KeyPackageLifecycleState,
) -> Option<Timestamp> {
    let weekly = lifecycle
        .authored_event_created_at
        .map(|published| Timestamp(published.0.saturating_add(KEY_PACKAGE_REFRESH_MAX_SECS)));
    [lifecycle.refresh_at, weekly]
        .into_iter()
        .flatten()
        .min_by_key(|at| at.0)
}

fn key_package_refresh_due(lifecycle: &KeyPackageLifecycleState, now: Timestamp) -> bool {
    key_package_refresh_next_due(lifecycle).is_some_and(|at| at.0 <= now.0)
}

fn current_key_package_republish_blocker(
    lifecycle: &KeyPackageLifecycleState,
    now: Timestamp,
) -> Option<&'static str> {
    if effective_slot_withdrawn_at(lifecycle).is_some() {
        Some("slot_withdrawn")
    } else if lifecycle.current_key_package.is_none() {
        Some("missing_current_key_package")
    } else if lifecycle.current_key_package_ref.is_none() {
        Some("missing_current_key_package_ref")
    } else if lifecycle
        .current_not_before
        .is_none_or(|not_before| not_before > now)
    {
        Some("current_not_before_unreached")
    } else if lifecycle
        .current_not_after
        .is_none_or(|not_after| not_after <= now)
    {
        Some("current_not_after_expired")
    } else if lifecycle.authored_event_id.is_none() {
        Some("missing_authored_event_id")
    } else if lifecycle.authored_event_created_at.is_none() {
        Some("missing_authored_event_created_at")
    } else if lifecycle.authored_signed_event.is_none() {
        Some("missing_authored_signed_event")
    } else if lifecycle.last_consumed_key_package_ref == lifecycle.current_key_package_ref {
        Some("current_key_package_ref_consumed")
    } else if !lifecycle.upgrade_rotation_recorded
        || lifecycle.generation_revision < KEY_PACKAGE_GENERATION_REVISION
    {
        Some("upgrade_rotation_required")
    } else {
        None
    }
}

fn publication_phase(targets: &[TransportFanoutTarget]) -> MaintenancePhase {
    if targets.iter().all(fanout_target_settled) {
        MaintenancePhase::Complete
    } else {
        MaintenancePhase::Fanout
    }
}

fn reauthorize_fanout_target(target: &mut TransportFanoutTarget) -> bool {
    if target.state != TransportFanoutAttemptState::PolicyProhibited {
        return false;
    }
    target.state = TransportFanoutAttemptState::Unattempted;
    target.attempt_count = 0;
    target.last_attempt_at = None;
    target.failure_code = None;
    true
}

fn merge_republish_publication_targets(
    targets: &mut Vec<TransportFanoutTarget>,
    current_endpoints: &[TransportEndpoint],
) -> bool {
    let mut changed = false;
    for endpoint in current_endpoints {
        if let Some(target) = targets
            .iter_mut()
            .find(|target| target.endpoint == *endpoint)
        {
            changed |= reauthorize_fanout_target(target);
            continue;
        }
        targets.push(new_fanout_target(endpoint.clone()));
        changed = true;
    }
    for target in targets.iter_mut() {
        if current_endpoints.contains(&target.endpoint) {
            continue;
        }
        if target.state == TransportFanoutAttemptState::PolicyProhibited {
            continue;
        }
        target.state = TransportFanoutAttemptState::PolicyProhibited;
        target.failure_code = Some("endpoint_removed_from_policy".into());
        changed = true;
    }
    changed
}

fn active_pending_endpoints(
    targets: &[TransportFanoutTarget],
) -> AccountResult<Vec<TransportEndpoint>> {
    let endpoints: Vec<_> = targets
        .iter()
        .filter(|target| target.state != TransportFanoutAttemptState::PolicyProhibited)
        .map(|target| target.endpoint.clone())
        .collect();
    if endpoints.is_empty() {
        return Err(KeyPackagePublishError::unexposed(
            "no KeyPackage publication endpoints are configured",
        )
        .into());
    }
    Ok(endpoints)
}

pub(super) fn has_newly_authorized_pending_target(
    targets: &[TransportFanoutTarget],
    current_endpoints: &[TransportEndpoint],
) -> bool {
    current_endpoints.iter().any(|endpoint| {
        targets
            .iter()
            .find(|target| target.endpoint == *endpoint)
            .is_none_or(|target| target.state == TransportFanoutAttemptState::PolicyProhibited)
    })
}

fn pending_targets_need_publish(
    targets: &[TransportFanoutTarget],
    current_endpoints: &[TransportEndpoint],
    now: Timestamp,
) -> bool {
    has_newly_authorized_pending_target(targets, current_endpoints)
        || targets.iter().any(|target| {
            current_endpoints.contains(&target.endpoint)
                && transport_fanout_target_retry_due(target, now)
        })
}

fn note_key_package_attempt(
    targets: &mut [TransportFanoutTarget],
    attempted: &[TransportEndpoint],
    receipt: Option<&KeyPackagePublishReceipt>,
    attempted_at: Timestamp,
) {
    for target in targets {
        if target.state == TransportFanoutAttemptState::Accepted
            || !attempted.contains(&target.endpoint)
        {
            continue;
        }
        target.attempt_count = target.attempt_count.saturating_add(1);
        target.last_attempt_at = Some(attempted_at);
        if receipt.is_some_and(|r| r.accepted.contains(&target.endpoint)) {
            target.state = TransportFanoutAttemptState::Accepted;
            target.failure_code = None;
        } else {
            target.state = TransportFanoutAttemptState::AttemptedFailed;
            // An empty read can still make a fresh package due for a relay
            // that acknowledged the event before the failed replay.
            if target.failure_code.as_deref() != Some(own_slot::STALE_KEY_PACKAGE_READBACK) {
                target.failure_code = Some(
                    if receipt.is_some_and(|r| r.failed.contains(&target.endpoint)) {
                        "transport_rejected"
                    } else {
                        "publish_failed"
                    }
                    .into(),
                );
            }
        }
    }
}

pub(super) fn is_stale_key_package_replay(target: &TransportFanoutTarget) -> bool {
    target.failure_code.as_deref() == Some(own_slot::STALE_KEY_PACKAGE_READBACK)
}
