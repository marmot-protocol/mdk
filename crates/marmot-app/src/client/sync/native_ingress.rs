//! Bounded admission of native replay, owned by the account recovery owner.
//!
//! The batch keeps each frame until ordinary ingest finishes. It contributes
//! neither coverage nor loss acknowledgments; those remain with the recovery
//! runner and the checkpoint machinery.

use cgka_traits::{GroupId, TransportEnvelope};
use transport_nostr_adapter::ReplayBatchTake;

use crate::AppError;
use crate::client::delivery_spill::ACCOUNT_DELIVERY_SPILL_LIMITS;
use crate::client::{AppClient, AppPerformanceOperation};
use crate::performance_timer::PerformanceTimer;

/// Native frames one worker turn admits before commands and live input run.
pub(crate) const MAX_NATIVE_ADMISSION_PER_TURN: usize = 4;

/// Bounds applied to a native admission turn when invoked from a bounded
/// ordinary drain slice (mdk#2356).
pub(super) struct NativeAdmissionBounds<'a> {
    pub(super) max_frames: usize,
    pub(super) slice_deadline: Option<tokio::time::Instant>,
    pub(super) yield_signal: Option<&'a super::DrainYieldSignal>,
    pub(super) slice_items_before: u64,
    pub(super) suppress_cursor_promotion: bool,
}

pub(super) enum NativeFrontier {
    Ready,
    Pending,
    Empty,
}

pub(super) async fn wait_native_change(changes: &mut Option<tokio::sync::watch::Receiver<u64>>) {
    if let Some(changes) = changes
        && changes.changed().await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
}

impl AppClient {
    /// Register the ordered consumer before activation can release group replay.
    pub(super) async fn open_native_ingress(&mut self) -> Result<(), AppError> {
        if self
            .recovery_owner
            .native_ingress
            .as_ref()
            .is_some_and(|ingress| ingress.is_closed())
        {
            self.recovery_owner.native_batch = None;
            self.recovery_owner.native_ingress = None;
            self.recovery_owner.retained_spill.clear();
        }
        if self.recovery_owner.native_ingress.is_some() {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        // Include deferred rows: they are retained supplements, not a new retry
        // attempt, and must join the remote range before its oldest frame leaves.
        let batch = tokio::task::spawn_blocking(move || {
            storage.spilled_account_deliveries(
                ACCOUNT_DELIVERY_SPILL_LIMITS.max_rows as usize,
                i64::MAX as u64,
            )
        })
        .await
        .map_err(|error| AppError::BlockingTask(error.to_string()))??;
        if !batch.undecodable.is_empty() {
            self.discard_spilled_deliveries(&batch.undecodable)?;
        }
        let mut retained = Vec::new();
        let mut rows = std::collections::HashMap::new();
        for row in batch.deliveries {
            if matches!(
                row.delivery.message.envelope,
                TransportEnvelope::GroupMessage { .. }
            ) {
                rows.insert(row.delivery.message.id.clone(), row.seq);
                retained.push(row.delivery);
            }
        }
        let ingress = self.adapter.open_replay_ingress(retained).await?;
        self.recovery_owner.retained_spill = rows;
        self.exclude_retained_spill();
        self.recovery_owner.native_ingress = Some(ingress);
        Ok(())
    }

    /// Examine at most four frames (including receipt skips) per turn, buffering its committed
    /// summary before an acknowledgement can suspend. Dropping this future
    /// returns its unacknowledged suffix in the original per-group order.
    ///
    /// On an account worker, `unit` is its gauge: from the turn's first ready
    /// frame to the turn's end the worker is in a delivery unit. A turn with
    /// no ready frame starts none.
    pub(crate) async fn admit_native_turn(
        &mut self,
        unit: Option<&crate::runtime::account_worker::WorkerUnitGauge>,
    ) -> Result<bool, AppError> {
        self.admit_native_turn_bounded(
            unit,
            NativeAdmissionBounds {
                max_frames: MAX_NATIVE_ADMISSION_PER_TURN,
                slice_deadline: None,
                yield_signal: None,
                slice_items_before: 0,
                suppress_cursor_promotion: false,
            },
        )
        .await
        .map(|(progressed, _)| progressed)
    }

    /// Admit at most `bounds.max_frames.min(MAX_NATIVE_ADMISSION_PER_TURN)` ready
    /// native frames while honoring slice deadline, yield signal, and yielded
    /// ordinary-drain cursor fencing (mdk#2356). Returns
    /// `(progressed, frames_processed)`.
    pub(super) async fn admit_native_turn_bounded(
        &mut self,
        unit: Option<&crate::runtime::account_worker::WorkerUnitGauge>,
        bounds: NativeAdmissionBounds<'_>,
    ) -> Result<(bool, u64), AppError> {
        #[cfg(not(any(test, feature = "app-performance-telemetry")))]
        let _ = unit;
        let mut progressed = false;
        let mut frames_processed: u64 = 0;
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        let mut _delivery_unit = None;
        let mut inventory = super::InventoryBatch::default();
        let suppress_cursor_promotion =
            bounds.suppress_cursor_promotion || self.ordinary_drain_yielded_cursor_fence;
        let frame_limit = bounds.max_frames.min(MAX_NATIVE_ADMISSION_PER_TURN);
        for _ in 0..frame_limit {
            if frames_processed > 0
                && (bounds
                    .slice_deadline
                    .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
                    || bounds.yield_signal.is_some_and(|signal| {
                        signal.is_triggered_for(
                            bounds.slice_items_before.saturating_add(frames_processed),
                        )
                    }))
            {
                break;
            }
            // An unlinked account admits nothing more (mdk#2628 D67).
            if self.device_unlinked
                || !matches!(self.take_native_batch(None).await, NativeFrontier::Ready)
            {
                break;
            }
            #[cfg(any(test, feature = "app-performance-telemetry"))]
            if !progressed {
                _delivery_unit = unit
                    .and_then(|unit| unit.time(crate::runtime::account_worker::UnitKind::Delivery));
            }
            #[cfg(feature = "test-policy-overrides")]
            if self
                .app
                .inner
                .config
                .dev_fail_sync_before_delivery
                .is_some_and(|limit| self.native_sync_deliveries >= limit)
            {
                let delivery = self
                    .recovery_owner
                    .native_batch
                    .as_ref()
                    .and_then(|batch| batch.delivery())
                    .cloned()
                    .expect("the selected native batch is ready");
                if !self.transport_receipts()?.skips(&delivery)? {
                    return Err(AppError::BlockingTask(
                        "injected catch-up delivery failure".to_owned(),
                    ));
                }
            }
            let (ingested, record) = self
                .admit_native_frame_inner(suppress_cursor_promotion)
                .await?;
            inventory.stage(self, record);
            self.native_sync_deliveries = self
                .native_sync_deliveries
                .saturating_add(u64::from(ingested));
            frames_processed = frames_processed.saturating_add(1);
            progressed = true;
        }
        // The source returns this suffix behind independent ready groups;
        // its one-outstanding-batch rule still prevents same-group overtaking.
        self.recovery_owner.native_batch = None;
        if self.recovery_owner.native_cursor_target <= self.checkpointed_transport_timestamp {
            self.recovery_owner.native_cursor_target = None;
        }
        let block_in_place = self.runtime.block_in_place_on_multi_thread();
        let mut inventory_flushed = false;
        if !suppress_cursor_promotion
            && self.recovery_owner.native_cursor_target.is_some()
            && !self.delivery_loss_blocks_cursor()
        {
            let observation = self.adapter.replay_admission().await;
            let drained = !observation.pending && !observation.spill_pending;
            let generation = observation.generation();
            drop(observation);
            if drained {
                if let Err(error) = self.synchronize_native_replay().await {
                    crate::runtime::maybe_block_in_place(block_in_place, || inventory.flush(self));
                    return Err(error);
                }
                if self.recovery_owner.native_replay_authorizes(generation) {
                    // Native-owned live tails do not pass through the ordinary
                    // queue. Promote the fully acknowledged prefix, retaining the
                    // save intent on error. Ordinary drain later settles its floor;
                    // the existing large-promotion rule avoids per-message audit rows.
                    let previous = self.checkpointed_transport_timestamp;
                    crate::runtime::maybe_block_in_place(block_in_place, || {
                        let sealed = self.seal_transport_cursor();
                        let saved = if inventory.is_empty() {
                            self.save_state_with_pending_local_group_deletion_frontier_clears()
                        } else {
                            self.with_app_storage_tx(|this| {
                                inventory.flush(this);
                                this.save_state_with_pending_local_group_deletion_frontier_clears()
                            })
                        };
                        self.finish_transport_cursor(
                            Some(sealed),
                            marmot_forensics::TransportCursorTrigger::LivePromotion,
                            saved,
                        )
                    })?;
                    inventory_flushed = true;
                    if self.recovery_owner.native_cursor_target
                        <= self.checkpointed_transport_timestamp
                    {
                        self.recovery_owner.native_cursor_target = None;
                    }
                    progressed |= self.checkpointed_transport_timestamp != previous;
                }
            }
        }
        if !inventory_flushed {
            crate::runtime::maybe_block_in_place(block_in_place, || inventory.flush(self));
        }
        Ok((progressed, frames_processed))
    }

    /// Receipt skips and cursor saves can advance a turn without receiving input.
    /// Actual ingests retain this follow-up intent even if ACK has to suspend.
    pub(crate) fn take_native_receive_need(&mut self) -> bool {
        std::mem::take(&mut self.recovery_owner.native_receive_pending)
    }

    /// Return a failed loan behind independent groups only after the worker
    /// has armed its admission backoff. Its source wake cannot bypass that
    /// deadline, and the next eligible turn can service another group first.
    pub(crate) fn yield_failed_native_turn(&mut self) {
        self.recovery_owner.native_batch = None;
    }

    /// Whether native replay currently has a ready or pending range waiting
    /// for admission. Preserves any batch already held by the worker and
    /// immediately releases a newly borrowed batch so no loan leaks across
    /// unrelated turns.
    pub(crate) async fn has_pending_native_ingress(&mut self) -> bool {
        if self
            .recovery_owner
            .native_batch
            .as_ref()
            .is_some_and(|batch| batch.delivery().is_some())
        {
            return true;
        }
        let pending = !matches!(self.take_native_batch(None).await, NativeFrontier::Empty);
        self.recovery_owner.native_batch = None;
        pending
    }

    /// Keep the selected lease on the existing owner. A group-specific lookup
    /// never mistakes an unfinished native range for an empty one.
    pub(super) async fn take_native_batch(&mut self, group: Option<&GroupId>) -> NativeFrontier {
        if self
            .recovery_owner
            .native_batch
            .as_ref()
            .is_some_and(|batch| {
                batch.delivery().is_some_and(|delivery| {
                    group.is_none_or(|group| delivery.group_id_hint.as_ref() == Some(group))
                })
            })
        {
            return NativeFrontier::Ready;
        }
        self.recovery_owner.native_batch = None;
        let taken = match self.recovery_owner.native_ingress.as_mut() {
            Some(ingress) => ingress.take_batch(group).await,
            None => ReplayBatchTake::Empty,
        };
        match taken {
            ReplayBatchTake::Ready(batch) => {
                self.recovery_owner.native_batch = Some(batch);
                NativeFrontier::Ready
            }
            ReplayBatchTake::Pending => NativeFrontier::Pending,
            ReplayBatchTake::Empty => NativeFrontier::Empty,
        }
    }

    /// Acknowledge one borrowed frame only after ordinary ingest and spill
    /// receipt settlement. The return value charges only actual ingests.
    #[cfg(test)]
    pub(super) async fn admit_native_frame(
        &mut self,
    ) -> Result<(bool, Option<super::InventoryRecord>), AppError> {
        let suppress = self.ordinary_drain_yielded_cursor_fence;
        self.admit_native_frame_inner(suppress).await
    }

    async fn admit_native_frame_inner(
        &mut self,
        suppress_cursor_promotion: bool,
    ) -> Result<(bool, Option<super::InventoryRecord>), AppError> {
        let Some(mut batch) = self.recovery_owner.native_batch.take() else {
            return Ok((false, None));
        };
        let Some(delivery) = batch.delivery() else {
            return Ok((false, None));
        };
        #[cfg(any(test, feature = "test-support"))]
        let normalized_delivery = self.app.inner.test_session_clock.as_ref().map(|_| {
            let mut delivery = delivery.clone();
            self.normalize_adapter_delivery_clock(&mut delivery);
            delivery
        });
        #[cfg(any(test, feature = "test-support"))]
        let delivery = normalized_delivery.as_ref().unwrap_or(delivery);
        #[cfg(test)]
        crate::runtime::account_worker::isolation_tests::native_delivery(
            &self.state.label,
            delivery,
        );
        let timestamp = delivery.message.timestamp.0;
        let result = async {
            let started = PerformanceTimer::start();
            let admitted = self
                .admit_recovered_delivery(delivery, super::InventoryWrite::NativeTurn)
                .await;
            if !matches!(&admitted, Ok((_, super::RecoveredDelivery::AlreadyHeld, _)))
                && let Some(telemetry) = &self.runtime_telemetry
            {
                telemetry.record(
                    AppPerformanceOperation::InboundDeliveryProjection,
                    started.elapsed(),
                    admitted.is_ok(),
                );
            }
            let (summary, settled, inventory_record) = admitted?;
            let ingested = matches!(settled, super::RecoveredDelivery::Ingested { .. });
            self.recovery_owner.native_receive_pending |= ingested;
            if self.pending_applied_sync_summary == crate::SyncSummary::default() {
                // Direct clients retain the full prefix across ACK waits. Move
                // its buffer back instead of recopying it for every frame.
                self.pending_applied_sync_summary = summary;
            } else {
                self.pending_applied_sync_summary.merge(summary);
            }
            if let Some(&seq) = self.recovery_owner.retained_spill.get(&delivery.message.id) {
                let event_id = hex::encode(delivery.message.id.as_slice());
                self.try_settle_spill_row(seq, &event_id)?;
                self.recovery_owner
                    .retained_spill
                    .remove(&delivery.message.id);
            }
            Ok((settled, inventory_record))
        }
        .await;
        let (settled, inventory_record) = match result {
            Ok(settled) => settled,
            Err(error) => {
                // Explicit callers keep the failed frame pinned and observe
                // this error. The worker arms backoff before returning its
                // loan to the ingress's fair group rotation.
                self.recovery_owner.native_batch = Some(batch);
                return Err(error);
            }
        };
        batch.acknowledge().await;
        let ingested = matches!(settled, super::RecoveredDelivery::Ingested { .. });
        if !matches!(
            settled,
            super::RecoveredDelivery::Ingested {
                unpersisted: true,
                ..
            }
        ) {
            if matches!(settled, super::RecoveredDelivery::AlreadyHeld) {
                self.remember_transport_cursor(timestamp);
            }
            if !suppress_cursor_promotion {
                self.recovery_owner.native_cursor_target = self
                    .recovery_owner
                    .native_cursor_target
                    .max(self.state.last_transport_timestamp);
            }
        }
        if batch.delivery().is_some() {
            self.recovery_owner.native_batch = Some(batch);
        }
        Ok((ingested, inventory_record))
    }
}
