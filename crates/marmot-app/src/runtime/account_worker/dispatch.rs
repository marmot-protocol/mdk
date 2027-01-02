//! Per-domain command dispatch for the per-account worker (mdk#3811).
//!
//! Each domain handler is a synchronous `#[inline(never)]` factory returning
//! `Pin<Box<dyn Future<Output = bool> + Send + 'a>>` so only the selected
//! command's async state is constructed and the dispatch frame is popped before
//! polling begins, preserving stack headroom on 2 MiB runtime threads.

use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use marmot_observability::{AppPerformanceOperation, Outcome as TelemetryOutcome};
use tokio::sync::watch;

use super::command::{
    AccountCatchUpOutcome, AccountWorkerCommand, BackupCommand, DeviceSyncCommand, GroupCommand,
    GroupCreationRequest, LifecycleCommand, MaintenanceCommand, MediaCommand, MessagingCommand,
    PushCommand,
};
use super::{
    AccountWorkerCommandContext, Emit, InviteMembersWorkerArgs, MediaHttpCompletion,
    PendingAcceptExternalTreeInviteTask, PendingConfirmRejoinTask, QueuedCommand, WorkerEvents,
    WorkerReply, WorkerUnit, account_error_message, acknowledge_hydration,
    co_members_after_hydration, defer_commands_until, dispatch_backup_pass,
    dispatch_backup_restore, dispatch_history_blobs, group_recovery_after_hydration,
    group_roster_after_hydration, hydrate_for_read, invite_members_worker_future,
    member_ids_page_after_hydration, prepared_group_image_upload_is_in_flight,
    publish_app_runtime_projection_update, publish_before_unit, publish_created_group,
    publish_device_group_changes, publish_device_link_activity_change, publish_settled_invitations,
    reply, reserve_media_http, reserve_prepared_group_image_upload, resolve_and_hydrate_group,
    respond_diagnosed, send_message_on_worker, serve_conversation_capture, spawn_media_http,
    spawn_media_http_cooperative, sync_summary_triggers_audit_tracker_update,
};
#[cfg(test)]
use super::{isolation_tests, overdue_component_recheck_for_test};
use crate::RuntimePerformanceOperation as RuntimeOp;
use crate::client::PreparedGroupImageUploadStart;
use crate::messages::AppMessageIntent;
use crate::performance_timer::PerformanceTimer;
use crate::runtime::RuntimeSharedServices;
use crate::{AccountCatchUpFailure, AppClient, AppError, ClassifiedSyncFailure, SyncFailure};

type CommandFuture<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// Commands that arrived while a previous handler held `&mut client` stay in
/// `pending` until that handler returns. The reads that answer from A reach
/// the worker only as a fallback or a hydration request (mdk#3273); here
/// they read the live session.
pub(super) async fn handle_account_worker_command(
    client: &mut AppClient,
    queued: QueuedCommand,
    context: AccountWorkerCommandContext<'_>,
) {
    if (context.media_http.permits.is_closed()
        || context.media_http.permits.available_permits() == 0)
        && queued.command().policy().needs_media_slot
    {
        // Only newly received commands reach this gate; parked media keep their order.
        context.pending.push_back(queued);
        return;
    }
    let publish = context.publish;
    let command = queued.take_up();
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    let command = {
        let mut command = command;
        command.read_dispatched();
        command
    };
    if account_worker_command_future(client, command, context).await {
        // One publication seam covers all successful dispatch completions. Early
        // admission failures and cancelled commands retain their previous behavior.
        publish.pending(client);
        publish.account_changes(client);
    }
}

struct CommandDiagnostics<'a> {
    shared: &'a RuntimeSharedServices,
    permit: Option<crate::DiagnosticsPermit>,
}

impl<'a> CommandDiagnostics<'a> {
    fn new(shared: &'a RuntimeSharedServices) -> Self {
        Self {
            shared,
            permit: shared.observer.product().permit(),
        }
    }

    fn respond<T>(
        &self,
        respond: impl WorkerReply<Result<T, AppError>>,
        result: Result<T, AppError>,
        client: &AppClient,
    ) {
        let _ = respond_diagnosed(self.shared, self.permit.as_ref(), respond, result, client);
    }

    fn run<T>(
        self,
        client: &'a mut AppClient,
        respond: impl WorkerReply<Result<T, AppError>> + Send + 'a,
        operation: impl FnOnce(&mut AppClient) -> Result<T, AppError> + Send + 'a,
    ) -> CommandFuture<'a> {
        crate::client::boxed(move || async move {
            let result = operation(client);
            self.respond(respond, result, client);
            true
        })
    }
}

// Construct only the selected command's async state. The synchronous factory's
// construction frame is gone before polling begins, keeping dispatch overhead
// out of nested engine/publication stacks on 2 MiB runtime threads.
#[inline(never)]
fn account_worker_command_future<'a>(
    client: &'a mut AppClient,
    command: AccountWorkerCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    match command {
        AccountWorkerCommand::Lifecycle(cmd) => handle_lifecycle_command(client, *cmd, context),
        AccountWorkerCommand::Group(cmd) => handle_group_command(client, *cmd, context),
        AccountWorkerCommand::Messaging(cmd) => handle_messaging_command(client, *cmd, context),
        AccountWorkerCommand::Media(cmd) => handle_media_command(client, *cmd, context),
        AccountWorkerCommand::Backup(cmd) => handle_backup_command(client, *cmd, context),
        AccountWorkerCommand::DeviceSync(cmd) => handle_device_sync_command(client, *cmd, context),
        AccountWorkerCommand::Maintenance(cmd) => handle_maintenance_command(client, *cmd, context),
        AccountWorkerCommand::Push(cmd) => handle_push_command(client, *cmd, context),
    }
}

#[inline(never)]
fn handle_lifecycle_command<'a>(
    client: &'a mut AppClient,
    command: LifecycleCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext {
        commands,
        pending,
        publish,
        shared,
        scheduled_convergence,
        recovery_runner,
        unit,
        sign_in_held,
        media_http,
        ..
    } = context;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        // The worker takes a host inbox check before it dispatches a command
        // (`relay_checks`), so no worker path reaches this arm; one that
        // would checks nothing and says so.
        LifecycleCommand::CheckRelays { respond } => crate::client::boxed(move || async move {
            let _ = reply(respond, Err(AppError::RelayCheckRunning), client);
            true
        }),
        LifecycleCommand::RefreshRelayHealth { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, false, client);
                true
            })
        }
        LifecycleCommand::ConnectivityRestored { respond } => {
            crate::client::boxed(move || async move {
                let result = client.note_connectivity_restored().map(|_| ());
                client.wake_disconnected_relays().await;
                scheduled_convergence.wake_after_connectivity_restored();
                diagnostics.respond(respond, result, client);
                true
            })
        }
        LifecycleCommand::NetworkStartupSettled { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, (), client);
                true
            })
        }
        LifecycleCommand::StartupCatchUpResult { outcome, respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, outcome, client);
                true
            })
        }
        LifecycleCommand::Drain { respond } => crate::client::boxed(move || async move {
            let _ = reply(respond, (), client);
            true
        }),
        LifecycleCommand::RetryRuntimeGroupSubscriptions { respond } => {
            crate::client::boxed(move || async move {
                let pending = match client
                    .retry_pending_runtime_group_subscription_refresh()
                    .await
                {
                    Ok(pending) => pending,
                    Err(error) => {
                        publish.failure(
                            client,
                            "runtime group subscription refresh failed",
                            &error,
                        );
                        true
                    }
                };
                let _ = reply(respond, pending, client);
                true
            })
        }
        LifecycleCommand::ReconnectRelay {
            canonical_url,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.reconnect_relay(canonical_url).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        LifecycleCommand::DeleteAuditLog { path, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.rotate_audit_log_if_active(&path)
            })
        }
        LifecycleCommand::ApplyAuditLogSetting { respond } => {
            crate::client::boxed(move || async move {
                let result = client.app.audit_log_settings().map(|settings| {
                    if marmot_forensics::ForensicRecorder::is_enabled(&client.audit)
                        != settings.enabled
                    {
                        client.set_audit_recording(settings.enabled);
                    }
                    media_http.audit.sync_active(client.audit.clone());
                });
                let _ = reply(respond, result, client);
                true
            })
        }
        LifecycleCommand::CatchUp { respond } => crate::client::boxed(move || async move {
            let start_seq = shared.catch_up_sequence.begin_pass();
            let sync_started_at = Instant::now();
            let result = match client.sync_automatically_with_partial_progress().await {
                Ok(summary) => {
                    publish.summary(client, &summary);
                    publish.publish_client_pending_projection_updates(client);
                    if sync_summary_triggers_audit_tracker_update(&summary) {
                        shared.schedule_audit_log_tracker_update("catch_up");
                    }
                    Ok(())
                }
                Err(failure) => {
                    publish.summary_with_audit(
                        client,
                        &failure.partial_summary,
                        shared,
                        "catch_up",
                    );
                    let message = account_error_message("runtime catch-up failed", &failure.source);
                    publish.account_error(Emit::Quiescent(client), message.clone());
                    Err(AccountCatchUpFailure::new(
                        message,
                        failure.classification(),
                    ))
                }
            };
            shared.observer.performance().record_classified_result(
                AppPerformanceOperation::AccountSync,
                sync_started_at.elapsed(),
                result
                    .as_ref()
                    .err()
                    .map(AccountCatchUpFailure::classification),
            );
            let retry_after_response = result.is_ok();
            let _ = reply(respond, AccountCatchUpOutcome { start_seq, result }, client);
            if retry_after_response {
                client
                    .retry_pending_push_registration_shares_best_effort()
                    .await;
            }
            true
        }),
        LifecycleCommand::RepairFullHistory { respond } => {
            crate::client::boxed(move || async move {
                let _unit = unit.enter(WorkerUnit::Repair);
                let sync_started_at = Instant::now();
                let published = publish_before_unit(client);
                // Observe cancellation at checkpoint boundaries, never by dropping
                // an in-flight durable ingest or a live engine transaction.
                let cancelled = || respond.is_closed() || shared.lifecycle().is_stopping();
                let repaired = crate::client::boxed(|| {
                    defer_commands_until(
                        published,
                        client.repair_full_history_cancellable(&cancelled, recovery_runner),
                        commands,
                        pending,
                        None,
                        sign_in_held,
                    )
                })
                .await;
                let failed = repaired
                    .as_ref()
                    .err()
                    .filter(|failure| !failure.source.repair_covered_its_window())
                    .map(ClassifiedSyncFailure::classification);
                let result = match repaired {
                    Ok(summary) => {
                        publish.summary_with_audit(client, &summary, shared, "repair_full_history");
                        Ok(summary)
                    }
                    Err(failure) => {
                        publish.summary_with_audit(
                            client,
                            &failure.partial_summary,
                            shared,
                            "repair_full_history",
                        );
                        let message =
                            account_error_message("full-history repair failed", &failure.source);
                        if failed.is_some() {
                            publish.account_error(Emit::Quiescent(client), message.clone());
                        }
                        let source = AccountCatchUpFailure::from_sync_failure(message, &failure);
                        Err(SyncFailure::new(
                            *failure.partial_summary,
                            AppError::AccountCatchUp(source),
                        ))
                    }
                };
                shared.observer.performance().record_classified_result(
                    AppPerformanceOperation::AccountSync,
                    sync_started_at.elapsed(),
                    failed,
                );
                // Repair can rearm a group even when history remains incomplete.
                // Publish those changes before the caller re-reads its status.
                publish.publish_client_pending_projection_updates(client);
                let _ = reply(respond, result, client);
                true
            })
        }
        #[cfg(test)]
        LifecycleCommand::UnhydratedGroupCount { respond } => {
            crate::client::boxed(move || async move {
                let count = client.runtime.session().unhydrated_group_ids().len();
                let _ = reply(respond, count, client);
                true
            })
        }
        #[cfg(test)]
        LifecycleCommand::UnlinkDeviceForTest { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, client.mark_device_unlinked(), client);
                true
            })
        }
        #[cfg(test)]
        LifecycleCommand::ReInitForTest { old, new, respond } => {
            crate::client::boxed(move || async move {
                let result = client
                    .app
                    .account_storage(&client.state.label)
                    .and_then(|storage| {
                        client.mark_read_state_groups_dirty([&old, &new]);
                        crate::tests::reinit_continuity::record_reinit(
                            &storage, &old, &new, 0x0020,
                        );
                        client.stitch_reinit_continuity_and_sync().map(drop)
                    });
                let _ = reply(respond, result, client);
                true
            })
        }
        #[cfg(test)]
        LifecycleCommand::OverdueComponentRecheckForTest { respond } => {
            crate::client::boxed(move || async move {
                let result = overdue_component_recheck_for_test(client).await;
                let _ = reply(respond, result, client);
                true
            })
        }
        #[cfg(test)]
        LifecycleCommand::SubscribeReadStateForTest { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, client.subscribe_read_state(), client);
                true
            })
        }
        // The worker loop answers it from its runner before dispatch.
        #[cfg(test)]
        LifecycleCommand::RecoveryRunnerPassForTest { respond, .. } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, None, client);
                true
            })
        }
    }
}

#[inline(never)]
fn handle_group_command<'a>(
    client: &'a mut AppClient,
    command: GroupCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext {
        commands,
        pending,
        publish,
        shared,
        media_http,
        scheduled_convergence,
        recovery_runner,
        unit,
        sign_in_held,
        ..
    } = context;
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        GroupCommand::CreateGroup {
            queued_at,
            request,
            mut options,
            respond,
        } => crate::client::boxed(move || async move {
            let create_unit = unit.enter(WorkerUnit::InviteOrCreate);
            let telemetry = shared.observer.performance().clone();
            telemetry.record(
                AppPerformanceOperation::GroupCreateQueueWait,
                queued_at.elapsed(),
                true,
            );
            let (name, members, prepared_image_upload_id) = match *request {
                GroupCreationRequest::Group {
                    name,
                    members,
                    prepared_image_upload_id,
                } => (name, members, prepared_image_upload_id),
                GroupCreationRequest::Direct {
                    peer_account_id_hex,
                } => {
                    match client.reusable_direct_group(&peer_account_id_hex) {
                        Ok(Some(created)) => {
                            if created.chat_list_row.is_some() {
                                publish_created_group(
                                    Emit::Quiescent(client),
                                    events,
                                    account_id_hex,
                                    account_label,
                                    &created,
                                );
                            }
                            publish.publish_client_pending_projection_updates(client);
                            diagnostics.respond(
                                respond,
                                Ok(crate::GroupMemberResult {
                                    operation: Some(created),
                                    member_outcomes: Vec::new(),
                                }),
                                client,
                            );
                            return true;
                        }
                        Err(error) => {
                            publish.publish_client_pending_projection_updates(client);
                            diagnostics.respond(respond, Err(error), client);
                            return true;
                        }
                        Ok(None) => {}
                    }
                    options.initial_admins = vec![peer_account_id_hex.clone()];
                    options.member_resolution = nostr_directory::MemberResolutionPolicy::Atomic;
                    (String::new(), vec![peer_account_id_hex], None)
                }
            };
            let member_refs = members.iter().map(String::as_str).collect::<Vec<_>>();
            let result = match prepared_image_upload_id {
                None => {
                    client
                        .create_group_with_options_and_telemetry(
                            &name,
                            &member_refs,
                            *options,
                            &telemetry,
                        )
                        .await
                }
                Some(upload_id) => {
                    client
                        .create_group_with_prepared_initial_image_and_telemetry(
                            &name,
                            &member_refs,
                            *options,
                            &upload_id,
                            &telemetry,
                        )
                        .await
                }
            };
            let response_handoff_started_at = PerformanceTimer::start();
            let created = result
                .as_ref()
                .is_ok_and(|result| result.operation.is_some());
            // The wave counts before the host hears of the create, by event
            // or reply, so a shutdown begun from either waits for it
            // (mdk#3466 L3).
            let wave_counted = created.then(|| client.count_welcome_wave());
            if let Ok(crate::GroupMemberResult {
                operation: Some(created_group),
                ..
            }) = &result
            {
                publish_created_group(
                    Emit::Quiescent(client),
                    events,
                    account_id_hex,
                    account_label,
                    created_group,
                );
            }
            let response_sent =
                respond_diagnosed(shared, diagnostics.permit.as_ref(), respond, result, client)
                    .is_ok();
            telemetry.record(
                AppPerformanceOperation::GroupCreateResponseHandoff,
                response_handoff_started_at.elapsed(),
                response_sent,
            );
            drop(create_unit);
            if created {
                let _unit = unit.enter(WorkerUnit::WelcomeFanout);
                let published = publish_before_unit(client);
                crate::client::boxed(|| {
                    defer_commands_until(
                        published,
                        async {
                            // The route sync and warm pass run here; the
                            // publishes run beside the writer, and the worker
                            // settles them, the push-share retry after (mdk#3466).
                            // An undelivered Welcome stays owed; the events
                            // report it.
                            let running = client
                                .start_unpublished_welcome_delivery(Some(&telemetry))
                                .await;
                            drop(wave_counted);
                            publish.welcome_deliveries(client);
                            if !running {
                                client
                                    .retry_pending_push_registration_shares_best_effort()
                                    .await;
                            }
                        },
                        commands,
                        pending,
                        None,
                        sign_in_held,
                    )
                })
                .await;
            }
            true
        }),
        GroupCommand::Members { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // On-demand promotion (mdk#1161): normally a no-op (the startup
                // pipeline hydrated everything), but if the pipeline aborted on a
                // storage error the leftover groups must still promote on first
                // read instead of surfacing GroupHydrationPending forever.
                let resolved = hydrate_for_read(client, group_id);
                client.members(&resolved)
            })
        }
        GroupCommand::GroupCoMembers { respond } => {
            diagnostics.run(client, respond, co_members_after_hydration)
        }
        GroupCommand::MemberIdsPage { group_ids, respond } => {
            crate::client::boxed(move || async move {
                // The page is one worker command, but each requested group keeps
                // the same on-demand promotion and quarantine gate as `Members`.
                diagnostics.respond(
                    respond,
                    member_ids_page_after_hydration(client, &group_ids),
                    client,
                );
                true
            })
        }
        GroupCommand::GroupMlsState { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // See the Members arm: on-demand promotion for pipeline-abort
                // leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_mls_state(&resolved)
            })
        }
        GroupCommand::GroupRoster { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                group_roster_after_hydration(client, &group_id)
            })
        }
        GroupCommand::HydrateGroups { group_ids, respond } => {
            crate::client::boxed(move || async move {
                acknowledge_hydration(client, &group_ids, respond);
                true
            })
        }
        GroupCommand::EnableGroupDisbanding { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.enable_group_disbanding(&group_id).await;
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::AccountDevicesActivation { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                let resolved = hydrate_for_read(client, group_id);
                client.account_devices_activation(&resolved)
            })
        }
        GroupCommand::EnableAccountDevices { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.enable_account_devices(&group_id).await;
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::DisbandGroup { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.disband_group(&group_id).await;
                publish.group(client, &group_id);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::AcknowledgeDisbandFailure { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.acknowledge_disband_failure(&group_id);
                if matches!(result, Ok(true)) {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::QuarantinedGroups { respond } => {
            diagnostics.run(client, respond, move |client| {
                Ok(client.quarantined_groups())
            })
        }
        GroupCommand::RetryHydrateQuarantinedGroup { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.retry_hydrate_quarantined_group(&group_id);
                if matches!(result, Ok(true)) {
                    // The group is live again; the engine queued a
                    // `GroupHydrationRecovered` event. Drain it now so
                    // subscribers see the typed recovery event
                    // deterministically at retry time rather than only
                    // when unrelated relay traffic later triggers a
                    // drain (mdk#426). Publish those events plus a
                    // `GroupStateUpdated` so chat-list / projection
                    // consumers refresh and the group leaves the recovery
                    // surface and reappears as a normal chat.
                    match client.drain_pending_session_events().await {
                        Ok(summary) => {
                            publish.summary(client, &summary);
                            publish.publish_client_pending_projection_updates(client);
                        }
                        Err(err) => publish.failure(client, "retry recovery drain failed", &err),
                    }
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::GroupAppComponent {
            group_id,
            component_id,
            respond,
        } => crate::client::boxed(move || async move {
            let result = resolve_and_hydrate_group(client, &group_id)
                .and_then(|resolved| client.group_app_component(&resolved, component_id));
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::UpdateAppComponent {
            group_id,
            component_id,
            data,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_app_component(&group_id, component_id, data)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::UpdateMessageRetention {
            group_id,
            disappearing_message_secs,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_message_retention(&group_id, disappearing_message_secs)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::UpdateGroupAvatarUrl {
            group_id,
            url,
            dim,
            thumbhash,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_group_avatar_url(&group_id, url, dim, thumbhash)
                .await;
            if result.is_ok() {
                // Drain the kind-1210 row this commit queued, like the
                // sibling UpdateGroupProfile / UpdateGroupImage handlers —
                // otherwise the avatar-changed caption reaches live
                // timeline subscribers only on the next snapshot reload.
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::SafeExportSecret {
            group_id,
            component_id,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.safe_export_secret(&group_id, component_id)
        }),
        GroupCommand::ExporterSecret {
            group_id,
            label,
            length,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.exporter_secret(&group_id, &label, length)
        }),
        GroupCommand::InviteMembers {
            group_id,
            members,
            initial_admins,
            member_resolution,
            respond,
        } => invite_members_worker_future(
            client,
            group_id,
            members,
            initial_admins,
            member_resolution,
            InviteMembersWorkerArgs {
                unit,
                shared,
                publish,
                storage_permit: diagnostics.permit,
                commands,
                pending,
                sign_in_held,
                allow_durable_plan: false,
            },
            move |client, shared, storage_permit, outcome| {
                let _ = respond_diagnosed(
                    shared,
                    storage_permit,
                    respond,
                    outcome.map(|o| o.result),
                    client,
                );
            },
        ),
        GroupCommand::InviteMembersWithPlan {
            group_id,
            members,
            initial_admins,
            member_resolution,
            respond,
        } => invite_members_worker_future(
            client,
            group_id,
            members,
            initial_admins,
            member_resolution,
            InviteMembersWorkerArgs {
                unit,
                shared,
                publish,
                storage_permit: diagnostics.permit,
                commands,
                pending,
                sign_in_held,
                allow_durable_plan: true,
            },
            move |client, shared, storage_permit, outcome| {
                let _ = respond_diagnosed(shared, storage_permit, respond, outcome, client);
            },
        ),
        GroupCommand::RemoveMembers {
            group_id,
            members,
            respond,
        } => crate::client::boxed(move || async move {
            let result = async {
                let member_refs = members.iter().map(String::as_str).collect::<Vec<_>>();
                client.remove_members(&group_id, &member_refs).await
            }
            .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::LeaveGroup { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.leave_group(&group_id).await;
                // Drain the kind-1210 "member left" row this commit queued. Sibling
                // mutators (invite/remove/profile) already flush
                // `pending_projection_updates`; without this the live timeline stays
                // stale until some later unrelated command emits the row mis-timed.
                publish.publish_client_pending_projection_updates(client);
                // Published regardless of outcome. The engine records the durable
                // leave request before it publishes, so a leave that failed at the
                // relay still changed what subscribers should render: the group is
                // now pending-leave even though `self_membership` is still `Member`.
                // Without this, a failed leave leaves the flag invisible until some
                // unrelated refresh. A no-op re-read is cheap — `subscribe_chat_list`
                // fingerprint-dedupes it away when nothing actually changed.
                publish.group(client, &group_id);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::CancelLeave { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.cancel_leave(&group_id);
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::DismissReInitSuccessorNotice { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.dismiss_reinit_successor_notice(&group_id);
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::LeaveGroupForSignOut { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.leave_group_for_sign_out(&group_id).await;
                // As `LeaveGroup`: drain the queued "member left" row and
                // re-render the chat whatever the outcome.
                publish.group_with_projections(client, &group_id);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::SignOutAdminLeave { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.sign_out_admin_leave(&group_id)
            })
        }
        GroupCommand::ForgetGroupLocal { group_id, respond } => {
            crate::client::boxed(move || async move {
                #[cfg(test)]
                let taken = Instant::now();
                let resolved = crate::runtime::run_blocking_in_place(|| {
                    client.resolve_group_id(&group_id).unwrap_or(group_id)
                });
                #[cfg(test)]
                let result = isolation_tests::forget(shared, client, &resolved, taken).await;
                #[cfg(not(test))]
                let result = client.forget_group_local(&resolved).await;
                if result.is_ok() {
                    scheduled_convergence.note_success(&resolved);
                }
                if matches!(result, Ok(true)) {
                    publish.group(client, &resolved);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::DeleteGroupLocal { group_id, respond } => {
            crate::client::boxed(move || async move {
                let resolved = client.resolve_group_id(&group_id).unwrap_or(group_id);
                let result = client.delete_group_local(&resolved).await;
                if matches!(result, Ok(true)) {
                    publish.group(client, &resolved);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::GroupRecoveryStatus { group_id, respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(
                    respond,
                    group_recovery_after_hydration(client, &group_id),
                    client,
                );
                true
            })
        }
        GroupCommand::AccountRecoveryStatus { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.account_recovery_status()
            })
        }
        GroupCommand::AcknowledgeGroupCatchingUp { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.acknowledge_group_catching_up(&group_id)
            })
        }
        GroupCommand::CatchUpGroup {
            group_id,
            deadline,
            mut respond,
        } => crate::client::boxed(move || async move {
            if respond.is_closed() || shared.lifecycle().is_stopping() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                diagnostics.respond(respond, Ok(crate::GroupCatchUpOutcome::TimedOut), client);
                return true;
            }
            let _unit = unit.enter(WorkerUnit::CatchUp);
            let published = publish_before_unit(client);
            let cancel_token = tokio_util::sync::CancellationToken::new();
            let mut shutdown = shared.lifecycle().subscribe_shutdown();
            let result = {
                let cancel_on_stop = cancel_token.clone();
                let work = crate::client::boxed(|| {
                    defer_commands_until(
                        published,
                        client.catch_up_group_until_cancellable(
                            &group_id,
                            deadline,
                            cancel_token.clone(),
                            recovery_runner,
                        ),
                        commands,
                        pending,
                        None,
                        sign_in_held,
                    )
                });
                let cancelled = async {
                    tokio::select! {
                        () = respond.closed() => {}
                        _ = shutdown.wait_for(|stopping| *stopping) => {}
                    }
                };
                drive_catch_up_with_cancellation(work, cancelled, &cancel_on_stop).await
            };
            let summary = client.take_pending_applied_sync_summary();
            publish.summary_with_audit(client, &summary, shared, "catch_up_group");
            super::schedule_pending_convergence_groups(scheduled_convergence, client);
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::AcknowledgeGroupCommitUndelivered { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.acknowledge_group_commit_undelivered(&group_id)
            })
        }
        GroupCommand::GroupCommitDelivery { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.group_commit_delivery(&group_id)
            })
        }
        GroupCommand::GroupChangesNotDelivered { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // The records answer only for a live group. See the Members
                // arm: on-demand promotion for pipeline-abort leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_changes_not_delivered(&resolved)
            })
        }
        GroupCommand::GroupPendingCommit { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // See the Members arm: on-demand promotion for pipeline-abort
                // leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_pending_commit(&resolved)
            })
        }
        GroupCommand::AcknowledgeChangeNotDelivered {
            group_id,
            commit_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let resolved = hydrate_for_read(client, group_id);
            diagnostics.respond(
                respond,
                client.acknowledge_change_not_delivered(&resolved, &commit_id_hex),
                client,
            );
            true
        }),
        GroupCommand::ConfirmGroupRejoin {
            welcome_id,
            token,
            respond,
        } => crate::client::boxed(move || async move {
            let result = match client
                .prepare_confirm_group_rejoin_step(&welcome_id, &token)
                .await
            {
                Ok(crate::client::ConfirmRejoinStep::Immediate(result)) => result,
                Ok(crate::client::ConfirmRejoinStep::NeedsFetch(fetch)) => {
                    if let Ok(permit) = media_http.permits.clone().try_acquire_owned() {
                        spawn_media_http(
                            media_http,
                            permit,
                            fetch.run(),
                            move |(state, result)| MediaHttpCompletion::ConfirmRejoinFetch {
                                state,
                                result,
                                respond,
                            },
                        );
                    } else {
                        media_http
                            .pending_confirm_rejoins
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push_back(PendingConfirmRejoinTask { fetch, respond });
                    }
                    return true;
                }
                Err(err) => Err(err),
            };
            publish.pending(client);
            let _ = reply(respond, result, client);
            true
        }),
        GroupCommand::DeclineGroupRejoin {
            welcome_id,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.decline_group_rejoin(&welcome_id);
            publish.publish_client_pending_projection_updates(client);
            let _ = reply(respond, result, client);
            true
        }),
        GroupCommand::RequestSiblingChatResync { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.request_sibling_chat_resync(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::ConfirmSiblingChatResync { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.confirm_sibling_chat_resync(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::CancelSiblingChatResync { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.cancel_sibling_chat_resync(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::PendingExternalTreeInvites { respond } => {
            crate::client::boxed(move || async move {
                let result = client.pending_external_tree_invites();
                publish_device_group_changes(client, events, account_id_hex, account_label);
                let _ = reply(respond, result, client);
                true
            })
        }
        GroupCommand::AcceptExternalTreeInvite {
            delivery_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = match client
                .prepare_accept_external_tree_invite_step(&delivery_id_hex)
                .await
            {
                Ok(crate::client::AcceptExternalTreeInviteStep::Immediate(result)) => result,
                Ok(crate::client::AcceptExternalTreeInviteStep::NeedsFetch(fetch)) => {
                    if let Ok(permit) = media_http.permits.clone().try_acquire_owned() {
                        spawn_media_http(
                            media_http,
                            permit,
                            fetch.run(),
                            move |(state, result)| {
                                MediaHttpCompletion::AcceptExternalTreeInviteFetch {
                                    state,
                                    result,
                                    respond,
                                }
                            },
                        );
                    } else {
                        media_http
                            .pending_accept_external_tree_invites
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push_back(PendingAcceptExternalTreeInviteTask { fetch, respond });
                    }
                    return true;
                }
                Err(err) => Err(err),
            };
            publish.pending(client);
            publish_device_group_changes(client, events, account_id_hex, account_label);
            let _ = reply(respond, result, client);
            true
        }),
        GroupCommand::DeclineExternalTreeInvite {
            delivery_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let mut cancelled = Vec::new();
            {
                let mut queue = media_http
                    .pending_accept_external_tree_invites
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let mut i = 0;
                while i < queue.len() {
                    if queue[i].fetch.delivery_id_hex() == delivery_id_hex {
                        if let Some(task) = queue.remove(i) {
                            cancelled.push(task);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            for task in cancelled {
                client.cancel_queued_accept_external_tree_invite(task.fetch);
                let _ = reply(
                    task.respond,
                    Ok(crate::ExternalTreeInviteAcceptOutcome::AlreadyProcessed),
                    client,
                );
            }
            let result = client.decline_external_tree_invite(&delivery_id_hex).await;
            publish_device_group_changes(client, events, account_id_hex, account_label);
            let _ = reply(respond, result, client);
            true
        }),
        GroupCommand::AcceptGroupInvite { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.accept_group_invite(&group_id);
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                let retry_after_response = result.is_ok();
                diagnostics.respond(respond, result, client);
                if retry_after_response {
                    client
                        .retry_pending_push_registration_shares_best_effort()
                        .await;
                }
                true
            })
        }
        GroupCommand::DeclineGroupInvite { group_id, respond } => {
            crate::client::boxed(move || async move {
                // Declining leaves the group, which cannot be undone. A requester
                // that stopped waiting (for example after the worker response
                // deadline) reports the outcome as unknown and may have decided to
                // accept since; running its queued decline now would leave a group
                // the account meant to keep.
                if respond.is_closed() {
                    return true;
                }
                let result = client.decline_group_invite(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::SetGroupArchived {
            group_id,
            archived,
            respond,
        } => crate::client::boxed(move || async move {
            // The archive projection events (ArchiveChanged chat-list
            // update + GroupStateUpdated) are published by the single
            // caller `MarmotAppRuntime::set_group_archived` after this
            // command returns. Emitting `GroupStateUpdated` here too
            // would race ahead of the ArchiveChanged trigger and get
            // fingerprint-deduped by `subscribe_chat_list`, so
            // subscribers would see a generic state change instead of
            // the archive-specific trigger. Keep this worker handler
            // limited to mutating the authoritative in-memory state.
            let result = client.set_group_archived(&group_id, archived);
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::PromoteAdmin {
            group_id,
            member_ref,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.promote_admin(&group_id, &member_ref).await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::DemoteAdmin {
            group_id,
            member_ref,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.demote_admin(&group_id, &member_ref).await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::SelfDemoteAdmin { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.self_demote_admin(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        GroupCommand::UpdateGroupProfile {
            group_id,
            name,
            description,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_group_profile(&group_id, name.as_deref(), description.as_deref())
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::UpdateGroupImage {
            group_id,
            plaintext,
            media_type,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_group_image(&group_id, plaintext, &media_type)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        GroupCommand::RetryGroupConvergence { group_id, respond } => {
            crate::client::boxed(move || async move {
                let _unit = unit.enter(WorkerUnit::Convergence);
                let result = client.retry_group_convergence(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
    }
}

#[inline(never)]
fn handle_messaging_command<'a>(
    client: &'a mut AppClient,
    command: MessagingCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext {
        publish,
        shared,
        unit,
        ..
    } = context;
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        MessagingCommand::CaptureConversation {
            queued,
            group_id,
            query,
            store_epoch,
            observer,
            respond,
        } => crate::client::boxed(move || async move {
            serve_conversation_capture(
                client,
                queued,
                &group_id,
                *query,
                &store_epoch,
                observer,
                respond,
            );
            true
        }),
        MessagingCommand::SendMessageDraft {
            enqueued_at,
            queued,
            group_id,
            revision,
            attachments,
            respond,
        } => crate::client::boxed(move || async move {
            let _unit = unit.enter(WorkerUnit::Send);
            if let Some(queued) = queued {
                (*queued).finish(TelemetryOutcome::Success);
            }
            let telemetry = shared.observer.performance().clone();
            let execution = telemetry.observe(RuntimeOp::SendExecution);
            let send_started_at = PerformanceTimer::start();
            telemetry.record(
                AppPerformanceOperation::OutboundMessageQueueWait,
                enqueued_at.elapsed(),
                true,
            );
            client.send_telemetry = Some(telemetry.clone());
            let result = client
                .send_message_draft_with_local_projection(
                    &group_id,
                    *revision,
                    attachments,
                    publish.local_echo(enqueued_at, shared),
                )
                .await;
            client.send_telemetry = None;
            execution.finish_app(&result);
            telemetry.record(
                AppPerformanceOperation::OutboundMessageSend,
                send_started_at.elapsed(),
                result.is_ok(),
            );
            diagnostics.respond(respond, result, client);
            true
        }),
        MessagingCommand::SendMessage {
            enqueued_at,
            queued,
            group_id,
            payload,
            respond,
        } => crate::client::boxed(move || async move {
            let _unit = unit.enter(WorkerUnit::Send);
            send_message_on_worker(
                client,
                enqueued_at,
                queued,
                group_id,
                payload,
                respond,
                publish,
                shared,
                diagnostics.permit,
            )
            .await;
            true
        }),
        MessagingCommand::SendAppEvent {
            enqueued_at,
            group_id,
            intent,
            respond,
        } => crate::client::boxed(move || async move {
            let _unit = unit.enter(WorkerUnit::Send);
            let send_started_at = PerformanceTimer::start();
            shared.observer.performance().record(
                AppPerformanceOperation::OutboundMessageQueueWait,
                enqueued_at.elapsed(),
                true,
            );
            client.send_telemetry = Some(shared.observer.performance().clone());
            let result = match *intent {
                AppMessageIntent::Reaction {
                    target_message_id,
                    emoji,
                    tags,
                    attachments,
                } => {
                    client
                        .react_to_message_with_local_projection(
                            &group_id,
                            &target_message_id,
                            &emoji,
                            tags,
                            attachments,
                            publish.local_echo(enqueued_at, shared),
                        )
                        .await
                }
                intent => client
                    .send_app_event_with_local_projection(
                        &group_id,
                        intent,
                        publish.local_echo(enqueued_at, shared),
                    )
                    .await
                    .map(|(_event, summary)| summary),
            };
            client.send_telemetry = None;
            shared.observer.performance().record(
                AppPerformanceOperation::OutboundMessageSend,
                send_started_at.elapsed(),
                result.is_ok(),
            );
            diagnostics.respond(respond, result, client);
            true
        }),
        MessagingCommand::SecureDeleteExpiredPlaintext { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.secure_delete_expired_plaintext_for_group(&group_id)
            })
        }
        MessagingCommand::DiscardFailedSend {
            group_id,
            message_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            // The discard holds the client while it reports its update, so
            // the update waits for the call to return and goes out at that
            // quiescent point, before the reply.
            let mut updates = Vec::new();
            let result = client.discard_failed_send_with_local_projection(
                &group_id,
                &message_id_hex,
                |update| updates.push(update),
            );
            for update in updates {
                publish_app_runtime_projection_update(
                    Emit::Quiescent(client),
                    events,
                    account_id_hex,
                    account_label,
                    update,
                );
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        MessagingCommand::SweepExpiredRetention { now_ms, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.sweep_expired_retention(now_ms)
            })
        }
        MessagingCommand::NextRetentionSweepDue { now_ms, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.next_retention_sweep_due(now_ms)
            })
        }
        MessagingCommand::HistoryNotices { respond } => {
            diagnostics.run(client, respond, move |client| client.history_notices())
        }
        MessagingCommand::DismissHistoryNotice { notice_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.dismiss_history_notice(&notice_id);
                // Announce the removal before the caller re-reads anything.
                publish.account_changes(client);
                diagnostics.respond(respond, result, client);
                true
            })
        }
    }
}

#[inline(never)]
fn handle_media_command<'a>(
    client: &'a mut AppClient,
    command: MediaCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext {
        app,
        publish,
        shared,
        media_http,
        ..
    } = context;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        MediaCommand::StagePreparedGroupImage {
            plaintext,
            media_type,
            respond,
        } => crate::client::boxed(move || async move {
            let started_at = PerformanceTimer::start();
            let result = client.stage_prepared_initial_group_image(&plaintext, &media_type);
            shared.observer.performance().record(
                AppPerformanceOperation::GroupCreateImagePreprocess,
                started_at.elapsed(),
                result.is_ok(),
            );
            diagnostics.respond(respond, result, client);
            true
        }),
        MediaCommand::UploadPreparedGroupImage {
            admission,
            upload_id,
            server,
            respond,
        } => crate::client::boxed(move || async move {
            match client.prepare_initial_group_image_upload(
                &upload_id,
                server,
                app.allow_loopback_blob_endpoints(),
            ) {
                Ok(PreparedGroupImageUploadStart::Complete(status)) => {
                    let _ = reply(respond, Ok(status), client);
                }
                Ok(PreparedGroupImageUploadStart::Http(http)) => {
                    if let Err(err) = reserve_prepared_group_image_upload(media_http, &upload_id) {
                        diagnostics.respond(respond, Err(err), client);
                        return false;
                    }
                    let permit = reserve_media_http(media_http);
                    let started_at = Instant::now();
                    spawn_media_http(media_http, permit, http.run(), move |result| {
                        MediaHttpCompletion::PreparedGroupImageUpload {
                            upload_id,
                            result,
                            respond,
                            started_at,
                        }
                    });
                }
                Err(err) => {
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            drop(admission);
            true
        }),
        MediaCommand::PreparedGroupImageStatus { upload_id, respond } => {
            crate::client::boxed(move || async move {
                let result =
                    client
                        .prepared_initial_group_image_status(&upload_id)
                        .map(|mut status| {
                            if prepared_group_image_upload_is_in_flight(media_http, &upload_id) {
                                status.state = crate::AppPreparedGroupImageUploadState::Uploading;
                            }
                            status
                        });
                diagnostics.respond(respond, result, client);
                true
            })
        }
        MediaCommand::PreparedGroupImages { respond } => crate::client::boxed(move || async move {
            let result = client.prepared_initial_group_images().map(|mut statuses| {
                for status in &mut statuses {
                    if prepared_group_image_upload_is_in_flight(media_http, &status.upload_id) {
                        status.state = crate::AppPreparedGroupImageUploadState::Uploading;
                    }
                }
                statuses
            });
            diagnostics.respond(respond, result, client);
            true
        }),
        MediaCommand::DownloadGroupImage {
            admission,
            group_id,
            respond,
        } => crate::client::boxed(move || async move {
            let permit = reserve_media_http(media_http);
            drop(admission);
            match client.prepare_group_image_download(&group_id).await {
                Ok(http) => spawn_media_http(media_http, permit, http.run(), move |result| {
                    MediaHttpCompletion::GroupImage { result, respond }
                }),
                Err(err) => {
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            true
        }),
        MediaCommand::ReplaceEncryptedMediaBlobEndpoints {
            group_id,
            endpoints,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .replace_encrypted_media_blob_endpoints(&group_id, endpoints)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        MediaCommand::BuildMediaImetaTag {
            group_id,
            reference,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.build_media_imeta_tag(&group_id, &reference).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        MediaCommand::UploadMedia {
            admission,
            group_id,
            request,
            respond,
        } => crate::client::boxed(move || async move {
            let started_at = Instant::now();
            let permit = reserve_media_http(media_http);
            drop(admission);
            match client
                .prepare_encrypted_media_upload_payload(&group_id, *request)
                .await
            {
                Ok((http, finish)) => spawn_media_http_cooperative(
                    media_http,
                    permit,
                    http.with_tasks(media_http.tasks.clone())
                        .with_audit(media_http.audit.clone())
                        .run(),
                    move |result| MediaHttpCompletion::Upload {
                        finish,
                        result: result.map(|(result, uploads)| (result, Box::new(uploads))),
                        respond,
                        started_at,
                    },
                ),
                Err(err) => {
                    if !matches!(err, AppError::UnknownGroup(_))
                        && let Ok(resolved) = client.resolve_existing_group(&group_id)
                        && let Some(audit) = crate::media::audit::AttachmentAuditRecorder::new(
                            media_http.audit.clone(),
                            hex::encode(resolved.as_slice()),
                        )
                    {
                        let (_, category) = crate::media::audit::classify_upload_error(&err);
                        if category == marmot_forensics::AttachmentFailureCategory::Cancelled {
                            audit.record_upload_error_with_duration(None, None, &err, None, 0);
                        } else {
                            audit.record_upload_error(None, None, &err, None, started_at);
                        }
                    }
                    shared.observer.performance().record(
                        AppPerformanceOperation::MediaUpload,
                        started_at.elapsed(),
                        false,
                    );
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            true
        }),
        MediaCommand::DownloadMedia {
            admission,
            group_id,
            message_id_hex,
            reference,
            enqueued_at,
            respond,
        } => crate::client::boxed(move || async move {
            let telemetry = shared.observer.performance().clone();
            telemetry.record(
                AppPerformanceOperation::MediaDownloadQueueWait,
                enqueued_at.elapsed(),
                true,
            );
            let permit = reserve_media_http(media_http);
            drop(admission);
            let preparation_started = PerformanceTimer::start();
            // The block list is read after preparation's awaits, right
            // before the transfer starts (mdk#4230).
            let prepared = match client
                .prepare_encrypted_media_download(&group_id, (*reference).clone())
                .await
            {
                Ok(http) => client
                    .ensure_media_author_not_blocked(
                        &group_id,
                        message_id_hex.as_deref(),
                        &reference,
                    )
                    .map(|()| http),
                Err(err) => Err(err),
            };
            match prepared {
                Ok(http) => {
                    let audit_observation = http.audit_observation();
                    let resolved = client
                        .resolve_group_id(&group_id)
                        .unwrap_or_else(|_| group_id.clone());
                    let group_id_hex = hex::encode(resolved.as_slice());
                    let audit_sink = media_http.audit.clone();
                    telemetry.record(
                        AppPerformanceOperation::MediaDownloadPreparation,
                        preparation_started.elapsed(),
                        true,
                    );
                    spawn_media_http(
                        media_http,
                        permit,
                        async move {
                            let result = http.run_with_classification(Some(telemetry)).await;
                            if let Some(audit) = crate::media::audit::AttachmentAuditRecorder::new(
                                audit_sink,
                                group_id_hex,
                            ) {
                                let obs = crate::media::audit::snapshot_download_observation(
                                    audit_observation.as_ref(),
                                );
                                let duration_ms = crate::media::audit::elapsed_ms(enqueued_at);
                                match &result {
                                    Ok(_) => {
                                        audit.record_download(
                                            obs.endpoint_url,
                                            marmot_forensics::AttachmentDownloadStatus::Completed,
                                            None,
                                            obs.http_status,
                                            0,
                                            duration_ms,
                                        );
                                    }
                                    Err(failure) => {
                                        let category =
                                            crate::media::audit::classify_download_failure(
                                                failure,
                                                obs.effective_failure_category(),
                                            );
                                        let outcome = match failure {
                                            crate::media::AttachmentDownloadFailure::SizeLimit(..)
                                            | crate::media::AttachmentDownloadFailure::UntrustedHost { .. }
                                            | crate::media::AttachmentDownloadFailure::StorageBlocked { .. } => {
                                                marmot_forensics::AttachmentDownloadStatus::Blocked
                                            }
                                            crate::media::AttachmentDownloadFailure::Retry(err)
                                            | crate::media::AttachmentDownloadFailure::Stop(err)
                                                if matches!(
                                                    err,
                                                    AppError::HeldForBlockedAccount
                                                        | AppError::UnsafeMediaFetch(_)
                                                        | AppError::MediaUnfetchable(_)
                                                ) =>
                                            {
                                                marmot_forensics::AttachmentDownloadStatus::Blocked
                                            }
                                            crate::media::AttachmentDownloadFailure::Retry(_) => {
                                                marmot_forensics::AttachmentDownloadStatus::RetryableFailure
                                            }
                                            crate::media::AttachmentDownloadFailure::Stop(_)
                                            | crate::media::AttachmentDownloadFailure::MissingBlob(_)
                                            | crate::media::AttachmentDownloadFailure::FileRequired => {
                                                marmot_forensics::AttachmentDownloadStatus::TerminalFailure
                                            }
                                        };
                                        audit.record_download(
                                            obs.endpoint_url,
                                            outcome,
                                            Some(category),
                                            obs.http_status,
                                            0,
                                            duration_ms,
                                        );
                                    }
                                }
                            }
                            result
                        },
                        move |result| MediaHttpCompletion::Download {
                            result,
                            respond,
                            started_at: enqueued_at,
                        },
                    )
                }
                Err(err) => {
                    if !matches!(err, AppError::UnknownGroup(_))
                        && let Ok(resolved) = client.resolve_existing_group(&group_id)
                        && let Some(audit) = crate::media::audit::AttachmentAuditRecorder::new(
                            media_http.audit.clone(),
                            hex::encode(resolved.as_slice()),
                        )
                    {
                        let outcome = if matches!(
                            err,
                            AppError::HeldForBlockedAccount
                                | AppError::UnsafeMediaFetch(_)
                                | AppError::MediaUnfetchable(_)
                        ) {
                            marmot_forensics::AttachmentDownloadStatus::Blocked
                        } else {
                            marmot_forensics::AttachmentDownloadStatus::TerminalFailure
                        };
                        let category = crate::media::audit::classify_download_error(&err);
                        audit.record_download(
                            None,
                            outcome,
                            Some(category),
                            None,
                            0,
                            crate::media::audit::elapsed_ms(enqueued_at),
                        );
                    }
                    telemetry.record(
                        AppPerformanceOperation::MediaDownloadPreparation,
                        preparation_started.elapsed(),
                        false,
                    );
                    telemetry.record(
                        AppPerformanceOperation::MediaDownload,
                        enqueued_at.elapsed(),
                        false,
                    );
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            true
        }),
        #[cfg(test)]
        MediaCommand::HoldMediaHttp {
            admission,
            started,
            release,
            respond,
        } => crate::client::boxed(move || async move {
            let permit = reserve_media_http(media_http);
            drop(admission);
            spawn_media_http(
                media_http,
                permit,
                async move {
                    let _ = started.send(());
                    release.await.expect("test releases transfer");
                    Ok(Vec::new())
                },
                move |result| MediaHttpCompletion::GroupImage { result, respond },
            );
            false
        }),
    }
}

#[inline(never)]
fn handle_backup_command<'a>(
    client: &'a mut AppClient,
    command: BackupCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext {
        shared, media_http, ..
    } = context;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        BackupCommand::BeginRecoveryWords { respond } => {
            diagnostics.run(client, respond, AppClient::begin_recovery_words)
        }
        BackupCommand::ConfirmRecoveryWords { answers, respond } => {
            crate::client::boxed(move || async move {
                let result = client.confirm_recovery_words(&answers).await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        BackupCommand::CancelRecoveryWords { respond } => {
            crate::client::boxed(move || async move {
                client.cancel_recovery_words();
                diagnostics.respond(respond, Ok(()), client);
                true
            })
        }
        BackupCommand::TurnOffBackups { respond } => crate::client::boxed(move || async move {
            let result = client.turn_off_backups().await;
            diagnostics.respond(respond, result, client);
            true
        }),
        BackupCommand::RunDueBackupPass { respond } => crate::client::boxed(move || async move {
            if !respond.is_closed() {
                dispatch_backup_pass(client, media_http);
                let completion = media_http
                    .history_blobs
                    .backup
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(watch::Sender::subscribe);
                let _ = reply(respond, Ok(completion), client);
            }
            true
        }),
        BackupCommand::BeginBackupRestore { words, respond } => {
            crate::client::boxed(move || async move {
                if !respond.is_closed() {
                    let result = client.begin_backup_restore(words);
                    let operation = result.as_ref().ok().and_then(|status| status.operation);
                    let delivered = respond_diagnosed(
                        shared,
                        diagnostics.permit.as_ref(),
                        respond,
                        result,
                        client,
                    );
                    if delivered.is_ok() && operation.is_some() {
                        dispatch_backup_restore(client, media_http);
                    } else if let Some(operation) = operation {
                        client.cancel_backup_restore(operation);
                    }
                }
                true
            })
        }
        BackupCommand::CancelBackupRestore { operation, respond } => {
            crate::client::boxed(move || async move {
                let result = client.cancel_backup_restore(operation);
                diagnostics.respond(respond, Ok(result), client);
                true
            })
        }
        BackupCommand::BackupRestoreStatus { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, Ok(client.backup_restore_status()), client);
                true
            })
        }
        BackupCommand::WatchBackupRestore { respond } => crate::client::boxed(move || async move {
            let _ = reply(respond, Ok(client.watch_backup_restore()), client);
            true
        }),
        BackupCommand::HistoryImportProvenance {
            group_id,
            event_id,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.history_import_provenance(&group_id, &event_id)
        }),
        BackupCommand::BackupHistoryAvailability { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.backup_history_availability(&group_id)
            })
        }
        BackupCommand::BackupSettings { respond } => {
            diagnostics.run(client, respond, move |client| client.backup_settings())
        }
    }
}

#[inline(never)]
fn handle_device_sync_command<'a>(
    client: &'a mut AppClient,
    command: DeviceSyncCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext {
        publish, shared, ..
    } = context;
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        DeviceSyncCommand::LinkedDevices { respond } => {
            diagnostics.run(client, respond, AppClient::linked_devices)
        }
        DeviceSyncCommand::ChatHistoryImports { respond } => {
            diagnostics.run(client, respond, move |client| client.chat_history_imports())
        }
        DeviceSyncCommand::UnrecognizedSignIns { respond } => {
            diagnostics.run(client, respond, AppClient::unrecognized_sign_ins)
        }
        DeviceSyncCommand::AnswerSignIn {
            slot_id_hex,
            response,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.answer_sign_in(&slot_id_hex, response).await;
            // Announce the answer before the caller re-reads the list.
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        // The worker answers a host check through its sign-in reads before it
        // dispatches a command (`sign_in_reads`), so no worker path reaches
        // this arm; it keeps today's inline check for any that would.
        DeviceSyncCommand::CheckSignIns { respond } => crate::client::boxed(move || async move {
            let result = client.check_sign_ins_now().await;
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        DeviceSyncCommand::StartFresh { respond } => crate::client::boxed(move || async move {
            let result = client.start_fresh();
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        DeviceSyncCommand::StartedFresh { respond } => {
            diagnostics.run(client, respond, move |client| client.started_fresh())
        }
        DeviceSyncCommand::CompromiseWarning { respond } => {
            crate::client::boxed(move || async move {
                let result = client.compromise_warning();
                // A read that gathered announces what it found.
                publish.account_changes(client);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        DeviceSyncCommand::DismissCompromiseWarning { respond } => {
            crate::client::boxed(move || async move {
                let result = client.dismiss_compromise_warning();
                publish.account_changes(client);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        DeviceSyncCommand::PeerPqKeyAlerts { respond } => {
            diagnostics.run(client, respond, move |client| client.peer_pq_key_alerts())
        }
        DeviceSyncCommand::ConfirmPeerPqKey {
            account_id_hex: peer,
            observed_pq_key_hash_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.confirm_peer_pq_key(&peer, observed_pq_key_hash_hex.as_deref());
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        DeviceSyncCommand::DismissPeerPqKeyAlert {
            account_id_hex: peer,
            observed_pq_key_hash_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result =
                client.dismiss_peer_pq_key_alert(&peer, observed_pq_key_hash_hex.as_deref());
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        DeviceSyncCommand::RenameLinkedDevice {
            slot_id_hex,
            label,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.rename_linked_device(&slot_id_hex, &label).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        DeviceSyncCommand::UpdateLinkedDeviceSettings {
            slot_id_hex,
            add_to_all_chats,
            bring_history,
            keep_while_inactive,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_linked_device_settings(
                    &slot_id_hex,
                    add_to_all_chats,
                    bring_history,
                    keep_while_inactive,
                )
                .await;
            diagnostics.respond(respond, result, client);
            true
        }),
        DeviceSyncCommand::RemoveLinkedDevice {
            slot_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.remove_linked_device(&slot_id_hex).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        DeviceSyncCommand::RemovedDeviceLeftoverChats { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.removed_device_leftover_chats()
            })
        }
        DeviceSyncCommand::ChatsClosedToLinkedDevices { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.chats_closed_to_linked_devices()
            })
        }
        DeviceSyncCommand::DeviceSecurityStatus { respond } => {
            diagnostics.run(client, respond, AppClient::device_security_status)
        }
        DeviceSyncCommand::SignOutThroughSiblingsStep { respond } => {
            crate::client::boxed(move || async move {
                let result = client.sign_out_through_siblings_step().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        DeviceSyncCommand::DeviceLink { op, respond } => crate::client::boxed(move || async move {
            let result = client
                .device_link_live(
                    op,
                    Some(&mut |client| {
                        publish_device_link_activity_change(
                            client,
                            events,
                            account_id_hex,
                            account_label,
                        );
                    }),
                )
                .await;
            diagnostics.respond(respond, result, client);
            true
        }),
    }
}

#[inline(never)]
fn handle_maintenance_command<'a>(
    client: &'a mut AppClient,
    command: MaintenanceCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext {
        publish,
        shared,
        media_http,
        ..
    } = context;
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        MaintenanceCommand::KeyPackageRefreshOverdue { respond } => {
            diagnostics.run(client, respond, AppClient::key_package_refresh_overdue)
        }
        MaintenanceCommand::PendingWelcomeDeliveries { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.pending_welcome_deliveries()
            })
        }
        MaintenanceCommand::InviteDeliveries { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.invite_deliveries(group_id.as_ref())
            })
        }
        MaintenanceCommand::InvitePlans { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.invite_plans(group_id.as_ref())
            })
        }
        MaintenanceCommand::InvitePlan { plan_id, respond } => {
            diagnostics.run(client, respond, move |client| client.invite_plan(&plan_id))
        }
        MaintenanceCommand::ExpiredInvitations { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.expired_invitations(group_id.as_ref())
            })
        }
        MaintenanceCommand::DismissExpiredInvitation {
            custody_id,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.dismiss_expired_invitation(&custody_id)
        }),
        MaintenanceCommand::RedeliverWelcome {
            message_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.redeliver_welcome(&message_id_hex).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        MaintenanceCommand::PublishKeyPackage { respond } => {
            crate::client::boxed(move || async move {
                let result = async {
                    let key_package = client.publish_key_package().await?;
                    Ok(key_package.bytes().len())
                }
                .await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        MaintenanceCommand::PublishSetupKeyPackage { respond } => {
            crate::client::boxed(move || async move {
                let started_at = PerformanceTimer::start();
                let result = crate::client::boxed(|| async {
                    let key_package = client.publish_setup_key_package().await?;
                    Ok::<_, AppError>(key_package.bytes().len())
                })
                .await;
                shared.observer.performance().record(
                    AppPerformanceOperation::AccountInitialKeyPackagePublish,
                    started_at.elapsed(),
                    result.is_ok(),
                );
                diagnostics.respond(respond, result, client);
                true
            })
        }
        MaintenanceCommand::RotateKeyPackage { respond } => {
            crate::client::boxed(move || async move {
                let result = async {
                    let key_package = client.rotate_key_package().await?;
                    Ok(key_package.bytes().len())
                }
                .await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        MaintenanceCommand::WithdrawKeyPackageSlot { respond } => {
            crate::client::boxed(move || async move {
                let result = client.withdraw_key_package_slot().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        MaintenanceCommand::KeyPackageMaintenanceStatus { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.key_package_maintenance_status()
            })
        }
        MaintenanceCommand::DurablyOwnedKeyPackages { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.durably_owned_key_packages()
            })
        }
        MaintenanceCommand::MaintenanceStatus { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.maintenance_status(&group_id)
            })
        }
        MaintenanceCommand::ScheduleManualSelfUpdate { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.schedule_manual_self_update(&group_id)
            })
        }
        MaintenanceCommand::PeriodicMaintenancePolicy { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.periodic_maintenance_policy()
            })
        }
        MaintenanceCommand::SetPeriodicMaintenancePolicy { policy, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.set_periodic_maintenance_policy(policy)
            })
        }
        MaintenanceCommand::PauseMaintenance { respond } => {
            crate::client::boxed(move || async move {
                client.pause_maintenance();
                let _ = reply(respond, Ok(()), client);
                true
            })
        }
        MaintenanceCommand::ResumeMaintenance { respond } => {
            crate::client::boxed(move || async move {
                client.resume_maintenance();
                let _ = reply(respond, Ok(()), client);
                true
            })
        }
        MaintenanceCommand::RunDueMaintenance { respond } => {
            crate::client::boxed(move || async move {
                let result = client.run_due_maintenance().await;
                publish_settled_invitations(client, events, account_id_hex, account_label);
                if result.is_ok() {
                    publish.publish_client_pending_projection_updates(client);
                    // A host that drives maintenance itself starts the history
                    // blobs it made due, as the periodic pass does.
                    dispatch_history_blobs(client, media_http);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
    }
}

#[inline(never)]
fn handle_push_command<'a>(
    client: &'a mut AppClient,
    command: PushCommand,
    context: AccountWorkerCommandContext<'a>,
) -> CommandFuture<'a> {
    let AccountWorkerCommandContext { shared, .. } = context;
    let diagnostics = CommandDiagnostics::new(shared);
    match command {
        PushCommand::SharePushRegistration { respond } => {
            crate::client::boxed(move || async move {
                let result = client.share_push_registration().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        PushCommand::SetPushServerKemPublicKey {
            server_pubkey_hex,
            server_kem_pk,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .set_push_server_kem_public_key(&server_pubkey_hex, &server_kem_pk)
                .await;
            diagnostics.respond(respond, result, client);
            true
        }),
        PushCommand::UpsertPushRegistrationV2 {
            platform,
            raw_token,
            server_pubkey_hex,
            server_kem_pk,
            relay_hint,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .upsert_and_share_push_registration_v2(
                    platform,
                    &raw_token,
                    &server_pubkey_hex,
                    server_kem_pk.as_deref(),
                    relay_hint,
                )
                .await;
            diagnostics.respond(respond, result, client);
            true
        }),
        PushCommand::ClearPushRegistration { respond } => {
            crate::client::boxed(move || async move {
                let result = client.clear_and_share_push_registration().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        PushCommand::SetNativePushEnabled { enabled, respond } => {
            crate::client::boxed(move || async move {
                let result = client
                    .app
                    .set_native_push_enabled(&client.state.label, enabled);
                let should_retry = result.is_ok();
                diagnostics.respond(respond, result, client);
                if should_retry {
                    client
                        .retry_pending_push_registration_shares_best_effort()
                        .await;
                }
                true
            })
        }
        PushCommand::RemovePushRegistration {
            registration,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.remove_push_registration(*registration).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        PushCommand::GroupPushDebugInfo { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // See the Members arm: on-demand promotion for pipeline-abort
                // leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_push_debug_info(&resolved)
            })
        }
        PushCommand::RetryPushRegistration { respond } => {
            crate::client::boxed(move || async move {
                let pending = client
                    .retry_pending_push_registration_shares_best_effort()
                    .await;
                let _ = reply(respond, pending, client);
                true
            })
        }
    }
}

/// Drive a bounded `catch_up_group` pass while polling cancellation ahead of
/// `work` so that if caller drop/shutdown and an intermediate sub-future (such
/// as optional size-limit warmup) become ready together, `cancel_on_stop` is
/// set before `work` resumes into queued outbound work (mdk#5128).
async fn drive_catch_up_with_cancellation<F, C, T>(
    work: F,
    cancelled: C,
    cancel_on_stop: &tokio_util::sync::CancellationToken,
) -> T
where
    F: std::future::Future<Output = T>,
    C: std::future::Future<Output = ()>,
{
    tokio::pin!(work);
    tokio::pin!(cancelled);
    tokio::select! {
        biased;
        () = &mut cancelled => {
            cancel_on_stop.cancel();
            work.await
        }
        result = &mut work => result,
    }
}

#[cfg(test)]
mod catch_up_cancellation_tests {
    use std::sync::Arc;

    use super::*;

    // Current-thread runtime keeps `driver` parked while the test sends both
    // oneshots, guaranteeing both branches are ready on the same poll.
    #[tokio::test]
    async fn drive_catch_up_with_cancellation_cancels_before_polling_ready_work() {
        let token = tokio_util::sync::CancellationToken::new();
        let token_for_work = token.clone();
        let (warmup_done_tx, warmup_done_rx) = tokio::sync::oneshot::channel::<()>();
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_warmup = Arc::new(tokio::sync::Notify::new());
        let entered_warmup_for_work = Arc::clone(&entered_warmup);

        let work = async move {
            entered_warmup_for_work.notify_one();
            let _ = warmup_done_rx.await;
            token_for_work.is_cancelled()
        };
        let cancelled = async move {
            let _ = cancel_rx.await;
        };

        let driver =
            tokio::spawn(
                async move { drive_catch_up_with_cancellation(work, cancelled, &token).await },
            );

        // Wait until `work` is parked on the warmup future, then make BOTH
        // warmup completion and caller cancellation ready before `driver`
        // resumes.
        entered_warmup.notified().await;
        let _ = warmup_done_tx.send(());
        let _ = cancel_tx.send(());

        let saw_cancelled_on_resume = driver.await.unwrap();
        assert!(
            saw_cancelled_on_resume,
            "cancellation must fire before ready work resumes into queued outbound steps"
        );
    }
}
