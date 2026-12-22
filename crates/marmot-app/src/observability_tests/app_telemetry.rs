//! App-telemetry tests that record `AppError` and sync-failure classifications
//! through the same `PerformanceRecorder` as the rest of the crate.

use std::time::Duration;

use cgka_traits::TransportAdapterError;
use cgka_traits::error::EngineError;
use cgka_traits::storage::StorageError;

use crate::{
    AccountCatchUpFailure, AppError, ClassifiedSyncFailure, SyncErrorClass,
    SyncFailureClassification, SyncFailureStage, SyncSummary,
};
use marmot_observability::PerformanceRecorder;
use marmot_observability::{AppPerformanceOperation, RuntimePerformanceOperation};

mod runtime;

fn classified(stage: SyncFailureStage, error: AppError) -> ClassifiedSyncFailure {
    ClassifiedSyncFailure::at_stage(SyncSummary::default(), error, stage)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_failure_classification_is_typed_bounded_and_propagates() {
    let cases = [
        (
            classified(
                SyncFailureStage::AccountWorker,
                AppError::AccountWorkerResponseTimedOut,
            ),
            SyncFailureClassification::new(
                SyncFailureStage::AccountWorker,
                SyncErrorClass::Timeout,
            ),
        ),
        (
            classified(
                SyncFailureStage::RelayReceive,
                AppError::Transport(TransportAdapterError::Closed),
            ),
            SyncFailureClassification::new(
                SyncFailureStage::RelayReceive,
                SyncErrorClass::TransportClosed,
            ),
        ),
        (
            classified(
                SyncFailureStage::GroupSubscriptionSync,
                AppError::Transport(TransportAdapterError::Subscription(
                    "raw relay detail must not become an attribute".into(),
                )),
            ),
            SyncFailureClassification::new(
                SyncFailureStage::GroupSubscriptionSync,
                SyncErrorClass::Unknown,
            ),
        ),
        (
            classified(
                SyncFailureStage::CgkaIngest,
                AppError::Account(marmot_session::AccountError::Engine(
                    EngineError::InvalidWelcome,
                )),
            ),
            SyncFailureClassification::new(SyncFailureStage::CgkaIngest, SyncErrorClass::Protocol),
        ),
        (
            classified(
                SyncFailureStage::StatePersist,
                AppError::Storage(StorageError::Backend(
                    "/private/account.sqlite secret detail".into(),
                )),
            ),
            SyncFailureClassification::new(SyncFailureStage::StatePersist, SyncErrorClass::Storage),
        ),
        (
            classified(
                SyncFailureStage::Unknown,
                AppError::BlockingTask("untyped raw failure".into()),
            ),
            SyncFailureClassification::UNKNOWN,
        ),
    ];
    for (failure, expected) in cases {
        assert_eq!(failure.classification(), expected);
        let catch_up = AccountCatchUpFailure::from_sync_failure(
            "runtime catch-up failed: attacker-controlled detail".into(),
            &failure,
        );
        assert_eq!(catch_up.classification(), expected);

        let telemetry = PerformanceRecorder::default();
        telemetry.record_classified_result(
            AppPerformanceOperation::AccountSync,
            Duration::from_millis(1),
            Some(failure.classification()),
        );
        telemetry.record_classified_result(
            AppPerformanceOperation::AccountCatchUp,
            Duration::from_millis(2),
            Some(catch_up.classification()),
        );
        let propagated = AppError::AccountCatchUp(catch_up);
        assert_eq!(propagated.sync_error_class(), expected.error_class);
        let op = RuntimePerformanceOperation::WorkerCatchUp;
        for error in [failure.source, propagated] {
            telemetry
                .measure_app(op, async { Err::<(), _>(error) })
                .await
                .unwrap_err();
        }
        let snapshot = telemetry.snapshot();
        for outcome in [&snapshot.account_sync, &snapshot.account_catch_up] {
            assert_eq!(outcome.attempts, 1);
            assert_eq!(outcome.successes, 0);
            assert_eq!(outcome.failures, 1);
            assert_eq!(outcome.failure_classifications.len(), 1);
            assert_eq!(outcome.failure_classifications[0].classification, expected);
            assert_eq!(outcome.failure_classifications[0].count, 1);
        }
        let runtime = snapshot
            .runtime_operations
            .iter()
            .find(|sample| sample.operation == op)
            .unwrap();
        let timeouts = u64::from(expected.error_class == SyncErrorClass::Timeout);
        assert_eq!(runtime.completed, 2);
        assert_eq!(runtime.timeouts, timeouts);
        assert_eq!(runtime.failures, 2 - timeouts);
        let serialized = serde_json::to_string(&snapshot).unwrap();
        for detail in [
            "attacker-controlled",
            "account.sqlite",
            "raw relay detail",
            "untyped raw failure",
        ] {
            assert!(!serialized.contains(detail));
        }
    }
}
