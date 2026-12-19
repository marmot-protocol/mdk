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
use marmot_observability::AppPerformanceOperation;
use marmot_observability::PerformanceRecorder;

mod runtime;

fn classified(stage: SyncFailureStage, error: AppError) -> SyncFailureClassification {
    ClassifiedSyncFailure::at_stage(SyncSummary::default(), error, stage).classification()
}

#[test]
fn sync_failure_classification_is_typed_bounded_and_propagates() {
    let case = |stage, error, class| {
        (
            classified(stage, error),
            SyncFailureClassification::new(stage, class),
        )
    };
    let cases = [
        case(
            SyncFailureStage::AccountWorker,
            AppError::AccountWorkerResponseTimedOut,
            SyncErrorClass::Timeout,
        ),
        case(
            SyncFailureStage::RelayReceive,
            AppError::Transport(TransportAdapterError::Closed),
            SyncErrorClass::TransportClosed,
        ),
        case(
            SyncFailureStage::GroupSubscriptionSync,
            AppError::Transport(TransportAdapterError::Subscription(
                "raw relay detail must not become an attribute".into(),
            )),
            SyncErrorClass::Unknown,
        ),
        case(
            SyncFailureStage::CgkaIngest,
            AppError::Account(marmot_session::AccountError::Engine(
                EngineError::InvalidWelcome,
            )),
            SyncErrorClass::Protocol,
        ),
        case(
            SyncFailureStage::StatePersist,
            AppError::Storage(StorageError::Backend(
                "/private/account.sqlite secret detail".into(),
            )),
            SyncErrorClass::Storage,
        ),
        (
            classified(
                SyncFailureStage::Unknown,
                AppError::BlockingTask("untyped raw failure".into()),
            ),
            SyncFailureClassification::UNKNOWN,
        ),
    ];
    for (actual, expected) in cases {
        assert_eq!(actual, expected);
    }

    let child = cases[3].0;
    let propagated = AppError::AccountCatchUp(AccountCatchUpFailure::new(
        "runtime catch-up failed: attacker-controlled detail".into(),
        child,
    ));
    assert_eq!(propagated.sync_error_class(), child.error_class);

    let telemetry = PerformanceRecorder::default();
    for (operation, ms) in [
        (AppPerformanceOperation::AccountSync, 1),
        (AppPerformanceOperation::AccountCatchUp, 2),
    ] {
        telemetry.record_classified_result(operation, Duration::from_millis(ms), Some(child));
    }
    let snapshot = telemetry.snapshot();
    let outcomes = [&snapshot.account_sync, &snapshot.account_catch_up];
    for outcome in outcomes {
        assert_eq!(outcome.attempts, 1);
        assert_eq!(outcome.successes, 0);
        assert_eq!(outcome.failures, 1);
    }
    for outcome in outcomes {
        assert_eq!(outcome.failure_classifications[0].classification, child);
    }

    let serialized = serde_json::to_string(&snapshot).unwrap();
    assert!(!serialized.contains("attacker-controlled"));
    assert!(!serialized.contains("account.sqlite"));
    assert!(!serialized.contains("raw relay detail"));
}
