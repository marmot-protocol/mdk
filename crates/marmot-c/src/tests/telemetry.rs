use crate::memory::CFree;
use crate::types::telemetry::*;
use marmot_uniffi::conversions::{
    DurationHistogramBucketFfi, DurationHistogramSnapshotFfi, RuntimePerformanceSnapshotFfi,
};

#[test]
fn runtime_snapshot_deep_free_reclaims_name_and_histogram() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let before = crate::memory::audit::live_allocations();
    let mut mirror: MarmotRuntimePerformanceSnapshot = RuntimePerformanceSnapshotFfi {
        operation: "conversation_open".into(),
        started: 3,
        completed: 2,
        successes: 1,
        failures: 0,
        cancelled: 1,
        timeouts: 0,
        not_ready: 0,
        in_flight: 1,
        oldest_tracked_in_flight_ms: 500,
        untracked_in_flight: 0,
        duration_ms: DurationHistogramSnapshotFfi {
            buckets: vec![DurationHistogramBucketFfi {
                upper_bound_ms: 50,
                count: 2,
            }],
            overflow_count: 0,
            sum_ms: 100,
        },
    }
    .into();
    assert_eq!(mirror.in_flight, 1);
    assert_eq!(mirror.duration_ms.buckets_len, 1);
    unsafe {
        mirror.free_in_place();
    }
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), before);
}
