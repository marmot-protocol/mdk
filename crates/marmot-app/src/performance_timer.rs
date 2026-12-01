use std::time::Duration;
#[cfg(feature = "app-performance-telemetry")]
use std::time::Instant;

/// Measures work recorded only by app-performance telemetry. Use `Instant`
/// directly for deadlines, tracing, or product analytics.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PerformanceTimer {
    #[cfg(feature = "app-performance-telemetry")]
    started: Instant,
}

impl PerformanceTimer {
    #[inline]
    pub(crate) fn start() -> Self {
        Self {
            #[cfg(feature = "app-performance-telemetry")]
            started: Instant::now(),
        }
    }

    #[inline]
    pub(crate) fn elapsed(&self) -> Duration {
        #[cfg(feature = "app-performance-telemetry")]
        {
            self.started.elapsed()
        }
        #[cfg(not(feature = "app-performance-telemetry"))]
        {
            Duration::ZERO
        }
    }
}
