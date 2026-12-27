#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "test-policy-overrides")]
use cgka_traits::GroupId;
#[cfg(any(test, feature = "test-support"))]
use cgka_traits::Timestamp;
#[cfg(feature = "test-policy-overrides")]
use cgka_traits::convergence_pass::DurableConvergencePass;
#[cfg(feature = "test-policy-overrides")]
use cgka_traits::storage::ConvergencePassStorage;
#[cfg(any(test, feature = "test-support"))]
use marmot_session::{ConvergenceClock, ConvergenceTime, ManualConvergenceClock, WallClock};

#[cfg(feature = "test-policy-overrides")]
use crate::AppError;
use crate::MarmotApp;

/// Test-only manual wall and convergence clock threaded from [`MarmotApp`]
/// into each opened `AccountDeviceRuntime` and its engine.
///
/// Advancing this clock advances both `WallClock` (seconds/ms) and
/// `ConvergenceClock` (monotonic ms + wall ms) without sleeping on real time.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct ManualSessionClock {
    inner: ManualConvergenceClock,
}

#[cfg(any(test, feature = "test-support"))]
impl ManualSessionClock {
    /// Start at the current system wall clock (ms) and a non-zero monotonic
    /// baseline so Nostr/MLS key-package lifetimes and event timestamps stay
    /// valid in the present.
    pub fn from_system_now() -> Self {
        let wall_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX);
        Self::new(1_000, wall_ms)
    }

    pub fn new(monotonic_ms: u64, wall_ms: u64) -> Self {
        Self {
            inner: ManualConvergenceClock::new(monotonic_ms, wall_ms),
        }
    }

    /// Advance both monotonic and wall clock domains by `delta_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.inner.advance_ms(delta_ms);
    }

    /// Advance both monotonic and wall clock domains by `delta_secs` seconds.
    pub fn advance_secs(&self, delta_secs: u64) {
        self.advance_ms(delta_secs.saturating_mul(1_000));
    }

    /// Advance only the monotonic convergence clock domain.
    pub fn advance_monotonic_ms(&self, delta_ms: u64) {
        self.inner.advance_monotonic_ms(delta_ms);
    }

    /// Set wall clock milliseconds directly (including backwards-clock tests).
    pub fn set_wall_ms(&self, wall_ms: u64) {
        self.inner.set_wall_ms(wall_ms);
    }

    pub fn wall_ms(&self) -> u64 {
        self.inner.now().wall_ms
    }

    pub fn wall_secs(&self) -> u64 {
        self.wall_ms() / 1_000
    }

    pub fn monotonic_ms(&self) -> u64 {
        self.inner.now().monotonic_ms
    }
}

#[cfg(any(test, feature = "test-support"))]
impl WallClock for ManualSessionClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.wall_secs())
    }

    fn now_ms(&self) -> u64 {
        self.wall_ms()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConvergenceClock for ManualSessionClock {
    fn now(&self) -> ConvergenceTime {
        self.inner.now()
    }
}

impl MarmotApp {
    /// Inspect the durable pass without advancing the engine or its scheduler.
    /// Relay tests use this to witness retained input before exercising a send.
    #[cfg(feature = "test-policy-overrides")]
    #[doc(hidden)]
    pub fn convergence_pass_for_test(
        &self,
        label: &str,
        group_id: &GroupId,
    ) -> Result<Option<DurableConvergencePass>, AppError> {
        Ok(self.account_storage(label)?.convergence_pass(group_id)?)
    }

    /// Inject a test-only manual wall and convergence clock into every
    /// `AccountDeviceRuntime`, engine, `MarmotApp` internal wall-clock read,
    /// and relay-plane adapter under this `MarmotApp`. Call before cloning the
    /// app or opening accounts.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_session_clock_for_test(mut self, clock: ManualSessionClock) -> Self {
        let inner = self.inner_mut();
        inner
            .relay_plane
            .set_wall_clock_for_test(Arc::new(clock.clone()));
        inner.test_session_clock = Some(clock);
        self
    }
}
