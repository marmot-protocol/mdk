pub(crate) mod audit {
    use std::cell::Cell;
    use std::sync::{Mutex, MutexGuard};

    /// The live-allocation counter is process-global, so allocating tests
    /// in different modules race each other when the harness runs them in
    /// parallel. Every allocating test takes this lock around its
    /// convert→assert→free window (with or without the alloc-audit
    /// feature, so test code needs no feature-conditional locking).
    static LOCK: Mutex<()> = Mutex::new(());

    pub(crate) fn test_lock() -> TestLockGuard {
        let guard = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        HOLDS_TEST_LOCK.with(|held| held.set(true));
        TestLockGuard { _guard: guard }
    }

    thread_local! {
        static HOLDS_TEST_LOCK: Cell<bool> = const { Cell::new(false) };
    }

    /// Held for an allocating test's convert→assert→free window; records on
    /// its thread that the lock is held so `live_allocations` can refuse
    /// unlocked reads.
    pub(crate) struct TestLockGuard {
        _guard: MutexGuard<'static, ()>,
    }

    impl Drop for TestLockGuard {
        fn drop(&mut self) {
            HOLDS_TEST_LOCK.with(|held| held.set(false));
        }
    }

    /// Number of live FFI allocations. Tests assert this returns to its
    /// starting value after a convert→free roundtrip.
    ///
    /// Panics unless the calling thread holds [`test_lock`]: an unlocked
    /// read also counts allocations made by tests running in parallel, which
    /// fails only when a race lands.
    #[cfg(feature = "alloc-audit")]
    pub(crate) fn live_allocations() -> i64 {
        assert!(
            HOLDS_TEST_LOCK.with(Cell::get),
            "alloc-audit: take audit::test_lock() before reading live_allocations()"
        );
        marmot_ffi_runtime::memory::live_allocations()
    }

    /// `live_allocations` for a callback thread (e.g. a tokio worker running
    /// an `extern "C"` callback) whose test thread holds [`test_lock`] while
    /// it waits on the callback. Panics if no thread holds the lock.
    #[cfg(feature = "alloc-audit")]
    pub(crate) fn live_allocations_from_callback() -> i64 {
        assert!(
            matches!(LOCK.try_lock(), Err(std::sync::TryLockError::WouldBlock)),
            "alloc-audit: the waiting test thread must hold audit::test_lock()"
        );
        marmot_ffi_runtime::memory::live_allocations()
    }
}

use crate::memory::*;

#[test]
fn optional_c_boolean_keeps_absent_false_and_true_distinct() {
    for (present, value, expected) in [
        (0, 0, None),
        (0, 255, None),
        (1, 0, Some(false)),
        (255, 0, Some(false)),
        (1, 1, Some(true)),
        (1, 255, Some(true)),
    ] {
        assert_eq!(c_optional_bool(present, value), expected);
    }
}

#[test]
fn string_roundtrip_strips_interior_nul() {
    let _guard = crate::memory::audit::test_lock();
    let ptr = owned_c_string("a\0b".to_string());
    let text = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str().unwrap();
    assert_eq!(text, "ab");
    unsafe { free_c_string(ptr) };
}

#[test]
fn free_guard_swallows_panics() {
    // A panic in a free/Drop path must never escape (unwinding into C is
    // UB). free_guard catches it; the test passing means it did not
    // propagate.
    free_guard(|| panic!("boom in a free path"));
}

#[test]
fn empty_vec_is_null_without_allocation() {
    let _guard = crate::memory::audit::test_lock();
    let (ptr, len) = owned_vec::<u64>(Vec::new());
    assert!(ptr.is_null());
    assert_eq!(len, 0);
    unsafe { free_vec(ptr, len) };
}

#[cfg(feature = "alloc-audit")]
#[test]
fn audit_balance_returns_to_zero() {
    let _guard = crate::memory::audit::test_lock();
    let start = audit::live_allocations();
    let ptr = owned_c_string("hello".to_string());
    let (vec_ptr, vec_len) = owned_vec(vec![1u64, 2, 3]);
    let boxed_ptr = boxed(7u64);
    assert_eq!(audit::live_allocations(), start + 3);
    unsafe {
        free_c_string(ptr);
        free_vec(vec_ptr, vec_len);
        free_boxed(boxed_ptr);
    }
    assert_eq!(audit::live_allocations(), start);
}

#[test]
fn borrowed_inputs_preserve_null_empty_utf8_and_array_shapes() {
    use crate::MarmotStatus;
    let invalid = [0xffu8, 0];
    let values = [c"alpha".as_ptr(), c"".as_ptr(), c"🦀".as_ptr()];
    unsafe {
        assert_eq!(
            crate::Abi::required_str(std::ptr::null()),
            Err(MarmotStatus::NullPointer)
        );
        assert_eq!(
            crate::Abi::required_str(invalid.as_ptr().cast()),
            Err(MarmotStatus::InvalidUtf8)
        );
        assert_eq!(crate::Abi::required_str(c"".as_ptr()), Ok(String::new()));
        assert_eq!(crate::Abi::optional_str(std::ptr::null()), Ok(None));
        assert_eq!(
            crate::Abi::optional_str(c"".as_ptr()),
            Ok(Some(String::new()))
        );
        assert_eq!(
            crate::Abi::optional_str(invalid.as_ptr().cast()),
            Err(MarmotStatus::InvalidUtf8)
        );
        assert_eq!(crate::Abi::str_array(std::ptr::null(), 0), Ok(vec![]));
        assert_eq!(
            crate::Abi::str_array(std::ptr::null(), 1),
            Err(MarmotStatus::NullPointer)
        );
        assert_eq!(crate::Abi::str_array(values.as_ptr(), 0), Ok(vec![]));
        assert_eq!(
            crate::Abi::str_array(values.as_ptr(), values.len()),
            Ok(vec!["alpha".into(), "".into(), "🦀".into()])
        );
        assert_eq!(
            crate::Abi::str_array([std::ptr::null()].as_ptr(), 1),
            Err(MarmotStatus::NullPointer)
        );
        assert_eq!(
            crate::Abi::str_array([invalid.as_ptr().cast()].as_ptr(), 1),
            Err(MarmotStatus::InvalidUtf8)
        );
        let numbers = [0u64, u64::MAX];
        assert_eq!(
            crate::Abi::opt_num_array::<u64>(std::ptr::null(), 0),
            Ok(None)
        );
        assert_eq!(
            crate::Abi::opt_num_array::<u64>(std::ptr::null(), 1),
            Err(MarmotStatus::NullPointer)
        );
        assert_eq!(
            crate::Abi::opt_num_array(numbers.as_ptr(), 0),
            Ok(Some(vec![]))
        );
        assert_eq!(
            crate::Abi::opt_num_array(numbers.as_ptr(), numbers.len()),
            Ok(Some(numbers.to_vec()))
        );
        let flags = [0, 1, 2, 255];
        assert_eq!(
            crate::Abi::optional_bool_array(std::ptr::null(), 0),
            Ok(None)
        );
        assert_eq!(
            crate::Abi::optional_bool_array(std::ptr::null(), 1),
            Err(MarmotStatus::NullPointer)
        );
        assert_eq!(
            crate::Abi::optional_bool_array(flags.as_ptr(), 0),
            Ok(Some(vec![]))
        );
        assert_eq!(
            crate::Abi::optional_bool_array(flags.as_ptr(), flags.len()),
            Ok(Some(vec![false, true, true, true]))
        );
    }
}
