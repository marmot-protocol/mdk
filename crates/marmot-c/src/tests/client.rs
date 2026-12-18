use super::*;
use crate::types::push::MarmotPushPlatform;
use marmot_ffi_runtime::shutdown_client_runtime;

#[test]
fn block_on_survives_reentry_from_a_worker_thread() {
    // A C consumer calling a blocking marmot_* function from a
    // subscription callback re-enters the runtime from one of its own
    // worker threads. A bare block_on panics there, which used to
    // surface as MARMOT_STATUS_PANIC_CAUGHT.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test runtime");
    let handle = rt.handle().clone();

    let nested = rt.block_on(async move {
        tokio::task::spawn(async move { block_on_handle(&handle, async { 42u32 }) })
            .await
            .expect("nested task must not panic")
    });
    assert_eq!(nested, 42);
}

#[test]
fn client_free_waits_for_worker_resource_destructors_on_host_threads() {
    use std::sync::mpsc;
    use std::time::Duration;

    struct Resource {
        dropping: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }
    impl Drop for Resource {
        fn drop(&mut self) {
            let _ = self.dropping.send(());
            let _ = self.release.recv();
        }
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (dropping_tx, dropping_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    runtime.spawn(async move {
        let _resource = Resource {
            dropping: dropping_tx,
            release: release_rx,
        };
        ready_tx.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let (done_tx, done_rx) = mpsc::channel();
    let free_thread = std::thread::spawn(move || {
        shutdown_client_runtime(runtime);
        done_tx.send(()).unwrap();
    });
    dropping_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let early_return = done_rx.recv_timeout(Duration::from_millis(100));
    // Always release the destructor before asserting, including on the old
    // background-shutdown implementation, so a failure cannot leak a worker.
    release_tx.send(()).unwrap();
    free_thread.join().unwrap();
    assert_eq!(early_return, Err(mpsc::RecvTimeoutError::Timeout));
    done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[test]
fn client_free_remains_safe_on_its_own_runtime_worker() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let handle = runtime.handle().clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    handle.spawn(async move {
        shutdown_client_runtime(runtime);
        done_tx.send(()).unwrap();
    });
    done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
}

#[test]
fn preflight_rejects_and_clears_out_pointers() {
    assert_eq!(
        unsafe { crate::Abi::preflight::<*mut u8>(std::ptr::null_mut()) },
        Err(MarmotStatus::NullPointer)
    );
    assert_eq!(
        unsafe { crate::Abi::preflight::<u64>(std::ptr::null_mut()) },
        Err(MarmotStatus::NullPointer)
    );

    // A stale value must be cleared before the operation runs, so a
    // later failure can never leave the caller reading it as a result.
    let mut stale: *mut u8 = std::ptr::dangling_mut::<u8>();
    assert_eq!(unsafe { crate::Abi::preflight(&raw mut stale) }, Ok(()));
    assert!(stale.is_null());
}

#[test]
fn enum_inputs_reject_out_of_range_values() {
    assert_eq!(MarmotPushPlatform::from_c(0), Ok(MarmotPushPlatform::Apns));
    assert_eq!(MarmotPushPlatform::from_c(1), Ok(MarmotPushPlatform::Fcm));
    assert_eq!(
        MarmotPushPlatform::from_c(2),
        Err(MarmotStatus::InvalidArgument)
    );
    assert_eq!(
        MarmotPushPlatform::from_c(u32::MAX),
        Err(MarmotStatus::InvalidArgument)
    );
}

#[test]
fn configuration_preserves_policy_tags_and_distinguishes_empty_from_absent_labels() {
    use marmot_uniffi::{
        AttachmentAcquisitionModeFfi, CursorPersistenceFfi, RelayPolicyFfi,
        marmot_deployment_neutral,
    };

    let (defaults, store) =
        unsafe { MarmotClientOptions::read(std::ptr::null(), marmot_deployment_neutral()) }
            .unwrap();
    assert!(matches!(
        defaults.relay_policy,
        Some(RelayPolicyFfi::PublicOnly)
    ));
    assert!(matches!(
        defaults.cursor_persistence,
        Some(CursorPersistenceFfi::Advance)
    ));
    assert!(matches!(
        defaults.attachment_acquisition_mode,
        Some(AttachmentAcquisitionModeFfi::NativeAutomatic)
    ));
    assert!(defaults.client_name.is_none() && defaults.device_platform.is_none());
    assert!(store.is_none() && defaults.secret_store.is_none());
    assert!(!defaults.disable_public_avatar_acquisition);

    let options = MarmotClientOptions {
        relay_policy: 2,
        cursor_persistence: 1,
        attachment_acquisition_mode: 1,
        client_name: c"".as_ptr(),
        device_platform: c"desktop".as_ptr(),
        disable_public_avatar_acquisition: 2,
        ..Default::default()
    };
    let (config, _) =
        unsafe { MarmotClientOptions::read(&options, marmot_deployment_neutral()) }.unwrap();
    assert!(matches!(
        config.relay_policy,
        Some(RelayPolicyFfi::AllowLoopbackRelaysAndBlobs)
    ));
    assert!(matches!(
        config.cursor_persistence,
        Some(CursorPersistenceFfi::Frozen)
    ));
    assert!(matches!(
        config.attachment_acquisition_mode,
        Some(AttachmentAcquisitionModeFfi::HostManaged)
    ));
    assert_eq!(config.client_name.as_deref(), Some(""));
    assert_eq!(config.device_platform.as_deref(), Some("desktop"));
    assert!(config.disable_public_avatar_acquisition);
}

#[test]
fn invalid_policies_precede_label_and_root_errors_on_both_configuration_paths() {
    let _guard = crate::memory::audit::test_lock();
    let deployment = deployment::OwnedDeployment::white_noise();
    for open in [
        marmot_client_new_with_configuration,
        marmot_client_new_with_experimental_device_groups,
    ] {
        let mut options = MarmotClientOptions {
            relay_policy: u32::MAX,
            attachment_acquisition_mode: u32::MAX,
            cursor_persistence: u32::MAX,
            device_platform: c"\xff".as_ptr(),
            ..Default::default()
        };
        let fail = |options: &MarmotClientOptions, expected| {
            let mut out = std::ptr::dangling_mut();
            let result = unsafe {
                open(
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    options,
                    deployment.as_ptr(),
                    &raw mut out,
                )
            };
            assert_eq!(result, expected);
            assert!(out.is_null());
            status::take_last_error().unwrap()
        };
        assert_eq!(
            fail(&options, MarmotStatus::InvalidArgument),
            "invalid relay policy"
        );
        options.relay_policy = 0;
        assert_eq!(
            fail(&options, MarmotStatus::InvalidArgument),
            "MarmotAttachmentAcquisitionMode value was out of range"
        );
        options.attachment_acquisition_mode = 0;
        assert_eq!(
            fail(&options, MarmotStatus::InvalidArgument),
            "MarmotCursorPersistence value was out of range"
        );
        options.cursor_persistence = 0;
        fail(&options, MarmotStatus::InvalidUtf8);
    }
}
