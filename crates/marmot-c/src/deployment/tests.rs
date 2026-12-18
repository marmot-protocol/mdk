use std::ffi::CString;

use crate::MarmotStatus;
use crate::deployment::*;
use marmot_uniffi::RelayEventLimitFfi;

fn white_noise() -> *mut MarmotDeployment {
    let mut out = std::ptr::null_mut();
    assert_eq!(
        unsafe { marmot_deployment_white_noise(&mut out) },
        MarmotStatus::Ok
    );
    out
}

#[test]
fn setters_replace_each_field() {
    // Handles count against the process-wide allocation audit.
    let _guard = crate::memory::audit::test_lock();
    let deployment = white_noise();
    let relay = CString::new("wss://relay.example").unwrap();
    let relays = [relay.as_ptr()];
    let server = CString::new("https://blossom.example").unwrap();
    let namespace = CString::new("org.example.report").unwrap();
    let keychain = CString::new("org.example.app").unwrap();
    unsafe {
        assert_eq!(
            marmot_deployment_set_recovery_operated_relays(deployment, relays.as_ptr(), 1),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_discovery_indexer_relays(deployment, std::ptr::null(), 0),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_new_group_media_endpoints(deployment, std::ptr::null(), 0),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_group_image_endpoint(deployment, server.as_ptr()),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_profile_image_endpoint(deployment, std::ptr::null()),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_open_ranking(deployment, std::ptr::null(), relays.as_ptr(), 1),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_moderation_label_namespace(deployment, namespace.as_ptr()),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_keychain_service(deployment, keychain.as_ptr()),
            MarmotStatus::Ok
        );
        let limits = [65_536_u64];
        assert_eq!(
            marmot_deployment_set_relay_event_limits(
                deployment,
                relays.as_ptr(),
                limits.as_ptr(),
                1
            ),
            MarmotStatus::Ok
        );
        let inner = &(*deployment).inner;
        assert_eq!(inner.recovery_operated_relays, ["wss://relay.example"]);
        assert!(inner.discovery_indexer_relays.is_empty());
        assert!(inner.new_group_media_endpoints.is_empty());
        assert_eq!(
            inner.group_image_endpoint.as_deref(),
            Some("https://blossom.example")
        );
        assert_eq!(inner.profile_image_endpoint, None);
        assert_eq!(inner.open_ranking, None);
        assert_eq!(
            inner.moderation_label_namespace.as_deref(),
            Some("org.example.report")
        );
        assert_eq!(inner.keychain_service, "org.example.app");
        assert_eq!(
            inner.relay_event_limits,
            [RelayEventLimitFfi {
                relay: "wss://relay.example".into(),
                max_event_bytes: 65_536,
            }]
        );
        assert_eq!(
            marmot_deployment_set_relay_event_limits(
                deployment,
                relays.as_ptr(),
                std::ptr::null(),
                1
            ),
            MarmotStatus::NullPointer,
            "a relay without its limit is refused"
        );
        assert_eq!(
            (*deployment).inner.relay_event_limits.as_slice(),
            &[RelayEventLimitFfi {
                relay: "wss://relay.example".into(),
                max_event_bytes: 65_536,
            }]
        );
        assert_eq!(
            marmot_deployment_set_relay_event_limits(
                deployment,
                std::ptr::null(),
                std::ptr::null(),
                0
            ),
            MarmotStatus::Ok
        );
        assert!((*deployment).inner.relay_event_limits.is_empty());
        marmot_deployment_free(deployment);
    }
}

#[test]
fn null_arguments_are_rejected() {
    // Handles count against the process-wide allocation audit.
    let _guard = crate::memory::audit::test_lock();
    let relay = CString::new("wss://relay.example").unwrap();
    unsafe {
        assert_eq!(
            marmot_deployment_set_keychain_service(std::ptr::null_mut(), relay.as_ptr()),
            MarmotStatus::NullPointer
        );
        let deployment = white_noise();
        assert_eq!(
            marmot_deployment_set_open_ranking(
                deployment,
                c"https://rank.example".as_ptr(),
                [relay.as_ptr()].as_ptr(),
                1
            ),
            MarmotStatus::Ok
        );
        assert_eq!(
            marmot_deployment_set_open_ranking(deployment, std::ptr::null(), std::ptr::null(), 1),
            MarmotStatus::NullPointer
        );
        let ranking = (*deployment).inner.open_ranking.as_ref().unwrap();
        assert_eq!(ranking.search_endpoint, "https://rank.example");
        assert_eq!(ranking.profile_relays, ["wss://relay.example"]);
        assert_eq!(
            marmot_deployment_set_keychain_service(deployment, std::ptr::null()),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_deployment_set_recovery_operated_relays(deployment, std::ptr::null(), 1),
            MarmotStatus::NullPointer
        );
        assert_eq!(
            marmot_deployment_white_noise(std::ptr::null_mut()),
            MarmotStatus::NullPointer
        );
        marmot_deployment_free(deployment);
        marmot_deployment_free(std::ptr::null_mut());
    }
}
