use marmot_app::{
    CursorPersistence, MarmotAppConfig, MarmotDeployment, NEUTRAL_KEYCHAIN_SERVICE_NAME,
    OpenRankingProvider, RelayEventLimit, RelayTelemetryExportConfig, RelayTelemetryResource,
    RelayTelemetryRuntimeConfig, RelayTelemetrySettings,
};

#[test]
fn cursor_persistence_defaults_to_advance_and_is_opt_in() {
    // Only wake-collection runtimes (NSE, notification actions) may opt in
    // to the frozen posture; every other construction must keep advancing
    // the durable cursor or catch-up floors would stop tracking delivery.
    assert_eq!(
        MarmotAppConfig::default().cursor_persistence,
        CursorPersistence::Advance
    );
    assert_eq!(
        MarmotAppConfig::default()
            .with_cursor_persistence(CursorPersistence::Frozen)
            .cursor_persistence,
        CursorPersistence::Frozen
    );
}

#[test]
fn allow_loopback_blob_endpoints_defaults_off_and_is_opt_in() {
    // Production builds must not act on loopback-HTTP blob endpoints unless a
    // host app explicitly opts in for dev/test.
    assert!(!MarmotAppConfig::default().allow_loopback_blob_endpoints);
    assert!(
        MarmotAppConfig::default()
            .with_allow_loopback_blob_endpoints(true)
            .allow_loopback_blob_endpoints
    );
}

#[test]
fn open_ranking_provider_is_configurable_and_can_be_disabled() {
    assert_eq!(MarmotAppConfig::default().deployment.open_ranking, None);
    let default = MarmotAppConfig::white_noise();
    assert_eq!(
        default.deployment.open_ranking,
        MarmotDeployment::white_noise().open_ranking
    );

    let custom = default.clone().with_open_ranking_provider(
        Some(" https://rank.example/search ".into()),
        vec![
            " wss://one.example ".into(),
            " ".into(),
            "wss://two.example".into(),
        ],
    );
    assert_eq!(
        custom.deployment.open_ranking,
        Some(OpenRankingProvider {
            search_endpoint: "https://rank.example/search".into(),
            profile_relays: vec!["wss://one.example".into(), "wss://two.example".into()],
        })
    );
    let disabled = custom.with_open_ranking_provider(None, vec!["wss://one.example".into()]);
    assert_eq!(disabled.deployment.open_ranking, None);
    let no_relays =
        default.with_open_ranking_provider(Some("https://rank.example".to_owned()), Vec::new());
    assert_eq!(no_relays.deployment.open_ranking, None);
}

#[test]
fn runtime_config_builders_normalize_export_inputs() {
    let runtime = RelayTelemetryRuntimeConfig {
        otlp_endpoint: Some(" https://otlp.example.org/v1/metrics ".to_owned()),
        authorization_bearer_token: Some(" token ".to_owned()),
        resource: Some(RelayTelemetryResource {
            service_version: " 1.4.2 ".to_owned(),
            service_instance_id: " 8e1ca50b-05a2-4c31-a31c-1e69c75a9366 ".to_owned(),
            deployment_environment: " staging ".to_owned(),
            tenant: " mdk-ios ".to_owned(),
            os_type: " ios ".to_owned(),
            os_version: " 17.5 ".to_owned(),
            device_model_identifier: Some(" iPhone15,2 ".to_owned()),
        }),
    };

    let config = RelayTelemetrySettings {
        export_enabled: true,
        export_interval_seconds: 60,
    }
    .export_config_with_runtime(runtime.clone());

    assert_eq!(
        config.endpoint.as_deref(),
        Some("https://otlp.example.org/v1/metrics")
    );
    assert_eq!(config.authorization_bearer_token.as_deref(), Some("token"));
    let resource = config.resource.as_ref().unwrap();
    assert_eq!(resource.tenant, "mdk-ios");
    assert_eq!(resource.os_type, "ios");
    assert_eq!(
        resource.device_model_identifier.as_deref(),
        Some("iPhone15,2")
    );

    let config = RelayTelemetryExportConfig::enabled("https://fallback.example/v1/metrics")
        .with_runtime_config(runtime);
    assert_eq!(
        config.endpoint.as_deref(),
        Some("https://otlp.example.org/v1/metrics")
    );
    assert_eq!(config.authorization_bearer_token.as_deref(), Some("token"));
}

/// The preset must keep White Noise's behaviour: these are the values MDK
/// compiled in before they became configuration. The recovery set decides
/// each route's required relays, so any drift there would change which
/// relays recovery waits on.
#[test]
fn white_noise_preset_keeps_the_values_mdk_compiled_in() {
    let deployment = MarmotDeployment::white_noise();
    assert_eq!(
        deployment.recovery_operated_relays,
        [
            "wss://relay.eu.whitenoise.chat",
            "wss://relay.us.whitenoise.chat"
        ]
    );
    assert_eq!(
        deployment.discovery_indexer_relays,
        [
            "wss://purplepag.es",
            "wss://relay.vertexlab.io",
            "wss://nos.lol",
            "wss://relay.ditto.pub",
            "wss://relay.primal.net",
        ]
    );
    assert_eq!(
        deployment.new_group_media_endpoints,
        ["https://blossom.divine.video", "https://blossom.ditto.pub",]
    );
    assert_eq!(
        deployment.group_image_endpoint.as_deref(),
        Some("https://blossom.divine.video")
    );
    assert_eq!(
        deployment.profile_image_endpoint.as_deref(),
        Some("https://blossom.primal.net")
    );
    assert_eq!(
        deployment.open_ranking,
        Some(OpenRankingProvider {
            search_endpoint: "https://ranking.vertexlab.io/search/pubkeys".into(),
            profile_relays: vec!["wss://relay.vertexlab.io".into()],
        })
    );
    assert_eq!(
        deployment.moderation_label_namespace.as_deref(),
        Some("chat.whitenoise.report")
    );
    assert_eq!(deployment.keychain_service, "com.marmot.whitenoise");
    assert_eq!(
        deployment.relay_event_limits,
        [
            RelayEventLimit {
                relay: "wss://relay.eu.whitenoise.chat".into(),
                max_event_bytes: 2 * 1024 * 1024,
            },
            RelayEventLimit {
                relay: "wss://relay.us.whitenoise.chat".into(),
                max_event_bytes: 2 * 1024 * 1024,
            },
        ]
    );
    // Staging's and production's keys.
    let servers: Vec<_> = deployment
        .push_server_kems
        .iter()
        .map(|kem| {
            (
                kem.server_pubkey_hex.as_str(),
                kem.server_key_id_hex.as_str(),
            )
        })
        .collect();
    assert_eq!(
        servers,
        [
            (
                "94186f72f66d09f94ca33599fda4b39cd8ac403769647658252dc48b8318f0c9",
                "ea65e141171a6db7"
            ),
            (
                "73a4996bd18de19f6ac5f6ad42f5f2671eba6e5b739ea9695f07b00b0693fc04",
                "fb4f562a6e57f1a7"
            ),
        ]
    );
    // Normalizing keeps every key, so each matches its published key id.
    assert_eq!(deployment.clone().normalize(), deployment);
}

#[test]
fn neutral_configures_no_service() {
    let deployment = MarmotDeployment::neutral();
    assert!(deployment.recovery_operated_relays.is_empty());
    assert!(deployment.discovery_indexer_relays.is_empty());
    assert!(deployment.new_group_media_endpoints.is_empty());
    assert_eq!(deployment.group_image_endpoint, None);
    assert_eq!(deployment.profile_image_endpoint, None);
    assert_eq!(deployment.open_ranking, None);
    assert_eq!(deployment.moderation_label_namespace, None);
    assert_eq!(deployment.keychain_service, NEUTRAL_KEYCHAIN_SERVICE_NAME);
    assert!(deployment.relay_event_limits.is_empty());
    assert!(deployment.push_server_kems.is_empty());
}

#[test]
fn normalize_treats_blank_values_as_unset() {
    let deployment = MarmotDeployment {
        discovery_indexer_relays: vec![" wss://a.example ".into(), "  ".into()],
        group_image_endpoint: Some("  ".into()),
        open_ranking: Some(OpenRankingProvider {
            search_endpoint: "https://rank.example".into(),
            profile_relays: vec![" ".into()],
        }),
        moderation_label_namespace: Some(" ns ".into()),
        ..MarmotDeployment::neutral()
    }
    .normalize();
    assert_eq!(deployment.discovery_indexer_relays, ["wss://a.example"]);
    assert_eq!(deployment.group_image_endpoint, None);
    assert_eq!(
        deployment.open_ranking, None,
        "no profile relay disables the tier"
    );
    assert_eq!(deployment.moderation_label_namespace.as_deref(), Some("ns"));
    let blank_keychain = MarmotDeployment {
        keychain_service: "  ".into(),
        ..MarmotDeployment::neutral()
    }
    .normalize();
    assert_eq!(
        blank_keychain.keychain_service,
        NEUTRAL_KEYCHAIN_SERVICE_NAME
    );
    let limit = |relay: &str, max_event_bytes| RelayEventLimit {
        relay: relay.into(),
        max_event_bytes,
    };
    let limits = MarmotDeployment {
        relay_event_limits: vec![
            limit(" wss://a.example ", 200),
            limit("  ", 100),
            limit("wss://b.example", 0),
            limit("wss://a.example", 150),
        ],
        ..MarmotDeployment::neutral()
    }
    .normalize();
    assert_eq!(
        limits.relay_event_limits,
        [limit("wss://a.example", 150)],
        "blank relays and zero limits are unset; a repeat keeps the smaller"
    );
}
