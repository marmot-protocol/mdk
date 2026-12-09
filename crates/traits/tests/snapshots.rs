//! Snapshot tests for the cross-boundary value-type surface.
//!
//! Locks in the JSON shape of every type that crosses a seam (transport,
//! peeler, engine API). Wire-level and log-level shape changes break these
//! tests loudly, which is what we want — a deliberate decision rather than
//! silent drift.
//!
//! Run with `cargo insta test` (or `cargo test`); accept changes with
//! `cargo insta review`.

use cgka_traits::capabilities::{
    Capability, CapabilityRequirement, FeatureStatus, GroupCapabilities, RequirementLevel,
    TransportKind,
};
use cgka_traits::engine::{
    AppMessageInvalidationReason, CommitOrderingKey, CommitOrderingPriority, EpochPin, GroupEvent,
    GroupHydrationQuarantineReason, GroupStateChange, GroupStateInvalidationReason, KeyPackage,
    SendIntent, SendResult, SiblingKeyPackage,
};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::group::{DisbandTombstone, Group, Member, ProtocolProfile};
use cgka_traits::ingest::{
    DeferralLineage, InboundResourceLimit, IngestOutcome, PeeledContent, PeeledMessage, StaleReason,
};
use cgka_traits::message::StoredMessagePayload;
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::transport_adapter::{
    TransportAccountActivation, TransportDelivery, TransportDeliveryPlane, TransportDeliverySource,
    TransportEndpoint, TransportGroupSubscription, TransportPublishRequest, TransportPublishTarget,
};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};

fn gid() -> GroupId {
    GroupId::new(vec![0xAA; 4])
}
fn mid() -> MessageId {
    MessageId::new(vec![0xBB; 4])
}
fn mem_id() -> MemberId {
    MemberId::new(b"alice".to_vec())
}

#[test]
fn commit_ordering_key_prefers_privileged_commits_before_digest() {
    let ordinary_low_digest = CommitOrderingKey {
        source_epoch: EpochId(1),
        priority: CommitOrderingPriority::Ordinary,
        committer: MemberId::new(b"alice".to_vec()),
        commit_digest: [0x00; 32],
    };
    let privileged_high_digest = CommitOrderingKey {
        source_epoch: EpochId(1),
        priority: CommitOrderingPriority::Privileged,
        committer: MemberId::new(b"zara".to_vec()),
        commit_digest: [0xff; 32],
    };

    assert!(privileged_high_digest < ordinary_low_digest);
}

#[test]
fn commit_ordering_key_prefers_committer_before_same_committer_digest() {
    let higher_committer_low_digest = CommitOrderingKey {
        source_epoch: EpochId(1),
        priority: CommitOrderingPriority::Ordinary,
        committer: MemberId::new(b"zara".to_vec()),
        commit_digest: [0x00; 32],
    };
    let lower_committer_high_digest = CommitOrderingKey {
        source_epoch: EpochId(1),
        priority: CommitOrderingPriority::Ordinary,
        committer: MemberId::new(b"alice".to_vec()),
        commit_digest: [0xff; 32],
    };

    assert!(lower_committer_high_digest < higher_committer_low_digest);
}

#[test]
fn snapshot_transport_message_group() {
    let msg = TransportMessage {
        id: mid(),
        payload: vec![1, 2, 3],
        timestamp: Timestamp(1717171717),
        causal_deps: vec![mid()],
        source: TransportSource("nostr".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xCC; 4],
        },
    };
    insta::assert_json_snapshot!(msg);
}

#[test]
fn snapshot_recovery_evolution() {
    let semantic = cgka_traits::GroupEvolutionSemantic::RecoverMembers {
        request_ids: vec![[51; 32]],
        source_authenticator_hash: [17; 32],
    };
    insta::assert_snapshot!(serde_json::to_string(&semantic).unwrap(), @r###"{"kind":"recover_members","request_ids":[[51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51]],"source_authenticator_hash":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17]}"###);
}

#[test]
fn snapshot_recovery_dtos() {
    let source = cgka_traits::GroupRecoverySource {
        epoch: EpochId(7),
        epoch_authenticator_hash: [17; 32],
        leaf_index: 3,
        leaf_hash: [34; 32],
        device_key_hash: [68; 32],
        coordinator_key_hash: [102; 32],
    };
    let bodies = [
        cgka_traits::GroupRecoveryBody::Request {
            device_key_hash: [68; 32],
        },
        cgka_traits::GroupRecoveryBody::Challenge {
            source: source.clone(),
        },
        cgka_traits::GroupRecoveryBody::Grant {
            source: source.clone(),
            key_package: KeyPackage::new(vec![1, 2, 3]),
            device_signature: vec![85; 64],
        },
    ];
    insta::assert_snapshot!(serde_json::to_string(&source).unwrap(), @r###"{"epoch":7,"epoch_authenticator_hash":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"leaf_index":3,"leaf_hash":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"device_key_hash":[68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68],"coordinator_key_hash":[102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102]}"###);
    let message = cgka_traits::GroupRecoveryMessage {
        group_id: gid(),
        request_id: [51; 32],
        expires_at: 1234,
        body: bodies[0].clone(),
    };
    insta::assert_snapshot!(serde_json::to_string(&message).unwrap(), @r###"{"group_id":[170,170,170,170],"request_id":[51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51],"expires_at":1234,"body":{"type":"request","device_key_hash":[68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68]}}"###);
    let message = cgka_traits::GroupRecoveryMessage {
        group_id: gid(),
        request_id: [51; 32],
        expires_at: 1234,
        body: bodies[1].clone(),
    };
    insta::assert_snapshot!(serde_json::to_string(&message).unwrap(), @r###"{"group_id":[170,170,170,170],"request_id":[51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51],"expires_at":1234,"body":{"type":"challenge","source":{"epoch":7,"epoch_authenticator_hash":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"leaf_index":3,"leaf_hash":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"device_key_hash":[68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68],"coordinator_key_hash":[102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102]}}}"###);
    let message = cgka_traits::GroupRecoveryMessage {
        group_id: gid(),
        request_id: [51; 32],
        expires_at: 1234,
        body: bodies[2].clone(),
    };
    insta::assert_snapshot!(serde_json::to_string(&message).unwrap(), @r###"{"group_id":[170,170,170,170],"request_id":[51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51],"expires_at":1234,"body":{"type":"grant","source":{"epoch":7,"epoch_authenticator_hash":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"leaf_index":3,"leaf_hash":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"device_key_hash":[68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68],"coordinator_key_hash":[102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102]},"key_package":{"bytes":[1,2,3],"protocol_profile":"legacy"},"device_signature":[85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85]}}"###);
    let member = cgka_traits::GroupMemberRecovery {
        member: mem_id(),
        source,
        key_package: KeyPackage::new(vec![1, 2, 3]),
        request_id: [51; 32],
        expires_at: 1234,
        device_signature: vec![85; 64],
    };
    insta::assert_snapshot!(serde_json::to_string(&member).unwrap(), @r###"{"member":[97,108,105,99,101],"source":{"epoch":7,"epoch_authenticator_hash":[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],"leaf_index":3,"leaf_hash":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34],"device_key_hash":[68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68,68],"coordinator_key_hash":[102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102,102]},"key_package":{"bytes":[1,2,3],"protocol_profile":"legacy"},"request_id":[51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51],"expires_at":1234,"device_signature":[85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85,85]}"###);
}

#[test]
fn snapshot_inbox_control() {
    let recovery = Box::new(cgka_traits::AuthenticatedGroupRecovery {
        sender: MemberId::new(vec![3]),
        message: cgka_traits::GroupRecoveryMessage {
            group_id: GroupId::new(vec![1; 16]),
            request_id: [2; 32],
            expires_at: 1234,
            body: cgka_traits::GroupRecoveryBody::Request {
                device_key_hash: [4; 32],
            },
        },
    });
    let content = PeeledContent::GroupRecovery {
        recovery: recovery.clone(),
    };
    let outcome = IngestOutcome::GroupRecovery { recovery };
    insta::assert_snapshot!(serde_json::to_string(&outcome).unwrap(), @r###"{"GroupRecovery":{"recovery":{"sender":[3],"message":{"group_id":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"request_id":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"expires_at":1234,"body":{"type":"request","device_key_hash":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]}}}}}"###);
    assert_eq!(
        serde_json::to_value(&content).unwrap(),
        serde_json::to_value(&outcome).unwrap()
    );
    assert_eq!(
        serde_json::from_value::<IngestOutcome>(serde_json::to_value(&outcome).unwrap()).unwrap(),
        outcome
    );
}

#[test]
fn snapshot_transport_message_welcome() {
    let msg = TransportMessage {
        id: mid(),
        payload: vec![0xDE, 0xAD],
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("nostr".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: mem_id(),
        },
    };
    insta::assert_json_snapshot!(msg);
}

#[test]
fn transport_publish_request_validates_matching_group_target() {
    let request = TransportPublishRequest {
        account_id: mem_id(),
        message: TransportMessage {
            id: mid(),
            payload: vec![1, 2, 3],
            timestamp: Timestamp(1717171717),
            causal_deps: vec![],
            source: TransportSource("nostr".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![0xCC; 4],
            },
        },
        target: TransportPublishTarget::Group {
            group_id: gid(),
            transport_group_id: vec![0xCC; 4],
            endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        },
        required_acks: 1,
    };

    assert!(request.validate_envelope_matches_target().is_ok());
}

#[test]
fn transport_publish_request_rejects_mismatched_group_target() {
    let request = TransportPublishRequest {
        account_id: mem_id(),
        message: TransportMessage {
            id: mid(),
            payload: vec![1, 2, 3],
            timestamp: Timestamp(1717171717),
            causal_deps: vec![],
            source: TransportSource("nostr".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![0xCC; 4],
            },
        },
        target: TransportPublishTarget::Group {
            group_id: gid(),
            transport_group_id: vec![0xDD; 4],
            endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        },
        required_acks: 1,
    };

    let err = request.validate_envelope_matches_target().unwrap_err();
    assert!(err.to_string().contains("publish target does not match"));
}

#[test]
fn snapshot_transport_adapter_boundary_types() {
    insta::assert_json_snapshot!(
        "transport_account_activation",
        TransportAccountActivation {
            account_id: mem_id(),
            inbox_endpoints: vec![TransportEndpoint("wss://inbox.example".into())],
            group_subscriptions: vec![TransportGroupSubscription {
                group_id: gid(),
                transport_group_id: vec![0xCC; 4],
                endpoints: vec![TransportEndpoint("wss://group.example".into())],
                retained_since: None,
            }],
            since: Some(Timestamp(1717171717)),
        }
    );

    insta::assert_json_snapshot!(
        "transport_publish_request",
        TransportPublishRequest {
            account_id: mem_id(),
            message: TransportMessage {
                id: mid(),
                payload: vec![1, 2, 3],
                timestamp: Timestamp(1717171717),
                causal_deps: vec![],
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: mem_id(),
                },
            },
            target: TransportPublishTarget::Inbox {
                recipient: mem_id(),
                endpoints: vec![TransportEndpoint("wss://inbox.example".into())],
            },
            required_acks: 1,
        }
    );

    insta::assert_json_snapshot!(
        "transport_delivery",
        TransportDelivery {
            account_id: mem_id(),
            group_id_hint: Some(gid()),
            message: TransportMessage {
                id: mid(),
                payload: vec![1, 2, 3],
                timestamp: Timestamp(1717171717),
                causal_deps: vec![],
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![0xCC; 4],
                },
            },
            received_at: Timestamp(1717171720),
            source: TransportDeliverySource {
                transport: TransportSource("nostr".into()),
                plane: TransportDeliveryPlane::Group,
                endpoint: Some(TransportEndpoint("wss://group.example".into())),
                subscription_id: Some("sub-1".into()),
                wire: None,
            },
        }
    );
}

#[test]
fn stored_message_payload_distinguishes_raw_outbound_welcome_and_openmls_wire() {
    let raw = TransportMessage {
        id: mid(),
        payload: vec![1, 2, 3],
        timestamp: Timestamp(1717171717),
        causal_deps: vec![],
        source: TransportSource("nostr".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xCC; 4],
        },
    };
    let openmls = TransportMessage {
        payload: vec![0xAB, 0xCD],
        ..raw.clone()
    };
    let outbound_welcome = TransportMessage {
        envelope: TransportEnvelope::Welcome {
            recipient: MemberId::new(vec![0xDD; 32]),
        },
        ..raw.clone()
    };

    let raw_payload = StoredMessagePayload::raw_transport(raw);
    let outbound_welcome_payload =
        StoredMessagePayload::outbound_welcome(outbound_welcome, None, None, None);
    let openmls_payload = StoredMessagePayload::openmls_wire(openmls);

    insta::assert_json_snapshot!("stored_payload_raw_transport", raw_payload);
    insta::assert_json_snapshot!("stored_payload_outbound_welcome", outbound_welcome_payload);
    insta::assert_json_snapshot!("stored_payload_openmls_wire", openmls_payload);
}

#[test]
fn stored_message_payload_own_commit_wire_round_trips_with_stamp() {
    use cgka_traits::engine::CommitOrderingPriority;
    use cgka_traits::message::OwnCommitConvergenceStamp;

    let message = TransportMessage {
        id: mid(),
        payload: vec![0xAB, 0xCD],
        timestamp: Timestamp(1717171717),
        causal_deps: vec![],
        source: TransportSource("nostr".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xCC; 4],
        },
    };
    let stamp = OwnCommitConvergenceStamp {
        committer: MemberId::new(vec![0xEE; 32]),
        priority: CommitOrderingPriority::Privileged,
        consumed_proposal_refs: vec!["0a0b".into()],
        checkpoint_id: None,
        resulting_epoch_authenticator: None,
    };
    let payload = StoredMessagePayload::own_commit_wire(message.clone(), stamp.clone());

    insta::assert_json_snapshot!("stored_payload_own_commit_wire", payload);

    let decoded = StoredMessagePayload::decode(&payload.encode().unwrap()).unwrap();
    // Convergence replay reads the same wire message as a plain OpenMlsWire row;
    // the stamp rides alongside for own-branch materialization.
    assert_eq!(decoded.as_openmls_wire().unwrap(), &message);
    assert_eq!(decoded.own_commit_stamp().unwrap(), &stamp);
    assert!(decoded.as_raw_transport().is_none());

    // A branch-addressed checkpoint and its resulting epoch authenticator
    // round-trip together. Older stamp rows omit both optional fields.
    let marked = OwnCommitConvergenceStamp {
        checkpoint_id: Some(format!("openmls-own-commit-v1-{}", "ab".repeat(32))),
        resulting_epoch_authenticator: Some("cd".repeat(32)),
        ..stamp.clone()
    };
    let marked_payload = StoredMessagePayload::own_commit_wire(message, marked.clone());
    let decoded_marked = StoredMessagePayload::decode(&marked_payload.encode().unwrap()).unwrap();
    assert_eq!(decoded_marked.own_commit_stamp().unwrap(), &marked);
    assert!(decoded.own_commit_stamp().unwrap().checkpoint_id.is_none());
}

#[test]
fn stored_signed_application_payload_round_trips_and_old_rows_default_to_unstamped() {
    use cgka_traits::message::OwnApplicationConvergenceStamp;

    let exact = TransportMessage {
        id: mid(),
        payload: vec![0x01, 0x02],
        timestamp: Timestamp(1717171717),
        causal_deps: vec![],
        source: TransportSource("nostr".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xCC; 4],
        },
    };
    let openmls = TransportMessage {
        payload: vec![0xAB, 0xCD],
        ..exact.clone()
    };
    let stamp = OwnApplicationConvergenceStamp {
        sender: MemberId::new(vec![0xEE; 32]),
        source_epoch_authenticator: "ab".repeat(32),
    };
    let payload = StoredMessagePayload::signed_openmls_application_wire(
        exact.clone(),
        openmls.clone(),
        stamp.clone(),
    );
    let decoded = StoredMessagePayload::decode(&payload.encode().unwrap()).unwrap();
    assert_eq!(decoded.as_exact_transport(), Some(&exact));
    assert_eq!(decoded.as_openmls_wire(), Some(&openmls));
    assert_eq!(decoded.own_application_stamp(), Some(&stamp));

    // The new field is serde-defaulted and omitted when absent, so every
    // pre-upgrade SignedOpenMlsWire row remains decodable.
    let legacy_signed = StoredMessagePayload::signed_openmls_wire(exact, openmls);
    let legacy_json = serde_json::to_value(&legacy_signed).unwrap();
    assert!(
        legacy_json["message"]
            .get("own_application_stamp")
            .is_none()
    );
    let decoded_legacy =
        StoredMessagePayload::decode(&serde_json::to_vec(&legacy_json).unwrap()).unwrap();
    assert!(decoded_legacy.own_application_stamp().is_none());
}

#[test]
fn snapshot_encrypted_payload() {
    insta::assert_json_snapshot!(EncryptedPayload {
        ciphertext: vec![0xCA; 8],
        aad: vec![0xFE; 4],
    });
}

#[test]
#[expect(
    deprecated,
    reason = "pins the wire shape of the deprecated outcomes old peers still emit"
)]
fn snapshot_ingest_outcomes() {
    insta::assert_json_snapshot!("processed", IngestOutcome::Processed);
    insta::assert_json_snapshot!(
        "buffered",
        IngestOutcome::Buffered {
            group_id: gid(),
            epoch: EpochId(1),
        }
    );
    insta::assert_json_snapshot!(
        "stale_already_seen",
        IngestOutcome::Stale {
            reason: StaleReason::AlreadySeen
        }
    );
    insta::assert_json_snapshot!(
        "stale_already_at_epoch",
        IngestOutcome::Stale {
            reason: StaleReason::AlreadyAtEpoch {
                current: EpochId(2),
                msg_epoch: EpochId(1),
            }
        }
    );
    insta::assert_json_snapshot!(
        "stale_not_for_this_client",
        IngestOutcome::Stale {
            reason: StaleReason::NotForThisClient
        }
    );
    insta::assert_json_snapshot!(
        "stale_unknown_group",
        IngestOutcome::Stale {
            reason: StaleReason::UnknownGroup
        }
    );
    insta::assert_json_snapshot!(
        "stale_own_echo",
        IngestOutcome::Stale {
            reason: StaleReason::OwnEcho
        }
    );
    insta::assert_json_snapshot!(
        "transport_deferred",
        IngestOutcome::TransportDeferred {
            group_id: gid(),
            lineage: DeferralLineage::Uncontested
        }
    );
    insta::assert_json_snapshot!(
        "transport_deferred_contested_fork",
        IngestOutcome::TransportDeferred {
            group_id: gid(),
            lineage: DeferralLineage::ContestedFork
        }
    );
    insta::assert_json_snapshot!(
        "resource_refused_deferred_capacity",
        IngestOutcome::ResourceRefused {
            group_id: gid(),
            resource: InboundResourceLimit::TransportDeferredCapacity
        }
    );
    insta::assert_json_snapshot!(
        "resource_refused_retry_budget",
        IngestOutcome::ResourceRefused {
            group_id: gid(),
            resource: InboundResourceLimit::TransportDeferredRetryBudget
        }
    );
    insta::assert_json_snapshot!(
        "resource_refused_residence_budget",
        IngestOutcome::ResourceRefused {
            group_id: gid(),
            resource: InboundResourceLimit::TransportDeferredResidenceBudget
        }
    );
    insta::assert_json_snapshot!(
        "stale_pre_membership",
        IngestOutcome::Stale {
            reason: StaleReason::PreMembership
        }
    );
    insta::assert_json_snapshot!(
        "stale_beyond_anchor",
        IngestOutcome::Stale {
            reason: StaleReason::BeyondAnchor
        }
    );
    insta::assert_json_snapshot!(
        "stale_beyond_rollback_horizon",
        IngestOutcome::Stale {
            reason: StaleReason::BeyondRollbackHorizon
        }
    );
    insta::assert_json_snapshot!(
        "stale_beyond_app_retention",
        IngestOutcome::Stale {
            reason: StaleReason::BeyondAppRetention
        }
    );
    insta::assert_json_snapshot!(
        "stale_losing_branch",
        IngestOutcome::Stale {
            reason: StaleReason::LosingBranch
        }
    );
    insta::assert_json_snapshot!(
        "stale_invalid_against_canonical_state",
        IngestOutcome::Stale {
            reason: StaleReason::InvalidAgainstCanonicalState
        }
    );
    insta::assert_json_snapshot!(
        "stale_self_evicted",
        IngestOutcome::Stale {
            reason: StaleReason::SelfEvicted
        }
    );
    insta::assert_json_snapshot!(
        "stale_quarantined",
        IngestOutcome::Stale {
            reason: StaleReason::Quarantined
        }
    );
    insta::assert_json_snapshot!(
        "ingest_outcome_rejected_authorization_failed",
        IngestOutcome::Rejected {
            category: cgka_traits::ingest::ProposalRejectionCategory::AuthorizationFailed
        }
    );
    insta::assert_json_snapshot!(
        "ingest_outcome_rejected_unsupported_proposal",
        IngestOutcome::Rejected {
            category: cgka_traits::ingest::ProposalRejectionCategory::UnsupportedProposal
        }
    );
    insta::assert_json_snapshot!(
        "ingest_outcome_rejected_invalid_encoding",
        IngestOutcome::Rejected {
            category: cgka_traits::ingest::ProposalRejectionCategory::InvalidEncoding
        }
    );
    insta::assert_json_snapshot!(
        "ingest_outcome_rejected_invalid_signature",
        IngestOutcome::Rejected {
            category: cgka_traits::ingest::ProposalRejectionCategory::InvalidSignature
        }
    );
    insta::assert_json_snapshot!(
        "ingest_outcome_rejected_invalid_self_remove",
        IngestOutcome::Rejected {
            category: cgka_traits::ingest::ProposalRejectionCategory::InvalidSelfRemove
        }
    );
}

#[test]
fn snapshot_peeled_message() {
    let p = PeeledMessage {
        id: mid(),
        group_id: Some(gid()),
        sender: Some(mem_id()),
        content: PeeledContent::MlsMessage {
            bytes: vec![0xAB; 4],
        },
        origin: TransportMessage {
            id: mid(),
            payload: vec![],
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        },
    };
    insta::assert_json_snapshot!(p);
}

#[test]
fn snapshot_send_intents() {
    insta::assert_json_snapshot!(
        "intent_app_message",
        SendIntent::AppMessage {
            group_id: gid(),
            payload: b"hello".to_vec(),
            expected_epoch: None,
            only_to_members: None,
        }
    );
    insta::assert_json_snapshot!(
        "intent_app_message_pinned",
        SendIntent::AppMessage {
            group_id: gid(),
            payload: b"hello".to_vec(),
            expected_epoch: Some(EpochPin {
                epoch: EpochId(7),
                identity: [0xAB; 32],
            }),
            only_to_members: None,
        }
    );
    insta::assert_json_snapshot!(
        "intent_app_message_only_to_members",
        SendIntent::AppMessage {
            group_id: gid(),
            payload: b"hello".to_vec(),
            expected_epoch: None,
            only_to_members: Some(vec![MemberId::new(vec![0xCD; 32])]),
        }
    );
    insta::assert_json_snapshot!(
        "intent_invite",
        SendIntent::Invite {
            group_id: gid(),
            key_packages: vec![KeyPackage::new(vec![0xEF; 4])],
            initial_admins: vec![],
        }
    );
    insta::assert_json_snapshot!(
        "intent_remove_members",
        SendIntent::RemoveMembers {
            group_id: gid(),
            members: vec![mem_id()],
        }
    );
    insta::assert_json_snapshot!(
        "intent_add_own_account_devices",
        SendIntent::AddOwnAccountDevices {
            group_id: gid(),
            siblings: vec![SiblingKeyPackage {
                slot: [0x5A; 32],
                key_package: KeyPackage::new(vec![0xEF; 4]),
            }],
            forwarded: Default::default(),
        }
    );
    insta::assert_json_snapshot!(
        "intent_remove_own_account_devices",
        SendIntent::RemoveOwnAccountDevices {
            group_id: gid(),
            leaf_signature_keys: vec![vec![0x5C; 4]],
        }
    );
    insta::assert_json_snapshot!(
        "intent_enable_account_devices",
        SendIntent::EnableAccountDevices { group_id: gid() }
    );
    insta::assert_json_snapshot!(
        "intent_link_device",
        SendIntent::LinkDevice {
            group_id: gid(),
            key_package: KeyPackage::new(vec![0xEF; 4]),
            roster_update: vec![0x5C; 4],
            deliver_until: Timestamp(1_700_000_600),
        }
    );
    insta::assert_json_snapshot!("intent_leave", SendIntent::Leave { group_id: gid() });
    insta::assert_json_snapshot!(
        "intent_update_group_data",
        SendIntent::UpdateGroupData {
            group_id: gid(),
            name: Some("new-name".into()),
            description: None,
        }
    );
}

#[test]
fn snapshot_send_results() {
    let mut app = SendResult::ApplicationMessage {
        authority: None,
        msg: TransportMessage {
            id: mid(),
            payload: vec![],
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("t".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        },
        group_id: gid(),
        app_event_id: "app-event-id".into(),
        source_epoch: EpochId(1),
        retention: cgka_traits::AppMessageRetentionDecision::new(10, 60),
    };
    insta::assert_json_snapshot!("result_application_message", app);
    if let SendResult::ApplicationMessage { authority, .. } = &mut app {
        *authority = Some(cgka_traits::app_event::AppMessageAuthority {
            source_context: [42; 32],
            moderation_grant: true,
        });
    }
    insta::assert_json_snapshot!("result_application_message_with_authority", app);
    insta::assert_json_snapshot!(
        "result_proposal",
        SendResult::Proposal {
            msg: TransportMessage {
                id: mid(),
                payload: vec![],
                timestamp: Timestamp(0),
                causal_deps: vec![],
                source: TransportSource("t".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![],
                },
            },
        }
    );
    insta::assert_json_snapshot!(
        "result_group_created",
        SendResult::GroupCreated {
            welcomes: vec![],
            pending: PendingStateRef::new(7),
        }
    );
}

#[test]
fn snapshot_group_events() {
    insta::assert_json_snapshot!(
        "event_local_group_copy_terminated",
        GroupEvent::LocalGroupCopyTerminated {
            group_id: gid(),
            voluntary: true
        }
    );
    insta::assert_json_snapshot!(
        "event_local_group_copy_restored",
        GroupEvent::LocalGroupCopyRestored { group_id: gid() }
    );
    insta::assert_json_snapshot!(
        "event_queued_intent_refused",
        GroupEvent::QueuedIntentRefused {
            group_id: gid(),
            intent_id: mid(),
            intent_kind: "update_group_data".into(),
            reason: "not_group_admin".into(),
            artifact: None,
            size_class: None,
        }
    );
    insta::assert_json_snapshot!(
        "event_queued_intent_refused_too_large",
        GroupEvent::QueuedIntentRefused {
            group_id: gid(),
            intent_id: mid(),
            intent_kind: "invite".into(),
            reason: "event_too_large".into(),
            artifact: Some(cgka_traits::OversizedArtifact::Welcome),
            size_class: Some(cgka_traits::EventSizeClass::From64To128Kib),
        }
    );
    insta::assert_json_snapshot!(
        "event_group_member_leaves_removed",
        GroupEvent::GroupMemberLeavesRemoved {
            group_id: gid(),
            epoch: EpochId(7),
            leaves: vec![cgka_traits::engine::GroupMemberLeaf {
                member: mem_id(),
                leaf_index: 3
            }],
            departed_members: vec![mem_id()],
        }
    );
    insta::assert_json_snapshot!(
        "event_group_created",
        GroupEvent::GroupCreated { group_id: gid() }
    );
    insta::assert_json_snapshot!(
        "event_group_joined",
        GroupEvent::GroupJoined {
            group_id: gid(),
            via_welcome: mid(),
            explicitly_confirmed: false,
            welcomer: Some(mem_id()),
            forwarded: Default::default(),
        }
    );
    insta::assert_json_snapshot!(
        "event_transport_object_resource_refused",
        GroupEvent::TransportObjectResourceRefused {
            group_id: gid(),
            message_id: mid(),
            resource: InboundResourceLimit::TransportDeferredResidenceBudget,
        }
    );
    insta::assert_json_snapshot!(
        "event_message_received",
        GroupEvent::MessageReceived {
            authority: None,
            group_id: gid(),
            message_id: mid(),
            epoch: EpochId(7),
            sender: mem_id(),
            sender_leaf_index: None,
            payload: b"hi".to_vec(),
            retention: None,
            encrypted_media_secret: None,
        }
    );
    insta::assert_json_snapshot!(
        "event_message_received_with_authority",
        GroupEvent::MessageReceived {
            authority: Some(cgka_traits::app_event::AppMessageAuthority {
                source_context: [43; 32],
                moderation_grant: false,
            }),
            group_id: gid(),
            message_id: mid(),
            epoch: EpochId(7),
            sender: mem_id(),
            sender_leaf_index: None,
            payload: b"hi".to_vec(),
            retention: None,
            encrypted_media_secret: None,
        }
    );
    let with_media_secret = GroupEvent::MessageReceived {
        authority: None,
        group_id: gid(),
        message_id: mid(),
        epoch: EpochId(7),
        sender: mem_id(),
        sender_leaf_index: None,
        payload: b"hi".to_vec(),
        retention: None,
        encrypted_media_secret: Some(cgka_traits::EncryptedMediaSecret::new(
            cgka_traits::SecretBytes::new(vec![0xAB; 4]),
        )),
    };
    assert!(
        format!("{with_media_secret:?}")
            .contains("encrypted_media_secret: Some(EncryptedMediaSecret([REDACTED]))"),
        "Debug must redact the carried media secret"
    );
    insta::assert_json_snapshot!(
        "event_message_received_with_encrypted_media_secret",
        with_media_secret
    );
    insta::assert_json_snapshot!(
        "event_app_message_invalidated",
        GroupEvent::AppMessageInvalidated {
            group_id: gid(),
            message_id: mid(),
            epoch: EpochId(2),
            reason: AppMessageInvalidationReason::LosingBranch,
            decrypted_payload_ref: Some("sha256:payload".into()),
        }
    );
    insta::assert_json_snapshot!(
        "event_epoch_changed",
        GroupEvent::EpochChanged {
            group_id: gid(),
            from: EpochId(1),
            to: EpochId(2),
        }
    );
    insta::assert_json_snapshot!(
        "event_group_state_changed",
        GroupEvent::GroupStateChanged {
            group_id: gid(),
            epoch: EpochId(2),
            actor: Some(mem_id()),
            change: GroupStateChange::MemberAdded { member: mem_id() },
            origin_commit_id: Some(mid()),
        }
    );
    insta::assert_json_snapshot!(
        "event_commit_rolled_back",
        GroupEvent::CommitRolledBack {
            group_id: gid(),
            invalidated_commit_id: mid(),
        }
    );
    insta::assert_json_snapshot!(
        "event_group_state_invalidated",
        GroupEvent::GroupStateInvalidated {
            group_id: gid(),
            epoch: EpochId(1),
            invalidated_commit_id: mid(),
            reason: GroupStateInvalidationReason::SupersededByBranchSelection,
        }
    );
    insta::assert_json_snapshot!(
        "event_group_state_revalidated",
        GroupEvent::GroupStateRevalidated {
            group_id: gid(),
            epoch: EpochId(1),
            revalidated_commit_id: mid(),
        }
    );
    insta::assert_json_snapshot!(
        "event_pending_commit_recovered",
        GroupEvent::PendingCommitRecovered {
            group_id: gid(),
            recovered_epoch: EpochId(1),
        }
    );
    insta::assert_json_snapshot!(
        "event_group_hydration_quarantined",
        GroupEvent::GroupHydrationQuarantined {
            group_id: gid(),
            reason: GroupHydrationQuarantineReason::OpenMlsGroupMissing,
        }
    );
    insta::assert_json_snapshot!(
        "event_group_hydration_recovered",
        GroupEvent::GroupHydrationRecovered {
            group_id: gid(),
            recovered_epoch: EpochId(2),
        }
    );
}

#[test]
fn snapshot_capabilities_types() {
    let mut caps = GroupCapabilities::default();
    caps.insert(Capability::Proposal(10));
    caps.insert(Capability::Extension(0xF2EB));
    insta::assert_json_snapshot!("group_capabilities", caps);

    insta::assert_json_snapshot!(
        "feature_required",
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        }
    );
    insta::assert_json_snapshot!(
        "feature_optional",
        CapabilityRequirement {
            requires: Capability::Proposal(0xFF01),
            level: RequirementLevel::Optional,
            description: "reactions",
        }
    );
    insta::assert_json_snapshot!(
        "feature_transport_required",
        CapabilityRequirement {
            requires: Capability::Extension(0xF2EB),
            level: RequirementLevel::TransportRequired {
                transport: TransportKind::Nostr
            },
            description: "nostr metadata",
        }
    );

    insta::assert_json_snapshot!("status_available", FeatureStatus::Available);
    insta::assert_json_snapshot!("status_upgradeable", FeatureStatus::Upgradeable);
    let mut missing = GroupCapabilities::default();
    missing.insert(Capability::Proposal(10));
    insta::assert_json_snapshot!("status_unavailable", FeatureStatus::Unavailable { missing });
}

#[test]
fn snapshot_group_and_member() {
    insta::assert_json_snapshot!(
        "member",
        Member {
            id: mem_id(),
            credential: vec![1, 2, 3],
        }
    );
    insta::assert_json_snapshot!(
        "group",
        Group {
            id: gid(),
            name: "ops".into(),
            description: "for ops talk".into(),
            epoch: EpochId(3),
            members: vec![Member {
                id: mem_id(),
                credential: vec![],
            }],
            required_capabilities: GroupCapabilities::default(),
            protocol_profile: ProtocolProfile::Current,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(2),
            local_copy_install_epoch: EpochId(2),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            device_roster_departures: vec![
                cgka_traits::group::DeviceRosterDeparture {
                    label: "Moving laptop".into(),
                    slot: [0x11; 32],
                    tag_signature_key: Some(vec![0x12; 4]),
                    linked_at: 10,
                    entry_rename_id: Some([0x13; 16]),
                    source_epoch: EpochId(2),
                    commit_id: mid(),
                    cause: cgka_traits::group::DeviceRosterDepartureCause::Moved,
                },
                cgka_traits::group::DeviceRosterDeparture {
                    label: "Old phone".into(),
                    slot: [0x21; 32],
                    tag_signature_key: None,
                    linked_at: 8,
                    entry_rename_id: None,
                    source_epoch: EpochId(1),
                    commit_id: MessageId::new(vec![0x22; 4]),
                    cause: cgka_traits::group::DeviceRosterDepartureCause::Ordinary,
                },
            ],
            leaf_incarnations: Default::default(),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
        }
    );
}

#[test]
fn key_package_profile_is_persisted_and_old_records_default_to_legacy() {
    let legacy: KeyPackage = serde_json::from_value(serde_json::json!({
        "bytes": [1, 2, 3],
        "source": null
    }))
    .unwrap();
    assert_eq!(legacy.protocol_profile, ProtocolProfile::Legacy);

    let current = KeyPackage::new(vec![4, 5, 6]).with_protocol_profile(ProtocolProfile::Current);
    let reopened: KeyPackage =
        serde_json::from_slice(&serde_json::to_vec(&current).unwrap()).unwrap();
    assert_eq!(reopened.protocol_profile, ProtocolProfile::Current);

    let invalid = serde_json::from_value::<KeyPackage>(serde_json::json!({
        "bytes": [7, 8, 9],
        "protocol_profile": "nope"
    }))
    .expect_err("a present corrupt profile must not fall through the serde default");
    assert!(invalid.to_string().contains("unknown variant"));
}

#[test]
fn key_package_equality_and_hash_include_protocol_profile_but_not_source() {
    use std::collections::HashSet;

    let legacy = KeyPackage::new(vec![1, 2, 3]);
    let legacy_with_source =
        KeyPackage::with_source_event_id(vec![1, 2, 3], MessageId::new(vec![4; 32]));
    let current = KeyPackage::new(vec![1, 2, 3]).with_protocol_profile(ProtocolProfile::Current);

    assert_eq!(
        legacy, legacy_with_source,
        "transport provenance must not change KeyPackage identity"
    );
    assert_ne!(
        legacy, current,
        "application-profile metadata must remain visible to equality"
    );
    assert_eq!(
        HashSet::from([legacy, legacy_with_source, current]).len(),
        2,
        "hashing must use the same identity fields as equality"
    );
}

#[test]
fn unrecoverable_defaults_false_for_old_records() {
    let legacy: Group = serde_json::from_value(serde_json::json!({
        "id": [1, 2, 3, 4],
        "name": "ops",
        "description": "",
        "epoch": 1,
        "members": [],
        "required_capabilities": {
            "proposals": [],
            "extensions": [],
            "app_components": { "ids": [] }
        }
    }))
    .unwrap();
    assert!(!legacy.unrecoverable);
    assert!(legacy.self_removed_sibling_slots.is_empty());
}

/// A disband tombstone written before the announce-once marker existed carries
/// no `announced` field. It must read back as unannounced so hydration replays
/// it exactly once more and then marks it — the only safe default, because the
/// opposite would silently swallow an announcement the application may never
/// have received.
#[test]
fn disband_tombstone_announced_defaults_false_for_old_records() {
    let legacy: DisbandTombstone = serde_json::from_value(serde_json::json!({
        "epoch": 9,
        "actor": [0xaa, 0xbb],
        "origin_commit_id": null,
        "commit_digest": vec![0u8; 32],
        "local_was_committer_leaf": true,
        "former_members": []
    }))
    .unwrap();
    assert!(!legacy.announced);
}

#[test]
fn pre_reinit_json_records_deserialize_with_defaults() {
    let legacy_group: Group = serde_json::from_value(serde_json::json!({
        "id": [1, 2, 3, 4],
        "name": "ops",
        "description": "",
        "epoch": 3,
        "members": [],
        "required_capabilities": {
            "proposals": [],
            "extensions": [],
            "app_components": { "ids": [] }
        }
    }))
    .unwrap();
    assert!(legacy_group.leaf_incarnations.is_empty());
    assert!(legacy_group.reinit_offers.is_empty());
    assert!(legacy_group.reinitialized.is_none());
    assert!(legacy_group.reinit_origin.is_none());

    let legacy_maintenance: cgka_traits::maintenance::GroupMaintenanceState =
        serde_json::from_value(serde_json::json!({
            "group_id": [1, 2, 3, 4],
            "enrolled_at": 10,
            "periodic_enrolled": true,
            "last_own_leaf_rotation_at": null,
            "next_periodic_rotation_at": null,
            "leaf_refresh_due_at": null,
            "post_join_history": null
        }))
        .unwrap();
    assert!(legacy_maintenance.reinit_request.is_none());
    assert!(legacy_maintenance.reinit_candidates.is_empty());

    let legacy_private_kp: cgka_traits::storage::IssuedPrivateKeyPackage =
        serde_json::from_value(serde_json::json!({
            "key_package_ref": vec![1u8; 32],
            "recipient_slot": vec![2u8; 32],
            "not_before": 10,
            "not_after": 20,
            "key_package": [3, 4, 5],
            "issued_at": 15,
            "hand_off_queued": false,
            "counted": true
        }))
        .unwrap();
    assert_eq!(
        legacy_private_kp.kind,
        cgka_traits::storage::PrivateKeyPackageKind::Sibling
    );

    let legacy_welcome: cgka_traits::welcome::PendingWelcome =
        serde_json::from_value(serde_json::json!({
            "message_id": vec![0x11u8; 32],
            "group_id": vec![0x22u8; 16],
            "welcome_bytes": [1, 2, 3],
            "rejoin": null
        }))
        .unwrap();
    assert!(legacy_welcome.reinit_deferred.is_none());

    let legacy_meta: cgka_traits::engine::WelcomeMetadata =
        serde_json::from_value(serde_json::json!({
            "key_package_event_id": vec![0x55u8; 32],
            "relays": ["wss://relay.example"]
        }))
        .unwrap();
    assert!(legacy_meta.key_package_ref.is_none());

    let edge = cgka_traits::GroupReInitLineageEdge {
        predecessor_group_id: GroupId::new(vec![0x01; 16]),
        successor_group_id: GroupId::new(vec![0x02; 16]),
        old_group_epoch: EpochId(9),
        new_ciphersuite: 0x0021,
        authenticated_at: Timestamp(1_750_000_000),
    };
    let round_tripped: cgka_traits::GroupReInitLineageEdge =
        serde_json::from_slice(&serde_json::to_vec(&edge).unwrap()).unwrap();
    assert_eq!(round_tripped, edge);
}
