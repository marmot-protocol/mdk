async fn advance_recovery(runtime: &mut RecoveryRuntime) -> AccountDeviceEffects {
    let mut effects = AccountDeviceEffects::default();
    runtime
        .advance_group_recovery(&[], &mut effects)
        .await
        .unwrap();
    effects
}

async fn recovery_turn(runtime: &mut RecoveryRuntime) {
    runtime.prepare_group_recovery().unwrap();
    advance_recovery(runtime).await;
}

async fn deliver_recovery(
    runtime: &mut RecoveryRuntime,
    account: MemberId,
    message: TransportMessage,
) -> marmot_session::AccountIngestEffects {
    runtime
        .ingest_delivery(&recovery_inbox_delivery(account, message))
        .await
        .unwrap()
}

#[track_caller]
fn assert_recovery_accepted(received: marmot_session::AccountIngestEffects) {
    assert!(matches!(
        received.outcome,
        cgka_traits::IngestOutcome::GroupRecovery { .. }
    ));
    assert!(!received.left_object_unpersisted);
}

fn last_recovery_message(adapter: &RecordingAdapter) -> TransportMessage {
    adapter.publishes().pop().unwrap().message
}

impl RecoveryPeers {
    async fn assert_chat(&mut self) {
        assert_recovery_chat(
            &mut self.coordinator,
            &self.adapter,
            &mut self.recipient,
            &self.group,
        )
        .await;
    }

    async fn deliver_recovery_welcome(&mut self) {
        advance_recovery(&mut self.coordinator).await;
        let welcome = self
            .adapter
            .publishes()
            .into_iter()
            .find(|attempt| is_recovery_welcome(&attempt.message))
            .unwrap()
            .message;
        let recipient = self.recipient.self_id();
        deliver_recovery(&mut self.recipient, recipient, welcome).await;
    }

    fn recipient_recovery(&self) -> (SqliteAccountStorage, storage_sqlite::GroupRecoveryRecord) {
        let store = SqliteAccountStorage::open_encrypted(
            self._dir.path().join("bob.sqlite"),
            &SqlCipherKey::new("live recovery cancellation key").unwrap(),
        )
        .unwrap();
        let row = store
            .list_group_recoveries()
            .unwrap()
            .into_iter()
            .find(|record| {
                record.group_id == self.group
                    && record.role == storage_sqlite::GroupRecoveryRole::Recipient
            })
            .unwrap();
        (store, row)
    }
}

async fn issue_recovery_request(peers: &mut RecoveryPeers) -> (MemberId, TransportMessage) {
    let RecoveryPeers {
        coordinator,
        recipient,
        bob_adapter,
        wall,
        ..
    } = peers;
    let alice_id = coordinator.self_id();
    let bob_id = recipient.self_id();
    let mut selected = recipient.prepare_group_recovery().unwrap();
    if selected == vec![bob_id.clone()] {
        // This fixture has no healthy sibling. Let the own-account fallback
        // expire normally before the next known-admin turn.
        advance_recovery(recipient).await;
        wall.set(wall.now().0 + 601);
        coordinator.prepare_group_recovery().unwrap();
        selected = recipient.prepare_group_recovery().unwrap();
    }
    assert_eq!(selected, vec![alice_id.clone()]);
    advance_recovery(recipient).await;
    (alice_id, last_recovery_message(bob_adapter))
}

async fn issue_recovery_challenge(peers: &mut RecoveryPeers) -> TransportMessage {
    let (alice_id, request) = issue_recovery_request(peers).await;
    let RecoveryPeers {
        coordinator,
        adapter,
        ..
    } = peers;
    let received = deliver_recovery(coordinator, alice_id.clone(), request).await;
    assert!(
        matches!(
            received.outcome,
            cgka_traits::IngestOutcome::GroupRecovery { .. }
        ) && !received.left_object_unpersisted,
        "current device remains eligible after its old leaf position changes"
    );
    recovery_turn(coordinator).await;
    last_recovery_message(adapter)
}
