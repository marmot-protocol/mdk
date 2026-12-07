// The own-slot check's runtime half (mdk#2628 item 3.4): a publication in
// this device's slot that it did not make is replaced by a newer KeyPackage
// of its own, and one dated too far ahead to outrank is deleted by id (D63)
// without ever holding back the device's refreshes. A relay that accepted
// this device's publication and now serves nothing in the slot gets a new
// KeyPackage, at most once a day.
// `foundation/key-packages.md`, "A publication the device did not make".

#[derive(Clone, Default)]
struct DeletingKeyPackages {
    publications: RecordingKeyPackages,
    deletions: Arc<Mutex<Vec<KeyPackageEventDeletion>>>,
    slot_withdrawals: Arc<Mutex<Vec<KeyPackageSlotWithdrawal>>>,
    /// Endpoints answer the deletion without accepting it.
    refuse: Arc<std::sync::atomic::AtomicBool>,
    /// Deletion fails with an externally exposed error.
    exposed_error: Arc<std::sync::atomic::AtomicBool>,
}

impl DeletingKeyPackages {
    fn deletions(&self) -> Vec<KeyPackageEventDeletion> {
        self.deletions.lock().unwrap().clone()
    }

    #[cfg(feature = "pq-ciphersuites-experimental")]
    fn slot_withdrawals(&self) -> Vec<KeyPackageSlotWithdrawal> {
        self.slot_withdrawals.lock().unwrap().clone()
    }
}

#[async_trait]
impl KeyPackagePublisher for DeletingKeyPackages {
    fn legacy_slot_id(
        &self,
        account_id: &MemberId,
    ) -> Result<Option<String>, KeyPackagePublishError> {
        self.publications.legacy_slot_id(account_id)
    }

    async fn prepare_key_package(
        &self,
        publication: KeyPackagePublication,
    ) -> Result<cgka_traits::SignedPublicationArtifact, KeyPackagePublishError> {
        self.publications.prepare_key_package(publication).await
    }

    async fn publish_prepared_key_package(
        &self,
        publication: &KeyPackagePublication,
        artifact: &cgka_traits::SignedPublicationArtifact,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        self.publications
            .publish_prepared_key_package(publication, artifact)
            .await
    }

    async fn withdraw_key_package_slot(
        &self,
        withdrawal: &KeyPackageSlotWithdrawal,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        self.slot_withdrawals.lock().unwrap().push(withdrawal.clone());
        Ok(KeyPackagePublishReceipt {
            accepted: withdrawal.endpoints.clone(),
            failed: Vec::new(),
        })
    }

    async fn delete_key_package_event(
        &self,
        deletion: &KeyPackageEventDeletion,
    ) -> Result<KeyPackagePublishReceipt, KeyPackagePublishError> {
        self.deletions.lock().unwrap().push(deletion.clone());
        if self.exposed_error.load(Ordering::Relaxed) {
            return Err(KeyPackagePublishError::exposed(
                "injected externally exposed deletion error",
            ));
        }
        Ok(if self.refuse.load(Ordering::Relaxed) {
            KeyPackagePublishReceipt {
                accepted: Vec::new(),
                failed: deletion.endpoints.clone(),
            }
        } else {
            KeyPackagePublishReceipt {
                accepted: deletion.endpoints.clone(),
                failed: Vec::new(),
            }
        })
    }
}

fn foreign(byte: u8, created_at: u64) -> ForeignSlotPublication {
    ForeignSlotPublication {
        event_id: cgka_traits::MessageId::new(vec![byte; 32]),
        created_at: cgka_traits::Timestamp(created_at),
    }
}

#[tokio::test]
async fn a_foreign_slot_publication_is_replaced_by_a_newer_one() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp foreign slot publication").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.publish_fresh_key_package().await.unwrap();
    let published = slot_lifecycle(&runtime).authored_event_created_at.unwrap();
    assert!(!runtime.key_package_network_maintenance_due().unwrap());

    // Someone else's publication, newer than this device's: the next
    // publication is newer still.
    let outcome = runtime
        .replace_foreign_slot_publications(&[foreign(7, now + 100)])
        .await
        .unwrap();
    assert!(outcome.replacing);
    assert_eq!(outcome.beyond_skew, 0);
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    // Resending the outranked event would change nothing.
    assert!(runtime.key_package_republish_falls_back().unwrap());
    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications.publications();
    assert_eq!(publications.len(), 2);
    assert_ne!(publications[0].key_package, publications[1].key_package);
    assert_eq!(publications[1].created_at, cgka_traits::Timestamp(now + 101));
    assert!(!runtime.key_package_network_maintenance_due().unwrap());
    assert!(!runtime.key_package_republish_falls_back().unwrap());

    // One older than this device's is still what some relay serves as
    // current, so this device publishes again, newer than its own.
    runtime
        .replace_foreign_slot_publications(&[foreign(8, published.0)])
        .await
        .unwrap();
    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications.publications();
    assert_eq!(publications.len(), 3);
    assert_eq!(publications[2].created_at, cgka_traits::Timestamp(now + 102));
    assert!(publisher.deletions().is_empty());
}

#[tokio::test]
async fn a_foreign_publication_too_far_ahead_is_deleted_by_id_and_never_blocks_refreshes() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp foreign slot future").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let open = || {
        slot_runtime(
            current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
            publisher.clone(),
            &wall,
            0,
            &[KEY_ENDPOINT],
        )
    };
    let mut runtime = open();
    runtime.publish_fresh_key_package().await.unwrap();
    let published = slot_lifecycle(&runtime).authored_event_created_at.unwrap();
    let weekly = slot_lifecycle(&runtime).refresh_at;

    // A relay that accepts nothing leaves the slot as it was, and the
    // weekly refresh where it was.
    publisher.refuse.store(true, Ordering::Relaxed);
    let far = foreign(9, now + 10 * DAY);
    let outcome = runtime
        .replace_foreign_slot_publications(std::slice::from_ref(&far))
        .await
        .unwrap();
    assert_eq!(outcome.beyond_skew, 1);
    assert_eq!(outcome.deleted, 0);
    assert!(!outcome.replacing);
    assert!(!runtime.key_package_network_maintenance_due().unwrap());
    assert_eq!(slot_lifecycle(&runtime).refresh_at, weekly);

    // One request naming that event alone, at the current time.
    publisher.refuse.store(false, Ordering::Relaxed);
    let outcome = runtime
        .replace_foreign_slot_publications(std::slice::from_ref(&far))
        .await
        .unwrap();
    assert_eq!(outcome.deleted, 1);
    assert!(outcome.replacing);
    let deletions = publisher.deletions();
    assert_eq!(deletions.len(), 2);
    assert_eq!(deletions[1].account_id, runtime.session().self_id());
    assert_eq!(deletions[1].event_id, far.event_id);
    assert_eq!(deletions[1].created_at, cgka_traits::Timestamp(now));
    assert_eq!(
        deletions[1].endpoints,
        vec![TransportEndpoint(KEY_ENDPOINT.into())]
    );

    // The slot is filled again, even across a restart, just after this
    // device's own publication: the far one never sets the next
    // publication's time.
    drop(runtime);
    let mut runtime = open();
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications.publications();
    assert_eq!(publications.len(), 2);
    assert_eq!(
        publications[1].created_at,
        cgka_traits::Timestamp(published.0 + 1)
    );
    assert_ne!(
        slot_lifecycle(&runtime).phase,
        cgka_traits::MaintenancePhase::ClockSkewBlocked
    );
    assert!(!runtime.key_package_network_maintenance_due().unwrap());

    // The weekly refresh still runs.
    let refresh_at = slot_lifecycle(&runtime).refresh_at.unwrap();
    wall.set(refresh_at.0);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.publications.publications().len(), 3);
}

#[tokio::test]
async fn a_foreign_publication_this_device_can_no_longer_outrank_is_dropped() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp foreign slot clock back").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.publish_fresh_key_package().await.unwrap();
    runtime
        .replace_foreign_slot_publications(&[foreign(7, now + 200)])
        .await
        .unwrap();
    assert!(runtime.key_package_network_maintenance_due().unwrap());

    // The clock went back before maintenance ran: the foreign publication is
    // now past what this device would sign. It is dropped, not a block.
    wall.set(now - 150);
    runtime.run_due_maintenance().await.unwrap();
    assert_ne!(
        slot_lifecycle(&runtime).phase,
        cgka_traits::MaintenancePhase::ClockSkewBlocked
    );
    let publications = publisher.publications.publications();
    assert_eq!(publications.len(), 2);
    assert_eq!(publications[1].created_at, cgka_traits::Timestamp(now + 1));
}

#[tokio::test]
async fn paused_or_withdrawn_slots_ignore_foreign_publications() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp foreign slot paused").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.publish_fresh_key_package().await.unwrap();

    runtime.pause_maintenance();
    let found = [foreign(7, now + 100), foreign(9, now + 10 * DAY)];
    let outcome = runtime
        .replace_foreign_slot_publications(&found)
        .await
        .unwrap();
    assert_eq!(outcome, ForeignSlotOutcome::default());
    runtime.resume_maintenance();
    assert!(!runtime.key_package_network_maintenance_due().unwrap());

    runtime.withdraw_key_package_slot().await.unwrap();
    let outcome = runtime
        .replace_foreign_slot_publications(&found)
        .await
        .unwrap();
    assert_eq!(outcome, ForeignSlotOutcome::default());
    assert!(publisher.deletions().is_empty());
}

#[tokio::test]
async fn an_emptied_slot_is_refilled_at_most_once_a_day() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp emptied slot").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let open = || {
        slot_runtime(
            current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
            publisher.clone(),
            &wall,
            0,
            &[KEY_ENDPOINT],
        )
    };
    let mut runtime = open();
    runtime.publish_fresh_key_package().await.unwrap();
    let accepted = TransportEndpoint(KEY_ENDPOINT.into());
    let refill = |runtime: &mut AccountDeviceRuntime<_, _, _>| {
        runtime
            .refill_emptied_slot(std::slice::from_ref(&accepted))
            .unwrap()
    };

    // A publication less than a day old waits, across a restart too.
    wall.set(now + DAY - 1);
    assert!(!refill(&mut runtime));
    drop(runtime);
    let mut runtime = open();
    assert!(!refill(&mut runtime));
    wall.set(now + DAY);

    // A relay this device never published to, or nothing at all, owes it
    // nothing.
    let elsewhere = TransportEndpoint("wss://elsewhere.example".into());
    assert!(!runtime.refill_emptied_slot(&[elsewhere]).unwrap());
    assert!(!runtime.refill_emptied_slot(&[]).unwrap());
    // Paused maintenance publishes nothing, so the next read asks again.
    runtime.pause_maintenance();
    assert!(!refill(&mut runtime));
    runtime.resume_maintenance();
    assert!(!runtime.key_package_network_maintenance_due().unwrap());

    // A relay that accepted the current publication: a new KeyPackage.
    assert!(refill(&mut runtime));
    assert!(runtime.key_package_network_maintenance_due().unwrap());
    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications.publications();
    assert_eq!(publications.len(), 2);
    assert_ne!(publications[0].key_package, publications[1].key_package);
    assert_eq!(publications[1].created_at, cgka_traits::Timestamp(now + DAY));

    // Not again within the day, should the relay keep nothing.
    wall.set(now + 2 * DAY - 1);
    assert!(!refill(&mut runtime));
    assert!(!runtime.key_package_network_maintenance_due().unwrap());

    // A replacement on its way fills the slot wherever it lands.
    wall.set(now + 2 * DAY);
    runtime
        .prepare_fresh_key_package(vec![accepted.clone()])
        .await
        .unwrap();
    assert!(!refill(&mut runtime));
    assert!(publisher.deletions().is_empty());
}

#[tokio::test]
async fn a_failed_key_package_replay_preserves_the_empty_slot_repair() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp stale then empty slot").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = FlakyKeyPackages::new(0);
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT, "wss://elsewhere.example"],
    );
    runtime.publish_fresh_key_package().await.unwrap();
    let stale = [TransportEndpoint(KEY_ENDPOINT.into())];
    assert!(runtime.replay_key_package_to_stale_relays(&stale).unwrap());
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.publications().len(), 1, "respect relay backoff");

    wall.set(now + DAY);
    *publisher.remaining_failures.lock().unwrap() = 1;
    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(publications.len(), 2);
    assert_eq!(publications[1].endpoints, stale);
    assert_eq!(publications[1].key_package, publications[0].key_package);

    assert!(runtime.refill_emptied_slot(&stale).unwrap());
    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(publications.len(), 3);
    assert_ne!(publications[2].key_package, publications[0].key_package);
}

#[tokio::test]
async fn an_empty_slot_refill_takes_precedence_over_a_queued_replay() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp refill beats queued replay").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = FlakyKeyPackages::new(0);
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT, "wss://elsewhere.example"],
    );
    runtime.publish_fresh_key_package().await.unwrap();
    let stale = [TransportEndpoint(KEY_ENDPOINT.into())];
    assert!(runtime.replay_key_package_to_stale_relays(&stale).unwrap());

    // Advance past both replay backoff and the 24h refill floor before the
    // empty read arrives, so the queued replay would otherwise be due.
    wall.set(now + DAY);
    assert!(runtime.refill_emptied_slot(&stale).unwrap());
    assert!(!runtime.key_package_has_pending_fanout().unwrap());

    runtime.run_due_maintenance().await.unwrap();
    let publications = publisher.publications();
    assert_eq!(
        publications.len(),
        2,
        "empty-slot refill must publish a fresh package without replaying the old one first"
    );
    assert_ne!(publications[1].key_package, publications[0].key_package);
}

#[tokio::test]
async fn beyond_skew_foreign_publication_is_deleted_without_existing_lifecycle() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp foreign delete without lifecycle").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    assert!(slot_lifecycle_opt(&runtime).is_none());

    let far = foreign(9, now + 10 * DAY);
    let outcome = runtime
        .replace_foreign_slot_publications(std::slice::from_ref(&far))
        .await
        .unwrap();
    assert_eq!(outcome.beyond_skew, 1);
    assert_eq!(
        outcome.deleted, 1,
        "foreign publication beyond skew must still be deleted without an existing lifecycle"
    );
    assert_eq!(publisher.deletions().len(), 1);
    assert_eq!(publisher.deletions()[0].event_id, far.event_id);
}

#[tokio::test]
async fn externally_exposed_slot_deletion_error_keeps_refresh_due() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp foreign delete exposed error").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let mut runtime = slot_runtime(
        current_session(dir.path().join("alice.sqlite"), &key, b"alice"),
        publisher.clone(),
        &wall,
        0,
        &[KEY_ENDPOINT],
    );
    runtime.publish_fresh_key_package().await.unwrap();
    let weekly = slot_lifecycle(&runtime).refresh_at.unwrap();
    assert!(weekly.0 > now);

    publisher.exposed_error.store(true, Ordering::Relaxed);
    let far = foreign(11, now + 10 * DAY);
    let outcome = runtime
        .replace_foreign_slot_publications(&[far])
        .await
        .unwrap();
    assert_eq!(outcome.beyond_skew, 1);
    assert_eq!(outcome.deleted, 0);
    assert_eq!(
        slot_lifecycle(&runtime).refresh_at,
        Some(Timestamp(now)),
        "externally exposed deletion error must NOT restore future refresh_at"
    );
    assert!(runtime.key_package_network_maintenance_due().unwrap());
}

fn slot_lifecycle_opt<A, R, K>(
    runtime: &AccountDeviceRuntime<A, R, K>,
) -> Option<cgka_traits::KeyPackageLifecycleState>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    runtime.key_package_maintenance_status().unwrap()
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test]
async fn primary_emptied_slot_refill_cascades_fresh_republish_to_active_secondary_slot() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;

    const PQ_ID: u16 = 0x0020;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("kp primary deletion cascades secondary").unwrap();
    let now = unix_now();
    let wall = Arc::new(TestWallClock::new(now));
    let publisher = DeletingKeyPackages::default();
    let session = AccountDeviceSession::open(
        mock_session_config(dir.path().join("alice.sqlite"), &key, b"alice", Arc::new(MockSealer))
            .supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_ID]),
    )
    .unwrap();
    let mut runtime = slot_runtime(session, publisher.clone(), &wall, 0, &[KEY_ENDPOINT]);

    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(publisher.publications.publications().len(), 2);
    let primary_before = runtime
        .key_package_maintenance_status_for(DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    let secondary_before = runtime
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();

    // Advance past the 1-day refill floor; only the primary slot is observed empty.
    wall.set(now + DAY + 10);
    assert!(
        runtime
            .refill_emptied_slot_for(DEFAULT_CIPHERSUITE_ID, &[TransportEndpoint(KEY_ENDPOINT.into())])
            .unwrap()
    );
    let secondary_flagged = runtime
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert_eq!(secondary_flagged.slot_withdrawn_at, None);
    assert_eq!(secondary_flagged.slot_withdrawal_pending_at, None);
    assert_eq!(
        secondary_flagged.refresh_at,
        Some(Timestamp(now + DAY + 10))
    );

    runtime.run_due_maintenance().await.unwrap();
    let primary_after = runtime
        .key_package_maintenance_status_for(DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    let secondary_after = runtime
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap();
    assert_ne!(
        primary_after.current_key_package_ref,
        primary_before.current_key_package_ref
    );
    assert_ne!(
        secondary_after.current_key_package_ref,
        secondary_before.current_key_package_ref
    );
    assert!(secondary_after.authored_event_created_at.unwrap().0 > now + DAY + 10);
    assert_eq!(publisher.publications.publications().len(), 4);

    // If the secondary suite is disabled after primary refill flags it (before
    // the cascaded republish completes), the unwithdrawn old secondary slot must
    // still be withdrawn on restart rather than masquerading as already withdrawn.
    let db_disable = dir.path().join("alice_disable_after_refill.sqlite");
    let pub_disable = DeletingKeyPackages::default();
    let wall2 = Arc::new(TestWallClock::new(now));
    let mut rt_disable = slot_runtime(
        AccountDeviceSession::open(
            mock_session_config(&db_disable, &key, b"alice", Arc::new(MockSealer))
                .supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_ID]),
        )
        .unwrap(),
        pub_disable.clone(),
        &wall2,
        0,
        &[KEY_ENDPOINT],
    );
    rt_disable.run_due_maintenance().await.unwrap();
    let expected_pq_slot = rt_disable
        .key_package_maintenance_status_for(PQ_ID)
        .unwrap()
        .unwrap()
        .stable_slot_id;
    wall2.set(now + DAY + 10);
    assert!(
        rt_disable
            .refill_emptied_slot_for(
                DEFAULT_CIPHERSUITE_ID,
                &[TransportEndpoint(KEY_ENDPOINT.into())],
            )
            .unwrap()
    );
    drop(rt_disable);

    let mut rt_disabled = slot_runtime(
        AccountDeviceSession::open(mock_session_config(
            &db_disable,
            &key,
            b"alice",
            Arc::new(MockSealer),
        ))
        .unwrap(),
        pub_disable.clone(),
        &wall2,
        0,
        &[KEY_ENDPOINT],
    );
    rt_disabled.run_due_maintenance().await.unwrap();
    assert_eq!(
        pub_disabled_slots(&pub_disable),
        vec![expected_pq_slot],
        "disabling the secondary suite after a primary refill must still withdraw it"
    );
}

#[cfg(feature = "pq-ciphersuites-experimental")]
fn pub_disabled_slots(publisher: &DeletingKeyPackages) -> Vec<String> {
    publisher
        .slot_withdrawals()
        .into_iter()
        .map(|w| w.slot_id)
        .collect()
}
