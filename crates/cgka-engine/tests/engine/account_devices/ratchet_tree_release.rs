//! How long the ratchet-tree blob of a same-account Add stays available: each
//! sibling or recovery Welcome gets its full period from the moment it is
//! released, and the blob is kept until no delivery is held any more and the
//! latest deadline passed (`features/ratchet-tree-reference.md`, "Availability
//! and lifetime").

use super::device_roster::{roster_of, slot};
use super::sibling_recovery::v4_device_with_storage_and_clock;
use super::tagged_siblings::*;
use super::*;
use cgka_engine::OwedSiblingWelcome;
use cgka_engine::private_key_packages::SiblingWelcome;
use cgka_engine::sibling_recovery::{
    SiblingRecoveryGrantOptions, SiblingRecoveryMessage, SiblingRecoveryProbeEvaluation,
    SiblingRecoveryStageOutcome,
};
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobState, OutboundRatchetTreeMode,
    RatchetTreeCustodyPolicy, RatchetTreeLocator,
};
use cgka_traits::storage::RatchetTreeCustodyStorage as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use storage_sqlite::SqlCipherKey;

/// Far below the KeyPackages' 30 days, so a delivery can be held for longer.
const RETENTION: u64 = 3_600;

struct Clock(Arc<AtomicU64>);

impl Clock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn advance(&self, secs: u64) -> u64 {
        self.0.fetch_add(secs, Ordering::SeqCst) + secs
    }

    fn device(&self, account: &[u8], storage: SqliteAccountStorage) -> Device {
        let mut device = v4_device_with_storage_and_clock(account, storage, self.0.clone());
        device
            .engine
            .set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
                retention_secs: RETENTION,
                repair_check_interval_secs: 600,
            });
        device
    }

    fn in_memory(&self, account: &[u8]) -> Device {
        self.device(account, SqliteAccountStorage::in_memory_for_test().unwrap())
    }
}

/// Bob's phone in a chat, with the staged Add of his laptop and tablet whose
/// one blob is uploaded.
struct StagedAdd {
    clock: Clock,
    phone: Device,
    path: std::path::PathBuf,
    blob: [u8; 32],
    commit: MessageId,
    pending: Option<PendingStateRef>,
    _directory: tempfile::TempDir,
}

fn database_key() -> SqlCipherKey {
    SqlCipherKey::raw([0x5b; 32])
}

impl StagedAdd {
    fn new() -> Self {
        let clock = Clock(Arc::new(AtomicU64::new(unix_now())));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("phone.sqlite");
        let storage = SqliteAccountStorage::open_encrypted(&path, &database_key()).unwrap();
        let (mut phone, mut siblings, _) = tag_devices(vec![
            clock.device(b"bob", storage),
            clock.in_memory(b"bob"),
            clock.in_memory(b"bob"),
        ]);
        let mut alice = clock.in_memory(b"alice");
        let gid = found_routed_group(&mut alice, &mut [&mut phone]);
        let handed = vec![
            handed(&mut siblings[0], slot(2), slot(1)),
            handed(&mut siblings[1], slot(3), slot(1)),
        ];
        let SendResult::GroupEvolution { msg, pending, .. } = phone
            .engine
            .add_own_devices_with_ratchet_tree_mode(
                gid.clone(),
                handed,
                Default::default(),
                OutboundRatchetTreeMode::ExternalReference,
            )
            .unwrap()
        else {
            panic!("expected GroupEvolution");
        };
        let blob = upload_blob(&phone, &gid, &msg.id);
        Self {
            clock,
            phone,
            path,
            blob,
            commit: msg.id,
            pending: Some(pending),
            _directory: directory,
        }
    }

    fn confirmed() -> Self {
        let mut add = Self::new();
        let pending = add.pending.take().unwrap();
        add.phone.engine.confirm_published(pending).unwrap();
        add
    }

    /// The same database, opened by a new engine as after a restart.
    fn restarted(self) -> Self {
        let Device { engine, storage } = self.phone;
        drop(engine);
        storage.close().unwrap();
        let storage = SqliteAccountStorage::open_encrypted(&self.path, &database_key()).unwrap();
        let mut phone = self.clock.device(b"bob", storage);
        phone.engine.hydrate_all_stored_groups().unwrap();
        Self { phone, ..self }
    }

    fn owed(&self) -> Vec<OwedSiblingWelcome> {
        self.phone
            .engine
            .owed_sibling_welcomes(Timestamp(self.clock.now()))
            .unwrap()
    }

    fn reconcile(&self) -> OutboundRatchetTreeBlob {
        reconciled_blob(&self.phone, &self.blob, self.clock.now())
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn upload_blob(device: &Device, gid: &GroupId, commit: &MessageId) -> [u8; 32] {
    let custody = device.engine.ratchet_tree_custody();
    let blob = custody
        .outbound_blob_for_commit(gid, commit)
        .unwrap()
        .expect("the staged Commit has a blob")
        .blob_sha256;
    let locator =
        RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob).unwrap();
    custody.attach_locators(&blob, &[locator]).unwrap();
    blob
}

/// The blob once the custody job ran at `now`.
fn reconciled_blob(device: &Device, blob: &[u8; 32], now: u64) -> OutboundRatchetTreeBlob {
    let custody = device.engine.ratchet_tree_custody();
    custody.reconcile(now).unwrap();
    custody.outbound_blob(blob).unwrap().unwrap()
}

fn assert_kept(blob: &OutboundRatchetTreeBlob, why: &str) {
    assert_ne!(blob.state, OutboundRatchetTreeBlobState::Condemned, "{why}");
    assert!(!blob.ciphertext.is_empty(), "{why}");
}

/// Custody ended, and the host may delete the uploaded copies.
fn assert_ended(blob: &OutboundRatchetTreeBlob, reason: &str) {
    assert_eq!(blob.state, OutboundRatchetTreeBlobState::Condemned);
    assert_eq!(blob.condemn_reason.as_deref(), Some(reason));
}

/// `owed` with the content of a delivery that was not released.
fn without_deadline(owed: &OwedSiblingWelcome) -> OwedSiblingWelcome {
    let mut welcome = SiblingWelcome::decode(&owed.content).unwrap();
    welcome.ratchet_tree.as_mut().unwrap().available_until = 0;
    OwedSiblingWelcome {
        content: welcome.encode().unwrap(),
        ..owed.clone()
    }
}

fn deadline(owed: &OwedSiblingWelcome) -> u64 {
    SiblingWelcome::decode(&owed.content)
        .unwrap()
        .ratchet_tree
        .expect("a Welcome by reference")
        .available_until
}

#[test]
fn a_held_sibling_welcome_keeps_the_blob_and_gets_its_own_full_period() {
    let add = StagedAdd::confirmed();
    // Nothing has left yet, for longer than a whole period.
    add.clock.advance(RETENTION + 10);
    assert_kept(&add.reconcile(), "no delivery was released");

    let [first, held] = <[_; 2]>::try_from(add.owed()).unwrap();
    let first_until = add.clock.now() + RETENTION;
    assert_eq!(deadline(&first), first_until);
    // A second passes while the host builds the carrier.
    add.clock.advance(1);
    let engine = &add.phone.engine;
    assert!(engine.carry_sibling_welcome(&first, b"first").unwrap());
    assert_eq!(add.reconcile().available_until, Some(first_until));

    // The second is still held when the first one's period is over.
    add.clock.advance(RETENTION + 10);
    assert_kept(&add.reconcile(), "the second delivery is held");
    let add = add.restarted();
    assert_kept(&add.reconcile(), "the second delivery is held, restarted");

    let read_at = |now: u64| {
        let engine = &add.phone.engine;
        engine.owed_sibling_delivery(&held.id, Timestamp(now))
    };
    let released_at = add.clock.now();
    let second = read_at(released_at).unwrap().unwrap();
    let second_until = released_at + RETENTION;
    assert_eq!(deadline(&second), second_until);
    let engine = &add.phone.engine;
    for (refused, why) in [
        (
            read_at(released_at - 6).unwrap().unwrap(),
            "read a while ago",
        ),
        (
            read_at(released_at + 1).unwrap().unwrap(),
            "read for the future",
        ),
        (without_deadline(&second), "without a deadline"),
    ] {
        assert!(
            !engine.carry_sibling_welcome(&refused, b"refused").unwrap(),
            "{why}"
        );
    }
    assert!(engine.carry_sibling_welcome(&second, b"second").unwrap());
    assert_eq!(add.reconcile().available_until, Some(second_until));

    // Sent again later, it is the same delivery with the same deadline.
    assert!(
        engine
            .sibling_welcome_send_failed(&held.id, b"second")
            .unwrap()
    );
    add.clock.advance(60);
    let owed = add.owed();
    let again = owed.iter().find(|row| row.id == held.id).unwrap();
    assert_eq!(again.content, second.content);
    assert!(engine.carry_sibling_welcome(again, b"again").unwrap());

    add.clock.advance(RETENTION - 61);
    assert_kept(&add.reconcile(), "the latest deadline is a second away");
    add.clock.advance(1);
    assert_ended(&add.reconcile(), "expired");
}

/// Rows stored before deliveries had their own release carry the deadline
/// that started at the Commit. They keep it.
#[test]
fn a_sibling_welcome_stored_with_a_deadline_keeps_it() {
    let add = StagedAdd::confirmed();
    let owed = add.owed();
    let until = deadline(&owed[0]);
    for (row, released_at) in owed.iter().zip([add.clock.now(); 2]) {
        let mut record = add.phone.storage.get_message(&row.id).unwrap();
        let StoredMessagePayload::OutboundSiblingWelcome {
            key_package_ref,
            deliver_until,
            carrier,
            origin,
            ..
        } = StoredMessagePayload::decode(&record.payload).unwrap()
        else {
            panic!("an owed sibling Welcome")
        };
        record.payload = StoredMessagePayload::outbound_sibling_welcome(
            row.content.clone(),
            key_package_ref.clone(),
            deliver_until,
            carrier,
            origin,
        )
        .encode()
        .unwrap();
        add.phone.storage.put_message(&record).unwrap();
        add.phone
            .storage
            .release_ratchet_tree_delivery(
                &add.blob,
                &MessageId::new(key_package_ref),
                released_at,
                until,
            )
            .unwrap();
    }
    let add = add.restarted();
    add.clock.advance(RETENTION - 1);
    let later = add.owed();
    assert_eq!(later.len(), 2);
    assert!(later.iter().all(|row| deadline(row) == until));
    assert!(
        add.phone
            .engine
            .carry_sibling_welcome(&later[0], b"carrier")
            .unwrap()
    );
    assert_eq!(add.reconcile().available_until, Some(until));
    add.clock.advance(1);
    assert!(add.owed().is_empty());
    assert_ended(&add.reconcile(), "expired");
}

#[test]
fn a_blob_is_let_go_when_every_delivery_ends_before_release() {
    let mut add = StagedAdd::confirmed();
    let ids: Vec<_> = add.owed().into_iter().map(|row| row.id).collect();
    add.phone
        .engine
        .retire_sibling_welcome_deliveries()
        .unwrap();
    for id in ids {
        assert_eq!(
            add.phone.storage.get_message(&id).unwrap().state,
            MessageState::Failed
        );
    }
    // At once, without waiting for the custody job.
    let custody = add.phone.engine.ratchet_tree_custody();
    let blob = custody.outbound_blob(&add.blob).unwrap().unwrap();
    assert_ended(&blob, "welcome_failed_unreleased");
}

#[test]
fn an_expired_key_package_ends_a_held_delivery_but_not_a_released_one() {
    let add = StagedAdd::confirmed();
    let owed = add.owed();
    let released_at = add.clock.now();
    assert!(
        add.phone
            .engine
            .carry_sibling_welcome(&owed[0], b"first")
            .unwrap()
    );
    // Both KeyPackages expire long after the released one's deadline, so only
    // the held Welcome keeps the blob until then.
    add.clock.advance(RETENTION);
    assert_kept(&add.reconcile(), "the second delivery is held");
    let custody = add.phone.engine.ratchet_tree_custody();
    let metadata = custody
        .list_outbound_blob_metadata(None, None)
        .unwrap()
        .into_iter()
        .find(|blob| blob.blob_sha256 == add.blob)
        .unwrap();
    let ends_at = custody
        .custody_ends_at(&metadata, add.clock.now())
        .unwrap()
        .unwrap();
    assert!(ends_at > released_at + 2 * RETENTION);
    add.clock.advance(ends_at - add.clock.now() - 1);
    assert_kept(&add.reconcile(), "the held delivery can still be released");
    add.clock.advance(1);
    assert_ended(&add.reconcile(), "expired");
}

#[test]
fn an_abandoned_commit_lets_its_blob_go_at_once() {
    let mut add = StagedAdd::new();
    add.clock.advance(RETENTION + 10);
    assert_kept(&add.reconcile(), "the Commit may still be confirmed");
    let pending = add.pending.take().unwrap();
    add.phone.engine.publish_failed(pending).unwrap();
    let custody = add.phone.engine.ratchet_tree_custody();
    let blob = custody.outbound_blob(&add.blob).unwrap().unwrap();
    assert_eq!(blob.state, OutboundRatchetTreeBlobState::Condemned);
}

#[test]
fn a_confirmed_commit_that_is_lost_ends_custody_of_released_and_held_deliveries() {
    let add = StagedAdd::confirmed();
    let owed = add.owed();
    assert!(
        add.phone
            .engine
            .carry_sibling_welcome(&owed[0], b"first")
            .unwrap()
    );
    add.phone
        .storage
        .update_message_state(&add.commit, MessageState::EpochInvalidated)
        .unwrap();
    assert_eq!(
        add.reconcile().state,
        OutboundRatchetTreeBlobState::Condemned
    );
}

#[test]
fn a_held_recovery_welcome_keeps_the_blob_and_gets_its_own_full_period() {
    let clock = Clock(Arc::new(AtomicU64::new(unix_now())));
    let (mut phone, mut siblings, device_gid) =
        tag_devices(vec![clock.in_memory(b"bob"), clock.in_memory(b"bob")]);
    let mut laptop = siblings.remove(0);
    let mut alice = clock.in_memory(b"alice");
    let gid = found_routed_group(&mut alice, &mut [&mut phone, &mut laptop]);
    // The laptop misses a Commit that the phone applied.
    send_commit(&mut phone, self_update(&gid), &gid);

    let roster = roster_of(&phone, &device_gid);
    let request = [0x91; 32];
    let expires_at = clock.now() + 600;
    let (SiblingRecoveryMessage::Probe(probe), token, _) = laptop
        .engine
        .build_sibling_recovery_probe(&gid, request, expires_at)
        .unwrap()
    else {
        panic!("expected probe");
    };
    let SiblingRecoveryProbeEvaluation::Eligible {
        coordinator_key_hash,
        corroborated_by_other_account,
        ..
    } = phone
        .engine
        .evaluate_sibling_recovery_probe(&gid, &roster, slot(2), &probe)
        .unwrap()
    else {
        panic!("expected eligible");
    };
    let (key_package, _) = laptop
        .engine
        .issue_sibling_recovery_key_package(&gid, &slot(1), true)
        .unwrap();
    let SiblingRecoveryMessage::Grant(grant) = laptop
        .engine
        .sign_sibling_recovery_grant(
            &gid,
            slot(1),
            coordinator_key_hash,
            request,
            expires_at,
            &token,
            &key_package,
            SiblingRecoveryGrantOptions::default(),
        )
        .unwrap()
    else {
        panic!("expected grant");
    };
    let SiblingRecoveryStageOutcome::Staged(staged) = phone
        .engine
        .stage_sibling_recovery_grant(
            &gid,
            &roster,
            slot(2),
            probe.tip,
            corroborated_by_other_account,
            &grant,
            OutboundRatchetTreeMode::ExternalReference,
        )
        .unwrap()
    else {
        panic!("expected a staged Commit");
    };
    let SendResult::GroupEvolution { msg, pending, .. } = *staged else {
        panic!("expected GroupEvolution");
    };
    let blob = upload_blob(&phone, &gid, &msg.id);
    phone.engine.confirm_published(pending).unwrap();

    let released_at = clock.advance(RETENTION + 10);
    assert_kept(
        &reconciled_blob(&phone, &blob, released_at),
        "the recovery Welcome is held",
    );
    let owed = phone
        .engine
        .owed_sibling_recovery_welcomes(Timestamp(released_at))
        .unwrap()
        .remove(0);
    let SiblingRecoveryMessage::RecoveryWelcome(welcome) =
        SiblingRecoveryMessage::decode(std::str::from_utf8(&owed.content).unwrap()).unwrap()
    else {
        panic!("expected recovery_welcome");
    };
    let until = released_at + RETENTION;
    assert_eq!(welcome.ratchet_tree.unwrap().available_until, until);
    assert!(
        phone
            .engine
            .carry_sibling_recovery_welcome(&owed, &request)
            .unwrap()
    );
    assert_eq!(
        reconciled_blob(&phone, &blob, until - 1).available_until,
        Some(until)
    );
    assert_ended(&reconciled_blob(&phone, &blob, until), "expired");
}
