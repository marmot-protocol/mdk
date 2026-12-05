//! Linking a new device through pairing (mdk#2628 item 3.3b): both screens
//! show the same seven emoji, both users confirm, and the existing device
//! adds the confirmed KeyPackage in one commit that writes its roster entry.
//! The new device joins only through the Welcome from the leaf that
//! confirmation named, and the commit's Welcome goes out only once the
//! commit is confirmed.

#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use super::canonical_membership::{deliver_new, published_key_package};
use super::*;
use crate::client::boxed;
use crate::client::device_group::{LINK_DEADLINE_SECS, WELCOME_WAIT_SECS};
use crate::{
    DeviceLinkChoices, DeviceLinkEndReason, DeviceLinkOp, DeviceLinkPromptState,
    DeviceLinkSnapshot, NewDeviceLinkState, SignInResponse,
};
use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterOperationV1, DeviceRosterV1,
    MAX_LEAVES_PER_ACCOUNT, decode_device_roster_v1,
};
use cgka_traits::engine::SendIntent;
use storage_sqlite::{DeviceGroupTrust, DeviceLinkOutcome};

mod account_pq_seed;
mod device_group_moves;
mod linked_device_chats;
mod sibling_pq_keys;
mod three_device_journeys;

/// One of Alice's devices, with its own cursor over the shared relay.
///
/// The fixtures here return boxed futures and await large ones through
/// [`boxed`]: a debug build gives each future an async body awaits its own
/// slot in that body's poll frame, so a test awaiting dozens of them inline
/// holds megabytes of the 4 MiB test thread stack at once.
struct Device {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    client: AppClient,
    cursor: usize,
}

impl Device {
    /// Deliver what the relay holds that this device has not seen, then
    /// read linking as it now stands.
    fn step(
        &mut self,
        relay: &ScriptedPushRelayClient,
    ) -> impl Future<Output = DeviceLinkSnapshot> {
        boxed(move || async move {
            boxed(|| deliver_new(&mut self.client, relay, &mut self.cursor)).await;
            boxed(|| self.client.device_link(DeviceLinkOp::Read))
                .await
                .unwrap()
        })
    }

    fn op(&mut self, op: DeviceLinkOp) -> impl Future<Output = DeviceLinkSnapshot> {
        boxed(move || async move { boxed(|| self.client.device_link(op)).await.unwrap() })
    }

    fn slot_hex(&self) -> String {
        self.app
            .account_storage("alice")
            .unwrap()
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .stable_slot_id
    }

    fn trust(&self, group: &GroupId) -> Option<DeviceGroupTrust> {
        self.app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .device_group(&hex::encode(group.as_slice()))
            .unwrap()
            .map(|record| record.trust)
    }

    fn roster(&self, group: &GroupId) -> DeviceRosterV1 {
        let bytes = self
            .client
            .runtime
            .app_component(group, DEVICE_ROSTER_COMPONENT_ID)
            .unwrap()
            .unwrap();
        decode_device_roster_v1(&bytes).unwrap()
    }
}

/// Alice's devices, each signed in with the same key and with a published
/// KeyPackage, sharing one scripted relay.
fn alice_devices<const N: usize>()
-> impl Future<Output = (Arc<ScriptedPushRelayClient>, [Device; N])> {
    boxed(|| alice_devices_settling_after::<N>(0, None))
}

/// [`alice_devices`], all holding the account's post-quantum key, as linking
/// them over a post-quantum device group leaves them
/// ([`crate::tests::share_account_pq_key`]).
fn alice_devices_sharing_key<const N: usize>()
-> impl Future<Output = (Arc<ScriptedPushRelayClient>, [Device; N])> {
    boxed(|| alice_devices_with::<N>(0, true, false, None))
}

/// [`alice_devices`] on a build without post-quantum (`0x0001` only), for
/// tests whose subject is a classical device meeting a post-quantum one.
fn classical_alice_devices<const N: usize>()
-> impl Future<Output = (Arc<ScriptedPushRelayClient>, [Device; N])> {
    boxed(|| alice_devices_with::<N>(0, false, true, None))
}

/// [`alice_devices`], with a settlement window of `settlement_ms`.
async fn alice_devices_settling_after<const N: usize>(
    settlement_ms: u64,
    external_signer: Option<&TestExternalAccountSigner>,
) -> (Arc<ScriptedPushRelayClient>, [Device; N]) {
    alice_devices_with::<N>(settlement_ms, false, false, external_signer).await
}

async fn alice_devices_with<const N: usize>(
    settlement_ms: u64,
    share_key: bool,
    classical: bool,
    external_signer: Option<&TestExternalAccountSigner>,
) -> (Arc<ScriptedPushRelayClient>, [Device; N]) {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let dirs: [tempfile::TempDir; N] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let home = AccountHome::open(dirs[0].path());
    let (alice_id, phone_account_ref, keys) = if let Some(signer) = external_signer {
        let account = home
            .add_external_signer_account(&signer.keys.public_key().to_hex())
            .unwrap();
        (account.account_id_hex, account.label, signer.keys.clone())
    } else {
        let account = home.create_account("alice").unwrap();
        let keys = home.load_signing_keys("alice").unwrap();
        (account.account_id_hex, account.label, keys)
    };
    let secret = keys.secret_key().to_secret_hex();
    let mut devices = Vec::with_capacity(N);
    for (index, dir) in dirs.into_iter().enumerate() {
        if index > 0 {
            let sibling = AccountHome::open(dir.path());
            sibling.import_account("alice", &secret).unwrap();
            if share_key {
                crate::tests::share_account_pq_key(&home, &sibling, "alice");
            }
        }
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            if classical {
                MarmotAppConfig::white_noise()
                    .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
            } else {
                MarmotAppConfig::white_noise()
            }
            .with_dev_settlement_quiescence_ms(settlement_ms)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
        )
        .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&app, &alice_id, "wss://relay.example");
        let account_ref = if index == 0 {
            if let Some(signer) = external_signer {
                app.register_external_signer(&phone_account_ref, signer.clone())
                    .await
                    .unwrap();
            }
            phone_account_ref.as_str()
        } else {
            "alice"
        };
        let mut client = boxed(|| app.client(account_ref)).await.unwrap();
        boxed(|| published_key_package(&mut client, &relay)).await;
        devices.push(Device {
            _dir: dir,
            app,
            client,
            cursor: 0,
        });
    }
    let Ok(devices) = devices.try_into() else {
        unreachable!("one device per directory")
    };
    (relay, devices)
}

fn comparing_code(state: &NewDeviceLinkState) -> Vec<crate::DeviceLinkEmoji> {
    match state {
        NewDeviceLinkState::Comparing { code } => code.clone(),
        other => panic!("expected the code, got {other:?}"),
    }
}

/// The new device's KeyPackage slot, which the existing device's prompt
/// names once it found the KeyPackage.
fn prompt_code(
    snapshot: &DeviceLinkSnapshot,
    slot_hex: &str,
) -> (String, Vec<crate::DeviceLinkEmoji>) {
    let prompt = snapshot
        .prompt_for_slot(slot_hex)
        .expect("a prompt for the sign-in");
    match &prompt.state {
        DeviceLinkPromptState::Comparing { code } => (prompt.prompt_id.clone(), code.clone()),
        other => panic!("expected the code, got {other:?}"),
    }
}

/// Run a link from `new` to `existing` through to the Welcome, the new
/// device confirming first. Returns the device group.
fn link(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
    label: &str,
) -> impl Future<Output = GroupId> {
    link_with(relay, existing, new, DeviceLinkChoices::new(label))
}

/// [`link`], with `choices` for the new device.
fn link_with(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
    choices: DeviceLinkChoices,
) -> impl Future<Output = GroupId> {
    boxed(move || async move {
        let started = new.op(DeviceLinkOp::Start).await;
        assert_eq!(
            started.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        );
        existing.step(relay).await; // request in, answer out
        let revealed = new.step(relay).await; // answer in, reveal out
        let new_code = comparing_code(revealed.new_device.as_ref().unwrap());
        assert_eq!(new_code.len(), 7);
        assert!(new_code.iter().all(|emoji| !emoji.description.is_empty()));
        let prompt = existing.step(relay).await; // reveal in: the code
        let (prompt_id, existing_code) = prompt_code(&prompt, &new.slot_hex());
        assert_eq!(existing_code, new_code, "both screens show the same emoji");

        let waiting = new.op(DeviceLinkOp::ConfirmMatch).await;
        assert_eq!(
            waiting.new_device,
            Some(NewDeviceLinkState::WaitingForOtherDevice)
        );
        let linking = existing.op(DeviceLinkOp::Link { prompt_id, choices }).await;
        assert_eq!(
            linking.prompt_for_slot(&new.slot_hex()).unwrap().state,
            DeviceLinkPromptState::Linking
        );
        let joining = new.step(relay).await; // existing confirm in, own confirm out
        assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
        let committed = existing.step(relay).await; // new confirm in: the commit
        assert_eq!(
            committed.prompt_for_slot(&new.slot_hex()).unwrap().state,
            DeviceLinkPromptState::Linking,
            "only the new device's first commit makes the link"
        );
        join_then_linked(relay, existing, new).await;
        new.client.trusted_device_group().unwrap().unwrap()
    })
}

/// The new device joins through its Welcome and makes its first commit in
/// the device group on the same drive. The device that linked it reads that
/// commit and shows the link made, after its settlement window if it waits
/// one.
fn join_then_linked(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
) -> impl Future<Output = ()> {
    boxed(move || async move {
        let joined = new.step(relay).await; // the Welcome, and its first commit
        assert_eq!(joined.new_device, Some(NewDeviceLinkState::Linked));
        let give_up = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let read = existing.step(relay).await; // that commit
            let state = read.prompt_for_slot(&new.slot_hex()).unwrap().state.clone();
            if state == DeviceLinkPromptState::Linked || std::time::Instant::now() >= give_up {
                assert_eq!(state, DeviceLinkPromptState::Linked);
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            // The worker's timer would take the held commit once the window
            // passed.
            let group = existing.client.trusted_device_group().unwrap().unwrap();
            let advanced = boxed(|| existing.client.runtime.advance_convergence(&group))
                .await
                .unwrap();
            boxed(|| existing.client.observe_drained_session_events(&advanced))
                .await
                .unwrap();
        }
    })
}

/// The link of `slot` that `device` recorded in `group`.
fn link_record(
    device: &Device,
    group: &GroupId,
    slot_hex: &str,
) -> storage_sqlite::DeviceLinkRecord {
    link_record_of(&device.app, group, slot_hex)
}

/// [`link_record`], read through `app`.
fn link_record_of(
    app: &MarmotApp,
    group: &GroupId,
    slot_hex: &str,
) -> storage_sqlite::DeviceLinkRecord {
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .device_link(&hex::encode(group.as_slice()), slot_hex)
        .unwrap()
        .unwrap()
}

/// A first link: the new device names its KeyPackage, both screens show the
/// same seven emoji, the new device's user confirms first, and Link device
/// creates the device group with the new device and its label and settings.
/// The link is made once the new device's first commit there, setting its
/// tag signature key, is on the quiet group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_link_creates_the_device_group_with_the_chosen_label_and_settings() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;

    assert_eq!(phone.trust(&group), Some(DeviceGroupTrust::Created));
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    let laptop_slot: [u8; 32] = hex::decode(laptop.slot_hex()).unwrap().try_into().unwrap();
    let phone_slot: [u8; 32] = hex::decode(phone.slot_hex()).unwrap().try_into().unwrap();
    for device in [&phone, &laptop] {
        let roster = device.roster(&group);
        assert_eq!(roster.devices.len(), 2);
        let entry = &roster.devices[&laptop_slot];
        assert_eq!(entry.label, "Laptop");
        assert_eq!(entry.linked_by, Some(phone_slot));
        assert!(entry.settings.add_to_all_chats && entry.settings.bring_history);
        // The founder's entry takes the same defaults.
        let founder = &roster.devices[&phone_slot].settings;
        assert!(founder.add_to_all_chats && founder.bring_history);
    }

    let record = link_record(&phone, &group, &laptop.slot_hex());
    assert_eq!(record.outcome, DeviceLinkOutcome::Linked);
    assert!(record.decided_at.is_some_and(|at| at >= record.linked_at));
    let key_package_ref = hex::decode(&record.key_package_ref_hex).unwrap();
    assert_eq!(
        phone
            .client
            .runtime
            .welcomes_for_key_package(&group, &key_package_ref)
            .unwrap()
            .len(),
        1,
        "the link's Welcome is found by its KeyPackage's event id"
    );
    assert_eq!(
        Some(hex::decode(&record.leaf_signature_key_hex).unwrap()),
        phone.roster(&group).devices[&laptop_slot].tag_signature_key
    );
    // The new device forgets its join once its first commit there landed.
    laptop.step(&relay).await;
    let joins = laptop.app.account_storage("alice").unwrap().app_storage();
    assert!(joins.device_group_joins().unwrap().is_empty());
    // No message from an older or offline approver and an authenticated
    // report of zero eligible chats are different answers.
    assert!(laptop.op(DeviceLinkOp::Read).await.chat_progress.is_empty());
    boxed(|| phone.client.run_due_maintenance()).await.unwrap();
    assert_eq!(
        laptop.step(&relay).await.chat_progress,
        vec![crate::LinkChatProgress {
            slot_id_hex: laptop.slot_hex(),
            on_new_device: true,
            total: 0,
            remaining: 0,
            closed: 0,
        }]
    );
}

/// A real made link can disappear from the approver's selected roster. Its
/// local context never authenticates a new publication; explicit reset and
/// fresh code pairing preserve ordinary chat data through encrypted reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_completed_link_can_disappear_from_the_approvers_selected_roster() {
    use crate::tests::device_group::converge_device_group;

    let (relay, [mut phone, mut tablet, mut laptop]) = alice_devices::<3>().await;
    // A real ordinary chat and its local content must survive resetting only
    // the hidden device group. This uses the same existing three-device world.
    let chat = laptop
        .client
        .create_group("Keep my chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let message = crate::tests::device_group::history_delivery::send_text(
        &mut laptop.client,
        &chat,
        "Keep my local history",
    )
    .await;
    let chat_hex = hex::encode(chat.as_slice());
    let saved_draft = laptop
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .save_message_draft(&chat_hex, "Keep my unfinished message", None, &[])
        .unwrap();
    let saved_settings = laptop
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .set_chat_muted(&chat_hex, None)
        .unwrap();
    let account_id = laptop.client.runtime.self_id().clone();
    let group = link(&relay, &mut phone, &mut tablet, "Tablet").await;
    let pre_add_epoch = tablet.client.runtime.group_record(&group).unwrap().epoch;
    let tablet_slot_hex = tablet.slot_hex();
    let tablet_slot: [u8; 32] = hex::decode(&tablet_slot_hex).unwrap().try_into().unwrap();
    let laptop_slot_hex = laptop.slot_hex();
    let laptop_slot: [u8; 32] = hex::decode(&laptop_slot_hex).unwrap().try_into().unwrap();

    let linked_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    assert!(linked_group == group);
    // Have an ordinary unconsumed publication BEFORE the split, so both
    // discovery and the busy-comparison control use real existing supply.
    // Its announcement is fully delivered before Tablet's deeper fork wins.
    let replacement = laptop.client.rotate_key_package().await.unwrap();
    let replacement_ref = marmot_session::key_package_metadata(&replacement)
        .unwrap()
        .key_package_ref_hex;
    converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 8).await;
    assert_eq!(
        phone.roster(&group).devices[&laptop_slot]
            .announced_key_package
            .as_deref(),
        Some(hex::decode(&replacement_ref).unwrap().as_slice())
    );
    let made = link_record(&phone, &group, &laptop_slot_hex);
    assert_eq!(made.outcome, DeviceLinkOutcome::Linked);
    assert!(made.decided_at.is_some());
    assert!(phone.roster(&group).devices.contains_key(&laptop_slot));
    assert!(matches!(
        phone.client.runtime.epoch_state(&group),
        Some(cgka_traits::EpochState::Stable { .. })
    ));
    assert!(
        !phone
            .client
            .runtime
            .has_pending_convergence_inputs(&group)
            .unwrap()
    );
    let linked_epoch = phone.client.runtime.group_record(&group).unwrap().epoch;
    assert!(linked_epoch > pre_add_epoch);
    assert!(tablet.client.runtime.group_record(&group).unwrap().epoch == pre_add_epoch);
    assert!(!tablet.roster(&group).devices.contains_key(&laptop_slot));

    // No Laptop traffic was delivered to Tablet. Each real own roster edit
    // advances its branch from the epoch before the Add, without constructing
    // a replacement roster or touching stored branch state.
    let mut winning_label = String::new();
    for index in 1..=4 {
        if tablet.client.runtime.group_record(&group).unwrap().epoch > linked_epoch {
            break;
        }
        winning_label = format!("Tablet branch {index}");
        tablet
            .client
            .rename_linked_device(&tablet_slot_hex, &winning_label)
            .await
            .unwrap();
    }
    let branch_epoch = tablet.client.runtime.group_record(&group).unwrap().epoch;
    assert!(
        branch_epoch > linked_epoch,
        "the genuine sibling branch must be deeper"
    );
    // Adopting the deeper branch waits for the convergence pass's cutoff, so
    // a fixed number of passes can end before it on a fast run.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while phone.client.runtime.group_record(&group).unwrap().epoch < branch_epoch {
            converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 1).await;
            tokio::task::yield_now().await;
        }
    })
    .await;
    let selected = phone.roster(&group);
    let selected_deeper_branch = selected
        .devices
        .get(&tablet_slot)
        .is_some_and(|entry| entry.label == winning_label)
        && phone.client.runtime.group_record(&group).unwrap().epoch >= branch_epoch;
    let approver_lists_target = selected.devices.contains_key(&laptop_slot);
    let durable_link_unchanged = link_record(&phone, &group, &laptop_slot_hex) == made;
    eprintln!(
        "completed_link_loss: selected_deeper_branch={selected_deeper_branch}, approver_lists_target={approver_lists_target}, durable_link_unchanged={durable_link_unchanged}"
    );
    assert!(
        selected_deeper_branch,
        "normal branch selection must choose the genuine deeper branch"
    );
    assert!(
        !approver_lists_target,
        "the selected pre-Add branch does not admit Laptop"
    );
    assert!(
        durable_link_unchanged,
        "a made approval remains durable Linked after branch selection"
    );

    // Present those actual published commits to Laptop as well. It joined
    // after their fork point, so a removal notification must not be inferred
    // merely from another device selecting a branch it cannot follow.
    converge_device_group(&mut laptop.client, &relay, &mut laptop.cursor, &group, 8).await;
    let target_group_retained = laptop.client.runtime.group_record(&group).is_ok();
    // The laptop may have dropped the group: its key in the group's suite.
    let laptop_key = laptop
        .client
        .runtime
        .own_signature_key_for_ciphersuite(
            phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        )
        .unwrap();
    let target_lists_own_key = laptop
        .roster(&group)
        .devices
        .get(&laptop_slot)
        .is_some_and(|entry| entry.tag_signature_key.as_ref() == Some(&laptop_key));
    let target_unlinked = laptop.client.device_unlinked();
    let target_still_trusts = laptop.trust(&group) == Some(DeviceGroupTrust::Linked);
    let target_view = laptop.op(DeviceLinkOp::Read).await;
    let target_view_linked = target_view.new_device == Some(NewDeviceLinkState::Linked);
    eprintln!(
        "completed_link_loss: target_group_retained={target_group_retained}, target_lists_own_key={target_lists_own_key}, target_unlinked={target_unlinked}, target_still_trusts={target_still_trusts}, target_view_linked={target_view_linked}"
    );
    assert!(target_group_retained && target_lists_own_key && target_still_trusts);
    assert!(
        !target_unlinked,
        "no selected removal has unlinked the target"
    );
    assert!(
        target_view_linked,
        "the current pairing view has no failed-link/removal notice"
    );

    // Prerequisite for the explicit local reset: these are the real
    // existing helpers used by old-copy cleanup, including accepted native
    // application bookkeeping awaiting its App ACK. No retained row is
    // removed or synthetic acknowledgement supplied to make them quiet.
    let pending_fanout = laptop
        .client
        .runtime
        .has_pending_outbound_fanouts(&group)
        .unwrap();
    let queued_intent = laptop
        .client
        .runtime
        .has_queued_outbound_intents(&group)
        .unwrap();
    eprintln!(
        "repair_reset_prerequisite: pending_fanout={pending_fanout}, queued_intent={queued_intent}"
    );
    assert!(
        !pending_fanout,
        "the actual split copy must have no unsettled native fanout or accepted bookkeeping"
    );
    assert!(
        !queued_intent,
        "the actual split copy must have no queued native work"
    );

    // Read the authentic publication the relay already holds. Publishing
    // anew while Laptop still trusts its split copy also announces the KP
    // in a native group Commit, which can heal the split during pairing.
    // Observation alone must not introduce that separate producer here.
    phone.client.check_sign_ins().await.unwrap();
    assert!(!phone.roster(&group).devices.contains_key(&laptop_slot));
    let sign_ins = phone.client.unrecognized_sign_ins().unwrap();
    let missing = sign_ins
        .iter()
        .find(|row| row.slot_id_hex == laptop_slot_hex)
        .unwrap();
    assert_eq!(missing.state, crate::UnrecognizedSignInState::Prompt);
    assert!(missing.signed_in);
    assert!(
        missing.previously_linked_here,
        "the actual retained made link must annotate this missing slot"
    );

    let used = made.key_package_ref_hex.clone();
    // Refuse an active comparison while the old trusted copy still exists.
    laptop.op(DeviceLinkOp::Start).await;
    let busy = laptop
        .client
        .device_link(DeviceLinkOp::ResetForRepair)
        .await;
    assert!(
        matches!(busy, Err(AppError::DeviceGroupRefused("device_group_busy"))),
        "{busy:?}"
    );
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    laptop.op(DeviceLinkOp::Cancel).await;
    let reset = laptop.op(DeviceLinkOp::ResetForRepair).await;
    assert_eq!(reset.new_device, None);
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    assert!(laptop.client.runtime.group_record(&group).is_err());
    assert!(
        !laptop.client.device_unlinked(),
        "an explicit local reset is not a removal"
    );
    assert!(laptop.client.runtime.group_record(&chat).is_ok());
    laptop = reopen(laptop).await;
    assert_eq!(laptop.slot_hex(), laptop_slot_hex);
    assert_eq!(laptop.client.runtime.self_id(), account_id);
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    let app = laptop.app.account_storage("alice").unwrap().app_storage();
    assert!(app.timeline_message(&chat_hex, &message).unwrap().is_some());
    assert!(app.message_draft(&chat_hex).unwrap().as_ref() == Some(&saved_draft));
    assert_eq!(
        app.chat_notification_settings(&chat_hex).unwrap(),
        saved_settings
    );
    assert!(laptop.client.runtime.group_record(&chat).is_ok());

    // A cancelled fresh comparison leaves needs-link; it never restores the
    // discarded copy. Publishing a new reference follows the ordinary owner.
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    let fresh = laptop.client.rotate_key_package().await.unwrap();
    let fresh_ref = marmot_session::key_package_metadata(&fresh)
        .unwrap()
        .key_package_ref_hex;
    assert_ne!(fresh_ref, used);
    assert_ne!(fresh_ref, replacement_ref);
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    laptop.op(DeviceLinkOp::Start).await;
    let already_reset = laptop
        .client
        .device_link(DeviceLinkOp::ResetForRepair)
        .await;
    assert!(
        matches!(
            already_reset,
            Err(AppError::DeviceGroupRefused("no_device_group"))
        ),
        "{already_reset:?}"
    );
    assert!(laptop.op(DeviceLinkOp::Read).await.new_device.is_some());
    laptop.op(DeviceLinkOp::Cancel).await;
    laptop = reopen(laptop).await;
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    assert!(laptop.client.runtime.group_record(&group).is_err());
    // Re-deliver the real relay history, including the old Welcome. Existing
    // replay/authentication owners, not an inferred unlink signal, reject it.
    let mut replay_cursor = 0;
    deliver_new(&mut laptop.client, &relay, &mut replay_cursor).await;
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    assert!(laptop.client.runtime.group_record(&group).is_err());
    let current = laptop
        .app
        .account_storage("alice")
        .unwrap()
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    assert_ne!(
        current
            .current_key_package_ref
            .as_ref()
            .map(hex::encode)
            .as_deref(),
        Some(used.as_str()),
        "fresh pairing must not name the installed KeyPackage"
    );
    assert_eq!(
        current
            .current_key_package_ref
            .as_ref()
            .map(hex::encode)
            .as_deref(),
        Some(fresh_ref.as_str())
    );
    let private_init_present = laptop
        .client
        .runtime
        .durably_owned_key_packages()
        .unwrap()
        .iter()
        .any(|kp| {
            marmot_session::key_package_metadata(kp)
                .unwrap()
                .key_package_ref_hex
                == fresh_ref
        });
    assert!(
        private_init_present,
        "the fresh confirmed reference must still own its private OpenMLS bundle"
    );
    let own_key = laptop
        .client
        .runtime
        .own_signature_key_for_ciphersuite(
            phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        )
        .unwrap();
    let selected_members = phone.client.runtime.group_record(&group).unwrap().members;
    let old_leaf_present = selected_members
        .iter()
        .any(|member| member.credential == own_key);
    eprintln!(
        "repair_admission_prerequisite: selected_leaf_count={}, old_leaf_present={old_leaf_present}",
        selected_members.len()
    );
    assert!(
        !old_leaf_present,
        "ordinary fresh admission requires the approver not to retain the old signature key"
    );
    let exact = phone
        .client
        .runtime
        .own_account_leaf_claims(&group, &phone.roster(&group))
        .unwrap();
    assert!(
        !exact.iter().any(|(key, _)| *key == own_key),
        "the actual native tree must permit ordinary readmission"
    );

    assert_eq!(
        link(&relay, &mut phone, &mut laptop, "Laptop repaired").await,
        group
    );
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    let repaired = link_record(&phone, &group, &laptop_slot_hex);
    assert_eq!(repaired.outcome, DeviceLinkOutcome::Linked);
    assert_ne!(repaired.key_package_ref_hex, used);
    assert_eq!(laptop.slot_hex(), laptop_slot_hex);
    assert!(phone.roster(&group).devices.contains_key(&laptop_slot));
    assert!(laptop.roster(&group).devices.contains_key(&laptop_slot));
    assert!(
        !phone
            .client
            .unrecognized_sign_ins()
            .unwrap()
            .iter()
            .any(|row| row.slot_id_hex == laptop_slot_hex && row.previously_linked_here)
    );
    assert!(
        laptop
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .timeline_message(&chat_hex, &message)
            .unwrap()
            .is_some()
    );

    // A real selected removal of the first linked sibling is different from
    // branch selection dropping an Add. Its still-published sign-in must not
    // become a lost-link warning, even with the made approval retained.
    let departed = link_record(&phone, &group, &tablet_slot_hex);
    assert_eq!(departed.outcome, DeviceLinkOutcome::Linked);
    let departed_key = hex::decode(&departed.leaf_signature_key_hex).unwrap();
    let claims = phone
        .client
        .runtime
        .own_account_leaf_claims(&group, &phone.roster(&group))
        .unwrap();
    assert!(claims.iter().any(|(key, claim)| {
        *key == departed_key
            && *claim == cgka_traits::app_components::DeviceTagClaim::Device(tablet_slot)
    }));
    phone
        .client
        .unlink_device_from_group(
            &group,
            departed_key.clone(),
            vec![DeviceRosterOperationV1::RemoveDevice(tablet_slot)],
        )
        .await
        .unwrap();
    let selected = phone.roster(&group);
    assert!(!selected.devices.contains_key(&tablet_slot));
    assert!(!selected.rejected_slots.contains_key(&tablet_slot));
    assert!(
        !phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .has_device_removal(&hex::encode(group.as_slice()), &tablet_slot_hex)
            .unwrap()
    );
    assert!(
        phone
            .client
            .runtime
            .group_record(&group)
            .unwrap()
            .device_roster_departures
            .iter()
            .any(|fact| fact.slot == tablet_slot
                && fact.tag_signature_key.as_ref() == Some(&departed_key))
    );
    assert_eq!(
        link_record(&phone, &group, &tablet_slot_hex).outcome,
        DeviceLinkOutcome::Linked
    );
    assert!(phone.client.trusted_device_group().unwrap() == Some(group.clone()));
    assert!(matches!(
        phone.client.runtime.epoch_state(&group),
        Some(cgka_traits::EpochState::Stable { .. })
    ));
    assert!(
        !phone
            .client
            .runtime
            .has_pending_convergence_inputs(&group)
            .unwrap()
    );
    use cgka_traits::storage::RosterTagKeyStorage as _;
    assert!(
        phone
            .app
            .account_storage("alice")
            .unwrap()
            .roster_tag_keys(&group, 0)
            .unwrap()
            .iter()
            .all(|known| known.slot != tablet_slot
                || known.tag_signature_key != departed_key
                || !known.held_as_removed)
    );
    phone.client.check_sign_ins().await.unwrap();
    let rows = phone.client.unrecognized_sign_ins().unwrap();
    let known_departure = rows
        .iter()
        .find(|row| row.slot_id_hex == tablet_slot_hex)
        .expect("the authentic still-published sibling is listed");
    assert!(known_departure.signed_in);
    assert!(!known_departure.previously_linked_here);
}

/// Alice signing in on one more device, sharing `first`'s relay, after
/// whatever `first` has done.
async fn another_alice_device(relay: &Arc<ScriptedPushRelayClient>, first: &Device) -> Device {
    let first_home = AccountHome::open(first._dir.path());
    let alice_id = first_home.account("alice").unwrap().account_id_hex;
    let secret = first_home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .import_account("alice", &secret)
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, &alice_id, "wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    published_key_package(&mut client, relay).await;
    Device {
        _dir: dir,
        app,
        client,
        cursor: 0,
    }
}

/// A device the user removes is not a sign-in to ask about or a rejection
/// to report. The phone saw the laptop as a new sign-in before linking it,
/// so it keeps a sign-in record of the laptop's slot. Once the phone removes
/// the laptop, whose slot the roster then records as `removed`, and links
/// the laptop again as it signs in afresh (a new slot, the account's same
/// key), the phone lists neither the old slot nor a rejection of it, and its
/// compromise warning stays empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_and_relinked_device_is_not_a_rejected_sign_in() {
    let (relay, [mut phone]) = alice_devices::<1>().await;
    phone.client.check_sign_ins().await.unwrap();
    let mut laptop = another_alice_device(&relay, &phone).await;
    let mut relinked = another_alice_device(&relay, &phone).await;
    let old_slot = laptop.slot_hex();
    phone.client.check_sign_ins().await.unwrap();
    let record = phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sign_in(&old_slot)
        .unwrap()
        .expect("the phone saw the laptop as a new sign-in");
    assert!(!record.before_this_device);
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;

    phone.client.remove_linked_device(&old_slot).await.unwrap();
    let old_slot_id: [u8; 32] = hex::decode(&old_slot).unwrap().try_into().unwrap();
    assert_eq!(
        phone.roster(&group).rejected_slots[&old_slot_id].reason,
        cgka_traits::app_components::RejectedSlotReasonV1::Removed
    );

    assert_ne!(
        relinked.slot_hex(),
        old_slot,
        "a fresh sign-in is a new slot"
    );
    link(&relay, &mut phone, &mut relinked, "Laptop").await;
    phone.client.check_sign_ins().await.unwrap();

    assert_eq!(phone.client.compromise_warning().unwrap(), []);
    let listed = phone.client.unrecognized_sign_ins().unwrap();
    assert!(
        listed
            .iter()
            .all(|sign_in| sign_in.slot_id_hex != old_slot
                && sign_in.slot_id_hex != relinked.slot_hex()),
        "{listed:?}"
    );

    // The `removed` record goes (its expiry), and the laptop's publication
    // from before its removal is still served: the user linked and removed
    // that device, so it is no new sign-in, now or after a restart.
    boxed(|| {
        super::sign_ins::commit_roster(
            &mut phone.client,
            &group,
            vec![DeviceRosterOperationV1::RemoveRejectedSlot(old_slot_id)],
        )
    })
    .await;
    assert!(
        !phone
            .roster(&group)
            .rejected_slots
            .contains_key(&old_slot_id)
    );
    for reopened in [false, true] {
        if reopened {
            phone = reopen(phone).await;
        }
        phone.client.check_sign_ins().await.unwrap();
        let listed = phone.client.unrecognized_sign_ins().unwrap();
        assert!(
            listed.iter().all(|sign_in| sign_in.slot_id_hex != old_slot),
            "{listed:?}"
        );
        assert_eq!(phone.client.compromise_warning().unwrap(), []);
    }
}

/// A removal this device never recorded, as after an upgrade, is recorded by
/// the maintenance pass that asks the worker for a sign-in read, before that
/// pass's session maintenance can drop the expired record and before the
/// read begins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_check_records_a_removal_before_the_record_can_expire() {
    let (relay, [mut phone]) = alice_devices::<1>().await;
    phone.client.check_sign_ins().await.unwrap();
    let mut laptop = another_alice_device(&relay, &phone).await;
    let old_slot = laptop.slot_hex();
    phone.client.check_sign_ins().await.unwrap();
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    let record = storage.sign_in(&old_slot).unwrap().unwrap();
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    phone.client.remove_linked_device(&old_slot).await.unwrap();
    let old_slot_id: [u8; 32] = hex::decode(&old_slot).unwrap().try_into().unwrap();
    assert!(
        phone
            .roster(&group)
            .rejected_slots
            .contains_key(&old_slot_id)
    );

    // As before migration 0211: no removal recorded, the sign-in still here.
    storage
        .execute_batch_for_test(&format!(
            "DELETE FROM account_sign_in_removals;
             INSERT INTO account_sign_ins (slot_id_hex, before_this_device, client, appeared_at,
                 last_published_at, key_package_event_id_hex, key_package_ref_hex, signed_in,
                 answer, answered_at, roster_pending)
             VALUES ('{}', 0, '', {}, {}, '{}', '{}', 1, 'none', NULL, 0);",
            record.slot_id_hex,
            record.appeared_at,
            record.last_published_at,
            record.key_package_event_id_hex,
            record.key_package_ref_hex,
        ))
        .unwrap();
    phone.client.detach_sign_in_reads();
    boxed(|| phone.client.drive_sign_ins()).await;
    assert!(phone.client.take_sign_in_check_request());

    // The pass's session maintenance drops the expired record; the read
    // comes after.
    boxed(|| {
        super::sign_ins::commit_roster(
            &mut phone.client,
            &group,
            vec![DeviceRosterOperationV1::RemoveRejectedSlot(old_slot_id)],
        )
    })
    .await;
    phone.client.check_sign_ins().await.unwrap();
    let listed = phone.client.unrecognized_sign_ins().unwrap();
    assert!(
        listed.iter().all(|sign_in| sign_in.slot_id_hex != old_slot),
        "{listed:?}"
    );
}

/// A later link adds the new device to the device group in one commit, by a
/// device that joined through a Welcome. First ready wins: the other
/// sibling's session ends, and its prompt then says who added the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_adds_a_later_device_and_the_other_prompt_says_who() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    phone.step(&relay).await;

    tablet.op(DeviceLinkOp::Start).await;
    laptop.step(&relay).await; // laptop answers first
    let revealed = tablet.step(&relay).await; // takes the laptop's answer
    let tablet_code = comparing_code(revealed.new_device.as_ref().unwrap());
    // The phone reads the request and the reveal naming the laptop together,
    // so it never answers. Its prompt for the laptop's own link stays listed.
    let other = phone.step(&relay).await;
    assert_eq!(
        other.prompts.last().map(|prompt| &prompt.state),
        Some(&DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::AnsweredElsewhere
        }),
        "{other:?}"
    );
    let prompt = laptop.step(&relay).await;
    let (prompt_id, code) = prompt_code(&prompt, &tablet.slot_hex());
    assert_eq!(code, tablet_code);
    laptop
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices {
                label: "Tablet".into(),
                add_to_all_chats: true,
                bring_history: false,
            },
        })
        .await;
    tablet.step(&relay).await;
    let joining = tablet.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
    let committed = laptop.step(&relay).await; // the link commit
    assert_eq!(
        committed.prompt_for_slot(&tablet.slot_hex()).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    // The phone applies the Add before the tablet has its Welcome. The
    // observer already saw the session-scoped AnsweredElsewhere reveal and
    // has only slot-level roster evidence for the Add, so passive link
    // activity keeps AnsweredElsewhere instead of claiming Linking or Linked.
    let added_elsewhere = DeviceLinkPromptState::AddedElsewhere {
        device_label: "Tablet".into(),
        added_by_label: "Laptop".into(),
    };
    let added = phone.step(&relay).await;
    let tablet_prompt = added.prompt_for_slot(&tablet.slot_hex()).unwrap();
    assert_eq!(tablet_prompt.state, added_elsewhere);
    let tablet_attempt_id = tablet_prompt.prompt_id.clone();
    let tablet_attempt = |phone: &Device| {
        phone
            .client
            .device_link_activity()
            .unwrap()
            .into_iter()
            .find(|attempt| attempt.attempt_id == tablet_attempt_id)
            .map(|attempt| attempt.state)
    };
    assert_eq!(
        tablet_attempt(&phone),
        Some(crate::DeviceLinkAttemptState::Ended {
            reason: DeviceLinkEndReason::AnsweredElsewhere,
        })
    );
    join_then_linked(&relay, &mut laptop, &mut tablet).await;
    assert_eq!(tablet.trust(&group), Some(DeviceGroupTrust::Linked));

    // The tablet's first commit still gives the observer only slot-level
    // evidence, so passive activity keeps AnsweredElsewhere rather than Linked.
    let added = phone.step(&relay).await;
    assert_eq!(
        added.prompt_for_slot(&tablet.slot_hex()).unwrap().state,
        added_elsewhere
    );
    assert_eq!(
        tablet_attempt(&phone),
        Some(crate::DeviceLinkAttemptState::Ended {
            reason: DeviceLinkEndReason::AnsweredElsewhere,
        })
    );
    let tablet_slot: [u8; 32] = hex::decode(tablet.slot_hex()).unwrap().try_into().unwrap();
    for device in [&phone, &laptop, &tablet] {
        let roster = device.roster(&group);
        assert_eq!(roster.devices.len(), 3);
        assert!(!roster.devices[&tablet_slot].settings.bring_history);
    }
}

/// Not now on the existing device ends the session on both: its prompt goes,
/// and the new device learns the other side cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_now_ends_the_session_on_both_devices() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    let declined = phone.op(DeviceLinkOp::Decline { prompt_id }).await;
    assert!(declined.prompts.is_empty());
    let ended = laptop.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere
        })
    );
}

/// Two sign-ins asking at once: Link is offered for neither, and neither is
/// answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_requests_at_once_offer_link_for_neither() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    laptop.op(DeviceLinkOp::Start).await;
    tablet.op(DeviceLinkOp::Start).await;
    let prompts = phone.step(&relay).await;
    assert_eq!(prompts.prompts.len(), 2);
    assert!(
        prompts
            .prompts
            .iter()
            .all(|prompt| prompt.state == DeviceLinkPromptState::CompetingRequests)
    );
    let waiting = laptop.step(&relay).await;
    assert_eq!(
        waiting.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
}

/// An account with 20 linked devices can't link a 21st: the prompt asks to
/// remove one first, and the new device learns it can't be linked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_twenty_first_device_is_refused() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    phone.step(&relay).await;
    // Real devices fill the account's leaves: each roster entry is bound to
    // the leaf its Add brought (marmot#521).
    let mut fillers = Vec::new();
    for index in 0..MAX_LEAVES_PER_ACCOUNT - 2 {
        fillers.push(
            crate::tests::device_group::link_fresh_device(
                &mut phone.client,
                &relay,
                &group,
                [index as u8 + 0xa0; 32],
                DeviceEntryV1::default(),
            )
            .await,
        );
    }
    assert_eq!(phone.roster(&group).devices.len(), MAX_LEAVES_PER_ACCOUNT);

    tablet.op(DeviceLinkOp::Start).await;
    let refused = phone.step(&relay).await;
    assert_eq!(
        refused.prompt_for_slot(&tablet.slot_hex()).unwrap().state,
        DeviceLinkPromptState::TooManyDevices
    );
    let ended = tablet.step(&relay).await;
    // Known limit (D6, a follow-up): a post-quantum new device reads a
    // `cannot_link` that comes before the reveal as an older existing device
    // refusing its suite (mdk#4237), since today's token cannot say why. A
    // classical one reads it as it is.
    let suite = crate::client::device_group::device_group_founding_ciphersuite(
        &tablet.client.runtime.supported_ciphersuite_ids(),
    );
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: if marmot_session::is_post_quantum_ciphersuite_id(suite) {
                DeviceLinkEndReason::UpdateOtherDevice
            } else {
                DeviceLinkEndReason::CannotLink
            }
        })
    );
}

const REJECTED: DeviceLinkPromptState = DeviceLinkPromptState::Ended {
    reason: DeviceLinkEndReason::Rejected,
};

/// mdk#3010: a device with no device group keeps its own rejections, and a
/// request from a slot it rejected gets no Link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_from_a_slot_rejected_here_is_refused_without_a_device_group() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let laptop_slot = laptop.slot_hex();
    phone.client.check_sign_ins().await.unwrap();
    phone
        .client
        .answer_sign_in(&laptop_slot, SignInResponse::Reject)
        .await
        .unwrap();
    assert_eq!(phone.client.trusted_device_group().unwrap(), None);

    laptop.op(DeviceLinkOp::Start).await;
    let refused = phone.step(&relay).await;
    assert_eq!(
        refused.prompt_for_slot(&laptop_slot).unwrap().state,
        REJECTED
    );
}

/// mdk#3010: in a device group whose roster does not hold this device's
/// rejection yet (an earlier commit of its own is still in flight, so the
/// rejection waits), a request from the rejected slot is refused as it
/// would be once the roster holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_from_a_slot_whose_rejection_the_roster_lacks_is_refused() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let tablet_slot = tablet.slot_hex();
    phone.client.check_sign_ins().await.unwrap();
    relay.fail_publishes_as_unavailable();
    let _ = phone.client.rotate_key_package().await;
    phone
        .client
        .answer_sign_in(&tablet_slot, SignInResponse::Reject)
        .await
        .unwrap();
    relay.allow_publishes();
    let rejection = phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sign_in(&tablet_slot)
        .unwrap()
        .unwrap();
    assert!(rejection.roster_pending);

    tablet.op(DeviceLinkOp::Start).await;
    let refused = phone.step(&relay).await;
    assert_eq!(
        refused.prompt_for_slot(&tablet_slot).unwrap().state,
        REJECTED
    );
    let tablet_slot_id: [u8; 32] = hex::decode(&tablet_slot).unwrap().try_into().unwrap();
    assert!(
        !phone
            .roster(&group)
            .rejected_slots
            .contains_key(&tablet_slot_id),
        "refused on this device's own rejection alone"
    );
}

/// mdk#3010: Not now leaves a sign-in linkable, so its request gets the
/// ordinary Link prompt. Rejected while that prompt shows its code, it gets
/// no link: Link device is refused, the prompt ends rejected, and the new
/// device is told its session ended, as Not now tells it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_put_off_is_offered_link_until_it_is_rejected() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let laptop_slot = laptop.slot_hex();
    phone.client.check_sign_ins().await.unwrap();
    phone
        .client
        .answer_sign_in(&laptop_slot, SignInResponse::NotNow)
        .await
        .unwrap();

    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await; // request in, answer out
    laptop.step(&relay).await; // answer in, reveal out
    let prompt = phone.step(&relay).await; // reveal in: the code
    let (prompt_id, _) = prompt_code(&prompt, &laptop_slot);

    phone
        .client
        .answer_sign_in(&laptop_slot, SignInResponse::Reject)
        .await
        .unwrap();
    let refused = phone
        .client
        .device_link(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    assert!(
        matches!(
            refused,
            Err(AppError::DeviceGroupRefused("sign_in_rejected"))
        ),
        "{refused:?}"
    );
    let ended = phone.op(DeviceLinkOp::Read).await;
    assert_eq!(ended.prompt_for_slot(&laptop_slot).unwrap().state, REJECTED);
    // The new device, shown the code, learns the session ended.
    let told = laptop.step(&relay).await;
    assert_eq!(
        told.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere
        })
    );
    let still = phone.step(&relay).await;
    assert_eq!(still.prompt_for_slot(&laptop_slot).unwrap().state, REJECTED);
}

/// A new device that cancels while waiting for its Welcome withdraws the
/// engine's expectation first, so the Welcome that comes after is refused
/// and the device never holds the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_while_joining_refuses_the_welcome() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
    let cancelled = laptop.op(DeviceLinkOp::Cancel).await;
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled
        })
    );
    // The phone took the confirmation before the cancel and added the laptop.
    phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    laptop.step(&relay).await;
    assert_eq!(laptop.trust(&group), None);
    assert!(
        !laptop
            .client
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&group)
    );
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
}

/// A new device whose expectation withdrawal fails on Cancel persists the
/// cancel marker (`0o600`), withdraws the expectation on restart before any
/// Welcome ingest, refuses the late Welcome, and clears the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_while_joining_survives_withdrawal_failure_and_restart() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    let fault = linked_device_chats::account_database(&laptop.app);
    fault
        .execute_batch(
            "CREATE TRIGGER fail_cancel_expectation
             BEFORE DELETE ON cgka_device_group_welcome_expectations
             BEGIN
                 SELECT RAISE(ABORT, 'cancel expectation delete failed');
             END;",
        )
        .unwrap();
    let cancelled = laptop.client.device_link(DeviceLinkOp::Cancel).await;
    assert!(
        matches!(cancelled, Err(ref error) if error.to_string().contains("cancel expectation delete failed")),
        "{cancelled:?}"
    );
    let marker_path = laptop
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");
    let marker_existed_after_cancel = marker_path.exists();
    #[cfg(unix)]
    let marker_mode = std::fs::metadata(&marker_path)
        .ok()
        .map(|meta| std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777);

    fault
        .execute_batch("DROP TRIGGER fail_cancel_expectation")
        .unwrap();
    drop(fault);
    laptop = reopen(laptop).await;
    {
        use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
        assert!(
            !marker_path.exists(),
            "open-time reconciliation must clear the cancel marker before any drive runs"
        );
        assert!(
            laptop
                .app
                .account_storage("alice")
                .unwrap()
                .device_group_welcome_expectations()
                .unwrap()
                .is_empty(),
            "open-time reconciliation must withdraw the durable welcome expectation before laptop.step"
        );
    }

    // The phone took the confirmation before the cancel and added the laptop.
    phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    laptop.step(&relay).await;
    assert_eq!(
        laptop.trust(&group),
        None,
        "a link cancelled before restart must refuse the Welcome after reopen"
    );
    assert!(
        !laptop
            .client
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&group)
    );
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    assert!(
        marker_existed_after_cancel,
        "cancel marker must be written before expectation withdrawal"
    );
    #[cfg(unix)]
    assert_eq!(marker_mode, Some(0o600));
    assert!(
        !marker_path.exists(),
        "cancel marker must be cleared after withdrawal succeeds on reopen"
    );
}

/// If the engine already admitted the device group before a restart while a
/// durable cancel marker sits on disk, reopening never rolls back the admitted
/// group and clears the marker while settling trust.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_marker_after_admission_does_not_roll_back_joined_device_group() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    // Phone commits the link and publishes the Welcome. Deliver it directly to
    // laptop's runtime without app projection so the engine joins atomically
    // while `device_groups` still holds `AwaitingWelcome`.
    phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    let mut batch = marmot_session::AccountDeviceEffects::default();
    super::canonical_membership::collect_new_deliveries(
        &mut laptop.client,
        &relay,
        &mut laptop.cursor,
        &mut batch,
    )
    .await;
    assert_eq!(
        laptop.trust(&group),
        Some(DeviceGroupTrust::AwaitingWelcome)
    );
    assert!(laptop.client.runtime.group_record(&group).is_ok());

    let marker_path = laptop
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");
    let payload = serde_json::json!({
        "version": 1,
        "group_id_hex": hex::encode(group.as_slice()),
    });
    fs_private::write_private(&marker_path, &serde_json::to_vec(&payload).unwrap()).unwrap();

    laptop = reopen(laptop).await;
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    assert_eq!(
        laptop.client.trusted_device_group().unwrap(),
        Some(group.clone())
    );
    assert!(
        !marker_path.exists(),
        "cancel marker must be cleared once already-admitted group is observed"
    );
    assert_eq!(laptop.roster(&group).devices.len(), 2);
}

/// Cancelling after a restart while an unjoined `AwaitingWelcome` wait
/// survives on disk withdraws the expectation (directly and via background
/// retry after withdrawal failure) and refuses a late Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_after_restart_while_awaiting_welcome_refuses_late_welcome() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    laptop = reopen(laptop).await;
    assert_eq!(laptop.op(DeviceLinkOp::Read).await.new_device, None);

    let fault = linked_device_chats::account_database(&laptop.app);
    fault
        .execute_batch(
            "CREATE TRIGGER fail_post_restart_cancel_expectation
             BEFORE DELETE ON cgka_device_group_welcome_expectations
             BEGIN
                 SELECT RAISE(ABORT, 'post-restart cancel expectation delete failed');
             END;",
        )
        .unwrap();
    let failed_cancel = laptop.client.device_link(DeviceLinkOp::Cancel).await;
    assert!(
        matches!(failed_cancel, Err(ref error) if error.to_string().contains("post-restart cancel expectation delete failed")),
        "{failed_cancel:?}"
    );
    let marker_path = laptop
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");
    assert!(marker_path.exists());

    fault
        .execute_batch("DROP TRIGGER fail_post_restart_cancel_expectation")
        .unwrap();
    drop(fault);

    // Background drive reconciles the pending cancel and publishes the outcome.
    let recovered = laptop.step(&relay).await;
    assert_eq!(
        recovered.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    assert!(!marker_path.exists());

    let second = laptop.client.device_link(DeviceLinkOp::Cancel).await;
    assert!(
        matches!(
            second,
            Err(AppError::DeviceGroupRefused("no_link_in_progress"))
        ),
        "{second:?}"
    );

    // Phone adds laptop after laptop restarted and cancelled; laptop refuses it.
    phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    laptop.step(&relay).await;
    assert_eq!(laptop.trust(&group), None);
    assert!(
        !laptop
            .client
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&group)
    );
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
}

/// Even without a reopen or a pairing drive first, a pending durable cancel
/// marker blocks Welcome admission directly at the `ingest_delivery` gate and
/// settles the active joining state as Cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_while_joining_blocks_welcome_at_ingest_gate_before_next_drive() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    let fault = linked_device_chats::account_database(&laptop.app);
    fault
        .execute_batch(
            "CREATE TRIGGER fail_ingest_gate_cancel_expectation
             BEFORE DELETE ON cgka_device_group_welcome_expectations
             BEGIN
                 SELECT RAISE(ABORT, 'ingest gate cancel delete failed');
             END;",
        )
        .unwrap();
    let cancelled = laptop.client.device_link(DeviceLinkOp::Cancel).await;
    assert!(
        matches!(cancelled, Err(ref error) if error.to_string().contains("ingest gate cancel delete failed")),
        "{cancelled:?}"
    );
    fault
        .execute_batch("DROP TRIGGER fail_ingest_gate_cancel_expectation")
        .unwrap();
    drop(fault);

    // Phone commits the link and publishes the Welcome while fault is cleared.
    phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();

    // Deliver the Welcome directly through App `ingest_delivery` (`deliver_new`)
    // before any reopen or pairing drive runs.
    use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    assert!(
        laptop
            .app
            .account_storage("alice")
            .unwrap()
            .device_group_welcome_expectation(&group)
            .unwrap()
            .is_none(),
        "ingest gate must withdraw the durable expectation before admitting the Welcome"
    );
    assert!(
        !laptop
            .client
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&group)
    );
    let marker_path = laptop
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");
    assert!(!marker_path.exists());
    assert_eq!(
        laptop.op(DeviceLinkOp::Read).await.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    assert_eq!(laptop.trust(&group), None);
}

/// Cancelling after a restart while a device-group move is still in `Waiting`
/// phase withdraws its expectation and refuses a late Welcome into the target group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_after_restart_while_move_waiting_refuses_late_welcome() {
    use cgka_traits::storage::DeviceGroupWelcomeStorage as _;

    let (relay, [mut original, mut moving, mut destination, mut dest_sibling]) =
        alice_devices::<4>().await;
    let old = link(&relay, &mut original, &mut moving, "Moving").await;
    let target = link(&relay, &mut destination, &mut dest_sibling, "Dest sibling").await;
    assert_ne!(old, target);

    published_key_package(&mut moving.client, &relay).await;
    choose_link(&relay, &mut destination, &mut moving).await;
    moving.step(&relay).await;
    moving.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(
        moving
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .device_group_move(&target)
            .unwrap()
            .unwrap()
            .phase,
        storage_sqlite::DeviceGroupMovePhase::Waiting
    );

    moving = reopen(moving).await;
    assert_eq!(moving.op(DeviceLinkOp::Read).await.new_device, None);
    let cancelled = moving.op(DeviceLinkOp::Cancel).await;
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    let marker_path = moving
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");
    assert!(!marker_path.exists());
    assert!(
        moving
            .app
            .account_storage("alice")
            .unwrap()
            .device_group_welcome_expectation(&target)
            .unwrap()
            .is_none()
    );

    destination.step(&relay).await;
    moving.step(&relay).await;
    assert_eq!(moving.client.trusted_device_group().unwrap(), Some(old));
    assert_eq!(moving.trust(&target), None);
    assert!(
        !moving
            .client
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&target)
    );
}

/// Malformed cancel markers are ignored without touching a trusted device group,
/// and symlinked markers fail reconciliation cleanly without blocking account
/// opens or unrelated expired-wait cleanup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_and_symlink_cancel_markers_are_handled_safely() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let marker_path = laptop
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");

    for bad in [
        b"not json".as_slice(),
        br#"{"version":1,"group_id_hex":"zz"}"#,
        br#"{"version":1,"group_id_hex":""}"#,
        br#"{"version":99,"group_id_hex":"0102"}"#,
    ] {
        fs_private::write_private(&marker_path, bad).unwrap();
        laptop.client.reconcile_device_groups().unwrap();
        assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
        assert_eq!(
            laptop.client.trusted_device_group().unwrap(),
            Some(group.clone())
        );
    }
    std::fs::remove_file(&marker_path).unwrap();

    #[cfg(unix)]
    {
        let target_dir = tempfile::tempdir().unwrap();
        let target_path = target_dir.path().join("external.json");
        let payload = serde_json::json!({
            "version": 1,
            "group_id_hex": hex::encode(group.as_slice()),
        });
        fs_private::write_private(&target_path, &serde_json::to_vec(&payload).unwrap()).unwrap();
        std::os::unix::fs::symlink(&target_path, &marker_path).unwrap();

        // A non-regular/symlink marker must not brick reopening the account.
        laptop = reopen(laptop).await;
        assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));

        // Even when marker reconciliation errors, expired waits still sweep.
        let expired_group = GroupId::new(vec![88; 16]);
        let expired_hex = hex::encode(expired_group.as_slice());
        laptop
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .insert_device_group(&storage_sqlite::DeviceGroupRecord {
                group_id_hex: expired_hex.clone(),
                trust: DeviceGroupTrust::AwaitingWelcome,
                key_package_ref_hex: Some("01".repeat(32)),
                recorded_at: 0,
            })
            .unwrap();

        laptop
            .client
            .end_welcome_waits(WELCOME_WAIT_SECS + 1)
            .unwrap();
        let err = laptop
            .client
            .reconcile_pending_device_link_cancel()
            .unwrap_err();
        assert!(matches!(err, AppError::Io(_)), "{err:?}");
        assert!(
            laptop
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .device_group(&expired_hex)
                .unwrap()
                .is_none(),
            "symlink cancel marker must not starve unrelated expired Welcome waits"
        );
        assert!(target_path.exists());
        assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
        std::fs::remove_file(&marker_path).unwrap();
    }
}

/// If persisting the durable cancel marker fails while joining, in-memory
/// `link.cancelling` stays `false` so a transient marker-write failure does not
/// half-cancel the active link across subsequent drives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_does_not_set_in_memory_cancelling_when_marker_persist_fails() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    let marker_path = laptop
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");
    std::fs::create_dir(&marker_path).unwrap();
    let failed_cancel = laptop.client.device_link(DeviceLinkOp::Cancel).await;
    assert!(failed_cancel.is_err(), "{failed_cancel:?}");
    std::fs::remove_dir(&marker_path).unwrap();

    phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    let final_view = laptop.step(&relay).await;
    assert_eq!(final_view.new_device, Some(NewDeviceLinkState::Linked));
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
}

/// Cancelling a durable `AwaitingWelcome` wait after an unrelated post-restart
/// session ended replaces that stale ended snapshot with `Cancelled`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_durable_wait_after_ended_unrelated_session_surfaces_cancelled_view() {
    let (relay, [mut phone, mut tablet, mut laptop]) = alice_devices::<3>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    laptop = reopen(laptop).await;
    assert_eq!(laptop.op(DeviceLinkOp::Read).await.new_device, None);

    // Start and reject a separate unjoined link attempt after reopen so
    // `new_device` holds a stale terminal outcome other than `Cancelled`.
    tablet.step(&relay).await;
    laptop.op(DeviceLinkOp::Start).await;
    tablet.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = tablet.step(&relay).await;
    let laptop_slot = laptop.slot_hex();
    let prompt_id = prompt
        .prompts
        .iter()
        .rev()
        .find_map(|entry| {
            (entry.slot_id_hex.as_deref() == Some(laptop_slot.as_str())
                && matches!(entry.state, DeviceLinkPromptState::Comparing { .. }))
            .then(|| entry.prompt_id.clone())
        })
        .expect("second pairing prompt in Comparing state");
    use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
    tablet.op(DeviceLinkOp::Decline { prompt_id }).await;
    assert_eq!(
        laptop.step(&relay).await.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere,
        })
    );

    let cancelled = laptop.op(DeviceLinkOp::Cancel).await;
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    assert_eq!(
        laptop.op(DeviceLinkOp::Read).await.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    assert!(
        laptop
            .app
            .account_storage("alice")
            .unwrap()
            .device_group_welcome_expectations()
            .unwrap()
            .is_empty()
    );
}

/// Once storage commits an admitted link (`Linked`), `end_joining` installs the
/// `Linked` outcome even if cleaning up the cancel marker fails afterward.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_joining_reports_linked_even_if_marker_cleanup_fails() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await;
    laptop.step(&relay).await;
    let prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    laptop.step(&relay).await;
    let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    // Deliver the Welcome directly so storage reports `Linked` while
    // `new_device.joining` still has not settled.
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));

    // A non-regular blocker makes marker cleanup return an I/O error.
    let marker_path = laptop
        .app
        .account_home()
        .account_dir("alice")
        .join(".device-link-cancel.json");
    std::fs::create_dir(&marker_path).unwrap();

    let view = laptop.op(DeviceLinkOp::Read).await;
    assert_eq!(
        view.new_device,
        Some(NewDeviceLinkState::Linked),
        "admitted link must transition to Linked even when marker cleanup fails"
    );
    std::fs::remove_dir(&marker_path).unwrap();
}

/// Runs a link from `new` to `existing` up to the existing device's Link
/// device, and returns the new device's slot.
async fn choose_link(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
) -> String {
    new.op(DeviceLinkOp::Start).await;
    existing.step(relay).await; // request in, answer out
    new.step(relay).await; // answer in, reveal out
    let prompt = existing.step(relay).await; // reveal in: the code
    let slot = new.slot_hex();
    let (prompt_id, _) = prompt_code(&prompt, &slot);
    let linking = existing
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    assert_eq!(
        linking.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    slot
}

/// A new device that never confirms ends the link on the device that chose
/// Link device once the session times out, rather than leaving it Linking.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_the_new_device_never_confirms_times_out() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = choose_link(&relay, &mut phone, &mut laptop).await;

    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + 3_600)
        .await;
    let ended = phone.client.device_link(DeviceLinkOp::Read).await.unwrap();
    assert_eq!(
        ended.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::TimedOut
        }
    );
    assert_eq!(phone.client.trusted_device_group().unwrap(), None);
}

/// A confirmation that reaches the device that chose Link device after the
/// new device's Welcome wait, less the minute its Welcome needs, adds no
/// device, though the pairing session would still take it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_after_the_welcome_wait_adds_no_device() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = choose_link(&relay, &mut phone, &mut laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    let joining = laptop.step(&relay).await; // phone's confirm in, laptop's out
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + 560)
        .await;
    let ended = phone.client.device_link(DeviceLinkOp::Read).await.unwrap();
    assert_eq!(
        ended.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        }
    );
    assert_eq!(phone.client.trusted_device_group().unwrap(), None);
    assert!(
        phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .device_links()
            .unwrap()
            .is_empty()
    );
}

/// Runs a first link, of `laptop` by `phone`, up to the group's creation,
/// with every publish failing from then: the device group exists on the
/// phone, but its Welcome reached no relay. Returns the group and the
/// laptop's slot.
async fn create_device_group_unpublished(
    relay: &ScriptedPushRelayClient,
    phone: &mut Device,
    laptop: &mut Device,
) -> (GroupId, String) {
    let slot = choose_link(relay, phone, laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    let joining = laptop.step(relay).await; // phone's confirm in, laptop's out
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

    relay.fail_publishes_as_unavailable();
    let created = phone.step(relay).await; // laptop's confirm in: the group
    assert_eq!(
        created.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking,
        "a device group whose Welcome reached no relay is not linked"
    );
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    assert_eq!(phone.trust(&group), Some(DeviceGroupTrust::Created));
    (group, slot)
}

/// A first link's founding Welcome that no relay took keeps the link
/// linking. It is published again, and once it lands the new device joins,
/// and its first commit makes the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_links_undelivered_welcome_is_published_again_until_it_lands() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (group, slot) = create_device_group_unpublished(&relay, &mut phone, &mut laptop).await;
    let waiting = laptop.step(&relay).await;
    assert_eq!(waiting.new_device, Some(NewDeviceLinkState::Joining));

    relay.allow_publishes();
    // Past the redelivery backoff: the Welcome goes out again.
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + 10)
        .await;
    let published = phone.step(&relay).await;
    assert_eq!(
        published.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    join_then_linked(&relay, &mut phone, &mut laptop).await;
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
}

/// Not now is refused once both users confirmed: the new device waits for
/// its Welcome and would hear no cancel. The link runs to its outcome, here
/// its undelivered founding Welcome published again until it lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_now_is_refused_while_a_links_welcome_is_owed() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (_, slot) = create_device_group_unpublished(&relay, &mut phone, &mut laptop).await;
    let linking = phone.op(DeviceLinkOp::Read).await;
    let prompt_id = linking.prompt_for_slot(&slot).unwrap().prompt_id.clone();

    let refused = phone
        .client
        .device_link(DeviceLinkOp::Decline { prompt_id })
        .await;
    assert!(matches!(
        refused,
        Err(AppError::DeviceGroupRefused("link_in_progress"))
    ));

    relay.allow_publishes();
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + 10)
        .await;
    let published = phone.step(&relay).await;
    assert_eq!(
        published.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    join_then_linked(&relay, &mut phone, &mut laptop).await;
}

/// A first link whose founding Welcome no relay takes stays linking past the
/// new device's Welcome wait and its request's deadline: only the link's
/// deadline, an hour after it, fails it. The device that linked it then
/// withdraws the Welcome and removes the device it added, and the new device,
/// which stopped waiting, never joins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_link_whose_welcome_never_lands_fails_at_the_deadline() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (group, slot) = create_device_group_unpublished(&relay, &mut phone, &mut laptop).await;
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    // The request was made eleven minutes before the link, so its deadline
    // passes before the new device stops waiting.
    phone.client.backdate_link_requests(660);
    let now = crate::unix_now_seconds();

    for later in [560, 601, LINK_DEADLINE_SECS - 60] {
        phone.client.drive_device_pairing_at(now + later).await;
        let waiting = phone.client.device_link(DeviceLinkOp::Read).await.unwrap();
        assert_eq!(
            waiting.prompt_for_slot(&slot).unwrap().state,
            DeviceLinkPromptState::Linking
        );
    }

    relay.allow_publishes();
    phone
        .client
        .drive_device_pairing_at(now + LINK_DEADLINE_SECS + 1)
        .await;
    let ended = phone.client.device_link(DeviceLinkOp::Read).await.unwrap();
    assert_eq!(
        ended.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        }
    );
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
    assert!(
        phone
            .client
            .runtime
            .outstanding_welcome_deliveries()
            .unwrap()
            .is_empty(),
        "the link's Welcome is withdrawn"
    );
    assert!(
        link_record(&phone, &group, &slot).welcome_withdrawn,
        "a withdrawn Welcome is not withdrawn again"
    );
    assert!(!phone.roster(&group).devices.contains_key(&laptop_slot));
    let leaf = hex::decode(link_record(&phone, &group, &slot).leaf_signature_key_hex).unwrap();
    assert!(
        !phone
            .app
            .account_storage("alice")
            .unwrap()
            .get_group(&group)
            .unwrap()
            .members
            .iter()
            .any(|member| member.credential == leaf)
    );

    laptop.client.drive_device_pairing_at(now + 601).await;
    let gave_up = laptop.step(&relay).await;
    assert!(matches!(
        gave_up.new_device,
        Some(NewDeviceLinkState::Ended { .. })
    ));
    assert_eq!(laptop.trust(&group), None);
}

/// A device that joins but makes no commit in the device group by the
/// link's deadline is removed by the device that linked it, with its roster
/// entry, in one commit. Joining the Welcome late, it then reads its own
/// removal: it forgets the group and tells its user that linking failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_with_no_first_commit_by_the_deadline_is_removed_and_told() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = choose_link(&relay, &mut phone, &mut laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    laptop.step(&relay).await; // phone's confirm in, laptop's out
    let committed = phone.step(&relay).await; // laptop's confirm in: the group
    assert_eq!(
        committed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();

    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        .await;
    let ended = phone.step(&relay).await;
    assert_eq!(
        ended.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        }
    );
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
    assert!(!phone.roster(&group).devices.contains_key(&laptop_slot));
    assert!(link_record(&phone, &group, &slot).welcome_withdrawn);

    let removed = laptop.step(&relay).await; // the Welcome, then its removal
    assert_eq!(
        removed.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        })
    );
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    assert_eq!(laptop.trust(&group), None);
    let laptop_storage = laptop.app.account_storage("alice").unwrap().app_storage();
    assert!(laptop_storage.device_group_joins().unwrap().is_empty());

    // A failed link stays failed: the commit it waited for changes nothing.
    phone.step(&relay).await;
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
}

/// The laptop selects its first commit in the device group, but the phone
/// reads none of it by the link's deadline and undoes the link on a deeper
/// branch, which supersedes that commit. The roster the undo left has no
/// entry for the laptop's slot, so the laptop tells its user that linking
/// failed, is not unlinked, and links again (mdk#3011).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_that_supersedes_the_new_devices_first_commit_fails_the_link() {
    undo_after_the_first_commit_fails_the_link(true, false).await;
}

/// [`an_undo_that_supersedes_the_new_devices_first_commit_fails_the_link`],
/// with the laptop's branch the deeper one: it drops the phone's first undo,
/// and the phone undoes the link again after the laptop's first commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_after_the_new_devices_first_commit_fails_the_link() {
    undo_after_the_first_commit_fails_the_link(false, false).await;
}

/// [`an_undo_that_supersedes_the_new_devices_first_commit_fails_the_link`],
/// where the laptop also keeps a move into the same group with the same
/// KeyPackage that ended before Made, as one whose Welcome never came leaves
/// it. Only a made move makes a removal an unlink, so the link still fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_after_a_move_that_ended_before_made_fails_the_link() {
    undo_after_the_first_commit_fails_the_link(true, true).await;
}

async fn undo_after_the_first_commit_fails_the_link(supersedes: bool, ended_move: bool) {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = choose_link(&relay, &mut phone, &mut laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    laptop.step(&relay).await; // phone's confirm in, laptop's out
    phone.step(&relay).await; // laptop's confirm in: the group
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let joined = laptop.step(&relay).await; // the Welcome, and its first commit
    assert_eq!(joined.new_device, Some(NewDeviceLinkState::Linked));
    laptop
        .client
        .drive_device_pairing_at(crate::unix_now_seconds())
        .await;
    let laptop_storage = laptop.app.account_storage("alice").unwrap().app_storage();
    assert!(
        laptop_storage.device_group_joins().unwrap().is_empty(),
        "the laptop's first commit is selected, so it forgot its join"
    );
    assert!(
        laptop.roster(&group).devices[&laptop_slot]
            .tag_signature_key
            .is_some()
    );
    if ended_move {
        // The store writes such a row when a move ends before Made: phase 3,
        // with no captured rejected slots.
        let key_package_ref = laptop_storage
            .device_group(&hex::encode(group.as_slice()))
            .unwrap()
            .unwrap()
            .key_package_ref_hex
            .unwrap();
        linked_device_chats::account_database(&laptop.app)
            .execute(
                "INSERT INTO device_group_moves (destination_id, original_id, original_trust,
                 original_key_package_ref_hex, original_recorded_at, sender_signature_key,
                 key_package_ref, expires_at, own_slot, siblings, phase)
                 VALUES (?1, ?2, 'linked', '00', 0, X'01', ?3, 0, ?4, CAST('[]' AS BLOB), 3)",
                rusqlite::params![
                    group.as_slice(),
                    [9u8; 16].as_slice(),
                    hex::decode(key_package_ref).unwrap(),
                    laptop_slot.as_slice(),
                ],
            )
            .unwrap();
        let ended = laptop_storage.device_group_move(&group).unwrap().unwrap();
        assert_eq!(ended.phase, storage_sqlite::DeviceGroupMovePhase::Finished);
        assert!(ended.rejected_slots.is_none());
    }

    // One more commit from the epoch both fork at makes that side's branch
    // the deeper one. The phone reads nothing from the laptop meanwhile.
    let deeper = if supersedes { &mut phone } else { &mut laptop };
    let effects = deeper
        .client
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    deeper
        .client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    let deadline = crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1;
    phone.client.drive_device_pairing_at(deadline).await;
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
    assert!(!phone.roster(&group).devices.contains_key(&laptop_slot));
    let undone_at = phone.client.runtime.group_record(&group).unwrap().epoch;
    super::device_group::converge_device_group(
        &mut phone.client,
        &relay,
        &mut phone.cursor,
        &group,
        2,
    )
    .await;
    if supersedes {
        assert_eq!(
            phone.client.runtime.group_record(&group).unwrap().epoch,
            undone_at,
            "the phone keeps its undo over the laptop's first commit"
        );
    } else {
        // The phone adopts the laptop's branch, which lists the laptop with
        // its key, and undoes the link again on top of it.
        assert!(phone.roster(&group).devices.contains_key(&laptop_slot));
        phone.client.drive_device_pairing_at(deadline + 1).await;
        assert!(!phone.roster(&group).devices.contains_key(&laptop_slot));
        assert_eq!(
            link_record(&phone, &group, &slot).outcome,
            DeviceLinkOutcome::Failed
        );
    }

    super::device_group::converge_device_group(
        &mut laptop.client,
        &relay,
        &mut laptop.cursor,
        &group,
        2,
    )
    .await;
    assert!(laptop.client.runtime.group_record(&group).unwrap().removed);
    let ended = laptop.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        })
    );
    assert!(!laptop.client.device_unlinked());
    let account = laptop.app.account_home().account("alice").unwrap();
    assert!(!account.unlinked && !account.signed_out);
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    assert_eq!(laptop.trust(&group), None);

    published_key_package(&mut laptop.client, &relay).await;
    assert_eq!(link(&relay, &mut phone, &mut laptop, "Laptop").await, group);
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
}

/// A device whose link failed discarded its copy of the device group, so a
/// later link's Welcome into that same group is a first join, and the link
/// is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_whose_link_failed_links_again_into_the_same_device_group() {
    links_again_after_a_failed_link(false).await;
}

/// [`a_device_whose_link_failed_links_again_into_the_same_device_group`],
/// with the new device restarting in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_whose_link_failed_links_again_after_a_restart() {
    links_again_after_a_failed_link(true).await;
}

async fn links_again_after_a_failed_link(restart: bool) {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = choose_link(&relay, &mut phone, &mut laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    laptop.step(&relay).await; // phone's confirm in, laptop's out
    phone.step(&relay).await; // laptop's confirm in: the group
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        .await;
    phone.step(&relay).await; // the removal
    let removed = laptop.step(&relay).await; // the Welcome, then its removal
    assert_eq!(
        removed.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        })
    );
    assert!(laptop.client.runtime.group_record(&group).is_err());
    let used = link_record(&phone, &group, &slot).key_package_ref_hex;
    if restart {
        laptop = reopen(laptop).await;
    }
    // The KeyPackage the laptop joined by names no later link. A classical
    // laptop is refused until it announces another primary. A post-quantum
    // one links by its `0x0020` KeyPackage, which starting a link replaces
    // first (mdk#4237): the relinked record below names a fresh one.
    let suite = crate::client::device_group::device_group_founding_ciphersuite(
        &laptop.client.runtime.supported_ciphersuite_ids(),
    );
    let current = laptop
        .app
        .account_storage("alice")
        .unwrap()
        .key_package_lifecycle(suite)
        .unwrap()
        .and_then(|lifecycle| lifecycle.current_key_package_ref)
        .map(hex::encode);
    if suite == cgka_traits::DEFAULT_CIPHERSUITE_ID && current.as_deref() == Some(used.as_str()) {
        assert!(matches!(
            laptop.client.device_link(DeviceLinkOp::Start).await,
            Err(AppError::DeviceGroupRefused("key_package_not_published"))
        ));
    }
    published_key_package(&mut laptop.client, &relay).await;

    assert_eq!(link(&relay, &mut phone, &mut laptop, "Laptop").await, group);
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    let relinked = link_record(&phone, &group, &slot);
    assert_eq!(relinked.outcome, DeviceLinkOutcome::Linked);
    assert_ne!(
        relinked.key_package_ref_hex, used,
        "a link never names a KeyPackage the device already joined by"
    );
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    assert!(phone.roster(&group).devices.contains_key(&laptop_slot));
    assert!(laptop.roster(&group).devices.contains_key(&laptop_slot));
}

/// A slot linked again after a failed link is a new entry with a fresh
/// rename id (mdk#2628 3.6a). A rename the phone made of its earlier entry,
/// still kept because the phone settles renames only in a later pass, reads
/// that id as another rename's: the phone drops its rename rather than make
/// it again over the label the second link chose. Only the second link's
/// commit matters here, so the tablet never joins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slot_linked_again_keeps_its_new_label_over_an_earlier_rename() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let slot = choose_link(&relay, &mut phone, &mut tablet).await;
    tablet.op(DeviceLinkOp::ConfirmMatch).await;
    tablet.step(&relay).await; // phone's confirm in, tablet's out
    phone.step(&relay).await; // tablet's confirm in: the link commit
    let tablet_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let first = phone.roster(&group).devices[&tablet_slot].rename_id;
    assert!(
        first.is_some(),
        "a linked entry is created with a rename id"
    );

    let give_up = std::time::Instant::now() + Duration::from_secs(5);
    while let Err(error) = phone.client.rename_linked_device(&slot, "Kitchen").await {
        assert!(std::time::Instant::now() < give_up, "{error:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let advanced = phone
            .client
            .runtime
            .advance_convergence(&group)
            .await
            .unwrap();
        phone
            .client
            .observe_drained_session_events(&advanced)
            .await
            .unwrap();
    }
    let renames = |phone: &Device| {
        phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .device_renames()
            .unwrap()
    };
    assert_eq!(renames(&phone).len(), 1);

    // The tablet never makes its first commit, so the phone removes it.
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        .await;
    phone.step(&relay).await;
    assert!(!phone.roster(&group).devices.contains_key(&tablet_slot));
    tablet.step(&relay).await; // the Welcome, then its removal
    assert_eq!(renames(&phone).len(), 1, "no rename pass ran meanwhile");

    // Linked again, as "Laptop" again, by a KeyPackage it has not joined by:
    // the phone's commit creates the entry anew.
    published_key_package(&mut tablet.client, &relay).await;
    assert_eq!(choose_link(&relay, &mut phone, &mut tablet).await, slot);
    tablet.op(DeviceLinkOp::ConfirmMatch).await;
    tablet.step(&relay).await; // phone's confirm in, tablet's out
    phone.step(&relay).await; // tablet's confirm in: the second link commit
    let again = phone.roster(&group).devices[&tablet_slot].rename_id;
    assert!(again.is_some() && again != first);
    phone.client.try_device_rename_upkeep().await.unwrap();
    assert_eq!(phone.roster(&group).devices[&tablet_slot].label, "Laptop");
    assert!(renames(&phone).is_empty());
}

/// Closes `device`'s client and opens it again, as a restart does: pairing
/// keeps nothing across it.
/// A new device applies its failed link's removal and closes before it
/// forgets its copy. The next process finds that removal stored and stops
/// the account's publishing until a client tells it apart; the client's
/// open finds a failed link, which stops nothing (D40), and lifts the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_links_removal_found_after_a_restart_stops_nothing() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    choose_link(&relay, &mut phone, &mut laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    laptop.step(&relay).await; // phone's confirm in, laptop's out
    phone.step(&relay).await; // laptop's confirm in: the group
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        .await;
    phone.step(&relay).await; // the removal
    // The Welcome, then its removal, with no drive to forget the copy.
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    assert!(laptop.client.runtime.group_record(&group).unwrap().removed);
    assert!(!laptop.client.device_unlinked());
    let Device {
        _dir, app, client, ..
    } = laptop;
    drop((client, app));

    let app = MarmotApp::with_relay_and_config(
        _dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone());
    let bootstrap = || {
        AccountRelayListBootstrap::new(
            vec![TransportEndpoint("wss://relay.example".into())],
            vec![TransportEndpoint("wss://relay.example".into())],
        )
    };
    let attempted = relay.attempted_events().len();
    app.publish_user_profile("alice", UserProfileMetadata::default(), bootstrap())
        .await
        .unwrap_err();
    assert_eq!(
        relay.attempted_events().len(),
        attempted,
        "stopped until a client tells the removal apart"
    );
    let client = app.client("alice").await.unwrap();
    assert!(!client.device_unlinked());
    assert!(!app.account_home().account("alice").unwrap().unlinked);
    app.publish_user_profile("alice", UserProfileMetadata::default(), bootstrap())
        .await
        .unwrap();
    drop(client);
}

async fn reopen(device: Device) -> Device {
    let Device {
        _dir,
        app,
        client,
        cursor,
    } = device;
    drop(client);
    let client = app.client("alice").await.unwrap();
    Device {
        _dir,
        app,
        client,
        cursor,
    }
}

/// A failed link's removal that the runtime keeps to retry is not sent again
/// meanwhile; once its retry is refused and rolls back, the next drive sends
/// it again, and it removes both the leaf and the roster entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_links_removal_that_rolls_back_is_sent_again() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = choose_link(&relay, &mut phone, &mut laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    laptop.step(&relay).await; // phone's confirm in, laptop's out
    phone.step(&relay).await; // laptop's confirm in: the group
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let leaf = hex::decode(link_record(&phone, &group, &slot).leaf_signature_key_hex).unwrap();
    let state = |phone: &Device| {
        let has_leaf = phone
            .app
            .account_storage("alice")
            .unwrap()
            .get_group(&group)
            .unwrap()
            .members
            .iter()
            .any(|member| member.credential == leaf);
        (
            has_leaf,
            phone.roster(&group).devices.contains_key(&laptop_slot),
        )
    };
    let resolving = |phone: &Device| {
        phone
            .client
            .runtime
            .epoch_state(&group)
            .is_some_and(|state| state.is_resolving_local_publish())
    };

    let deadline = crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1;
    relay.fail_publishes_as_unavailable();
    phone.client.drive_device_pairing_at(deadline).await;
    assert!(resolving(&phone), "the runtime keeps the removal to retry");
    phone.client.drive_device_pairing_at(deadline + 1).await;
    assert!(resolving(&phone));
    assert!(
        !phone
            .client
            .runtime
            .has_queued_outbound_intents(&group)
            .unwrap(),
        "no roster-only removal waits behind the kept one"
    );

    relay.allow_publishes();
    relay.reject_next_publish();
    make_retained_publish_due(&phone.client, &group);
    let retried = phone
        .client
        .runtime
        .advance_convergence(&group)
        .await
        .unwrap();
    assert!(
        phone
            .client
            .observe_drained_session_events(&retried)
            .await
            .is_err()
    );
    assert!(
        !resolving(&phone),
        "the refused retry rolled the removal back"
    );
    assert_eq!(state(&phone), (true, true));

    phone.client.drive_device_pairing_at(deadline + 2).await;
    assert_eq!(state(&phone), (false, false));
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
}

/// A crash after a failed link's removal is staged, before its publish is
/// stored, leaves the removal unsent: the group reads as settled, its stored
/// members already lack the leaf, and its roster still lists the device. The
/// next drive removes the leaf and the entry together, as the group's own
/// tree has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_links_removal_lost_to_a_crash_is_sent_again_whole() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = choose_link(&relay, &mut phone, &mut laptop).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    laptop.step(&relay).await; // phone's confirm in, laptop's out
    phone.step(&relay).await; // laptop's confirm in: the group
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let leaf = hex::decode(link_record(&phone, &group, &slot).leaf_signature_key_hex).unwrap();
    let state = |phone: &Device| {
        let has_leaf = phone
            .app
            .account_storage("alice")
            .unwrap()
            .get_group(&group)
            .unwrap()
            .members
            .iter()
            .any(|member| member.credential == leaf);
        (
            has_leaf,
            phone.roster(&group).devices.contains_key(&laptop_slot),
        )
    };

    let deadline = crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1;
    relay.fail_publishes_as_unavailable();
    phone.client.drive_device_pairing_at(deadline).await;
    // The crash: the removal's publish was never stored.
    let session = phone.client.runtime.session();
    for fanout in session.outbound_fanouts_for_group(&group).unwrap() {
        session.delete_outbound_fanout(fanout.message_id()).unwrap();
    }
    let mut phone = reopen(phone).await;
    assert_eq!(
        state(&phone),
        (false, true),
        "the stored members lost the leaf; the roster still lists the device"
    );

    relay.allow_publishes();
    phone.client.drive_device_pairing_at(deadline + 1).await;
    assert_eq!(state(&phone), (false, false));
    let phone = reopen(phone).await;
    assert_eq!(state(&phone), (false, false), "the leaf left the tree");
}

/// A crash right after a link's commit loses nothing its failure needs: the
/// link is recorded before the commit, with its KeyPackage's ref, and a
/// failed link finds its Welcome by that ref. Here the restart keeps only
/// what was written before the commit. At the deadline the Welcome is withdrawn,
/// and no recovery publishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_that_crashed_after_its_commit_still_withdraws_its_welcome() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (group, slot) = create_device_group_unpublished(&relay, &mut phone, &mut laptop).await;
    let owed = phone
        .client
        .runtime
        .outstanding_welcome_deliveries()
        .unwrap();
    let [(_, welcome)] = owed.as_slice() else {
        panic!("the first link owes one Welcome")
    };
    let welcome_id = hex::encode(welcome.id.as_slice());
    assert!(relay.attempted_event_ids().contains(&welcome_id));
    assert!(!relay.published_event_ids().contains(&welcome_id));
    // The crash: the link's row as it was written before the commit.
    let link = link_record(&phone, &group, &slot);
    phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .record_device_link(
            &link.group_id_hex,
            &link.slot_hex,
            &link.key_package_ref_hex,
            &link.leaf_signature_key_hex,
            link.linked_at,
        )
        .unwrap();
    let mut phone = reopen(phone).await;

    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        .await;
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
    assert!(link_record(&phone, &group, &slot).welcome_withdrawn);
    assert!(
        phone
            .client
            .runtime
            .outstanding_welcome_deliveries()
            .unwrap()
            .is_empty(),
        "the link's Welcome is withdrawn"
    );

    relay.allow_publishes();
    let mut phone = reopen(phone).await; // startup recovery
    phone.step(&relay).await;
    assert!(
        !relay.published_event_ids().contains(&welcome_id),
        "no recovery publishes the withdrawn Welcome"
    );
}

/// Move a stored link Welcome's delivery deadline to `deliver_until`, as if
/// the new device's wait for it ended then.
fn set_welcome_deadline(device: &Device, welcome: &cgka_traits::MessageId, deliver_until: u64) {
    use cgka_traits::storage::MessageStorage as _;
    let storage = device.app.account_storage("alice").unwrap();
    let mut record = storage.get_message(welcome).unwrap();
    let mut payload = cgka_traits::message::StoredMessagePayload::decode(&record.payload).unwrap();
    let cgka_traits::message::StoredMessagePayload::OutboundWelcome {
        deliver_until: deadline,
        ..
    } = &mut payload
    else {
        panic!("an owed Welcome")
    };
    assert!(
        deadline.is_some(),
        "a link's Welcome has a delivery deadline"
    );
    *deadline = Some(cgka_traits::Timestamp(deliver_until));
    record.payload = payload.encode().unwrap();
    storage.put_message(&record).unwrap();
}

/// The account worker publishes owed Welcomes at startup before the link gate
/// runs: in its recovery pass, and in any maintenance pass a host queued
/// while initial sync ran, which replays first. A link's Welcome whose new
/// device stopped waiting still never reaches a relay: the Welcome's own
/// deadline holds it on every publish path, whatever ran first. (A launch with
/// device groups off opens nothing of the account; mdk#3012.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_never_publishes_an_expired_links_welcome() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (group, slot) = create_device_group_unpublished(&relay, &mut phone, &mut laptop).await;
    let owed = phone
        .client
        .runtime
        .outstanding_welcome_deliveries()
        .unwrap();
    let [(_, welcome)] = owed.as_slice() else {
        panic!("the first link owes one Welcome")
    };
    let welcome_id = hex::encode(welcome.id.as_slice());
    // The restart comes after the new device stopped waiting, with the
    // link still pending.
    set_welcome_deadline(&phone, &welcome.id, crate::unix_now_seconds() - 1);
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Pending
    );
    // The device stayed off longer than the Welcome's fanout is kept, so
    // no attempt record holds it and maintenance would publish it as owed.
    phone
        .client
        .runtime
        .session()
        .delete_transport_fanout(&welcome.id)
        .unwrap();
    let Device {
        _dir, app, client, ..
    } = phone;
    drop(client);

    relay.allow_publishes();
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let startup = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup.clone());
    runtime.reconcile_accounts().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), startup.wait())
        .await
        .expect("the worker reaches initial sync");
    let maintenance = runtime.run_due_maintenance("alice");
    tokio::pin!(maintenance);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut maintenance)
            .await
            .is_err(),
        "a maintenance pass waits for initial sync"
    );
    // The pass is deferred before initial sync is released.
    crate::worker_fences::startup_sync_took_queued_commands(&runtime, "alice")
        .await
        .unwrap();
    startup.wait().await;
    maintenance.await.unwrap();
    runtime.drain_in_flight_work().await.unwrap();
    runtime.shutdown().await;
    assert!(
        !relay.published_event_ids().contains(&welcome_id),
        "startup published an expired link's Welcome"
    );
}

/// A restart drops a first link's prompt while no relay has taken its
/// founding Welcome. The link is decided by the same gate: pending past the
/// new device's Welcome wait, failed at the link's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_whose_welcome_is_owed_across_a_restart_fails_at_the_deadline() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (group, slot) = create_device_group_unpublished(&relay, &mut phone, &mut laptop).await;
    let mut phone = reopen(phone).await;

    let now = crate::unix_now_seconds();
    for later in [0, 1, 601] {
        phone.client.drive_device_pairing_at(now + later).await;
        assert_eq!(
            link_record(&phone, &group, &slot).outcome,
            DeviceLinkOutcome::Pending,
            "a roster entry is no link until the new device's first commit"
        );
    }
    phone
        .client
        .drive_device_pairing_at(now + LINK_DEADLINE_SECS + 1)
        .await;
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
}

/// A restart drops a later link's prompt after its commit. Its Welcome is
/// still found by its KeyPackage's ref, and the new device's first commit
/// still makes the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_is_made_across_a_restart_by_the_new_devices_first_commit() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;
    phone.step(&relay).await; // tablet's confirm in: the commit
    let mut phone = reopen(phone).await;
    let record = link_record(&phone, &group, &slot);
    assert_eq!(record.outcome, DeviceLinkOutcome::Pending);
    assert!(phone.client.trusted_device_group().unwrap() == Some(group.clone()));
    let reset = phone.client.device_link(DeviceLinkOp::ResetForRepair).await;
    assert!(matches!(
        reset,
        Err(AppError::DeviceGroupRefused("device_group_busy"))
    ));
    assert!(phone.client.trusted_device_group().unwrap() == Some(group.clone()));
    assert_eq!(link_record(&phone, &group, &slot), record);
    let key_package_ref = hex::decode(&record.key_package_ref_hex).unwrap();
    assert_eq!(
        phone
            .client
            .runtime
            .welcomes_for_key_package(&group, &key_package_ref)
            .unwrap()
            .len(),
        1,
        "a later link's Welcome is found by its KeyPackage's ref"
    );

    let joined = tablet.step(&relay).await; // the Welcome, and its first commit
    assert_eq!(joined.new_device, Some(NewDeviceLinkState::Linked));
    phone.step(&relay).await; // that commit
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Linked
    );
}

/// A failed link's removal does not wait for its Welcome: one that cannot
/// be found yet is left to withdraw on a later drive, and the device still
/// leaves the device group. The restart drops the prompt, so only the link's
/// row names the KeyPackage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_links_removal_does_not_wait_for_its_welcome() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;
    phone.step(&relay).await; // tablet's confirm in: the commit
    let mut phone = reopen(phone).await;
    let link = link_record(&phone, &group, &slot);
    phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .record_device_link(
            &link.group_id_hex,
            &link.slot_hex,
            "zz",
            &link.leaf_signature_key_hex,
            link.linked_at,
        )
        .unwrap();

    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        .await;
    let record = link_record(&phone, &group, &slot);
    assert_eq!(record.outcome, DeviceLinkOutcome::Failed);
    assert!(
        !record.welcome_withdrawn,
        "a Welcome not yet withdrawn is withdrawn on a later drive"
    );
    let tablet_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    assert!(!phone.roster(&group).devices.contains_key(&tablet_slot));
}

/// Prompt ids never repeat across a reopen, so an id a host kept from
/// before it approves nothing after it, even for a new request in the same
/// place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_id_from_before_a_reopen_approves_nothing() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await; // request in, answer out
    laptop.step(&relay).await; // answer in, reveal out
    let before = phone.step(&relay).await; // reveal in: the code
    let (stale_id, _) = prompt_code(&before, &laptop.slot_hex());

    let mut phone = reopen(phone).await;
    laptop.op(DeviceLinkOp::Cancel).await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await; // the new request in, answer out
    laptop.step(&relay).await; // answer in, reveal out
    let after = phone.step(&relay).await; // reveal in: the code
    let (fresh_id, _) = prompt_code(&after, &laptop.slot_hex());
    assert_ne!(stale_id, fresh_id);

    let refused = phone
        .client
        .device_link(DeviceLinkOp::Link {
            prompt_id: stale_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    assert!(matches!(
        refused,
        Err(AppError::DeviceGroupRefused("unknown_prompt"))
    ));
    let unchanged = phone.step(&relay).await;
    assert!(matches!(
        unchanged.prompt_for_slot(&laptop.slot_hex()).unwrap().state,
        DeviceLinkPromptState::Comparing { .. }
    ));
}

/// Runs a second link, of `tablet` by `phone`, up to the commit: the tablet
/// waits for its Welcome. Returns the device group and the tablet's slot.
async fn link_tablet_until_commit(
    relay: &ScriptedPushRelayClient,
    phone: &mut Device,
    laptop: &mut Device,
    tablet: &mut Device,
) -> (GroupId, String) {
    let group = link(relay, phone, laptop, "Laptop").await;
    phone.step(relay).await;
    let slot = choose_link(relay, phone, tablet).await;
    tablet.op(DeviceLinkOp::ConfirmMatch).await;
    let joining = tablet.step(relay).await; // phone's confirm in, tablet's out
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
    (group, slot)
}

/// A later link's commit lands, but no relay takes its Welcome. The link
/// stays linking while that Welcome is published again; once it lands the
/// new device joins, and its first commit makes the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_commits_undelivered_welcome_is_published_again_until_it_lands() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;

    relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    let committed = phone.step(&relay).await; // tablet's confirm in: the commit
    assert_eq!(
        committed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking,
        "a link whose Welcome reached no relay is not linked"
    );
    assert!(
        phone
            .client
            .runtime
            .epoch_state(&group)
            .is_some_and(|state| !state.is_resolving_local_publish()),
        "the commit landed"
    );

    relay.allow_all_publish_kinds();
    // Past the redelivery backoff: the Welcome goes out again.
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + 10)
        .await;
    let landed = phone.step(&relay).await;
    assert_eq!(
        landed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    join_then_linked(&relay, &mut phone, &mut tablet).await;
    assert_eq!(tablet.trust(&group), Some(DeviceGroupTrust::Linked));
}

/// Date the failed attempts of the publishes `client` retains in `group` ten
/// seconds back, so the next drive retries them rather than waiting out the
/// five-second backoff of an unavailable relay.
fn make_retained_publish_due(client: &AppClient, group: &GroupId) {
    let attempted_ms = u64::try_from(crate::notifications::unix_now_ms()).unwrap() - 10_000;
    for mut fanout in client
        .runtime
        .session()
        .outbound_fanouts_for_group(group)
        .unwrap()
    {
        for index in fanout.outstanding_target_indexes() {
            let failure = fanout.target_failure(index).unwrap().clone();
            fanout.mark_attempt_started_at(index, attempted_ms).unwrap();
            fanout.record_target_failure(index, failure).unwrap();
        }
        client
            .runtime
            .session()
            .put_outbound_fanout(&fanout)
            .unwrap();
    }
}

/// A link commit whose publish fails before any relay takes it stays with
/// the runtime, which retries it. The link stays linking and the new device
/// gets no Welcome until the commit lands; then both devices are linked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_commit_that_failed_in_transit_links_once_it_lands() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;

    relay.fail_publishes_as_unavailable();
    let committed = phone.step(&relay).await; // tablet's confirm in: the commit
    relay.allow_publishes();
    assert_eq!(
        committed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    assert!(
        phone
            .client
            .runtime
            .epoch_state(&group)
            .is_some_and(|state| state.is_resolving_local_publish()),
        "the runtime keeps the commit to retry"
    );
    // Later drives publish no Welcome of the link while its commit waits.
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + 60)
        .await;
    let still_linking = phone.step(&relay).await;
    assert_eq!(
        still_linking.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    let waiting = tablet.step(&relay).await;
    assert_eq!(waiting.new_device, Some(NewDeviceLinkState::Joining));
    assert_eq!(
        tablet.trust(&group),
        Some(DeviceGroupTrust::AwaitingWelcome)
    );

    make_retained_publish_due(&phone.client, &group);
    let retried = phone
        .client
        .runtime
        .advance_convergence(&group)
        .await
        .unwrap();
    phone
        .client
        .observe_drained_session_events(&retried)
        .await
        .unwrap();
    let landed = phone.step(&relay).await;
    assert_eq!(
        landed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    join_then_linked(&relay, &mut phone, &mut tablet).await;
    assert_eq!(tablet.trust(&group), Some(DeviceGroupTrust::Linked));
}

/// A link the device group is too unsettled to commit waits as an approval,
/// retried while the new device waits for its Welcome. Not now is refused
/// for it too, so the approval is not dropped while the new device waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn not_now_is_refused_while_an_approval_waits() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;
    // A roster commit of the phone's own in flight leaves the device group
    // unsettled.
    relay.fail_publishes_as_unavailable();
    let _ = phone.client.rotate_key_package().await;
    assert!(
        phone
            .client
            .runtime
            .epoch_state(&group)
            .is_some_and(|state| state.is_resolving_local_publish()),
        "the phone's own commit is in flight"
    );

    let waiting = phone.step(&relay).await; // tablet's confirm in: no commit yet
    let prompt = waiting.prompt_for_slot(&slot).unwrap();
    assert_eq!(prompt.state, DeviceLinkPromptState::Linking);
    let refused = phone
        .client
        .device_link(DeviceLinkOp::Decline {
            prompt_id: prompt.prompt_id.clone(),
        })
        .await;
    assert!(matches!(
        refused,
        Err(AppError::DeviceGroupRefused("link_in_progress"))
    ));
    assert_eq!(
        phone
            .step(&relay)
            .await
            .prompt_for_slot(&slot)
            .unwrap()
            .state,
        DeviceLinkPromptState::Linking
    );
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Pending,
        "a waiting approval is not decided"
    );

    // The phone's own commit lands; the approval then commits the link, and
    // the tablet joins.
    relay.allow_publishes();
    make_retained_publish_due(&phone.client, &group);
    let retried = phone
        .client
        .runtime
        .advance_convergence(&group)
        .await
        .unwrap();
    phone
        .client
        .observe_drained_session_events(&retried)
        .await
        .unwrap();
    let committed = phone.step(&relay).await;
    assert_eq!(
        committed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );
    join_then_linked(&relay, &mut phone, &mut tablet).await;
    assert_eq!(tablet.trust(&group), Some(DeviceGroupTrust::Linked));
}

/// A retained link commit whose retry the relay refuses rolls back: the link
/// ends on both devices, and the new device never got a Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retained_link_commit_that_rolls_back_ends_the_link() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;

    relay.fail_publishes_as_unavailable();
    let committed = phone.step(&relay).await; // tablet's confirm in: the commit
    relay.allow_publishes();
    assert_eq!(
        committed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linking
    );

    relay.reject_next_publish();
    make_retained_publish_due(&phone.client, &group);
    let retried = phone
        .client
        .runtime
        .advance_convergence(&group)
        .await
        .unwrap();
    assert!(matches!(
        phone.client.observe_drained_session_events(&retried).await,
        Err(AppError::Publish(_))
    ));
    assert!(
        !phone
            .client
            .runtime
            .epoch_state(&group)
            .is_some_and(|state| state.is_resolving_local_publish()),
        "the refused retry rolled the commit back"
    );
    let failed = phone.step(&relay).await;
    assert_eq!(
        failed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        }
    );
    let ended = tablet.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::CannotLink
        })
    );
    assert_eq!(tablet.trust(&group), None);
}

/// A link commit the relay refused rolls back, so the link ends on both
/// devices and its record fails once the quiet roster has gone a whole
/// settlement window without it, since branch selection might still bring
/// the commit back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_link_commit_ends_the_link_on_both_devices() {
    let (relay, [mut phone, mut laptop, mut tablet]) =
        boxed(|| alice_devices_settling_after::<3>(1_500, None)).await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;

    relay.reject_next_publish();
    let failed = phone.step(&relay).await; // tablet's confirm in: the commit
    assert_eq!(
        failed.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        }
    );
    let ended = tablet.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::CannotLink
        })
    );
    assert_eq!(tablet.trust(&group), None);
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Pending
    );
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    phone.step(&relay).await;
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
}

/// A link is recorded before its commit. One whose device group was never
/// created, as after a crash between the two, fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_whose_device_group_never_existed_fails() {
    let (_relay, [mut phone]) = alice_devices::<1>().await;
    let (group_hex, slot_hex) = ("ab".repeat(16), "cd".repeat(32));
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    storage
        .record_device_link(&group_hex, &slot_hex, &"ef".repeat(32), &"12".repeat(32), 1)
        .unwrap();

    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds())
        .await;
    assert_eq!(
        storage
            .device_link(&group_hex, &slot_hex)
            .unwrap()
            .unwrap()
            .outcome,
        DeviceLinkOutcome::Failed
    );
}

/// A failing link whose Welcome cannot be withdrawn stays pending while that
/// Welcome's deadline may be ahead, so no failed link has a Welcome still
/// publishable. Once the new device's wait from `linked_at` is over, the
/// runtime refuses the Welcome anyway and the failure is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_link_waits_for_its_welcomes_withdrawal_until_its_deadline() {
    let (_relay, [mut phone]) = alice_devices::<1>().await;
    let (group_hex, slot_hex) = ("ab".repeat(16), "cd".repeat(32));
    let linked_at = crate::unix_now_seconds();
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    // A KeyPackage ref that cannot be read, so every withdrawal fails.
    storage
        .record_device_link(&group_hex, &slot_hex, "zz", &"12".repeat(32), linked_at)
        .unwrap();
    let outcome = || {
        storage
            .device_link(&group_hex, &slot_hex)
            .unwrap()
            .unwrap()
            .outcome
    };

    phone
        .client
        .drive_device_pairing_at(linked_at + WELCOME_WAIT_SECS - 1)
        .await;
    assert_eq!(outcome(), DeviceLinkOutcome::Pending);
    phone
        .client
        .drive_device_pairing_at(linked_at + WELCOME_WAIT_SECS)
        .await;
    assert_eq!(outcome(), DeviceLinkOutcome::Failed);
}

/// With device groups turned off, linking is refused and nothing runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linking_is_refused_without_device_groups() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    assert!(matches!(
        client.device_link(DeviceLinkOp::Start).await,
        Err(AppError::DeviceGroupRefused("pairing_unsupported"))
    ));
    assert!(!client.take_device_link_changed());
}

/// A client opens owing hosts one `DeviceLinkChanged`, since an open ends
/// any link in progress. After that, each change in linking as the device
/// shows it raises one, and a read or a delivery that changes nothing
/// raises none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_change_in_linking_is_announced_once() {
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [mut phone, mut laptop]) =
        boxed(|| alice_devices_settling_after::<2>(0, Some(&signer))).await;
    assert!(phone.client.take_device_link_changed());
    assert!(laptop.client.take_device_link_changed());
    phone.step(&relay).await;
    assert!(!phone.client.take_device_link_changed());

    laptop.op(DeviceLinkOp::Start).await;
    assert!(laptop.client.take_device_link_changed());
    laptop.op(DeviceLinkOp::Read).await;
    assert!(!laptop.client.take_device_link_changed());
    assert!(phone.client.take_device_link_activity_changed());
    let before_receipt = unix_now_seconds();
    let received = phone.step(&relay).await; // request in: a prompt
    let after_receipt = unix_now_seconds();
    assert!(phone.client.take_device_link_changed());
    assert!(phone.client.take_device_link_activity_changed());
    let signer_calls = signer.call_count();
    let publish_attempts = relay.attempted_event_ids().len();
    let activity = phone.client.device_link_activity().unwrap();
    let [attempt] = activity.as_slice() else {
        panic!("expected exactly one incoming attempt: {activity:?}");
    };
    assert_eq!(attempt.attempt_id, received.prompts[0].prompt_id);
    assert!((before_receipt..=after_receipt).contains(&attempt.received_at));
    assert_eq!(attempt.state, crate::DeviceLinkAttemptState::Pending);
    assert_eq!(phone.client.device_link_activity(), Some(activity.clone()));
    assert_eq!(signer.call_count(), signer_calls);
    assert_eq!(relay.attempted_event_ids().len(), publish_attempts);
    assert!(!phone.client.take_device_link_changed());
    assert!(!phone.client.take_device_link_activity_changed());
    laptop.step(&relay).await; // answer in: the code
    assert!(laptop.client.take_device_link_changed());
    laptop.step(&relay).await;
    assert!(!laptop.client.take_device_link_changed());
}

/// Link activity shows when this device read a request, by its own clock,
/// not the older time its sender stamped on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_activity_shows_when_this_device_read_a_delayed_request() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    phone.step(&relay).await;
    laptop.op(DeviceLinkOp::Start).await;
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    let read_at = unix_now_seconds() + 90;
    phone.client.drive_device_pairing_at(read_at).await;
    let shown = phone.op(DeviceLinkOp::Read).await;
    let [prompt] = shown.prompts.as_slice() else {
        panic!("expected exactly one prompt: {shown:?}");
    };
    // The interactive prompt keeps the sender's time, which expiry uses.
    assert!(prompt.requested_at < read_at);
    assert_eq!(
        phone.client.device_link_activity(),
        Some(vec![crate::DeviceLinkAttempt {
            attempt_id: prompt.prompt_id.clone(),
            received_at: read_at,
            state: crate::DeviceLinkAttemptState::Pending,
        }])
    );
}

/// A repair reset drops the requests link activity still shows, here the
/// link it made, and raises `DeviceLinkActivityChanged` so hosts read the
/// cleared list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_reset_announces_the_link_activity_it_clears() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    phone.step(&relay).await;
    let activity = phone.client.device_link_activity().unwrap();
    assert!(
        matches!(
            activity.as_slice(),
            [attempt] if attempt.state == crate::DeviceLinkAttemptState::Linked
        ),
        "{activity:?}"
    );
    phone.client.take_device_link_activity_changed();

    phone.op(DeviceLinkOp::ResetForRepair).await;
    assert!(phone.client.take_device_link_activity_changed());
    assert_eq!(phone.client.device_link_activity(), Some(Vec::new()));
}

/// A sign-in cancelled before it joined stays ended in link activity when
/// the next sign-in from the same device reuses its KeyPackage and links:
/// the roster's entry for that device is the later attempt's link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_attempt_stays_ended_when_the_next_one_links() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    phone.step(&relay).await;
    laptop.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await; // request in, answer out
    laptop.step(&relay).await; // answer in, reveal out
    let shown = phone.step(&relay).await; // reveal in: the code
    let (cancelled_id, _) = prompt_code(&shown, &laptop.slot_hex());
    laptop.op(DeviceLinkOp::Cancel).await;
    phone.step(&relay).await; // the cancel
    let activity = phone.client.device_link_activity().unwrap();
    let [cancelled] = activity.as_slice() else {
        panic!("expected the cancelled attempt alone: {activity:?}");
    };
    assert_eq!(cancelled.attempt_id, cancelled_id);
    assert!(
        matches!(cancelled.state, crate::DeviceLinkAttemptState::Ended { .. }),
        "{activity:?}"
    );

    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    phone.step(&relay).await;
    let activity = phone.client.device_link_activity().unwrap();
    let [first, second] = activity.as_slice() else {
        panic!("expected both attempts: {activity:?}");
    };
    assert_eq!(first, cancelled, "the cancelled attempt keeps its ending");
    assert_ne!(second.attempt_id, cancelled_id);
    assert_eq!(second.state, crate::DeviceLinkAttemptState::Linked);
}

/// A sibling that reads a cancel before its request misses the cancellation.
/// Once another sibling links the retry, the old attempt is no longer pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_read_before_its_request_does_not_leave_a_pending_link_notice() {
    use crate::DeviceLinkAttemptState;
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    phone.step(&relay).await;
    let start = relay.published_events.lock().unwrap().len();
    let earlier = unix_now_seconds().saturating_sub(1);
    boxed(|| tablet.client.device_link_at(DeviceLinkOp::Start, earlier))
        .await
        .unwrap();
    boxed(|| tablet.client.device_link_at(DeviceLinkOp::Cancel, earlier))
        .await
        .unwrap();
    let caught_up = {
        let events = relay.published_events.lock().unwrap();
        let wraps = events[start..]
            .iter()
            .enumerate()
            .filter(|(_, event)| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .map(|(index, _)| start + index - phone.cursor)
            .collect::<Vec<_>>();
        let [request, cancel] = wraps.as_slice() else {
            panic!("expected exactly the request and its cancel");
        };
        let mut caught_up = events[phone.cursor..].to_vec();
        caught_up.swap(*request, *cancel);
        phone.cursor = events.len();
        caught_up
    };
    boxed(|| super::canonical_membership::deliver_events(&mut phone.client, &caught_up)).await;
    let shown = phone.op(DeviceLinkOp::Read).await;
    let first_id = shown
        .prompt_for_slot(&tablet.slot_hex())
        .unwrap()
        .prompt_id
        .clone();
    let attempt = |phone: &Device, id: &str| {
        phone
            .client
            .device_link_activity()
            .unwrap()
            .into_iter()
            .find(|attempt| attempt.attempt_id == id)
            .map(|attempt| attempt.state)
    };
    assert_eq!(
        attempt(&phone, &first_id),
        Some(DeviceLinkAttemptState::Pending)
    );

    // The laptop reads the original request and cancel in order, and links
    // the retry. Deliver the Add and tablet's first commit to the phone
    // BEFORE the retry Request: the phone still knows only the cancelled
    // attempt, so it must NOT credit that attempt with `Linked`.
    laptop.step(&relay).await;
    let retry_start = relay.published_events.lock().unwrap().len();
    let slot = boxed(|| choose_link(&relay, &mut laptop, &mut tablet)).await;
    tablet.op(DeviceLinkOp::ConfirmMatch).await;
    tablet.step(&relay).await;
    laptop.step(&relay).await;
    join_then_linked(&relay, &mut laptop, &mut tablet).await;

    let (commits_only, retry_wraps) = {
        let events = relay.published_events.lock().unwrap();
        let slice = &events[retry_start..];
        let mut commits = Vec::new();
        let mut wraps = Vec::new();
        for event in slice {
            if event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP {
                wraps.push(event.clone());
            } else {
                commits.push(event.clone());
            }
        }
        phone.cursor = events.len();
        (commits, wraps)
    };
    boxed(|| super::canonical_membership::deliver_events(&mut phone.client, &commits_only)).await;
    let shown = phone.op(DeviceLinkOp::Read).await;
    assert!(matches!(
        shown
            .prompts
            .iter()
            .find(|prompt| prompt.prompt_id == first_id)
            .unwrap()
            .state,
        DeviceLinkPromptState::AddedElsewhere { .. }
    ));
    assert_ne!(
        attempt(&phone, &first_id),
        Some(DeviceLinkAttemptState::Linked),
        "commits arriving before the retry Request must not credit the cancelled attempt as Linked"
    );
    assert_eq!(
        attempt(&phone, &first_id),
        None,
        "slot-level Add evidence is omitted from per-attempt activity"
    );

    // Now deliver the retry Request and pairing wraps: the earlier attempt is
    // superseded, and the retry also has only slot-level evidence (not Linked).
    boxed(|| super::canonical_membership::deliver_events(&mut phone.client, &retry_wraps)).await;
    let shown = phone.op(DeviceLinkOp::Read).await;
    let second_id = shown.prompt_for_slot(&slot).unwrap().prompt_id.clone();
    assert_ne!(first_id, second_id);
    assert_eq!(
        attempt(&phone, &first_id),
        Some(DeviceLinkAttemptState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere,
        })
    );
    assert_ne!(
        attempt(&phone, &second_id),
        Some(DeviceLinkAttemptState::Linked)
    );

    // The retry's row, ended when the phone read the laptop's reveal, expires
    // on its own: the original attempt stays superseded without it.
    phone
        .client
        .drive_device_pairing_at(unix_now_seconds() + marmot_pairing::SESSION_TTL_SECS + 1)
        .await;
    let activity = phone.client.device_link_activity().unwrap();
    assert!(
        activity
            .iter()
            .all(|attempt| attempt.attempt_id != second_id),
        "the retry's row expired: {activity:?}"
    );
    assert_ne!(
        attempt(&phone, &first_id),
        Some(DeviceLinkAttemptState::Linked)
    );
}

/// Two requests for one KeyPackage stamped in the same second cannot be told
/// apart by arrival order. With the first's cancel missed, a catch-up in
/// either order credits the link to neither, never to the cancelled attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_second_retries_are_not_credited_by_arrival_order() {
    use crate::DeviceLinkAttemptState;
    for retry_first in [true, false] {
        let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
        link(&relay, &mut phone, &mut laptop, "Laptop").await;
        phone.step(&relay).await;
        let start = relay.published_events.lock().unwrap().len();
        let now = unix_now_seconds();
        boxed(|| tablet.client.device_link_at(DeviceLinkOp::Start, now))
            .await
            .unwrap();
        boxed(|| tablet.client.device_link_at(DeviceLinkOp::Cancel, now))
            .await
            .unwrap();
        boxed(|| tablet.client.device_link_at(DeviceLinkOp::Start, now))
            .await
            .unwrap();
        // The phone misses the cancel; the other two attempts reach it in
        // the order under test.
        let caught_up = {
            let events = relay.published_events.lock().unwrap();
            let wraps = events[start..]
                .iter()
                .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
                .cloned()
                .collect::<Vec<_>>();
            let [request, _cancel, retry] = wraps.as_slice() else {
                panic!("expected a request, its cancel and a retry");
            };
            phone.cursor = events.len();
            if retry_first {
                vec![retry.clone(), request.clone()]
            } else {
                vec![request.clone(), retry.clone()]
            }
        };
        boxed(|| super::canonical_membership::deliver_events(&mut phone.client, &caught_up)).await;
        let shown = phone.op(DeviceLinkOp::Read).await;
        let tablet_slot = tablet.slot_hex();
        let tablet_prompts: Vec<_> = shown
            .prompts
            .iter()
            .filter(|prompt| prompt.slot_id_hex.as_deref() == Some(tablet_slot.as_str()))
            .collect();
        let [first, second] = tablet_prompts.as_slice() else {
            panic!("expected both tablet requests: {shown:?}");
        };
        assert_eq!(first.requested_at, second.requested_at, "same sender time");
        let ids = [first.prompt_id.clone(), second.prompt_id.clone()];

        // The laptop reads everything in order and links the retry.
        laptop.step(&relay).await;
        tablet.step(&relay).await;
        let shown = laptop.step(&relay).await;
        let (prompt_id, _) = prompt_code(&shown, &tablet.slot_hex());
        laptop
            .op(DeviceLinkOp::Link {
                prompt_id,
                choices: DeviceLinkChoices::new("Tablet"),
            })
            .await;
        tablet.op(DeviceLinkOp::ConfirmMatch).await;
        tablet.step(&relay).await;
        laptop.step(&relay).await;
        join_then_linked(&relay, &mut laptop, &mut tablet).await;
        phone.step(&relay).await;
        let activity = phone.client.device_link_activity().unwrap();
        for id in ids {
            let state = activity
                .iter()
                .find(|attempt| attempt.attempt_id == id)
                .map(|attempt| attempt.state);
            assert_ne!(
                state,
                Some(DeviceLinkAttemptState::Linked),
                "retry_first={retry_first}: {activity:?}"
            );
        }
    }
}

/// A device that is already linked can ask to move. A sibling in its old
/// device group lists its slot already, but that Add is its old link: the
/// request is not linked before the destination approves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_request_is_not_credited_with_the_devices_old_link() {
    use crate::DeviceLinkAttemptState;
    let (relay, [mut original, mut moving, _destination]) = alice_devices::<3>().await;
    link(&relay, &mut original, &mut moving, "Moving").await;
    original.step(&relay).await;
    published_key_package(&mut moving.client, &relay).await;
    moving.op(DeviceLinkOp::Start).await;
    let shown = original.step(&relay).await;
    let request = shown.prompts.last().unwrap();
    assert!(
        matches!(request.state, DeviceLinkPromptState::AddedElsewhere { .. }),
        "the old roster entry matches the request: {request:?}"
    );
    let activity = original.client.device_link_activity().unwrap();
    let attempt = activity
        .iter()
        .find(|attempt| attempt.attempt_id == request.prompt_id)
        .unwrap();
    assert_eq!(
        attempt.state,
        DeviceLinkAttemptState::Pending,
        "{activity:?}"
    );
}

/// A reconnect drops the client whose pairing sessions link activity lists.
/// Until the reopened client publishes its own, the activity reads as
/// unavailable and hosts are told, while the account's other answers still
/// read from the versions the dropped client published.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_reconnect_withdraws_the_link_activity_of_the_client_it_drops() {
    let (relay, [phone, mut laptop]) = alice_devices::<2>().await;
    let Device {
        _dir, app, client, ..
    } = phone;
    drop(client);
    let account_id_hex = app.account_home().account("alice").unwrap().account_id_hex;
    let runtime = MarmotAppRuntime::new(app.clone());
    boxed(|| runtime.reconcile_accounts()).await.unwrap();
    boxed(|| crate::worker_fences::worker_startup_finished(&runtime, "alice"))
        .await
        .unwrap();

    let before_request = relay.published_event_ids().len();
    laptop.op(DeviceLinkOp::Start).await;
    let request = relay.published_events.lock().unwrap()[before_request..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("the laptop publishes a pairing Request")
        .clone();
    let mut events = runtime.subscribe();
    let activity_changed = |event: &MarmotAppEvent| {
        matches!(event, MarmotAppEvent::DeviceLinkActivityChanged {
            account_id_hex: changed, ..
        } if *changed == account_id_hex)
    };
    app.inner
        .relay_plane
        .route_account_delivery_for_test(cgka_traits::TransportDelivery {
            account_id: MemberId::new(hex::decode(&account_id_hex).unwrap()),
            group_id_hint: None,
            message: request.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        });
    // The worker publishes A before it announces a change.
    let pending = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(event) if activity_changed(&event) => {
                    if let Some(attempts) = runtime.device_link_activity("alice").await.unwrap()
                        && !attempts.is_empty()
                    {
                        return attempts;
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before the request")
                }
            }
        }
    })
    .await
    .expect("the worker publishes the incoming request");
    assert!(
        matches!(
            pending.as_slice(),
            [attempt] if attempt.state == crate::DeviceLinkAttemptState::Pending
        ),
        "{pending:?}"
    );
    let quarantined = runtime.quarantined_groups("alice").await.unwrap();
    let maintenance = runtime
        .key_package_maintenance_status("alice")
        .await
        .unwrap();

    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    tokio::time::timeout(Duration::from_secs(15), async {
        let (mut failed, mut announced) = (false, false);
        while !(failed && announced) {
            match events.recv().await {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.message.starts_with("runtime receive failed") =>
                {
                    failed = true;
                }
                // The receive failure is reported before the client goes.
                Ok(event) if failed && activity_changed(&event) => announced = true,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before the reconnect")
                }
            }
        }
    })
    .await
    .expect("the failed receive drops the client and announces its activity gone");
    // Inside the reconnect's backoff, with no client: these read A alone. A
    // read that waited for the worker instead would let the reopened client
    // publish its own activity before the last read below.
    let quarantined_now = runtime.quarantined_groups("alice").await.unwrap();
    let maintenance_now = runtime
        .key_package_maintenance_status("alice")
        .await
        .unwrap();
    let activity = runtime.device_link_activity("alice").await.unwrap();
    assert_eq!(activity, None, "the dropped client's requests are gone");
    assert_eq!(quarantined_now, quarantined);
    assert_eq!(maintenance_now, maintenance);

    // Advance the paused clock past the initial 2s + jitter reconnect backoff
    // so the worker reopens only after the backoff assertions above finish.
    tokio::time::advance(Duration::from_secs(5)).await;

    // The reopened client publishes its own activity, and hosts are told.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(event) if activity_changed(&event) => return,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before the reopen")
                }
            }
        }
    })
    .await
    .expect("the reopened client announces its activity");
    assert!(
        runtime
            .device_link_activity("alice")
            .await
            .unwrap()
            .is_some()
    );
    boxed(|| runtime.shutdown()).await;
}

/// An external signer can leave the Answer pending while the host needs
/// to show the incoming request. The activity notice and its read must
/// already work, while `DeviceLinkChanged`, which sends hosts to the
/// interactive snapshot on this same worker, waits for the flush.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incoming_link_activity_is_published_while_its_answer_waits_for_the_signer() {
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [phone, mut laptop]) =
        boxed(|| alice_devices_settling_after::<2>(0, Some(&signer))).await;
    let Device {
        _dir, app, client, ..
    } = phone;
    let account_label = client.state.label.clone();
    drop(client);
    let account_id_hex = signer.keys.public_key().to_hex();
    let runtime = MarmotAppRuntime::new(app.clone());
    boxed(|| runtime.reconcile_accounts()).await.unwrap();
    boxed(|| crate::worker_fences::worker_startup_finished(&runtime, &account_label))
        .await
        .unwrap();
    // Establish the initial interactive view and let the worker finish its
    // change notifications before subscribing for the incoming request.
    let initial = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    assert!(initial.prompts.is_empty());
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    assert_eq!(
        runtime.device_link_activity(&account_label).await.unwrap(),
        Some(Vec::new())
    );

    let before_request = relay.published_event_ids().len();
    laptop.op(DeviceLinkOp::Start).await;
    let request = relay.published_events.lock().unwrap()[before_request..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("the laptop publishes a pairing Request")
        .clone();
    let inbound = transport_nostr_adapter::pairing::unwrap_pairing_message(
        Arc::new(signer.keys.clone()),
        &request,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        inbound.message,
        marmot_pairing::PairingMessage::Request(_)
    ));

    let mut events = runtime.subscribe();
    let hold = signer.hold_next_pairing_answer();
    let before_receipt = unix_now_seconds();
    app.inner
        .relay_plane
        .route_account_delivery_for_test(cgka_traits::TransportDelivery {
            account_id: MemberId::new(hex::decode(&account_id_hex).unwrap()),
            group_id_hint: None,
            message: request.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        });
    tokio::time::timeout(Duration::from_secs(15), hold.entered.notified())
        .await
        .expect("the worker begins wrapping the Answer");

    let after_receipt = unix_now_seconds();
    let early: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    let activity_announced = early.iter().any(|event| {
        matches!(event, MarmotAppEvent::DeviceLinkActivityChanged {
            account_id_hex: changed, account_label: label,
        } if *changed == account_id_hex && *label == account_label)
    });
    let link_announced_early = early
        .iter()
        .any(|event| matches!(event, MarmotAppEvent::DeviceLinkChanged { .. }));
    let call_counts = || {
        (
            signer.call_count(),
            relay.attempted_events.lock().unwrap().len(),
            relay
                .directory_read_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            relay.subscription_attempts.lock().unwrap().len(),
        )
    };
    let before_reads = call_counts();
    let reads = tokio::time::timeout(Duration::from_secs(5), async {
        let first = runtime.device_link_activity(&account_label).await.unwrap();
        let second = runtime.device_link_activity(&account_label).await.unwrap();
        (first, second)
    })
    .await;
    let after_reads = call_counts();
    hold.release.notify_one();
    // The interactive invalidation follows the flush.
    let link_announced_after_flush = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::DeviceLinkChanged {
                    account_id_hex: changed,
                    ..
                }) if changed == account_id_hex => return true,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return false,
            }
        }
    })
    .await;
    boxed(|| runtime.shutdown()).await;

    assert!(
        activity_announced,
        "the activity notice must arrive before the signer answers: {early:?}"
    );
    assert!(
        !link_announced_early,
        "DeviceLinkChanged must wait for the flush: {early:?}"
    );
    assert_eq!(
        link_announced_after_flush,
        Ok(true),
        "DeviceLinkChanged must follow the flush"
    );
    let (first, second) = reads.expect("activity reads complete while the signer waits");
    assert_eq!(first, second);
    let attempts = first.expect("the worker's activity is available");
    let [attempt] = attempts.as_slice() else {
        panic!("expected exactly one incoming attempt");
    };
    assert!(!attempt.attempt_id.is_empty());
    assert!((before_receipt..=after_receipt).contains(&attempt.received_at));
    assert_eq!(attempt.state, crate::DeviceLinkAttemptState::Pending);
    assert_eq!(before_reads, after_reads);
    let answered = laptop.step(&relay).await;
    assert!(matches!(
        answered.new_device,
        Some(NewDeviceLinkState::Comparing { .. })
    ));
}

/// A validated incoming request must publish `DeviceLinkActivityChanged` before
/// `decide_device_links` awaits removal of an unrelated failed link on the
/// relay, while `DeviceLinkChanged` waits for the drive to finish.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn incoming_link_activity_is_published_before_failed_link_removal_publish() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    // Link laptop into phone's device group without laptop joining, then record
    // laptop's link as Failed so `decide_device_links` will publish a removal
    // commit on the next drive.
    let laptop_slot = boxed(|| choose_link(&relay, &mut phone, &mut laptop)).await;
    laptop.op(DeviceLinkOp::ConfirmMatch).await;
    laptop.step(&relay).await;
    phone.step(&relay).await;
    let group_id = phone.client.trusted_device_group().unwrap().unwrap();
    let group_id_hex = hex::encode(group_id.as_slice());
    let failed_record = link_record(&phone, &group_id, &laptop_slot);
    assert_eq!(failed_record.outcome, DeviceLinkOutcome::Pending);

    let Device {
        _dir, app, client, ..
    } = phone;
    let account_label = client.state.label.clone();
    drop(client);
    let account_id_hex = app
        .account_home()
        .account(&account_label)
        .unwrap()
        .account_id_hex;
    let runtime = MarmotAppRuntime::new(app.clone());
    boxed(|| runtime.reconcile_accounts()).await.unwrap();
    boxed(|| crate::worker_fences::worker_startup_finished(&runtime, &account_label))
        .await
        .unwrap();
    let initial = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    assert!(initial.prompts.is_empty());
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Prepare tablet's Request BEFORE flipping laptop's link to Failed so
    // nothing can trigger removal before the Request is routed.
    let before_request = relay.published_events.lock().unwrap().len();
    tablet.op(DeviceLinkOp::Start).await;
    let request = relay.published_events.lock().unwrap()[before_request..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("the tablet publishes a pairing Request")
        .clone();

    // Flip the older link to Failed, hold its kind-445 removal publish, and
    // immediately route tablet's Request so the same drive validates the new
    // request and then blocks inside `decide_device_links` on the removal.
    let app_storage = app.account_storage(&account_label).unwrap();
    assert!(
        app_storage
            .app_storage()
            .decide_device_link(
                &failed_record.group_id_hex,
                &failed_record.slot_hex,
                DeviceLinkOutcome::Failed,
                unix_now_seconds(),
            )
            .unwrap()
    );
    app_storage
        .app_storage()
        .mark_device_link_welcome_withdrawn(&failed_record.group_id_hex, &failed_record.slot_hex)
        .unwrap();
    let (removal_entered, removal_release) = relay.hold_next_publish_of_kind(445);

    let mut events = runtime.subscribe();
    app.inner
        .relay_plane
        .route_account_delivery_for_test(cgka_traits::TransportDelivery {
            account_id: MemberId::new(hex::decode(&account_id_hex).unwrap()),
            group_id_hint: None,
            message: request.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        });

    tokio::time::timeout(Duration::from_secs(15), removal_entered.notified())
        .await
        .expect("decide_device_links enters removal publish for the older failed link");

    let early: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    let activity_announced = early.iter().any(|event| {
        matches!(event, MarmotAppEvent::DeviceLinkActivityChanged {
            account_id_hex: changed, account_label: label,
        } if *changed == account_id_hex && *label == account_label)
    });
    let link_announced_early = early
        .iter()
        .any(|event| matches!(event, MarmotAppEvent::DeviceLinkChanged { .. }));
    let activity_during_hold = runtime.device_link_activity(&account_label).await.unwrap();

    removal_release.notify_one();
    let link_announced_after = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::DeviceLinkChanged {
                    account_id_hex: changed,
                    ..
                }) if changed == account_id_hex => return true,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return false,
            }
        }
    })
    .await;
    let snapshot_after = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    boxed(|| runtime.shutdown()).await;

    assert!(
        activity_announced,
        "DeviceLinkActivityChanged must fire before settlement removal I/O ({group_id_hex}): early={early:?}, activity_during_hold={activity_during_hold:?}, link_after={link_announced_after:?}, snapshot_after={snapshot_after:?}"
    );
    assert!(
        !link_announced_early,
        "DeviceLinkChanged must wait for the drive to finish: {early:?}"
    );
    assert_eq!(link_announced_after, Ok(true));
    let attempts = activity_during_hold.expect("activity available during removal hold");
    assert!(
        attempts
            .iter()
            .any(|attempt| attempt.state == crate::DeviceLinkAttemptState::Pending),
        "new validated request must be visible as Pending while removal publish waits: {attempts:?}"
    );
}

/// An unanswered incoming request expiring on the scheduled `DevicePairing`
/// timer (with an empty outbox and no command or delivery) must still emit
/// `DeviceLinkActivityChanged` and update the passive view to `TimedOut`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_unanswered_request_expiring_on_the_timer_emits_device_link_activity_changed() {
    let (relay, [phone, mut laptop]) = alice_devices::<2>().await;
    let Device {
        _dir, app, client, ..
    } = phone;
    let account_label = client.state.label.clone();
    drop(client);
    let account_id_hex = app
        .account_home()
        .account(&account_label)
        .unwrap()
        .account_id_hex;
    let runtime = MarmotAppRuntime::new(app.clone());
    boxed(|| runtime.reconcile_accounts()).await.unwrap();
    boxed(|| crate::worker_fences::worker_startup_finished(&runtime, &account_label))
        .await
        .unwrap();

    // Stamp the request ~2 seconds before REQUEST_TTL_SECS and remove all
    // KeyPackages from the relay so phone cannot answer it (keeping the outbox
    // empty) while wall-clock expiry fires quickly.
    let before_request = relay.published_events.lock().unwrap().len();
    let near_expiry = unix_now_seconds().saturating_sub(marmot_pairing::REQUEST_TTL_SECS - 2);
    boxed(|| {
        laptop
            .client
            .device_link_at(DeviceLinkOp::Start, near_expiry)
    })
    .await
    .unwrap();
    let request = relay.published_events.lock().unwrap()[before_request..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("the laptop publishes a pairing Request")
        .clone();
    relay
        .published_events
        .lock()
        .unwrap()
        .retain(|event| event.kind != 443 && event.kind != 30443);

    let mut events = runtime.subscribe();
    let activity_changed = |event: &MarmotAppEvent| {
        matches!(event, MarmotAppEvent::DeviceLinkActivityChanged {
            account_id_hex: changed, ..
        } if *changed == account_id_hex)
    };
    app.inner
        .relay_plane
        .route_account_delivery_for_test(cgka_traits::TransportDelivery {
            account_id: MemberId::new(hex::decode(&account_id_hex).unwrap()),
            group_id_hint: None,
            message: request.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        });

    let pending = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(event) if activity_changed(&event) => {
                    if let Some(attempts) =
                        runtime.device_link_activity(&account_label).await.unwrap()
                        && !attempts.is_empty()
                    {
                        return attempts;
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before Pending")
                }
            }
        }
    })
    .await
    .expect("worker publishes Pending for the incoming request");
    assert!(
        matches!(
            pending.as_slice(),
            [attempt] if attempt.state == crate::DeviceLinkAttemptState::Pending
        ),
        "{pending:?}"
    );
    // Let the initial delivery finish flushing its Answer so the outbox is
    // empty before the timer fires.
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    while events.try_recv().is_ok() {}

    // Wait for wall clock to cross `near_expiry + REQUEST_TTL_SECS`, then
    // advance the paused Tokio clock past `RETRY_WHILE_OWED` so only the
    // scheduled `DevicePairing` timer runs (no command, no delivery).
    let expiry_at = near_expiry.saturating_add(marmot_pairing::REQUEST_TTL_SECS);
    while unix_now_seconds() <= expiry_at {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(20)).await;

    let expired = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(event) if activity_changed(&event) => {
                    return runtime.device_link_activity(&account_label).await.unwrap();
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before timer expiry notice")
                }
            }
        }
    })
    .await;
    let activity_now = runtime.device_link_activity(&account_label).await.unwrap();
    let snapshot_now = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    boxed(|| runtime.shutdown()).await;

    let expired = expired.unwrap_or_else(|_| {
        panic!(
            "timer expiry emits DeviceLinkActivityChanged without a command or delivery: activity={activity_now:?}, snapshot={snapshot_now:?}"
        )
    });

    let attempts = expired.expect("activity remains available after timer expiry");
    assert!(
        matches!(
            attempts.as_slice(),
            [attempt]
                if attempt.state
                    == crate::DeviceLinkAttemptState::Ended {
                        reason: DeviceLinkEndReason::TimedOut,
                    }
        ),
        "{attempts:?}"
    );
}

/// The runtime announces linking when the account's worker opens, and after
/// a link starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_runtime_announces_linking() {
    let (_relay, [phone]) = alice_devices::<1>().await;
    let Device {
        _dir, app, client, ..
    } = phone;
    drop(client);
    let account_id_hex = app.account_home().account("alice").unwrap().account_id_hex;
    let runtime = MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    next_device_link_changed(&mut events, &account_id_hex).await;
    assert_eq!(
        runtime.device_link_activity("alice").await.unwrap(),
        Some(Vec::new())
    );

    let started = runtime.start_device_link("alice").await.unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    next_device_link_changed(&mut events, &account_id_hex).await;
    runtime.shutdown().await;
}

/// Waits for the account's next `DeviceLinkChanged`.
async fn next_device_link_changed(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_id_hex: &str,
) {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::DeviceLinkChanged {
                    account_id_hex: changed,
                    account_label,
                }) if changed == account_id_hex && account_label == "alice" => break,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("DeviceLinkChanged");
}

async fn send_pq_pairing_request_and_assert_refusal(
    phone: &mut Device,
    relay: &ScriptedPushRelayClient,
    slot_byte: u8,
    paired_with_primary: bool,
    expected: DeviceLinkPromptState,
) {
    let account = phone.app.account_home().account("alice").unwrap();
    let account_bytes: [u8; 32] = hex::decode(&account.account_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner> =
        Arc::new(phone.app.account_home().load_signing_keys("alice").unwrap());
    let (prompt_slot, event_id, kp_ref) = if paired_with_primary {
        let (d_primary, _d_s, _pq_kp, event_id, kp_ref) =
            super::device_group::publish_paired_pq_key_package_events(
                &phone.app, "alice", relay, slot_byte,
            );
        (d_primary, event_id, kp_ref)
    } else {
        let (_pq_kp, event_id, kp_ref) = super::device_group::publish_pq_key_package_event(
            &phone.app, "alice", relay, slot_byte,
        );
        ([slot_byte; 32], event_id, kp_ref)
    };
    let now = unix_now_seconds();
    let (mut new_pairing, request) = marmot_pairing::NewDevicePairing::start(
        marmot_pairing::AccountKey::new(account_bytes),
        marmot_pairing::KeyPackageEventId::new(event_id),
        marmot_pairing::KeyPackageRef::new(kp_ref).unwrap(),
        now,
    );
    let request_event = transport_nostr_adapter::pairing::wrap_pairing_message(
        signer.clone(),
        &marmot_pairing::PairingMessage::Request(request),
        now,
    )
    .await
    .unwrap();
    relay.published_events.lock().unwrap().push(request_event);
    let before_len = relay.published_events.lock().unwrap().len();

    let snap = phone.step(relay).await;
    let slot_hex = hex::encode(prompt_slot);
    let prompt = snap
        .prompt_for_slot(&slot_hex)
        .expect("prompt for PQ sign-in");
    assert_eq!(prompt.state, expected);

    let outbound: Vec<NostrTransportEvent> =
        relay.published_events.lock().unwrap()[before_len..].to_vec();
    let mut saw_cancel = false;
    for event in &outbound {
        if let Some(inbound) =
            transport_nostr_adapter::pairing::unwrap_pairing_message(signer.clone(), event)
                .await
                .unwrap()
        {
            if let marmot_pairing::PairingMessage::Cancel(ref cancel) = inbound.message
                && cancel.session_id == *new_pairing.session_id()
            {
                assert_eq!(cancel.reason, marmot_pairing::CancelReason::CannotLink);
                saw_cancel = true;
            }
            let _ = new_pairing.receive(&inbound.message, unix_now_seconds());
        }
    }
    assert!(saw_cancel, "expected Cancel(cannot_link) on relay");
    assert_eq!(
        new_pairing.end_reason(),
        Some(&marmot_pairing::EndReason::Cancelled(
            marmot_pairing::CancelReason::CannotLink,
        ))
    );
}

fn cannot_link(missing: &[&str]) -> DeviceLinkPromptState {
    DeviceLinkPromptState::CannotLink {
        missing: missing.iter().map(|m| (*m).to_owned()).collect(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_refuses_unsupported_ciphersuite_before_answering() {
    // Classical pin: the subject is a phone without `0x0020`.
    let (relay, [mut phone]) = classical_alice_devices::<1>().await;
    send_pq_pairing_request_and_assert_refusal(
        &mut phone,
        &relay,
        0xa1,
        true,
        // A device without the sign-in's post-quantum suite names itself as
        // the one to update (mdk#4237).
        DeviceLinkPromptState::UpdateThisDevice,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_refuses_ciphersuite_mismatch_with_existing_device_group() {
    // Classical pin: the subject is a classical device group refusing a
    // post-quantum sign-in.
    let (relay, [mut phone, mut laptop]) = classical_alice_devices::<2>().await;
    let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    send_pq_pairing_request_and_assert_refusal(
        &mut phone,
        &relay,
        0xa2,
        true,
        // The hand-built KeyPackage carries only `0x8009`; the device group
        // the phone founded requires `0x8011` too.
        cannot_link(&["mls_ciphersuite:0x0001", "app_component:0x8011"]),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_completes_pq_device_group_from_derived_slot_and_refuses_unpaired() {
    const PQ_SUITE: u16 = 0x0020;

    let phone_dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(phone_dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let cfg = MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_device_groups(true)
        .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]);
    let phone_app =
        MarmotApp::with_relay_and_config(phone_dir.path(), "wss://relay.example", cfg.clone())
            .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&phone_app, &alice_id, "wss://relay.example");

    let phone_client = match boxed(|| phone_app.client("alice")).await {
        Ok(client) => client,
        Err(error) => {
            assert!(
                matches!(
                    error.as_engine_error(),
                    Some(cgka_traits::error::EngineError::UnsupportedCiphersuite {
                        got: PQ_SUITE,
                        ..
                    })
                ),
                "unexpected error without pq-ciphersuites-experimental: {error:?}"
            );
            return;
        }
    };
    let mut phone = Device {
        _dir: phone_dir,
        app: phone_app,
        client: phone_client,
        cursor: 0,
    };
    boxed(|| published_key_package(&mut phone.client, &relay)).await;

    // 1. An unpaired 0x0020 secondary slot with no matching 0x0001 primary
    // KeyPackage must fail closed with `primary_key_package_slot` + Cancel.
    send_pq_pairing_request_and_assert_refusal(
        &mut phone,
        &relay,
        0xa3,
        false,
        // The hand-built KeyPackage lacks the v3 proof a post-quantum device
        // group requires (`0x8011`), and the prompt names every gap.
        cannot_link(&["app_component:0x8011", "primary_key_package_slot"]),
    )
    .await;

    // 2. Paired (d_primary, d_s) 0x0020 KeyPackage links through pairing
    // (Confirm carrying Phone's 1,312B ML-DSA-44 signature_key), founds a
    // 0x0020 device group keyed by d_primary, admits Laptop's Welcome, and
    // marks the link Linked once Laptop's ML-DSA-44-tagged commit lands.
    let laptop_dir = tempfile::tempdir().unwrap();
    AccountHome::open(laptop_dir.path())
        .import_account("alice", &secret)
        .unwrap();
    let laptop_app2 = MarmotApp::with_relay_and_config(
        laptop_dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]),
    )
    .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&laptop_app2, &alice_id, "wss://relay.example");
    let laptop_client = boxed(|| laptop_app2.client("alice")).await.unwrap();
    let mut laptop = Device {
        _dir: laptop_dir,
        app: laptop_app2,
        client: laptop_client,
        cursor: 0,
    };
    // The laptop's own `0x0020` KeyPackage, in its derived suite slot: one
    // minted beside it would race it for that slot (#3973).
    let pq_kp = boxed(|| published_key_package(&mut laptop.client, &relay)).await;
    assert_eq!(
        marmot_session::key_package_metadata(&pq_kp)
            .unwrap()
            .ciphersuite,
        PQ_SUITE
    );
    let d_primary_hex = laptop.slot_hex();
    let d_primary: [u8; 32] = hex::decode(&d_primary_hex).unwrap().try_into().unwrap();
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);
    let pq_event_id: [u8; 32] = pq_kp
        .source
        .as_ref()
        .unwrap()
        .event_id
        .as_slice()
        .try_into()
        .unwrap();
    let pq_kp_ref = hex::decode(
        marmot_session::key_package_metadata(&pq_kp)
            .unwrap()
            .key_package_ref_hex,
    )
    .unwrap();

    let account = phone.app.account_home().account("alice").unwrap();
    let account_bytes: [u8; 32] = hex::decode(&account.account_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner> =
        Arc::new(phone.app.account_home().load_signing_keys("alice").unwrap());
    let now = unix_now_seconds();
    let (mut new_pairing, request) = marmot_pairing::NewDevicePairing::start(
        marmot_pairing::AccountKey::new(account_bytes),
        marmot_pairing::KeyPackageEventId::new(pq_event_id),
        marmot_pairing::KeyPackageRef::new(pq_kp_ref).unwrap(),
        now,
    );
    let req_event = transport_nostr_adapter::pairing::wrap_pairing_message(
        signer.clone(),
        &marmot_pairing::PairingMessage::Request(request),
        now,
    )
    .await
    .unwrap();
    relay.published_events.lock().unwrap().push(req_event);
    let after_req_len = relay.published_events.lock().unwrap().len();

    let snap_answer = phone.step(&relay).await;
    let prompt_id = snap_answer
        .prompt_for_slot(&d_primary_hex)
        .expect("paired PQ prompt must use canonical primary slot")
        .prompt_id
        .clone();

    // Feed Phone's Answer to NewDevicePairing -> sends Reveal.
    let answer_events: Vec<NostrTransportEvent> =
        relay.published_events.lock().unwrap()[after_req_len..].to_vec();
    let mut reveal_opt = None;
    for event in &answer_events {
        if let Some(inbound) =
            transport_nostr_adapter::pairing::unwrap_pairing_message(signer.clone(), event)
                .await
                .unwrap()
            && let marmot_pairing::NewDeviceEvent::Reveal(reveal) =
                new_pairing.receive(&inbound.message, unix_now_seconds())
        {
            reveal_opt = Some(reveal);
        }
    }
    let reveal = reveal_opt.expect("CodeReady with Reveal");
    let reveal_event = transport_nostr_adapter::pairing::wrap_pairing_message(
        signer.clone(),
        &marmot_pairing::PairingMessage::Reveal(reveal),
        unix_now_seconds(),
    )
    .await
    .unwrap();
    relay.published_events.lock().unwrap().push(reveal_event);
    let _ = phone.step(&relay).await;

    // Phone approves link -> sends Confirm with Phone's 1,312B ML-DSA-44 signature key.
    let before_confirm_len = relay.published_events.lock().unwrap().len();
    let _ = phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("PQ Laptop"),
        })
        .await;
    let confirm_events: Vec<NostrTransportEvent> =
        relay.published_events.lock().unwrap()[before_confirm_len..].to_vec();
    for event in &confirm_events {
        if let Some(inbound) =
            transport_nostr_adapter::pairing::unwrap_pairing_message(signer.clone(), event)
                .await
                .unwrap()
        {
            let _ = new_pairing.receive(&inbound.message, unix_now_seconds());
        }
    }
    let (new_confirm, confirmed_link) = match new_pairing
        .confirm_match(unix_now_seconds())
        .expect("confirm_match after existing Confirm")
    {
        marmot_pairing::NewDeviceConfirmation::Linked { confirm, link } => (confirm, link),
        other => panic!("expected Linked, got {other:?}"),
    };
    assert_eq!(confirmed_link.welcome_sender_key.as_slice().len(), 1312);
    laptop
        .client
        .dev_record_confirmed_device_link(crate::client::device_group::ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(confirmed_link.key_package_event_id.as_bytes()),
            key_package_ref_hex: hex::encode(confirmed_link.key_package_ref.as_slice()),
            device_group_id: confirmed_link.device_group_id.clone(),
            welcome_sender_key: confirmed_link.welcome_sender_key.as_slice().to_vec(),
        })
        .unwrap();
    let new_confirm_event = transport_nostr_adapter::pairing::wrap_pairing_message(
        signer,
        &marmot_pairing::PairingMessage::Confirm(new_confirm),
        unix_now_seconds(),
    )
    .await
    .unwrap();
    relay
        .published_events
        .lock()
        .unwrap()
        .push(new_confirm_event);

    // Phone receives NewDevice's Confirm, founds 0x0020 device group, and sends Welcome.
    let _ = phone.step(&relay).await;
    let group = phone.client.trusted_device_group().unwrap().unwrap();
    assert_eq!(
        phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        PQ_SUITE
    );
    let roster = phone.roster(&group);
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));

    // Laptop joins Welcome, commits first ML-DSA-44-tagged UpdatePath, and Phone marks Linked.
    let _ = laptop.step(&relay).await;
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    assert_eq!(
        laptop.client.runtime.group_ciphersuite_id(&group).unwrap(),
        PQ_SUITE
    );
    let final_snap = phone.step(&relay).await;
    assert_eq!(
        final_snap.prompt_for_slot(&d_primary_hex).unwrap().state,
        DeviceLinkPromptState::Linked
    );
}

/// Two devices on the shipped default found their device group on the
/// post-quantum suite (#3973).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_config_device_pairing_selects_post_quantum_ciphersuite() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    assert_eq!(
        phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        0x0020
    );
    assert_eq!(
        laptop.client.runtime.group_ciphersuite_id(&group).unwrap(),
        0x0020
    );
}

/// A new account for Alice: its directory, account id and secret key.
#[cfg(feature = "pq-ciphersuites-experimental")]
fn new_alice_account() -> (tempfile::TempDir, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    (dir, alice_id, secret)
}

#[cfg(feature = "pq-ciphersuites-experimental")]
async fn multi_suite_alice_device(
    relay: &Arc<ScriptedPushRelayClient>,
    dir: tempfile::TempDir,
    alice_id: &str,
    secret: Option<&str>,
    supported_ciphersuites: &[u16],
) -> Device {
    if let Some(secret) = secret {
        AccountHome::open(dir.path())
            .import_account("alice", secret)
            .unwrap();
    } else {
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
    }
    open_alice_device(relay, dir, alice_id, supported_ciphersuites).await
}

/// Open Alice's account in `dir`, configured for `supported_ciphersuites`,
/// and publish its KeyPackages.
#[cfg(feature = "pq-ciphersuites-experimental")]
async fn open_alice_device(
    relay: &Arc<ScriptedPushRelayClient>,
    dir: tempfile::TempDir,
    alice_id: &str,
    supported_ciphersuites: &[u16],
) -> Device {
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites(supported_ciphersuites.iter().copied()),
    )
    .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, alice_id, "wss://relay.example");
    let mut client = boxed(|| app.client("alice")).await.unwrap();
    boxed(|| client.run_due_maintenance()).await.unwrap();
    Device {
        _dir: dir,
        app,
        client,
        cursor: 0,
    }
}

/// Once post-quantum is enabled, a first link founds the device group at
/// `0x0020` and requires the whole device-group profile: the v3 account proof
/// (`0x8011`), account-devices (`0x800d`) and the roster (`0x800e`)
/// (mdk#4237, marmot#562 §1).
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_founds_pq_device_group_from_start() {
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    };
    const PQ_SUITE: u16 = 0x0020;

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let both = [cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE];
    let mut phone = open_alice_device(&relay, phone_dir, &alice_id, &both).await;
    let mut laptop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &both,
    )
    .await;

    let group = link(&relay, &mut phone, &mut laptop, "PQ Laptop").await;
    for device in [&phone, &laptop] {
        assert_eq!(
            device.client.runtime.group_ciphersuite_id(&group).unwrap(),
            PQ_SUITE
        );
        let required = device
            .client
            .runtime
            .session()
            .group_record(&group)
            .unwrap()
            .required_capabilities
            .app_components;
        for component in [
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ACCOUNT_DEVICES_COMPONENT_ID,
            DEVICE_ROSTER_COMPONENT_ID,
        ] {
            assert!(required.contains(component), "requires {component:#06x}");
        }
    }
}

/// A post-quantum device founds no classical device group: a sign-in that
/// offers only a `0x0001` KeyPackage is told to update, and the refusal
/// creates no group and leaves that KeyPackage unused (mdk#4237).
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_first_link_refuses_a_classical_only_sign_in_and_names_it_to_update() {
    const PQ_SUITE: u16 = 0x0020;

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(
        &relay,
        phone_dir,
        &alice_id,
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
    )
    .await;
    let mut laptop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID],
    )
    .await;

    let started = laptop.op(DeviceLinkOp::Start).await;
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    let refused = phone.step(&relay).await;
    assert_eq!(
        refused.prompt_for_slot(&laptop.slot_hex()).unwrap().state,
        DeviceLinkPromptState::UpdateNewDevice
    );
    let ended = laptop.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::CannotLink,
        })
    );

    assert_eq!(phone.client.trusted_device_group().unwrap(), None);
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    let phone_storage = phone.app.account_storage("alice").unwrap();
    assert!(
        phone_storage
            .app_storage()
            .device_groups()
            .unwrap()
            .is_empty()
    );
    let laptop_key_package = laptop
        .app
        .account_storage("alice")
        .unwrap()
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    assert_eq!(laptop_key_package.last_consumed_key_package_ref, None);
}

/// A post-quantum sign-in never retries with its classical KeyPackage
/// (marmot#562 §1): a device without `0x0020` names itself to update, the new
/// device is told to update the other one, and no device group is founded
/// (mdk#4237).
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_sign_in_does_not_fall_back_to_classical_when_the_approver_lacks_pq() {
    const PQ_SUITE: u16 = 0x0020;

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(
        &relay,
        phone_dir,
        &alice_id,
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID],
    )
    .await;
    let mut laptop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
    )
    .await;

    let started = laptop.op(DeviceLinkOp::Start).await;
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    let refused = phone.step(&relay).await;
    assert_eq!(refused.prompts.len(), 1);
    assert_eq!(
        refused.prompts[0].state,
        DeviceLinkPromptState::UpdateThisDevice
    );
    let ended = laptop.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::UpdateOtherDevice,
        })
    );
    // No classical request follows.
    let after = phone.step(&relay).await;
    assert_eq!(after.prompts, refused.prompts);

    assert_eq!(phone.client.trusted_device_group().unwrap(), None);
    assert_eq!(laptop.client.trusted_device_group().unwrap(), None);
    let phone_storage = phone.app.account_storage("alice").unwrap();
    assert!(
        phone_storage
            .app_storage()
            .device_groups()
            .unwrap()
            .is_empty()
    );
}

/// A device group founded classical before post-quantum was enabled keeps
/// working once its device enables it: that device still links a
/// classical-only device into it, and refuses a post-quantum sign-in instead
/// of letting it fall back (marmot#562 §2 relinks such groups) (mdk#4237).
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_device_group_keeps_linking_after_its_device_enables_pq() {
    const PQ_SUITE: u16 = 0x0020;
    let classical = [cgka_traits::DEFAULT_CIPHERSUITE_ID];
    let both = [cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE];

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(&relay, phone_dir, &alice_id, &classical).await;
    let mut tablet = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &classical,
    )
    .await;
    let group = link(&relay, &mut phone, &mut tablet, "Classical Tablet").await;
    assert_eq!(
        phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        cgka_traits::DEFAULT_CIPHERSUITE_ID
    );

    // The phone's app now enables post-quantum.
    let Device {
        _dir,
        app,
        client,
        cursor,
    } = phone;
    drop(client);
    drop(app);
    let mut phone = open_alice_device(&relay, _dir, &alice_id, &both).await;
    phone.cursor = cursor;

    let mut laptop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &classical,
    )
    .await;
    let joined = link(&relay, &mut phone, &mut laptop, "Classical Laptop").await;
    assert_eq!(joined, group);
    assert_eq!(
        laptop.client.runtime.group_ciphersuite_id(&group).unwrap(),
        cgka_traits::DEFAULT_CIPHERSUITE_ID
    );

    let mut desktop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &both,
    )
    .await;
    let _ = desktop.op(DeviceLinkOp::Start).await;
    let refused = phone.step(&relay).await;
    assert!(refused.prompts.iter().any(|prompt| matches!(
        &prompt.state,
        DeviceLinkPromptState::CannotLink { missing }
            if missing.iter().any(|m| m == "mls_ciphersuite:0x0001")
    )));
    let ended = desktop.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::UpdateOtherDevice,
        })
    );
    assert_eq!(desktop.client.trusted_device_group().unwrap(), None);
    assert_eq!(phone.client.trusted_device_group().unwrap(), Some(group));
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_new_device_pairing_joins_existing_pq_device_group() {
    const PQ_SUITE: u16 = 0x0020;

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let phone_dir = tempfile::tempdir().unwrap();
    let phone_home = AccountHome::open(phone_dir.path());
    let alice_id = phone_home.create_account("alice").unwrap().account_id_hex;
    let secret = phone_home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let phone_app = MarmotApp::with_relay_and_config(
        phone_dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]),
    )
    .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&phone_app, &alice_id, "wss://relay.example");
    let mut phone_client = boxed(|| phone_app.client("alice")).await.unwrap();
    boxed(|| phone_client.run_due_maintenance()).await.unwrap();
    let mut phone = Device {
        _dir: phone_dir,
        app: phone_app,
        client: phone_client,
        cursor: 0,
    };

    let mut laptop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
    )
    .await;
    let existing_pq_group = link(&relay, &mut phone, &mut laptop, "PQ Laptop").await;
    assert_eq!(
        phone
            .client
            .runtime
            .group_ciphersuite_id(&existing_pq_group)
            .unwrap(),
        PQ_SUITE
    );

    let mut tablet = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
    )
    .await;
    let joined_group = link(&relay, &mut phone, &mut tablet, "PQ Tablet").await;
    assert_eq!(joined_group, existing_pq_group);
    assert_eq!(
        tablet
            .client
            .runtime
            .group_ciphersuite_id(&existing_pq_group)
            .unwrap(),
        PQ_SUITE
    );
}

/// Alice's devices supporting `0x0020`, the first two linked into a
/// post-quantum device group.
#[cfg(feature = "pq-ciphersuites-experimental")]
async fn pq_device_group_and_new_devices<const N: usize>()
-> (Arc<ScriptedPushRelayClient>, GroupId, [Device; N]) {
    let both = [cgka_traits::DEFAULT_CIPHERSUITE_ID, 0x0020];
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (dir, alice_id, secret) = new_alice_account();
    let mut devices = vec![open_alice_device(&relay, dir, &alice_id, &both).await];
    for _ in 1..N {
        let device = multi_suite_alice_device(
            &relay,
            tempfile::tempdir().unwrap(),
            &alice_id,
            Some(&secret),
            &both,
        )
        .await;
        devices.push(device);
    }
    let Ok(mut devices): Result<[Device; N], _> = devices.try_into() else {
        unreachable!("N devices")
    };
    let (phone, others) = devices.split_at_mut(1);
    let group = link(&relay, &mut phone[0], &mut others[0], "Laptop").await;
    (relay, group, devices)
}

/// `sibling` records in the device group's roster that the user said the
/// sign-in in `slot` was not them, as answering it Reject there does.
#[cfg(feature = "pq-ciphersuites-experimental")]
async fn reject_in_roster(sibling: &mut Device, group: &GroupId, slot: [u8; 32]) {
    use cgka_traits::app_components::{
        AppComponentData, DeviceRosterUpdateV1, RejectedSlotReasonV1, RejectedSlotV1,
        encode_device_roster_update_v1,
    };
    let update = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetRejectedSlot(
        slot,
        RejectedSlotV1 {
            reason: RejectedSlotReasonV1::NotMe,
            rejected_at: unix_now_seconds(),
            tag_signature_key: None,
        },
    )])
    .unwrap();
    let effects = sibling
        .client
        .runtime
        .send(SendIntent::UpdateAppComponents {
            group_id: group.clone(),
            updates: vec![AppComponentData {
                component_id: DEVICE_ROSTER_COMPONENT_ID,
                data: encode_device_roster_update_v1(&update).unwrap(),
            }],
        })
        .await
        .unwrap();
    sibling
        .client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
}

/// The derived `0x0020` slot a device publishes its post-quantum
/// KeyPackage in, which a standalone sign-in of it names.
#[cfg(feature = "pq-ciphersuites-experimental")]
fn pq_secondary_slot(device: &Device) -> [u8; 32] {
    let primary: [u8; 32] = hex::decode(device.slot_hex()).unwrap().try_into().unwrap();
    cgka_traits::app_components::derive_suite_slot(&primary, 0x0020)
}

/// A sibling rejected a post-quantum device's secondary KeyPackage as a
/// standalone sign-in, before its primary was visible. Once the primary is,
/// a link request resolving to it is still refused: the approver checks the
/// published slot as well as the primary (marmot#565, "Before answering",
/// mdk#4292).
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_siblings_rejection_of_a_secondary_slot_refuses_the_link_request() {
    let (relay, group, [mut phone, mut laptop, mut tablet]) =
        pq_device_group_and_new_devices::<3>().await;
    reject_in_roster(&mut laptop, &group, pq_secondary_slot(&tablet)).await;
    phone.step(&relay).await;
    assert!(
        phone
            .roster(&group)
            .rejected_slots
            .contains_key(&pq_secondary_slot(&tablet))
    );

    tablet.op(DeviceLinkOp::Start).await;
    let refused = phone.step(&relay).await;
    assert_eq!(
        refused.prompt_for_slot(&tablet.slot_hex()).unwrap().state,
        REJECTED
    );
    assert_eq!(phone.roster(&group).devices.len(), 2);
}

/// A sibling's rejection of the secondary slot that arrives after this
/// device confirmed the link stops it before its commit: the device is not
/// added and the prompt ends rejected (marmot#565, "Before answering",
/// mdk#4292).
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejection_after_confirm_stops_the_link_before_its_commit() {
    let (relay, group, [mut phone, mut laptop, mut tablet]) =
        pq_device_group_and_new_devices::<3>().await;
    tablet.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await; // request in, answer out
    tablet.step(&relay).await; // answer in, reveal out
    let prompt = phone.step(&relay).await; // reveal in: the code
    let (prompt_id, _) = prompt_code(&prompt, &tablet.slot_hex());
    tablet.op(DeviceLinkOp::ConfirmMatch).await;
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Tablet"),
        })
        .await;

    reject_in_roster(&mut laptop, &group, pq_secondary_slot(&tablet)).await;
    tablet.step(&relay).await; // phone's confirm in, its own out
    let refused = phone.step(&relay).await; // the rejection, then that confirm
    assert_eq!(
        refused.prompt_for_slot(&tablet.slot_hex()).unwrap().state,
        REJECTED
    );
    let tablet_slot: [u8; 32] = hex::decode(tablet.slot_hex()).unwrap().try_into().unwrap();
    assert!(!phone.roster(&group).devices.contains_key(&tablet_slot));
    tablet.step(&relay).await;
    assert_eq!(tablet.client.trusted_device_group().unwrap(), None);
}

/// A routine refresh of the new device's primary publication while its link
/// waits does not stop the link: the approver adds the confirmed secondary
/// KeyPackage it holds (marmot#565, "Link conformance cases").
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refreshed_primary_publication_leaves_the_held_link_to_complete() {
    let (relay, group, [mut phone, _laptop, mut tablet]) =
        pq_device_group_and_new_devices::<3>().await;
    tablet.op(DeviceLinkOp::Start).await;
    phone.step(&relay).await; // request in, answer out
    tablet.step(&relay).await; // answer in, reveal out
    let prompt = phone.step(&relay).await; // reveal in: the code
    let (prompt_id, _) = prompt_code(&prompt, &tablet.slot_hex());
    tablet.op(DeviceLinkOp::ConfirmMatch).await;
    phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Tablet"),
        })
        .await;

    boxed(|| tablet.client.rotate_key_package()).await.unwrap();
    tablet.step(&relay).await; // phone's confirm in, its own out
    phone.step(&relay).await; // that confirm in: the commit
    join_then_linked(&relay, &mut phone, &mut tablet).await;
    assert_eq!(tablet.client.trusted_device_group().unwrap(), Some(group));
}

#[cfg(feature = "pq-ciphersuites-experimental")]
async fn multi_suite_phone_with_fetcher(
    relay: &Arc<ScriptedPushRelayClient>,
) -> (
    Device,
    Arc<super::device_group::LimitAndCompletionDirectoryFetcher>,
    String,
    String,
) {
    const PQ_SUITE: u16 = 0x0020;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let fetcher =
        Arc::new(super::device_group::LimitAndCompletionDirectoryFetcher::new(relay.clone()));
    let mut app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]),
    )
    .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay.clone(),
        fetcher.clone(),
        false,
    );
    super::device_group::remember_test_member_relay_lists(&app, &alice_id, "wss://relay.example");
    let mut client = boxed(|| app.client("alice")).await.unwrap();
    boxed(|| client.run_due_maintenance()).await.unwrap();
    (
        Device {
            _dir: dir,
            app,
            client,
            cursor: 0,
        },
        fetcher,
        alice_id,
        secret,
    )
}

#[cfg(feature = "pq-ciphersuites-experimental")]
fn advance_pq_pairing_to_new_confirm<'a>(
    relay: &'a ScriptedPushRelayClient,
    existing: &'a mut Device,
    new: &'a mut Device,
    label: &'a str,
) -> impl Future<Output = String> + 'a {
    boxed(move || async move {
        let started = new.op(DeviceLinkOp::Start).await;
        assert_eq!(
            started.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        );
        existing.step(relay).await;
        let revealed = new.step(relay).await;
        let new_code = comparing_code(revealed.new_device.as_ref().unwrap());
        let prompt = existing.step(relay).await;
        let slot_hex = new.slot_hex();
        let (prompt_id, existing_code) = prompt_code(&prompt, &slot_hex);
        assert_eq!(existing_code, new_code);
        assert_eq!(
            new.op(DeviceLinkOp::ConfirmMatch).await.new_device,
            Some(NewDeviceLinkState::WaitingForOtherDevice)
        );
        let linking = existing
            .op(DeviceLinkOp::Link {
                prompt_id,
                choices: DeviceLinkChoices::new(label),
            })
            .await;
        assert_eq!(
            linking.prompt_for_slot(&slot_hex).unwrap().state,
            DeviceLinkPromptState::Linking
        );
        let joining = new.step(relay).await;
        assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
        slot_hex
    })
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_resolves_primary_outside_initial_12_event_page() {
    const PQ_SUITE: u16 = 0x0020;

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (mut phone, _fetcher, alice_id, secret) = multi_suite_phone_with_fetcher(&relay).await;
    let mut laptop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
    )
    .await;
    super::device_group::remember_test_member_relay_lists(
        &laptop.app,
        &alice_id,
        "wss://relay.example",
    );

    let d_primary_hex = laptop.slot_hex();
    let d_primary: [u8; 32] = hex::decode(&d_primary_hex).unwrap().try_into().unwrap();
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);

    let now = unix_now_seconds();
    let old_primary_event = {
        let mut events = relay.published_events.lock().unwrap();
        let pos = events
            .iter()
            .position(|event| {
                event.kind == KIND_MARMOT_KEY_PACKAGE
                    && event.pubkey == alice_id
                    && event.tag_value("d") == Some(d_primary_hex.as_str())
            })
            .expect("laptop primary KeyPackage event");
        events.remove(pos)
    };
    let primary_kp =
        nostr_directory::key_package_from_record(transport_nostr::DirectoryRelayEventRecord {
            endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            event: old_primary_event,
        })
        .unwrap()
        .key_package;
    let (_kp, aged_primary_event_id, _ref) =
        super::device_group::sign_and_publish_key_package_event(
            &laptop.app,
            "alice",
            &relay,
            primary_kp,
            d_primary,
            now - 120,
        );
    let aged_primary_event_id_hex = hex::encode(aged_primary_event_id);

    for idx in 0..15u8 {
        let filler_kp = super::device_group::build_test_key_package(
            &phone.app,
            "alice",
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &[cgka_traits::DEFAULT_CIPHERSUITE_ID],
            now - 60 + u64::from(idx),
        );
        let _ = super::device_group::sign_and_publish_key_package_event(
            &phone.app,
            "alice",
            &relay,
            filler_kp,
            [0x70 + idx; 32],
            now - 60 + u64::from(idx),
        );
    }

    // Confirm d_primary sits past the top 12 newest publications.
    let top_12_ids: Vec<String> = {
        let mut kps: Vec<NostrTransportEvent> = relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == KIND_MARMOT_KEY_PACKAGE && event.pubkey == alice_id)
            .cloned()
            .collect();
        kps.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        kps.into_iter().take(12).map(|event| event.id).collect()
    };
    assert!(
        !top_12_ids.contains(&aged_primary_event_id_hex),
        "primary event must lie outside the initial 12-publication page"
    );

    let group = link(&relay, &mut phone, &mut laptop, "PQ Laptop Outside Page").await;
    assert_eq!(
        phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        PQ_SUITE
    );
    assert_eq!(
        laptop.client.runtime.group_ciphersuite_id(&group).unwrap(),
        PQ_SUITE
    );
    let roster = phone.roster(&group);
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_retries_incomplete_primary_discovery_on_prompt_and_refuses_completed_missing()
 {
    const PQ_SUITE: u16 = 0x0020;

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (mut phone, fetcher, alice_id, secret) = multi_suite_phone_with_fetcher(&relay).await;
    let mut laptop = multi_suite_alice_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice_id,
        Some(&secret),
        &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
    )
    .await;
    super::device_group::remember_test_member_relay_lists(
        &laptop.app,
        &alice_id,
        "wss://relay.example",
    );

    let d_primary_hex = laptop.slot_hex();
    let d_primary: [u8; 32] = hex::decode(&d_primary_hex).unwrap().try_into().unwrap();
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);
    let primary_event_id = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .find(|event| {
            event.kind == KIND_MARMOT_KEY_PACKAGE
                && event.pubkey == alice_id
                && event.tag_value("d") == Some(d_primary_hex.as_str())
        })
        .expect("laptop primary event")
        .id
        .clone();

    // 1. Incomplete read with missing primary keeps the prompt in Preparing and sends no Cancel.
    fetcher.hide_event(&primary_event_id);
    fetcher.set_force_incomplete(true);
    let started = laptop.op(DeviceLinkOp::Start).await;
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    let prep = phone.step(&relay).await;
    assert_eq!(prep.prompts.len(), 1);
    assert_eq!(prep.prompts[0].state, DeviceLinkPromptState::Preparing);
    assert_eq!(prep.prompts[0].slot_id_hex, None);
    assert_eq!(
        laptop.step(&relay).await.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );

    // 2. Next completed read reveals the primary and pairing finishes in 0x0020 under d_primary.
    fetcher.unhide_event(&primary_event_id);
    fetcher.set_force_incomplete(false);
    boxed(|| {
        phone
            .client
            .drive_device_pairing_at(crate::unix_now_seconds() + 10)
    })
    .await;
    let revealed = laptop.step(&relay).await;
    let new_code = comparing_code(revealed.new_device.as_ref().unwrap());
    let prompt_snap = phone.step(&relay).await;
    let (prompt_id, existing_code) = prompt_code(&prompt_snap, &d_primary_hex);
    assert_eq!(existing_code, new_code);

    let _ = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    let _ = phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("PQ Laptop Retried"),
        })
        .await;
    let _ = laptop.step(&relay).await;
    let _ = phone.step(&relay).await;
    join_then_linked(&relay, &mut phone, &mut laptop).await;

    let group = phone.client.trusted_device_group().unwrap().unwrap();
    assert_eq!(
        phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        PQ_SUITE
    );
    assert_eq!(
        laptop.client.runtime.group_ciphersuite_id(&group).unwrap(),
        PQ_SUITE
    );
    let roster = phone.roster(&group);
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));

    // 3. A completed read establishing the primary is missing still refuses immediately.
    let relay2 = Arc::new(ScriptedPushRelayClient::default());
    let (mut phone2, _fetcher2, _alice_id2, _secret2) =
        multi_suite_phone_with_fetcher(&relay2).await;
    send_pq_pairing_request_and_assert_refusal(
        &mut phone2,
        &relay2,
        0xa4,
        false,
        // The hand-built KeyPackage lacks the v3 proof a post-quantum device
        // group requires (`0x8011`), and the prompt names every gap.
        cannot_link(&["app_component:0x8011", "primary_key_package_slot"]),
    )
    .await;
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_retries_incomplete_primary_discovery_during_founding_and_expires_at_deadline()
 {
    const PQ_SUITE: u16 = 0x0020;

    // A. Incomplete read during founding retries (paced) and succeeds once the primary appears.
    {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (mut phone, fetcher, alice_id, secret) = multi_suite_phone_with_fetcher(&relay).await;
        let mut laptop = multi_suite_alice_device(
            &relay,
            tempfile::tempdir().unwrap(),
            &alice_id,
            Some(&secret),
            &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
        )
        .await;
        super::device_group::remember_test_member_relay_lists(
            &laptop.app,
            &alice_id,
            "wss://relay.example",
        );

        let d_primary_hex =
            advance_pq_pairing_to_new_confirm(&relay, &mut phone, &mut laptop, "PQ Laptop A").await;
        let d_primary: [u8; 32] = hex::decode(&d_primary_hex).unwrap().try_into().unwrap();
        let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);
        let primary_event_id = relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .find(|event| {
                event.kind == KIND_MARMOT_KEY_PACKAGE
                    && event.pubkey == alice_id
                    && event.tag_value("d") == Some(d_primary_hex.as_str())
            })
            .expect("laptop primary event")
            .id
            .clone();

        fetcher.hide_event(&primary_event_id);
        fetcher.set_force_incomplete(true);
        boxed(|| deliver_new(&mut phone.client, &relay, &mut phone.cursor)).await;
        let t0 = unix_now_seconds();
        boxed(|| phone.client.drive_device_pairing_at(t0)).await;

        let waiting = phone.op(DeviceLinkOp::Read).await;
        assert_eq!(
            waiting.prompt_for_slot(&d_primary_hex).unwrap().state,
            DeviceLinkPromptState::Linking
        );
        assert_eq!(phone.client.trusted_device_group().unwrap(), None);
        assert!(
            phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .device_groups()
                .unwrap()
                .is_empty()
        );

        // Before KEY_PACKAGE_RETRY_SECS (5s), retry pacing avoids redundant fetches.
        let fetches_after_first = fetcher.key_package_fetch_count();
        boxed(|| phone.client.drive_device_pairing_at(t0 + 2)).await;
        assert_eq!(fetcher.key_package_fetch_count(), fetches_after_first);

        // Once the primary becomes visible and the retry interval passes, founding completes.
        fetcher.unhide_event(&primary_event_id);
        fetcher.set_force_incomplete(false);
        boxed(|| phone.client.drive_device_pairing_at(t0 + 5)).await;
        assert!(fetcher.key_package_fetch_count() > fetches_after_first);

        let group = phone
            .client
            .trusted_device_group()
            .unwrap()
            .expect("PQ device group created on retry");
        assert_eq!(
            phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
            PQ_SUITE
        );
        let roster = phone.roster(&group);
        assert!(roster.devices.contains_key(&d_primary));
        assert!(!roster.devices.contains_key(&d_s));

        join_then_linked(&relay, &mut phone, &mut laptop).await;
        assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
        assert_eq!(
            laptop.client.runtime.group_ciphersuite_id(&group).unwrap(),
            PQ_SUITE
        );
    }

    // B. Incomplete founding read that never recovers expires cleanly at the pairing deadline.
    {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (mut phone, fetcher, alice_id, secret) = multi_suite_phone_with_fetcher(&relay).await;
        let mut laptop = multi_suite_alice_device(
            &relay,
            tempfile::tempdir().unwrap(),
            &alice_id,
            Some(&secret),
            &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
        )
        .await;
        super::device_group::remember_test_member_relay_lists(
            &laptop.app,
            &alice_id,
            "wss://relay.example",
        );

        let d_primary_hex =
            advance_pq_pairing_to_new_confirm(&relay, &mut phone, &mut laptop, "PQ Laptop B").await;
        let primary_event_id = relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .find(|event| {
                event.kind == KIND_MARMOT_KEY_PACKAGE
                    && event.pubkey == alice_id
                    && event.tag_value("d") == Some(d_primary_hex.as_str())
            })
            .expect("laptop primary event")
            .id
            .clone();

        fetcher.hide_event(&primary_event_id);
        fetcher.set_force_incomplete(true);
        boxed(|| deliver_new(&mut phone.client, &relay, &mut phone.cursor)).await;
        let t0 = unix_now_seconds();
        boxed(|| phone.client.drive_device_pairing_at(t0)).await;
        assert_eq!(
            phone
                .op(DeviceLinkOp::Read)
                .await
                .prompt_for_slot(&d_primary_hex)
                .unwrap()
                .state,
            DeviceLinkPromptState::Linking
        );

        boxed(|| phone.client.drive_device_pairing_at(t0 + WELCOME_WAIT_SECS)).await;
        assert_eq!(
            phone
                .op(DeviceLinkOp::Read)
                .await
                .prompt_for_slot(&d_primary_hex)
                .unwrap()
                .state,
            DeviceLinkPromptState::Ended {
                reason: DeviceLinkEndReason::LinkFailed,
            }
        );
        assert!(
            phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .device_groups()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            laptop.step(&relay).await.new_device,
            Some(NewDeviceLinkState::Ended {
                reason: DeviceLinkEndReason::CannotLink,
            })
        );
    }

    // C. Completed founding read establishing the primary is missing refuses immediately.
    {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (mut phone, fetcher, alice_id, secret) = multi_suite_phone_with_fetcher(&relay).await;
        let mut laptop = multi_suite_alice_device(
            &relay,
            tempfile::tempdir().unwrap(),
            &alice_id,
            Some(&secret),
            &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE],
        )
        .await;
        super::device_group::remember_test_member_relay_lists(
            &laptop.app,
            &alice_id,
            "wss://relay.example",
        );

        let d_primary_hex =
            advance_pq_pairing_to_new_confirm(&relay, &mut phone, &mut laptop, "PQ Laptop C").await;
        let primary_event_id = relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .find(|event| {
                event.kind == KIND_MARMOT_KEY_PACKAGE
                    && event.pubkey == alice_id
                    && event.tag_value("d") == Some(d_primary_hex.as_str())
            })
            .expect("laptop primary event")
            .id
            .clone();

        fetcher.hide_event(&primary_event_id);
        fetcher.set_force_incomplete(false);
        boxed(|| deliver_new(&mut phone.client, &relay, &mut phone.cursor)).await;
        let t0 = unix_now_seconds();
        boxed(|| phone.client.drive_device_pairing_at(t0)).await;

        assert_eq!(
            phone
                .op(DeviceLinkOp::Read)
                .await
                .prompt_for_slot(&d_primary_hex)
                .unwrap()
                .state,
            DeviceLinkPromptState::Ended {
                reason: DeviceLinkEndReason::LinkFailed,
            }
        );
        assert!(
            phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .device_groups()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            laptop.step(&relay).await.new_device,
            Some(NewDeviceLinkState::Ended {
                reason: DeviceLinkEndReason::CannotLink,
            })
        );
    }
}

#[test]
fn a_prompt_waiting_on_an_app_update_shows_as_cannot_link() {
    for state in [
        crate::DeviceLinkPromptState::UpdateNewDevice,
        crate::DeviceLinkPromptState::UpdateThisDevice,
    ] {
        assert_eq!(
            crate::DeviceLinkAttemptState::of_prompt(&state),
            Some(crate::DeviceLinkAttemptState::CannotLink),
            "{state:?}"
        );
    }
}
