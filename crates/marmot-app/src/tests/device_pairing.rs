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
mod sigkill_recovery;
mod three_device_journeys;

const PQ_SUITE: u16 = 0x0020;
const CLASSICAL: &[u16] = &[cgka_traits::DEFAULT_CIPHERSUITE_ID];
const BOTH: &[u16] = &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE];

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

    fn account_id(&self) -> String {
        self.app
            .account_home()
            .account("alice")
            .unwrap()
            .account_id_hex
    }

    fn slot_hex(&self) -> String {
        self.account_storage()
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .stable_slot_id
    }

    fn trust(&self, group: &GroupId) -> Option<DeviceGroupTrust> {
        self.storage()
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

    fn cancel_marker(&self) -> std::path::PathBuf {
        self.app
            .account_home()
            .account_dir("alice")
            .join(".device-link-cancel.json")
    }

    fn account_storage(&self) -> storage_sqlite::SqliteAccountStorage {
        self.app.account_storage(&self.client.state.label).unwrap()
    }

    fn storage(&self) -> storage_sqlite::SqliteAppStorage {
        self.account_storage().app_storage()
    }

    fn trusted_group(&self) -> Option<GroupId> {
        self.client.trusted_device_group().unwrap()
    }

    fn holds(&self, group: &GroupId) -> bool {
        self.client
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(group)
    }

    fn suite(&self, group: &GroupId) -> u16 {
        self.client.runtime.group_ciphersuite_id(group).unwrap()
    }

    fn slot(&self) -> [u8; 32] {
        hex::decode(self.slot_hex()).unwrap().try_into().unwrap()
    }

    fn assert_settled(&self, group: &GroupId) {
        assert!(matches!(
            self.client.runtime.epoch_state(group),
            Some(cgka_traits::EpochState::Stable { .. })
        ));
        assert!(
            !self
                .client
                .runtime
                .has_pending_convergence_inputs(group)
                .unwrap()
        );
    }

    fn resolving_publish(&self, group: &GroupId) -> bool {
        self.client
            .runtime
            .epoch_state(group)
            .is_some_and(|state| state.is_resolving_local_publish())
    }

    fn self_update<'a>(&'a mut self, group: &'a GroupId) -> impl Future<Output = ()> + 'a {
        boxed(move || async move {
            let effects = self
                .client
                .runtime
                .send(SendIntent::SelfUpdate {
                    group_id: group.clone(),
                })
                .await
                .unwrap();
            self.client
                .observe_drained_session_events(&effects)
                .await
                .unwrap();
        })
    }

    fn expire_link(&mut self) -> impl Future<Output = ()> {
        boxed(|| {
            self.client
                .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        })
    }

    fn retry_publish<'a>(
        &'a mut self,
        group: &'a GroupId,
    ) -> impl Future<Output = marmot_session::AccountDeviceEffects> + 'a {
        make_retained_publish_due(&self.client, group);
        boxed(move || async move {
            self.client
                .runtime
                .advance_convergence(group)
                .await
                .unwrap()
        })
    }
}

/// Alice's devices, each signed in with the same key and with a published
/// KeyPackage, sharing one scripted relay.
fn alice_devices<const N: usize>()
-> impl Future<Output = (Arc<ScriptedPushRelayClient>, [Device; N])> {
    boxed(|| alice_devices_settling_after::<N>(0, None))
}

fn alice_devices_with_clock<const N: usize>(
    clock: ManualSessionClock,
) -> impl Future<Output = (Arc<ScriptedPushRelayClient>, [Device; N])> {
    boxed(move || alice_devices_with_options::<N>(0, false, false, None, Some(clock)))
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
    alice_devices_with_options::<N>(settlement_ms, share_key, classical, external_signer, None)
        .await
}

async fn alice_devices_with_options<const N: usize>(
    settlement_ms: u64,
    share_key: bool,
    classical: bool,
    external_signer: Option<&TestExternalAccountSigner>,
    clock: Option<ManualSessionClock>,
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
        let mut app = MarmotApp::with_relay_and_config(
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
        if let Some(clock) = clock.as_ref() {
            app = app.with_session_clock_for_test(clock.clone());
        }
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

fn bob_account(relay: &Arc<ScriptedPushRelayClient>) -> (tempfile::TempDir, MarmotApp, String) {
    let dir = tempfile::tempdir().unwrap();
    let id = AccountHome::open(dir.path())
        .create_account("bob")
        .unwrap()
        .account_id_hex;
    let app = super::canonical_membership::app_at(&dir, relay.clone());
    (dir, app, id)
}

fn create_chat(
    client: &mut AppClient,
    title: &str,
    members: &[&str],
) -> impl Future<Output = GroupId> {
    boxed(move || async move {
        client
            .create_group(title, members)
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    })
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
        new.trusted_group().unwrap()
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
        let clock = existing.app.inner.test_session_clock.clone();
        for attempt in 0..50 {
            let read = existing.step(relay).await; // that commit
            let state = read.prompt_for_slot(&new.slot_hex()).unwrap().state.clone();
            if state == DeviceLinkPromptState::Linked || attempt == 49 {
                assert_eq!(state, DeviceLinkPromptState::Linked);
                return;
            }
            if let Some(clock) = &clock {
                clock.advance_ms(100);
            } else {
                tokio::task::yield_now().await;
            }
            // The worker's timer would take the held commit once the window
            // passed.
            let group = existing.trusted_group().unwrap();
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

fn assert_link_failed(device: &Device, group: &GroupId, slot: &str) {
    assert_eq!(
        link_record(device, group, slot).outcome,
        DeviceLinkOutcome::Failed
    );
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
    let laptop_slot = laptop.slot();
    let phone_slot = phone.slot();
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
    let joins = laptop.storage();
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
    let chat = create_chat(&mut laptop.client, "Keep my chat", &[]).await;
    let message = crate::tests::device_group::history_delivery::send_text(
        &mut laptop.client,
        &chat,
        "Keep my local history",
    )
    .await;
    let chat_hex = hex::encode(chat.as_slice());
    let saved_draft = laptop
        .storage()
        .save_message_draft(&chat_hex, "Keep my unfinished message", None, &[])
        .unwrap();
    let saved_settings = laptop.storage().set_chat_muted(&chat_hex, None).unwrap();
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
    phone.assert_settled(&group);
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
        .own_signature_key_for_ciphersuite(phone.suite(&group))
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
    assert_eq!(laptop.trusted_group(), None);
    assert!(laptop.client.runtime.group_record(&group).is_err());
    assert!(
        !laptop.client.device_unlinked(),
        "an explicit local reset is not a removal"
    );
    assert!(laptop.client.runtime.group_record(&chat).is_ok());
    laptop = reopen(laptop).await;
    assert_eq!(laptop.slot_hex(), laptop_slot_hex);
    assert_eq!(laptop.client.runtime.self_id(), account_id);
    assert_eq!(laptop.trusted_group(), None);
    let app = laptop.storage();
    assert!(app.timeline_message(&chat_hex, &message).unwrap().is_some());
    assert!(app.message_draft(&chat_hex).unwrap().as_ref() == Some(&saved_draft));
    assert_eq!(
        app.chat_notification_settings(&chat_hex).unwrap(),
        saved_settings
    );
    assert!(laptop.client.runtime.group_record(&chat).is_ok());

    // A cancelled fresh comparison leaves needs-link; it never restores the
    // discarded copy. Publishing a new reference follows the ordinary owner.
    assert_eq!(laptop.trusted_group(), None);
    let fresh = laptop.client.rotate_key_package().await.unwrap();
    let fresh_ref = marmot_session::key_package_metadata(&fresh)
        .unwrap()
        .key_package_ref_hex;
    assert_ne!(fresh_ref, used);
    assert_ne!(fresh_ref, replacement_ref);
    assert_eq!(laptop.trusted_group(), None);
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
    assert_eq!(laptop.trusted_group(), None);
    assert!(laptop.client.runtime.group_record(&group).is_err());
    // Re-deliver the real relay history, including the old Welcome. Existing
    // replay/authentication owners, not an inferred unlink signal, reject it.
    let mut replay_cursor = 0;
    deliver_new(&mut laptop.client, &relay, &mut replay_cursor).await;
    assert_eq!(laptop.trusted_group(), None);
    assert!(laptop.client.runtime.group_record(&group).is_err());
    let current = laptop
        .account_storage()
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
        .own_signature_key_for_ciphersuite(phone.suite(&group))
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
            .storage()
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
            .storage()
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
    assert!(phone.trusted_group() == Some(group.clone()));
    phone.assert_settled(&group);
    use cgka_traits::storage::RosterTagKeyStorage as _;
    assert!(
        phone
            .account_storage()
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
        .storage()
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

/// A removal this device never recorded, as after an upgrade, is recorded on
/// the first maintenance pass even while startup jitter defers the detached
/// network slot read, before that pass's session maintenance can drop the
/// expired record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_check_records_a_removal_before_the_record_can_expire() {
    let (relay, [mut phone]) = alice_devices::<1>().await;
    phone.client.check_sign_ins().await.unwrap();
    let mut laptop = another_alice_device(&relay, &phone).await;
    let old_slot = laptop.slot_hex();
    phone.client.check_sign_ins().await.unwrap();
    let storage = phone.storage();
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
    // Default startup schedule: startup jitter defers the network read, yet
    // local removal recording still runs before session maintenance can expire
    // the roster record.
    phone.client.sign_in_schedule = crate::client::sign_ins::SignInSchedule::new_startup(true);
    phone.client.detach_sign_in_reads();
    boxed(|| phone.client.drive_sign_ins()).await;
    assert!(
        !phone.client.take_sign_in_check_request(),
        "startup jitter must still defer the network slot read"
    );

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
    let tablet_slot = tablet.slot();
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
    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    let declined = phone.op(DeviceLinkOp::Decline { prompt_id }).await;
    assert!(declined.prompts.is_empty());
    let ended = laptop.step(&relay).await;
    assert_ended(&ended, DeviceLinkEndReason::CancelledElsewhere);
}

fn assert_codes_differ(snapshot: &DeviceLinkSnapshot, prompt_id: &str) {
    let prompt = snapshot
        .prompts
        .iter()
        .find(|prompt| prompt.prompt_id == prompt_id)
        .expect("the prompt stays");
    assert_eq!(
        prompt.state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::CodesDiffer
        }
    );
}

/// Whichever user says that the codes differ, both devices show that as the
/// reason the link ended, since it can mean that someone is interfering. A
/// second report of the same link is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codes_that_differ_end_the_link_on_both_devices_for_that_reason() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let slot = laptop.slot_hex();

    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
    let (prompt_id, _) = prompt_code(&prompt, &slot);
    let reported = laptop.op(DeviceLinkOp::ReportMismatch).await;
    assert_codes_differ(&phone.step(&relay).await, &prompt_id);
    assert_ended(&reported, DeviceLinkEndReason::CodesDiffer);
    let again = laptop
        .client
        .device_link(DeviceLinkOp::ReportMismatch)
        .await;
    assert!(
        matches!(
            again,
            Err(AppError::DeviceGroupRefused("no_link_in_progress"))
        ),
        "{again:?}"
    );

    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
    let (prompt_id, _) = prompt_code(&prompt, &slot);
    let report = |prompt_id: &str| DeviceLinkOp::ReportPromptMismatch {
        prompt_id: prompt_id.to_owned(),
    };
    let reported = phone.op(report(&prompt_id)).await;
    assert_ended(&laptop.step(&relay).await, DeviceLinkEndReason::CodesDiffer);
    assert_codes_differ(&reported, &prompt_id);
    for (prompt_id, code) in [
        (prompt_id.as_str(), "pairing_wrong_step"),
        ("never listed", "unknown_prompt"),
    ] {
        let again = phone.client.device_link(report(prompt_id)).await;
        assert!(
            matches!(again, Err(AppError::DeviceGroupRefused(refusal)) if refusal == code),
            "{again:?}"
        );
    }
}

/// A device making its own link still learns that a sign-in it was comparing
/// codes with ended, and why. Its own link goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_ends_its_prompt_while_this_device_makes_its_own_link() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
    let (prompt_id, _) = prompt_code(&prompt, &laptop.slot_hex());
    let own_link = phone.op(DeviceLinkOp::Start).await.new_device;
    assert_eq!(own_link, Some(NewDeviceLinkState::WaitingForAnswer));

    laptop.op(DeviceLinkOp::ReportMismatch).await;
    let told = phone.step(&relay).await;
    assert_codes_differ(&told, &prompt_id);
    assert_eq!(told.new_device, own_link);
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

fn assert_ended(snapshot: &DeviceLinkSnapshot, reason: DeviceLinkEndReason) {
    assert_eq!(
        snapshot.new_device,
        Some(NewDeviceLinkState::Ended { reason })
    );
}

const LINK_FAILED: DeviceLinkPromptState = DeviceLinkPromptState::Ended {
    reason: DeviceLinkEndReason::LinkFailed,
};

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
    assert_eq!(phone.trusted_group(), None);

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
    let rejection = phone.storage().sign_in(&tablet_slot).unwrap().unwrap();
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

    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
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
    assert_ended(&told, DeviceLinkEndReason::CancelledElsewhere);
    let still = phone.step(&relay).await;
    assert_eq!(still.prompt_for_slot(&laptop_slot).unwrap().state, REJECTED);
}

fn join_until_welcome<'a>(
    relay: &'a ScriptedPushRelayClient,
    phone: &'a mut Device,
    laptop: &'a mut Device,
) -> impl Future<Output = ()> + 'a {
    boxed(move || async move {
        approve_link(relay, phone, laptop).await;
        laptop.step(relay).await;
        let joining = laptop.op(DeviceLinkOp::ConfirmMatch).await;
        assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
    })
}

fn assert_welcome_refused<'a>(
    relay: &'a ScriptedPushRelayClient,
    phone: &'a mut Device,
    laptop: &'a mut Device,
) -> impl Future<Output = ()> + 'a {
    boxed(move || async move {
        phone.step(relay).await;
        let group = phone.trusted_group().unwrap();
        laptop.step(relay).await;
        assert_eq!(laptop.trust(&group), None);
        assert!(!laptop.holds(&group));
        assert_eq!(laptop.trusted_group(), None);
    })
}

/// A new device that cancels while waiting for its Welcome withdraws the
/// engine's expectation first, so the Welcome that comes after is refused
/// and the device never holds the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_while_joining_refuses_the_welcome() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    join_until_welcome(&relay, &mut phone, &mut laptop).await;
    let cancelled = laptop.op(DeviceLinkOp::Cancel).await;
    assert_ended(&cancelled, DeviceLinkEndReason::Cancelled);
    // The phone took the confirmation before the cancel and added the laptop.
    assert_welcome_refused(&relay, &mut phone, &mut laptop).await;
}

/// A new device whose expectation withdrawal fails on Cancel persists the
/// cancel marker (`0o600`), withdraws the expectation on restart before any
/// Welcome ingest, refuses the late Welcome, and clears the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_while_joining_survives_withdrawal_failure_and_restart() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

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
    let marker_path = laptop.cancel_marker();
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
                .account_storage()
                .device_group_welcome_expectations()
                .unwrap()
                .is_empty(),
            "open-time reconciliation must withdraw the durable welcome expectation before laptop.step"
        );
    }

    // The phone took the confirmation before the cancel and added the laptop.
    phone.step(&relay).await;
    let group = phone.trusted_group().unwrap();
    laptop.step(&relay).await;
    assert_eq!(
        laptop.trust(&group),
        None,
        "a link cancelled before restart must refuse the Welcome after reopen"
    );
    assert!(!laptop.holds(&group));
    assert_eq!(laptop.trusted_group(), None);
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
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

    // Phone commits the link and publishes the Welcome. Deliver it directly to
    // laptop's runtime without app projection so the engine joins atomically
    // while `device_groups` still holds `AwaitingWelcome`.
    phone.step(&relay).await;
    let group = phone.trusted_group().unwrap();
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

    let marker_path = laptop.cancel_marker();
    let payload = serde_json::json!({
        "version": 1,
        "group_id_hex": hex::encode(group.as_slice()),
    });
    fs_private::write_private(&marker_path, &serde_json::to_vec(&payload).unwrap()).unwrap();

    laptop = reopen(laptop).await;
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    assert_eq!(laptop.trusted_group(), Some(group.clone()));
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
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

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
    let marker_path = laptop.cancel_marker();
    assert!(marker_path.exists());

    fault
        .execute_batch("DROP TRIGGER fail_post_restart_cancel_expectation")
        .unwrap();
    drop(fault);

    // Background drive reconciles the pending cancel and publishes the outcome.
    let recovered = laptop.step(&relay).await;
    assert_ended(&recovered, DeviceLinkEndReason::Cancelled);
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
    assert_welcome_refused(&relay, &mut phone, &mut laptop).await;
}

/// Even without a reopen or a pairing drive first, a pending durable cancel
/// marker blocks Welcome admission directly at the `ingest_delivery` gate and
/// settles the active joining state as Cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_while_joining_blocks_welcome_at_ingest_gate_before_next_drive() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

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
    let group = phone.trusted_group().unwrap();

    // Deliver the Welcome directly through App `ingest_delivery` (`deliver_new`)
    // before any reopen or pairing drive runs.
    use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    assert!(
        laptop
            .account_storage()
            .device_group_welcome_expectation(&group)
            .unwrap()
            .is_none(),
        "ingest gate must withdraw the durable expectation before admitting the Welcome"
    );
    assert!(!laptop.holds(&group));
    let marker_path = laptop.cancel_marker();
    assert!(!marker_path.exists());
    assert_ended(
        &laptop.op(DeviceLinkOp::Read).await,
        DeviceLinkEndReason::Cancelled,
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
            .storage()
            .device_group_move(&target)
            .unwrap()
            .unwrap()
            .phase,
        storage_sqlite::DeviceGroupMovePhase::Waiting
    );

    moving = reopen(moving).await;
    assert_eq!(moving.op(DeviceLinkOp::Read).await.new_device, None);
    let cancelled = moving.op(DeviceLinkOp::Cancel).await;
    assert_ended(&cancelled, DeviceLinkEndReason::Cancelled);
    let marker_path = moving.cancel_marker();
    assert!(!marker_path.exists());
    assert!(
        moving
            .account_storage()
            .device_group_welcome_expectation(&target)
            .unwrap()
            .is_none()
    );

    destination.step(&relay).await;
    moving.step(&relay).await;
    assert_eq!(moving.trusted_group(), Some(old));
    assert_eq!(moving.trust(&target), None);
    assert!(!moving.holds(&target));
}

/// Malformed cancel markers are ignored without touching a trusted device group,
/// and symlinked markers fail reconciliation cleanly without blocking account
/// opens or unrelated expired-wait cleanup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_and_symlink_cancel_markers_are_handled_safely() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let marker_path = laptop.cancel_marker();

    for bad in [
        b"not json".as_slice(),
        br#"{"version":1,"group_id_hex":"zz"}"#,
        br#"{"version":1,"group_id_hex":""}"#,
        br#"{"version":99,"group_id_hex":"0102"}"#,
    ] {
        fs_private::write_private(&marker_path, bad).unwrap();
        laptop.client.reconcile_device_groups().unwrap();
        assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
        assert_eq!(laptop.trusted_group(), Some(group.clone()));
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
            .storage()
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
                .storage()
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
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

    let marker_path = laptop.cancel_marker();
    std::fs::create_dir(&marker_path).unwrap();
    let failed_cancel = laptop.client.device_link(DeviceLinkOp::Cancel).await;
    assert!(failed_cancel.is_err(), "{failed_cancel:?}");
    std::fs::remove_dir(&marker_path).unwrap();

    phone.step(&relay).await;
    let group = phone.trusted_group().unwrap();
    let final_view = laptop.step(&relay).await;
    assert_eq!(final_view.new_device, Some(NewDeviceLinkState::Linked));
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
}

/// Cancelling a durable `AwaitingWelcome` wait after an unrelated post-restart
/// session ended replaces that stale ended snapshot with `Cancelled`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_durable_wait_after_ended_unrelated_session_surfaces_cancelled_view() {
    let (relay, [mut phone, mut tablet, mut laptop]) = alice_devices::<3>().await;
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

    laptop = reopen(laptop).await;
    assert_eq!(laptop.op(DeviceLinkOp::Read).await.new_device, None);

    // Start and reject a separate unjoined link attempt after reopen so
    // `new_device` holds a stale terminal outcome other than `Cancelled`.
    tablet.step(&relay).await;
    let prompt = link_prompt(&relay, &mut tablet, &mut laptop).await;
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
    assert_ended(
        &laptop.step(&relay).await,
        DeviceLinkEndReason::CancelledElsewhere,
    );

    let cancelled = laptop.op(DeviceLinkOp::Cancel).await;
    assert_ended(&cancelled, DeviceLinkEndReason::Cancelled);
    assert_ended(
        &laptop.op(DeviceLinkOp::Read).await,
        DeviceLinkEndReason::Cancelled,
    );
    assert!(
        laptop
            .account_storage()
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
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

    phone.step(&relay).await;
    let group = phone.trusted_group().unwrap();
    // Deliver the Welcome directly so storage reports `Linked` while
    // `new_device.joining` still has not settled.
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));

    // A non-regular blocker makes marker cleanup return an I/O error.
    let marker_path = laptop.cancel_marker();
    std::fs::create_dir(&marker_path).unwrap();

    let view = laptop.op(DeviceLinkOp::Read).await;
    assert_eq!(
        view.new_device,
        Some(NewDeviceLinkState::Linked),
        "admitted link must transition to Linked even when marker cleanup fails"
    );
    std::fs::remove_dir(&marker_path).unwrap();
}

fn link_prompt(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
) -> impl Future<Output = DeviceLinkSnapshot> {
    boxed(move || async move {
        new.op(DeviceLinkOp::Start).await;
        existing.step(relay).await; // request in, answer out
        new.step(relay).await; // answer in, reveal out
        existing.step(relay).await // reveal in: the code
    })
}

fn approve_link(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
) -> impl Future<Output = (String, DeviceLinkSnapshot)> {
    boxed(move || async move {
        let prompt = link_prompt(relay, existing, new).await;
        let slot = new.slot_hex();
        let (prompt_id, _) = prompt_code(&prompt, &slot);
        let linking = existing
            .op(DeviceLinkOp::Link {
                prompt_id,
                choices: DeviceLinkChoices::new("Laptop"),
            })
            .await;
        (slot, linking)
    })
}

fn found_before_welcome<'a>(
    relay: &'a ScriptedPushRelayClient,
    phone: &'a mut Device,
    laptop: &'a mut Device,
) -> impl Future<Output = (GroupId, String)> + 'a {
    boxed(move || async move {
        let slot = choose_link(relay, phone, laptop).await;
        laptop.op(DeviceLinkOp::ConfirmMatch).await;
        laptop.step(relay).await; // phone's confirm in, laptop's out
        phone.step(relay).await; // laptop's confirm in: the group
        let group = phone.trusted_group().unwrap();
        (group, slot)
    })
}

/// Runs a link from `new` to `existing` up to the existing device's Link
/// device, and returns the new device's slot.
fn choose_link(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
) -> impl Future<Output = String> {
    boxed(move || async move {
        let (slot, linking) = approve_link(relay, existing, new).await;
        assert_eq!(
            linking.prompt_for_slot(&slot).unwrap().state,
            DeviceLinkPromptState::Linking
        );
        slot
    })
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
    assert_eq!(phone.trusted_group(), None);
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
    assert_eq!(ended.prompt_for_slot(&slot).unwrap().state, LINK_FAILED);
    assert_eq!(phone.trusted_group(), None);
    assert!(phone.storage().device_links().unwrap().is_empty());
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
    let group = phone.trusted_group().unwrap();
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
    assert_eq!(ended.prompt_for_slot(&slot).unwrap().state, LINK_FAILED);
    assert_link_failed(&phone, &group, &slot);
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
            .account_storage()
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
    let group = phone.trusted_group().unwrap();
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();

    phone.expire_link().await;
    let ended = phone.step(&relay).await;
    assert_eq!(ended.prompt_for_slot(&slot).unwrap().state, LINK_FAILED);
    assert_link_failed(&phone, &group, &slot);
    assert!(!phone.roster(&group).devices.contains_key(&laptop_slot));
    assert!(link_record(&phone, &group, &slot).welcome_withdrawn);

    let removed = laptop.step(&relay).await; // the Welcome, then its removal
    assert_ended(&removed, DeviceLinkEndReason::LinkFailed);
    assert_eq!(laptop.trusted_group(), None);
    assert_eq!(laptop.trust(&group), None);
    let laptop_storage = laptop.storage();
    assert!(laptop_storage.device_group_joins().unwrap().is_empty());

    // A failed link stays failed: the commit it waited for changes nothing.
    phone.step(&relay).await;
    assert_link_failed(&phone, &group, &slot);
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
    let (group, slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let joined = laptop.step(&relay).await; // the Welcome, and its first commit
    assert_eq!(joined.new_device, Some(NewDeviceLinkState::Linked));
    laptop
        .client
        .drive_device_pairing_at(crate::unix_now_seconds())
        .await;
    let laptop_storage = laptop.storage();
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
    deeper.self_update(&group).await;
    let deadline = crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1;
    phone.client.drive_device_pairing_at(deadline).await;
    assert_link_failed(&phone, &group, &slot);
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
        assert_link_failed(&phone, &group, &slot);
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
    assert_ended(&ended, DeviceLinkEndReason::LinkFailed);
    assert!(!laptop.client.device_unlinked());
    let account = laptop.app.account_home().account("alice").unwrap();
    assert!(!account.unlinked && !account.signed_out);
    assert_eq!(laptop.trusted_group(), None);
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
    let (group, slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    phone.expire_link().await;
    phone.step(&relay).await; // the removal
    let removed = laptop.step(&relay).await; // the Welcome, then its removal
    assert_ended(&removed, DeviceLinkEndReason::LinkFailed);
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
        .account_storage()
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
    let (_, slot) = found_before_welcome(&relay, &mut phone, &mut tablet).await;
    let tablet_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let first = phone.roster(&group).devices[&tablet_slot].rename_id;
    assert!(
        first.is_some(),
        "a linked entry is created with a rename id"
    );

    let clock = phone.app.inner.test_session_clock.clone();
    for attempt in 0..50 {
        match phone.client.rename_linked_device(&slot, "Kitchen").await {
            Ok(()) => break,
            Err(error) => {
                assert!(attempt < 49, "{error:?}");
                if let Some(clock) = &clock {
                    clock.advance_ms(100);
                } else {
                    tokio::task::yield_now().await;
                }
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
        }
    }
    let renames = |phone: &Device| phone.storage().device_renames().unwrap();
    assert_eq!(renames(&phone).len(), 1);

    // The tablet never makes its first commit, so the phone removes it.
    phone.expire_link().await;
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
    let (group, _) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    phone.expire_link().await;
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

fn leaf_and_roster(
    phone: &Device,
    group: &GroupId,
    laptop_slot: &[u8; 32],
    leaf: &[u8],
) -> (bool, bool) {
    let has_leaf = phone
        .account_storage()
        .get_group(group)
        .unwrap()
        .members
        .iter()
        .any(|member| member.credential == leaf);
    (
        has_leaf,
        phone.roster(group).devices.contains_key(laptop_slot),
    )
}

/// A failed link's removal that the runtime keeps to retry is not sent again
/// meanwhile; once its retry is refused and rolls back, the next drive sends
/// it again, and it removes both the leaf and the roster entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_links_removal_that_rolls_back_is_sent_again() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (group, slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let leaf = hex::decode(link_record(&phone, &group, &slot).leaf_signature_key_hex).unwrap();
    let state = |phone: &Device| leaf_and_roster(phone, &group, &laptop_slot, &leaf);
    let resolving = |phone: &Device| phone.resolving_publish(&group);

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
    let retried = phone.retry_publish(&group).await;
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
    assert_link_failed(&phone, &group, &slot);
}

/// A crash after a failed link's removal is staged, before its publish is
/// stored, leaves the removal unsent: the group reads as settled, its stored
/// members already lack the leaf, and its roster still lists the device. The
/// next drive removes the leaf and the entry together, as the group's own
/// tree has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_links_removal_lost_to_a_crash_is_sent_again_whole() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (group, slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let leaf = hex::decode(link_record(&phone, &group, &slot).leaf_signature_key_hex).unwrap();
    let state = |phone: &Device| leaf_and_roster(phone, &group, &laptop_slot, &leaf);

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
        .storage()
        .record_device_link(
            &link.group_id_hex,
            &link.slot_hex,
            &link.key_package_ref_hex,
            &link.leaf_signature_key_hex,
            link.linked_at,
        )
        .unwrap();
    let mut phone = reopen(phone).await;

    phone.expire_link().await;
    assert_link_failed(&phone, &group, &slot);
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
    let storage = device.account_storage();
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
#[tokio::test(start_paused = true)]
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
    assert_link_failed(&phone, &group, &slot);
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
    assert!(phone.trusted_group() == Some(group.clone()));
    let reset = phone.client.device_link(DeviceLinkOp::ResetForRepair).await;
    assert!(matches!(
        reset,
        Err(AppError::DeviceGroupRefused("device_group_busy"))
    ));
    assert!(phone.trusted_group() == Some(group.clone()));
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
        .storage()
        .record_device_link(
            &link.group_id_hex,
            &link.slot_hex,
            "zz",
            &link.leaf_signature_key_hex,
            link.linked_at,
        )
        .unwrap();

    phone.expire_link().await;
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
    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
    let (stale_id, _) = prompt_code(&prompt, &laptop.slot_hex());

    let mut phone = reopen(phone).await;
    laptop.op(DeviceLinkOp::Cancel).await;
    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
    let (fresh_id, _) = prompt_code(&prompt, &laptop.slot_hex());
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
        phone.resolving_publish(&group),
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

    let retried = phone.retry_publish(&group).await;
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
        phone.resolving_publish(&group),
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
    let retried = phone.retry_publish(&group).await;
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
    let retried = phone.retry_publish(&group).await;
    assert!(matches!(
        phone.client.observe_drained_session_events(&retried).await,
        Err(AppError::Publish(_))
    ));
    assert!(
        !phone.resolving_publish(&group),
        "the refused retry rolled the commit back"
    );
    let failed = phone.step(&relay).await;
    assert_eq!(failed.prompt_for_slot(&slot).unwrap().state, LINK_FAILED);
    let ended = tablet.step(&relay).await;
    assert_ended(&ended, DeviceLinkEndReason::CannotLink);
    assert_eq!(tablet.trust(&group), None);
}

/// A link commit the relay refused rolls back, so the link ends on both
/// devices and its record fails once the quiet roster has gone a whole
/// settlement window without it, since branch selection might still bring
/// the commit back.
#[tokio::test(start_paused = true)]
async fn a_refused_link_commit_ends_the_link_on_both_devices() {
    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop, mut tablet]) =
        boxed(|| alice_devices_with_options::<3>(1_500, false, false, None, Some(clock.clone())))
            .await;
    let (group, slot) =
        link_tablet_until_commit(&relay, &mut phone, &mut laptop, &mut tablet).await;

    relay.reject_next_publish();
    let failed = phone.step(&relay).await; // tablet's confirm in: the commit
    assert_eq!(failed.prompt_for_slot(&slot).unwrap().state, LINK_FAILED);
    let ended = tablet.step(&relay).await;
    assert_ended(&ended, DeviceLinkEndReason::CannotLink);
    assert_eq!(tablet.trust(&group), None);
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Pending
    );
    clock.advance_ms(1_600);
    tokio::time::advance(Duration::from_millis(1_600)).await;
    phone.step(&relay).await;
    assert_link_failed(&phone, &group, &slot);
}

/// A link is recorded before its commit. One whose device group was never
/// created, as after a crash between the two, fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_whose_device_group_never_existed_fails() {
    let (_relay, [mut phone]) = alice_devices::<1>().await;
    let (group_hex, slot_hex) = ("ab".repeat(16), "cd".repeat(32));
    let storage = phone.storage();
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
    let storage = phone.storage();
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
    let prompt = link_prompt(&relay, &mut phone, &mut laptop).await;
    let (cancelled_id, _) = prompt_code(&prompt, &laptop.slot_hex());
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
    let (_, slot) = found_before_welcome(&relay, &mut laptop, &mut tablet).await;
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

fn pairing_runtime(app: &MarmotApp, account_label: &str) -> impl Future<Output = MarmotAppRuntime> {
    boxed(move || async move {
        let runtime = MarmotAppRuntime::new(app.clone());
        boxed(|| runtime.reconcile_accounts()).await.unwrap();
        boxed(|| crate::worker_fences::worker_startup_finished(&runtime, account_label))
            .await
            .unwrap();
        runtime
    })
}

fn pairing_request(
    relay: &ScriptedPushRelayClient,
    before_request: usize,
    expected: &str,
) -> NostrTransportEvent {
    relay.published_events.lock().unwrap()[before_request..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect(expected)
        .clone()
}

fn route_pairing_request(app: &MarmotApp, account_id_hex: &str, request: &NostrTransportEvent) {
    app.inner
        .relay_plane
        .route_account_delivery_for_test(cgka_traits::TransportDelivery {
            account_id: MemberId::new(hex::decode(account_id_hex).unwrap()),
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
}

async fn link_announced(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_id_hex: &str,
) -> bool {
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
    let runtime = pairing_runtime(&app, "alice").await;

    let before_request = relay.published_event_ids().len();
    laptop.op(DeviceLinkOp::Start).await;
    let request = pairing_request(
        &relay,
        before_request,
        "the laptop publishes a pairing Request",
    );
    let mut events = runtime.subscribe();
    let activity_changed = |event: &MarmotAppEvent| {
        matches!(event, MarmotAppEvent::DeviceLinkActivityChanged {
            account_id_hex: changed, ..
        } if *changed == account_id_hex)
    };
    route_pairing_request(&app, &account_id_hex, &request);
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
/// to show the incoming request. Because pairing outbox publishing runs off
/// the account worker (mdk#5229), both `DeviceLinkActivityChanged` and
/// `DeviceLinkChanged` fire immediately while the signer waits, and passive
/// activity reads complete with zero signer, relay, or directory I/O.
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
    let runtime = pairing_runtime(&app, &account_label).await;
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
    let request = pairing_request(
        &relay,
        before_request,
        "the laptop publishes a pairing Request",
    );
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
    let before_answer_1059 = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .count();
    let hold = signer.hold_next_pairing_answer();
    let before_receipt = unix_now_seconds();
    route_pairing_request(&app, &account_id_hex, &request);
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
    let link_announced_early = early.iter().any(|event| {
        matches!(event, MarmotAppEvent::DeviceLinkChanged {
            account_id_hex: changed,
            ..
        } if *changed == account_id_hex)
    });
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
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_answer_1059 + 1,
        false,
        "released Answer must land on relay",
    )
    .await;
    boxed(|| runtime.shutdown()).await;

    assert!(
        activity_announced,
        "the activity notice must arrive before the signer answers: {early:?}"
    );
    assert!(
        link_announced_early,
        "DeviceLinkChanged must also arrive immediately while detached Answer waits on signer: {early:?}"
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

fn reopen_pairing_phone(
    phone: Device,
) -> impl Future<
    Output = (
        tempfile::TempDir,
        MarmotApp,
        String,
        String,
        MarmotAppRuntime,
    ),
> {
    boxed(move || async move {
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
        let runtime = pairing_runtime(&app, &account_label).await;
        (_dir, app, account_label, account_id_hex, runtime)
    })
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
    let (group_id, laptop_slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let failed_record = link_record(&phone, &group_id, &laptop_slot);
    assert_eq!(failed_record.outcome, DeviceLinkOutcome::Pending);

    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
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
    let request = pairing_request(
        &relay,
        before_request,
        "the tablet publishes a pairing Request",
    );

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
    route_pairing_request(&app, &account_id_hex, &request);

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
    let link_announced_after = tokio::time::timeout(
        Duration::from_secs(15),
        link_announced(&mut events, &account_id_hex),
    )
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
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;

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
    let request = pairing_request(
        &relay,
        before_request,
        "the laptop publishes a pairing Request",
    );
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
    route_pairing_request(&app, &account_id_hex, &request);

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
    let account_bytes: [u8; 32] = hex::decode(phone.account_id()).unwrap().try_into().unwrap();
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
            assert!(
                !matches!(&inbound.message, marmot_pairing::PairingMessage::Answer(answer) if answer.session_id == *new_pairing.session_id()),
                "refused pairing sent an answer"
            );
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
    let (phone_dir, alice_id, secret) = new_alice_account();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut phone = suite_device(&relay, phone_dir, &alice_id, BOTH).await;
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
    let mut laptop = suite_device(&relay, import_alice(&secret), &alice_id, BOTH).await;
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

    let account_bytes: [u8; 32] = hex::decode(phone.account_id()).unwrap().try_into().unwrap();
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
    let group = phone.trusted_group().unwrap();
    assert_eq!(phone.suite(&group), PQ_SUITE);
    let roster = phone.roster(&group);
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));

    // Laptop joins Welcome, commits first ML-DSA-44-tagged UpdatePath, and Phone marks Linked.
    let _ = laptop.step(&relay).await;
    assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
    assert_eq!(laptop.suite(&group), PQ_SUITE);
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
    assert_eq!(phone.suite(&group), 0x0020);
    assert_eq!(laptop.suite(&group), 0x0020);
}

/// A new account for Alice: its directory, account id and secret key.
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

fn import_alice(secret: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .import_account("alice", secret)
        .unwrap();
    dir
}

fn suite_app(
    relay: &Arc<ScriptedPushRelayClient>,
    dir: &tempfile::TempDir,
    alice: &str,
    suites: &[u16],
) -> MarmotApp {
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites(suites.iter().copied()),
    )
    .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, alice, "wss://relay.example");
    app
}

fn suite_device(
    relay: &Arc<ScriptedPushRelayClient>,
    dir: tempfile::TempDir,
    alice: &str,
    suites: &[u16],
) -> impl Future<Output = Device> {
    boxed(move || async move {
        let app = suite_app(relay, &dir, alice, suites);
        let client = boxed(|| app.client("alice")).await.unwrap();
        Device {
            _dir: dir,
            app,
            client,
            cursor: 0,
        }
    })
}

/// Open Alice's account in `dir` and let maintenance publish its KeyPackages.
fn open_alice_device(
    relay: &Arc<ScriptedPushRelayClient>,
    dir: tempfile::TempDir,
    alice: &str,
    suites: &[u16],
) -> impl Future<Output = Device> {
    boxed(move || async move {
        let mut device = suite_device(relay, dir, alice, suites).await;
        boxed(|| device.client.run_due_maintenance()).await.unwrap();
        device
    })
}

/// Once post-quantum is enabled, a first link founds the device group at
/// `0x0020` and requires the whole device-group profile: the v3 account proof
/// (`0x8011`), account-devices (`0x800d`) and the roster (`0x800e`)
/// (mdk#4237, marmot#562 §1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_founds_pq_device_group_from_start() {
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    };
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(&relay, phone_dir, &alice_id, BOTH).await;
    let mut laptop = open_alice_device(&relay, import_alice(&secret), &alice_id, BOTH).await;

    let group = link(&relay, &mut phone, &mut laptop, "PQ Laptop").await;
    for device in [&phone, &laptop] {
        assert_eq!(device.suite(&group), PQ_SUITE);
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
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_first_link_refuses_a_classical_only_sign_in_and_names_it_to_update() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(&relay, phone_dir, &alice_id, BOTH).await;
    let mut laptop = open_alice_device(&relay, import_alice(&secret), &alice_id, CLASSICAL).await;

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
    assert_ended(&ended, DeviceLinkEndReason::CannotLink);

    assert_eq!(phone.trusted_group(), None);
    assert_eq!(laptop.trusted_group(), None);
    let phone_storage = phone.account_storage();
    assert!(
        phone_storage
            .app_storage()
            .device_groups()
            .unwrap()
            .is_empty()
    );
    let laptop_key_package = laptop
        .account_storage()
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    assert_eq!(laptop_key_package.last_consumed_key_package_ref, None);
}

/// A post-quantum sign-in never retries with its classical KeyPackage
/// (marmot#562 §1): a device without `0x0020` names itself to update, the new
/// device is told to update the other one, and no device group is founded
/// (mdk#4237).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_sign_in_does_not_fall_back_to_classical_when_the_approver_lacks_pq() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(&relay, phone_dir, &alice_id, CLASSICAL).await;
    let mut laptop = open_alice_device(&relay, import_alice(&secret), &alice_id, BOTH).await;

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
    assert_ended(&ended, DeviceLinkEndReason::UpdateOtherDevice);
    // No classical request follows.
    let after = phone.step(&relay).await;
    assert_eq!(after.prompts, refused.prompts);

    assert_eq!(phone.trusted_group(), None);
    assert_eq!(laptop.trusted_group(), None);
    let phone_storage = phone.account_storage();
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
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_device_group_keeps_linking_after_its_device_enables_pq() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(&relay, phone_dir, &alice_id, CLASSICAL).await;
    let mut tablet = open_alice_device(&relay, import_alice(&secret), &alice_id, CLASSICAL).await;
    let group = link(&relay, &mut phone, &mut tablet, "Classical Tablet").await;
    assert_eq!(phone.suite(&group), cgka_traits::DEFAULT_CIPHERSUITE_ID);

    // The phone's app now enables post-quantum.
    let Device {
        _dir,
        app,
        client,
        cursor,
    } = phone;
    drop(client);
    drop(app);
    let mut phone = open_alice_device(&relay, _dir, &alice_id, BOTH).await;
    phone.cursor = cursor;

    let mut laptop = open_alice_device(&relay, import_alice(&secret), &alice_id, CLASSICAL).await;
    let joined = link(&relay, &mut phone, &mut laptop, "Classical Laptop").await;
    assert_eq!(joined, group);
    assert_eq!(laptop.suite(&group), cgka_traits::DEFAULT_CIPHERSUITE_ID);

    let mut desktop = open_alice_device(&relay, import_alice(&secret), &alice_id, BOTH).await;
    let _ = desktop.op(DeviceLinkOp::Start).await;
    let refused = phone.step(&relay).await;
    assert!(refused.prompts.iter().any(|prompt| matches!(
        &prompt.state,
        DeviceLinkPromptState::CannotLink { missing }
            if missing.iter().any(|m| m == "mls_ciphersuite:0x0001")
    )));
    let ended = desktop.step(&relay).await;
    assert_ended(&ended, DeviceLinkEndReason::UpdateOtherDevice);
    assert_eq!(desktop.trusted_group(), None);
    assert_eq!(phone.trusted_group(), Some(group));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_new_device_pairing_joins_existing_pq_device_group() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone = open_alice_device(&relay, phone_dir, &alice_id, BOTH).await;
    let mut laptop = open_alice_device(&relay, import_alice(&secret), &alice_id, BOTH).await;
    let existing_pq_group = link(&relay, &mut phone, &mut laptop, "PQ Laptop").await;
    assert_eq!(phone.suite(&existing_pq_group), PQ_SUITE);

    let mut tablet = open_alice_device(&relay, import_alice(&secret), &alice_id, BOTH).await;
    let joined_group = link(&relay, &mut phone, &mut tablet, "PQ Tablet").await;
    assert_eq!(joined_group, existing_pq_group);
    assert_eq!(tablet.suite(&existing_pq_group), PQ_SUITE);
}

/// Alice's devices supporting `0x0020`, the first two linked into a
/// post-quantum device group.
fn pq_device_group_and_new_devices()
-> impl Future<Output = (Arc<ScriptedPushRelayClient>, GroupId, [Device; 3])> {
    boxed(|| async {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (dir, alice_id, secret) = new_alice_account();
        let mut phone = open_alice_device(&relay, dir, &alice_id, BOTH).await;
        let mut laptop = open_alice_device(&relay, import_alice(&secret), &alice_id, BOTH).await;
        let tablet = open_alice_device(&relay, import_alice(&secret), &alice_id, BOTH).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        (relay, group, [phone, laptop, tablet])
    })
}

/// `sibling` records in the device group's roster that the user said the
/// sign-in in `slot` was not them, as answering it Reject there does.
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
fn pq_secondary_slot(device: &Device) -> [u8; 32] {
    let primary = device.slot();
    cgka_traits::app_components::derive_suite_slot(&primary, 0x0020)
}

/// A sibling rejected a post-quantum device's secondary KeyPackage as a
/// standalone sign-in, before its primary was visible. Once the primary is,
/// a link request resolving to it is still refused: the approver checks the
/// published slot as well as the primary (marmot#565, "Before answering",
/// mdk#4292).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_siblings_rejection_of_a_secondary_slot_refuses_the_link_request() {
    let (relay, group, [mut phone, mut laptop, mut tablet]) =
        pq_device_group_and_new_devices().await;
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
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejection_after_confirm_stops_the_link_before_its_commit() {
    let (relay, group, [mut phone, mut laptop, mut tablet]) =
        pq_device_group_and_new_devices().await;
    let prompt = link_prompt(&relay, &mut phone, &mut tablet).await;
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
    let tablet_slot = tablet.slot();
    assert!(!phone.roster(&group).devices.contains_key(&tablet_slot));
    tablet.step(&relay).await;
    assert_eq!(tablet.trusted_group(), None);
}

/// A routine refresh of the new device's primary publication while its link
/// waits does not stop the link: the approver adds the confirmed secondary
/// KeyPackage it holds (marmot#565, "Link conformance cases").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refreshed_primary_publication_leaves_the_held_link_to_complete() {
    let (relay, group, [mut phone, _laptop, mut tablet]) = pq_device_group_and_new_devices().await;
    let prompt = link_prompt(&relay, &mut phone, &mut tablet).await;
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
    assert_eq!(tablet.trusted_group(), Some(group));
}

async fn multi_suite_phone_with_fetcher(
    relay: &Arc<ScriptedPushRelayClient>,
) -> (
    Device,
    Arc<super::device_group::LimitAndCompletionDirectoryFetcher>,
    String,
    String,
) {
    let (dir, alice_id, secret) = new_alice_account();
    let fetcher =
        Arc::new(super::device_group::LimitAndCompletionDirectoryFetcher::new(relay.clone()));
    let mut app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites(BOTH.iter().copied()),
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

fn discovery_pair(
    relay: &Arc<ScriptedPushRelayClient>,
) -> impl Future<
    Output = (
        Device,
        Device,
        Arc<super::device_group::LimitAndCompletionDirectoryFetcher>,
        String,
    ),
> {
    boxed(move || async move {
        let (phone, fetcher, alice_id, secret) =
            boxed(|| multi_suite_phone_with_fetcher(relay)).await;
        let laptop = open_alice_device(relay, import_alice(&secret), &alice_id, BOTH).await;
        super::device_group::remember_test_member_relay_lists(
            &laptop.app,
            &alice_id,
            "wss://relay.example",
        );
        (phone, laptop, fetcher, alice_id)
    })
}

fn primary_event_id(
    relay: &ScriptedPushRelayClient,
    alice_id: &str,
    d_primary_hex: &str,
) -> String {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .find(|event| {
            event.kind == KIND_MARMOT_KEY_PACKAGE
                && event.pubkey == alice_id
                && event.tag_value("d") == Some(d_primary_hex)
        })
        .expect("laptop primary event")
        .id
        .clone()
}

fn assert_founding_refused<'a>(
    phone: &'a mut Device,
    laptop: &'a mut Device,
    relay: &'a ScriptedPushRelayClient,
    d_primary_hex: &'a str,
) -> impl Future<Output = ()> + 'a {
    boxed(move || async move {
        assert_eq!(
            phone
                .op(DeviceLinkOp::Read)
                .await
                .prompt_for_slot(d_primary_hex)
                .unwrap()
                .state,
            LINK_FAILED
        );
        assert!(phone.storage().device_groups().unwrap().is_empty());
        assert_ended(&laptop.step(relay).await, DeviceLinkEndReason::CannotLink);
    })
}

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_resolves_primary_outside_initial_12_event_page() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (mut phone, mut laptop, _fetcher, alice_id) = discovery_pair(&relay).await;

    let d_primary_hex = laptop.slot_hex();
    let d_primary: [u8; 32] = hex::decode(&d_primary_hex).unwrap().try_into().unwrap();
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);

    let aged_primary_event_id_hex = super::device_group::age_primary_beyond_first_page(
        &relay,
        &phone.app,
        &laptop.app,
        &alice_id,
        d_primary,
    );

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
    assert_eq!(phone.suite(&group), PQ_SUITE);
    assert_eq!(laptop.suite(&group), PQ_SUITE);
    let roster = phone.roster(&group);
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_retries_incomplete_primary_discovery_on_prompt_and_refuses_completed_missing()
 {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let (mut phone, mut laptop, fetcher, alice_id) = discovery_pair(&relay).await;

    let d_primary_hex = laptop.slot_hex();
    let d_primary: [u8; 32] = hex::decode(&d_primary_hex).unwrap().try_into().unwrap();
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);
    let primary_event_id = primary_event_id(&relay, &alice_id, &d_primary_hex);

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

    let group = phone.trusted_group().unwrap();
    assert_eq!(phone.suite(&group), PQ_SUITE);
    assert_eq!(laptop.suite(&group), PQ_SUITE);
    let roster = phone.roster(&group);
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));

    // 3. A completed read establishing the primary is missing still refuses immediately.
    let relay2 = Arc::new(ScriptedPushRelayClient::default());
    let (mut phone2, _fetcher2, _alice_id2, _secret2) =
        boxed(|| multi_suite_phone_with_fetcher(&relay2)).await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_pairing_retries_incomplete_primary_discovery_during_founding_and_expires_at_deadline()
 {
    // A. Incomplete read during founding retries (paced) and succeeds once the primary appears.
    {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (mut phone, mut laptop, fetcher, alice_id) = discovery_pair(&relay).await;

        let d_primary_hex =
            advance_pq_pairing_to_new_confirm(&relay, &mut phone, &mut laptop, "PQ Laptop A").await;
        let d_primary: [u8; 32] = hex::decode(&d_primary_hex).unwrap().try_into().unwrap();
        let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);
        let primary_event_id = primary_event_id(&relay, &alice_id, &d_primary_hex);

        fetcher.hide_event(&primary_event_id);
        fetcher.set_force_incomplete(true);
        boxed(|| deliver_new(&mut phone.client, &relay, &mut phone.cursor)).await;
        let t0 = unix_now_seconds();
        boxed(|| phone.client.drive_device_pairing_at(t0)).await;
        let t_after_first = unix_now_seconds().max(t0);

        let waiting = phone.op(DeviceLinkOp::Read).await;
        assert_eq!(
            waiting.prompt_for_slot(&d_primary_hex).unwrap().state,
            DeviceLinkPromptState::Linking
        );
        assert_eq!(phone.trusted_group(), None);
        assert!(phone.storage().device_groups().unwrap().is_empty());

        // Before KEY_PACKAGE_RETRY_SECS (5s), retry pacing avoids redundant fetches.
        let fetches_after_first = fetcher.key_package_fetch_count();
        boxed(|| phone.client.drive_device_pairing_at(t_after_first + 2)).await;
        assert_eq!(fetcher.key_package_fetch_count(), fetches_after_first);

        // Once the primary becomes visible and the retry interval passes, founding completes.
        fetcher.unhide_event(&primary_event_id);
        fetcher.set_force_incomplete(false);
        boxed(|| phone.client.drive_device_pairing_at(t_after_first + 5)).await;
        assert!(fetcher.key_package_fetch_count() > fetches_after_first);

        let group = phone
            .trusted_group()
            .expect("PQ device group created on retry");
        assert_eq!(phone.suite(&group), PQ_SUITE);
        let roster = phone.roster(&group);
        assert!(roster.devices.contains_key(&d_primary));
        assert!(!roster.devices.contains_key(&d_s));

        join_then_linked(&relay, &mut phone, &mut laptop).await;
        assert_eq!(laptop.trust(&group), Some(DeviceGroupTrust::Linked));
        assert_eq!(laptop.suite(&group), PQ_SUITE);
    }

    // B. Incomplete founding read that never recovers expires cleanly at the pairing deadline.
    {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (mut phone, mut laptop, fetcher, alice_id) = discovery_pair(&relay).await;

        let d_primary_hex =
            advance_pq_pairing_to_new_confirm(&relay, &mut phone, &mut laptop, "PQ Laptop B").await;
        let primary_event_id = primary_event_id(&relay, &alice_id, &d_primary_hex);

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
        assert_founding_refused(&mut phone, &mut laptop, &relay, &d_primary_hex).await;
    }

    // C. Completed founding read establishing the primary is missing refuses immediately.
    {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (mut phone, mut laptop, fetcher, alice_id) = discovery_pair(&relay).await;

        let d_primary_hex =
            advance_pq_pairing_to_new_confirm(&relay, &mut phone, &mut laptop, "PQ Laptop C").await;
        let primary_event_id = primary_event_id(&relay, &alice_id, &d_primary_hex);

        fetcher.hide_event(&primary_event_id);
        fetcher.set_force_incomplete(false);
        boxed(|| deliver_new(&mut phone.client, &relay, &mut phone.cursor)).await;
        let t0 = unix_now_seconds();
        boxed(|| phone.client.drive_device_pairing_at(t0)).await;

        assert_founding_refused(&mut phone, &mut laptop, &relay, &d_primary_hex).await;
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

fn route_unknown_group_filler(
    app: &MarmotApp,
    account_id_hex: &str,
    template: &NostrTransportEvent,
    index: u8,
) {
    let mut message = template.to_transport_message().unwrap();
    let mut id = [0xEE; 32];
    id[31] = index;
    message.id = MessageId::new(id.to_vec());
    message.envelope = cgka_traits::TransportEnvelope::GroupMessage {
        transport_group_id: [0xDD; 32].to_vec(),
    };
    message.payload.clear();
    app.inner
        .relay_plane
        .route_account_delivery_for_test(cgka_traits::TransportDelivery {
            account_id: MemberId::new(hex::decode(account_id_hex).unwrap()),
            group_id_hint: None,
            message,
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::Group,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        });
}

async fn wait_for_relay_kind_count(
    relay: &ScriptedPushRelayClient,
    kind: u64,
    min_count: usize,
    use_attempted: bool,
    context: &str,
) {
    tokio::time::timeout(
        Duration::from_secs(5),
        relay.wait_for_publish_kind_count(kind, min_count, use_attempted),
    )
    .await
    .expect(context);
}

/// mdk#5229 + mdk#5228: `DeviceLinkOp::Start` through the account runtime must
/// return `WaitingForAnswer` promptly once the local attempt and outbox
/// message are staged, without blocking on a held/slow `kind:1059` inbox relay
/// publish; the off-worker outbox publish must not block other account worker
/// commands while held; and once released the `PairingRequest` lands on the
/// relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_device_link_returns_waiting_without_blocking_on_slow_pairing_publish() {
    let (relay, [laptop]) = boxed(|| alice_devices_settling_after::<1>(0, None)).await;
    let Device {
        _dir, app, client, ..
    } = laptop;
    let account_label = client.state.label.clone();
    drop(client);

    let runtime = pairing_runtime(&app, &account_label).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let before_request = relay.published_event_ids().len();
    let before_1059 = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .count();
    let (entered, release) = relay.hold_next_publish_of_kind(1059);

    let snapshot = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.start_device_link(&account_label)),
    )
    .await
    .expect("start_device_link must not block on held kind:1059 publish")
    .unwrap();
    assert!(
        matches!(
            snapshot.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        ),
        "expected WaitingForAnswer immediately, got {snapshot:?}"
    );

    // `Job::DevicePairing` must wake immediately to launch the off-worker
    // PairingRequest publish even while the RPC has already returned.
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("Job::DevicePairing must wake immediately to flush the PairingRequest");

    // While the kind:1059 publish stays held off-worker, other worker commands
    // must complete promptly without stalling behind the relay.
    let while_held = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.device_link_snapshot(&account_label)),
    )
    .await
    .expect("worker commands must not stall while pairing publish is held")
    .unwrap();
    assert_eq!(
        while_held.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.linked_devices(&account_label)),
    )
    .await
    .expect("linked_devices must complete while pairing publish is held")
    .unwrap();

    release.notify_one();

    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_1059 + 1,
        false,
        "released off-worker PairingRequest publish must land on relay",
    )
    .await;
    let _ = pairing_request(
        &relay,
        before_request,
        "background PairingRequest published",
    );

    boxed(|| runtime.shutdown()).await;
}

/// mdk#5229: `Start -> Cancel` before the `PairingRequest` is ever handed off
/// to a publish task (here queued in the single-flight outbox behind an
/// earlier session's held publish) must complete `Cancel` promptly without
/// stalling the worker, purge the unattempted `PairingRequest`, and transmit
/// zero events for the cancelled attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_then_cancel_before_publish_handoff_completes_promptly_with_zero_events() {
    let (relay, [laptop]) = boxed(|| alice_devices_settling_after::<1>(0, None)).await;
    let Device {
        _dir, app, client, ..
    } = laptop;
    let account_label = client.state.label.clone();
    drop(client);

    let runtime = pairing_runtime(&app, &account_label).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_attempted_1059 = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Session 1: let its PairingRequest land, then hold its PairingCancel so
    // the single-flight outbox is occupied when session 2 starts and cancels.
    let before_session1_1059 = count_published_1059();
    let started1 = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.start_device_link(&account_label)),
    )
    .await
    .expect("session 1 start_device_link must return promptly")
    .unwrap();
    assert_eq!(
        started1.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_session1_1059 + 1,
        false,
        "session 1 PairingRequest must land on relay",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let (cancel1_entered, cancel1_release) = relay.hold_next_publish_of_kind(1059);
    let cancelled1 = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.cancel_device_link(&account_label)),
    )
    .await
    .expect("session 1 cancel_device_link must complete promptly")
    .unwrap();
    assert_eq!(
        cancelled1.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    tokio::time::timeout(Duration::from_secs(5), cancel1_entered.notified())
        .await
        .expect("session 1 PairingCancel enters held relay");

    // Snapshot counts while session 1's PairingCancel is already attempted but
    // not yet acknowledged.
    let attempted_before_session2 = count_attempted_1059();
    let published_before_session2 = count_published_1059();

    // Session 2: Start -> Cancel while session 1's publish holds the single-
    // flight slot. Session 2's PairingRequest is never handed to a publish
    // task, so Cancel must purge it silently with zero transmitted events.
    let started2 = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.start_device_link(&account_label)),
    )
    .await
    .expect("session 2 start_device_link must return promptly")
    .unwrap();
    assert_eq!(
        started2.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    let cancelled2 = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.cancel_device_link(&account_label)),
    )
    .await
    .expect("session 2 cancel_device_link must complete promptly while session 1 publish is held")
    .unwrap();
    assert_eq!(
        cancelled2.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );

    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    cancel1_release.notify_one();
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        published_before_session2 + 1,
        false,
        "session 1 PairingCancel must land on relay once released",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    assert_eq!(
        count_attempted_1059(),
        attempted_before_session2,
        "never-handed-off session 2 Start -> Cancel must attempt zero PairingRequest or PairingCancel events"
    );
    assert_eq!(
        count_published_1059(),
        published_before_session2 + 1,
        "only session 1 PairingCancel must be published; session 2 must transmit zero events"
    );

    boxed(|| runtime.shutdown()).await;
}

/// mdk#5229: when a `PairingRequest` has already been handed to a publish task
/// and the relay stores/delivers it to an existing device while withholding
/// the publish acknowledgement, `Cancel` must complete promptly, abort the
/// stuck Request publish, AND still transmit `PairingCancel` so the peer ends
/// the live session and a replacement `Start` succeeds without
/// `CompetingRequests`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_after_unacknowledged_request_publish_sends_cancel_and_allows_replacement_start() {
    let (relay, [mut phone, laptop]) = alice_devices::<2>().await;
    let laptop_slot = laptop.slot_hex();
    let Device {
        _dir, app, client, ..
    } = laptop;
    let account_label = client.state.label.clone();
    let account_id_hex = app
        .account_home()
        .account(&account_label)
        .unwrap()
        .account_id_hex;
    drop(client);

    let runtime = pairing_runtime(&app, &account_label).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Hold session 1's PairingRequest publish ACK on the relay.
    let (entered, release) = relay.hold_next_publish_of_kind(1059);
    let started = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.start_device_link(&account_label)),
    )
    .await
    .expect("start_device_link must return promptly")
    .unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("off-worker PairingRequest publish reaches relay");

    // Simulate the relay storing and delivering session 1's PairingRequest to
    // phone while withholding the publish ACK to laptop (do not deliver phone's
    // Answer to laptop).
    let unacked_request = relay
        .attempted_events()
        .into_iter()
        .rev()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("attempted PairingRequest recorded on relay");
    relay.published_events.lock().unwrap().push(unacked_request);
    let phone_after_req1 = phone.step(&relay).await;
    assert_eq!(phone_after_req1.prompts.len(), 1);
    assert_eq!(
        phone_after_req1.prompts[0].state,
        DeviceLinkPromptState::Preparing,
        "phone received and tracked the unacknowledged PairingRequest"
    );

    // Cancel while the Request ACK is still withheld: must complete promptly,
    // abort the held Request publish, and still transmit PairingCancel.
    let before_cancel_1059 = count_published_1059();
    let cancelled = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.cancel_device_link(&account_label)),
    )
    .await
    .expect("cancel_device_link must complete promptly while Request ACK is withheld")
    .unwrap();
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_cancel_1059 + 1,
        false,
        "PairingCancel must be published after cancelling a handed-off unacknowledged Request",
    )
    .await;

    let phone_after_cancel = phone.step(&relay).await;
    assert_eq!(phone_after_cancel.prompts.len(), 1);
    assert_eq!(
        phone_after_cancel.prompts[0].state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere,
        },
        "phone must process PairingCancel and close session 1"
    );

    // Start a replacement attempt: phone must accept it cleanly without
    // CompetingRequests and both sides must converge on matching SAS codes.
    let before_replacement_1059 = count_published_1059();
    let replacement = tokio::time::timeout(
        Duration::from_secs(5),
        boxed(|| runtime.start_device_link(&account_label)),
    )
    .await
    .expect("replacement start_device_link must succeed promptly")
    .unwrap();
    assert_eq!(
        replacement.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_replacement_1059 + 1,
        false,
        "replacement PairingRequest must land on relay",
    )
    .await;

    let before_answer2_len = relay.published_events.lock().unwrap().len();
    let phone_after_replacement = phone.step(&relay).await;
    assert_eq!(
        phone_after_replacement
            .prompt_for_slot(&laptop_slot)
            .expect("phone tracks replacement prompt")
            .state,
        DeviceLinkPromptState::Preparing,
        "replacement attempt must not hit CompetingRequests"
    );
    let answer2 = relay.published_events.lock().unwrap()[before_answer2_len..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("phone must publish PairingAnswer for replacement attempt")
        .clone();

    let before_reveal_1059 = count_published_1059();
    route_pairing_request(&app, &account_id_hex, &answer2);
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_reveal_1059 + 1,
        false,
        "laptop must publish PairingReveal for replacement attempt",
    )
    .await;
    let laptop_comparing = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    let new_code = comparing_code(laptop_comparing.new_device.as_ref().unwrap());
    let phone_comparing = phone.step(&relay).await;
    let (_, existing_code) = prompt_code(&phone_comparing, &laptop_slot);
    assert_eq!(
        existing_code, new_code,
        "replacement attempt must reach matching SAS codes without CompetingRequests"
    );

    release.notify_one();
    boxed(|| runtime.shutdown()).await;
}

/// mdk#5228: a failing `unlink_failed_device` (which sets `roster_changed =
/// true` on every drive) must pace at `RETRY_WHILE_OWED` (15 s) instead of
/// busy-spinning `Job::DevicePairing` at 0 ms.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn failed_unlink_device_paces_at_retry_interval_without_zero_ms_spin() {
    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) =
        boxed(|| alice_devices_with_options::<2>(0, false, false, None, Some(clock.clone()))).await;
    let (group_id, laptop_slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    let failed_record = link_record(&phone, &group_id, &laptop_slot);
    assert_eq!(failed_record.outcome, DeviceLinkOutcome::Pending);

    // Flip laptop's link to Failed and fail kind:445 publishes so every
    // `unlink_failed_device` attempt fails and sets `roster_changed = true`.
    let app_storage = phone.app.account_storage("alice").unwrap();
    assert!(
        app_storage
            .app_storage()
            .decide_device_link(
                &failed_record.group_id_hex,
                &failed_record.slot_hex,
                DeviceLinkOutcome::Failed,
                clock.wall_secs(),
            )
            .unwrap()
    );
    app_storage
        .app_storage()
        .mark_device_link_welcome_withdrawn(&failed_record.group_id_hex, &failed_record.slot_hex)
        .unwrap();
    relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);

    let (_dir, app, account_label, _account_id_hex, runtime) = reopen_pairing_phone(phone).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_445_attempts = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
            .count()
    };
    let after_initial = count_445_attempts();
    assert!(
        after_initial >= 1,
        "initial pairing drive should attempt failed-link removal"
    );

    // Count `decide_device_links` SQLite reads on `device_links` so we observe
    // every `Job::DevicePairing` drive directly (even when `unlink_failed_device`
    // hits `LinkDeviceUnsettled` on the resolving commit without emitting a
    // second kind:445).
    static LINK_READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    fn count_link_reads(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
            && sql.contains("FROM device_links")
            && !sql.contains("EXISTS(SELECT 1 FROM device_links")
        {
            LINK_READS.fetch_add(1, Ordering::SeqCst);
        }
    }
    LINK_READS.store(0, Ordering::SeqCst);
    let traced_storage = app.account_storage(&account_label).unwrap();
    traced_storage
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(count_link_reads),
        )
        .unwrap();

    // Over 10 s (< 15 s RETRY_WHILE_OWED), no extra removal drive may fire.
    clock.advance_ms(10_000);
    tokio::time::advance(Duration::from_secs(10)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    assert_eq!(
        LINK_READS.load(Ordering::SeqCst),
        0,
        "failed unlink_failed_device must not hot-spin at 0 ms before 15 s retry"
    );
    assert_eq!(
        count_445_attempts(),
        after_initial,
        "failed unlink_failed_device must not publish again before 15 s retry"
    );

    // Past 15 s (total 16 s), a single paced retry drive fires.
    clock.advance_ms(6_000);
    tokio::time::advance(Duration::from_secs(6)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    let retry_reads = LINK_READS.swap(0, Ordering::SeqCst);
    assert!(
        retry_reads > 0,
        "failed unlink_failed_device must retry after 15 s RETRY_WHILE_OWED"
    );

    // For another 10 s (< 15 s) after that retry, no extra drive may fire.
    clock.advance_ms(10_000);
    tokio::time::advance(Duration::from_secs(10)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    traced_storage
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
        .unwrap();
    assert_eq!(
        LINK_READS.load(Ordering::SeqCst),
        0,
        "failed unlink_failed_device must pace again for 15 s after retrying"
    );

    boxed(|| runtime.shutdown()).await;
}

/// mdk#5228: a failed `kind:1059` outbox publish must retry after ~5 s (not
/// 15 s), a standalone `Job::DevicePairing` timeout must emit
/// `MarmotAppEvent::DeviceLinkChanged` without any command or delivery, and
/// `stage_device_link_start` prechecks must expire a stale attempt instead of
/// falsely returning `pairing_in_progress`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn failed_pairing_outbox_retries_after_five_seconds_and_timeout_emits_device_link_changed() {
    let clock = ManualSessionClock::from_system_now();
    let (relay, [laptop]) =
        boxed(|| alice_devices_with_options::<1>(0, false, false, None, Some(clock.clone()))).await;
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(laptop).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let before_attempted_1059 = relay
        .attempted_events()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .count();
    let before_published_1059 = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .count();
    relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);

    let started = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_attempted_1059 + 1,
        true,
        "initial failed outbox publish attempt must run promptly",
    )
    .await;
    // Settle the failed off-worker attempt on the worker before restoring the
    // relay so the 5 s retry timer is armed.
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    let failed_attempt_template = relay
        .attempted_events()
        .into_iter()
        .rev()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("initial failed kind:1059 attempt recorded on relay");
    relay.allow_all_publish_kinds();

    // At 3 s (< 5 s), snapshot reads and unrelated live deliveries must NOT
    // re-prepare another publish of the backed-off outbox entry.
    clock.advance_ms(3_000);
    tokio::time::advance(Duration::from_secs(3)).await;
    let during_backoff = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    assert_eq!(
        during_backoff.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    route_unknown_group_filler(&app, &account_id_hex, &failed_attempt_template, 1);
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    let attempted_at_3s = relay
        .attempted_events()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .count();
    assert_eq!(
        attempted_at_3s,
        before_attempted_1059 + 1,
        "snapshot reads and unrelated live deliveries must not re-attempt a backed-off outbox entry before 5 s"
    );
    let at_3s = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .count();
    assert_eq!(
        at_3s, before_published_1059,
        "outbox retry must wait for 5 s backoff"
    );

    // At 6 s (past 5 s, well below 15 s), the retry publishes the PairingRequest.
    clock.advance_ms(3_000);
    tokio::time::advance(Duration::from_secs(3)).await;
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_published_1059 + 1,
        false,
        "failed outbox publish must retry and succeed after ~5 s",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Now subscribe and advance past REQUEST_TTL_SECS without any command or
    // delivery: standalone `Job::DevicePairing` must emit `DeviceLinkChanged`.
    let mut events = runtime.subscribe();
    while events.try_recv().is_ok() {}
    clock.advance_ms((marmot_pairing::REQUEST_TTL_SECS + 5) * 1_000);
    tokio::time::advance(Duration::from_secs(16)).await;
    let announced = tokio::time::timeout(
        Duration::from_secs(5),
        link_announced(&mut events, &account_id_hex),
    )
    .await;
    assert_eq!(
        announced,
        Ok(true),
        "standalone Job::DevicePairing timeout must emit DeviceLinkChanged"
    );
    let timed_out = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    assert_eq!(
        timed_out.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::TimedOut,
        })
    );

    // Start a second attempt, advance wall clock past REQUEST_TTL_SECS without
    // advancing the worker timer, and confirm `stage_device_link_start` expires
    // the stale attempt instead of returning `pairing_in_progress`.
    let second = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        second.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    clock.advance_ms((marmot_pairing::REQUEST_TTL_SECS + 5) * 1_000);
    let third = boxed(|| runtime.start_device_link(&account_label))
        .await
        .expect(
            "stage_device_link_start must expire timed-out session before checking in-progress",
        );
    assert_eq!(third.new_device, Some(NewDeviceLinkState::WaitingForAnswer));

    boxed(|| runtime.shutdown()).await;
}

/// mdk#5228 + mdk#5229: when a 15 s pairing timer is already armed, an inline
/// delivery that schedules a 5 s KeyPackage retry must shorten the armed
/// deadline to ~5 s, and calling `Start` while a 15 s timer is armed must wake
/// `Job::DevicePairing` immediately without waiting 15 s.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn start_wakes_immediately_and_short_kp_retry_shortens_armed_fifteen_second_timer() {
    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop, mut tablet]) =
        boxed(|| alice_devices_with_options::<3>(0, false, false, None, Some(clock.clone()))).await;

    // Arm a 15 s Job::DevicePairing timer on phone via a failing unlink.
    let (group_id, laptop_slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    let failed_record = link_record(&phone, &group_id, &laptop_slot);
    let app_storage = phone.app.account_storage("alice").unwrap();
    assert!(
        app_storage
            .app_storage()
            .decide_device_link(
                &failed_record.group_id_hex,
                &failed_record.slot_hex,
                DeviceLinkOutcome::Failed,
                clock.wall_secs(),
            )
            .unwrap()
    );
    app_storage
        .app_storage()
        .mark_device_link_welcome_withdrawn(&failed_record.group_id_hex, &failed_record.slot_hex)
        .unwrap();
    relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);

    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Prepare tablet's PairingRequest, then hide all KeyPackages on the relay
    // so phone's inline delivery drive misses and schedules a 5 s KP retry.
    let before_request = relay.published_events.lock().unwrap().len();
    tablet.op(DeviceLinkOp::Start).await;
    let request = pairing_request(&relay, before_request, "tablet PairingRequest");
    let hidden_kps: Vec<_> = {
        let mut published = relay.published_events.lock().unwrap();
        let mut saved = Vec::new();
        published.retain(|event| {
            if event.kind == 443 || event.kind == 30443 {
                saved.push(event.clone());
                false
            } else {
                true
            }
        });
        saved
    };

    route_pairing_request(&app, &account_id_hex, &request);
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Restore tablet's KeyPackages and advance only 6 s (well below the 15 s
    // timer that was already armed before the delivery).
    relay.published_events.lock().unwrap().extend(hidden_kps);
    let mut events = runtime.subscribe();
    while events.try_recv().is_ok() {}
    let before_answer_1059 = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .count();

    clock.advance_ms(6_000);
    tokio::time::advance(Duration::from_secs(6)).await;
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_answer_1059 + 1,
        false,
        "5 s KP retry must shorten the already-armed 15 s pairing timer and publish Answer",
    )
    .await;
    let answer_announced = tokio::time::timeout(
        Duration::from_secs(5),
        link_announced(&mut events, &account_id_hex),
    )
    .await;
    assert_eq!(
        answer_announced,
        Ok(true),
        "standalone 5 s KP retry must emit DeviceLinkChanged once Answer settles"
    );

    // Job::DevicePairing is now armed on a fresh 15 s timer. Calling `Start`
    // must wake `Job::DevicePairing` immediately without advancing the clock.
    let (start_entered, start_release) = relay.hold_next_publish_of_kind(1059);
    let started = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    tokio::time::timeout(Duration::from_secs(5), start_entered.notified())
        .await
        .expect("Start must wake Job::DevicePairing immediately even with a 15 s timer armed");
    start_release.notify_one();

    boxed(|| runtime.shutdown()).await;
}

/// mdk#5228: a pairing request arriving during a multi-slice startup drain
/// must drive and answer between slices on an ungrouped device, while on a
/// grouped device (or on storage read error) it must fail closed and preserve
/// D67 offline-removal safety (zero outbound pairing events and zero false
/// unvalidated `Pending` prompts before startup drain completes).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_request_during_startup_drain_ungrouped_progresses_and_grouped_preserves_d67() {
    // Part 1: Ungrouped device drives and answers between startup catch-up slices.
    {
        let (relay, [phone, mut laptop]) = alice_devices::<2>().await;
        let Device {
            _dir, app, client, ..
        } = phone;
        assert!(
            client.device_pairing_allowed_during_startup(),
            "ungrouped client allows pairing during startup drain"
        );
        let account_label = client.state.label.clone();
        let account_id_hex = app
            .account_home()
            .account(&account_label)
            .unwrap()
            .account_id_hex;
        drop(client);

        let before_request = relay.published_events.lock().unwrap().len();
        laptop.op(DeviceLinkOp::Start).await;
        let request = pairing_request(&relay, before_request, "laptop PairingRequest");

        let runtime = MarmotAppRuntime::new(app.clone());
        let pin = Arc::new(tokio::sync::Barrier::new(2));
        runtime
            .shared_services()
            .set_next_catch_up_barrier(&account_id_hex, pin.clone());
        boxed(|| runtime.reconcile_accounts()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), pin.wait())
            .await
            .expect("worker reaches startup catch-up barrier");

        // Queue laptop's Request plus 18 unknown-group filler deliveries so
        // slice 1 ingests the Request into PairingInbox and yields before the
        // startup drain completes (`account_sync.attempts == 0`).
        route_pairing_request(&app, &account_id_hex, &request);
        for index in 0..18u8 {
            route_unknown_group_filler(&app, &account_id_hex, &request, index);
        }
        let (answer_entered, answer_release) = relay.hold_next_publish_of_kind(1059);
        let before_answer_1059 = relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count();

        tokio::time::timeout(Duration::from_secs(5), pin.wait())
            .await
            .expect("release startup slice 1");

        tokio::time::timeout(Duration::from_secs(5), answer_entered.notified())
            .await
            .expect("ungrouped device must drive Job::DevicePairing between startup slices");
        assert_eq!(
            runtime
                .shared_services()
                .app_performance_telemetry()
                .snapshot()
                .account_sync
                .attempts,
            0,
            "pairing Answer publish must start before startup drain finishes"
        );

        answer_release.notify_one();
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_answer_1059 + 1,
            false,
            "ungrouped Answer must land on relay",
        )
        .await;
        boxed(|| crate::worker_fences::worker_startup_finished(&runtime, &account_label))
            .await
            .unwrap();
        boxed(|| runtime.shutdown()).await;
    }

    // Part 2: Grouped device preserves D67 across a multi-slice startup drain
    // when an offline removal sits behind a pairing Request, and fails closed
    // when storage cannot be read.
    {
        let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let phone_slot = phone.slot_hex();
        assert!(
            !phone.client.device_pairing_allowed_during_startup(),
            "grouped client must not allow pairing drives during startup drain"
        );

        let Device {
            _dir, app, client, ..
        } = phone;
        let account_label = client.state.label.clone();
        let account_id_hex = app
            .account_home()
            .account(&account_label)
            .unwrap()
            .account_id_hex;
        drop(client);

        // While phone is offline, laptop settles its view, removes phone from
        // the device group, and tablet publishes a PairingRequest.
        let _ = laptop.step(&relay).await;
        let before_removal = relay.published_events.lock().unwrap().len();
        boxed(|| laptop.client.remove_linked_device(&phone_slot))
            .await
            .unwrap();
        let removal_event = relay.published_events.lock().unwrap()[before_removal..]
            .iter()
            .find(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
            .expect("laptop publishes device-group removal commit")
            .clone();

        let before_request = relay.published_events.lock().unwrap().len();
        tablet.op(DeviceLinkOp::Start).await;
        let request = pairing_request(&relay, before_request, "tablet PairingRequest");
        let before_phone_1059 = relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count();

        let runtime = MarmotAppRuntime::new(app.clone());
        let mut events = runtime.subscribe();
        let pin = Arc::new(tokio::sync::Barrier::new(2));
        runtime
            .shared_services()
            .set_next_catch_up_barrier(&account_id_hex, pin.clone());
        boxed(|| runtime.reconcile_accounts()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), pin.wait())
            .await
            .expect("grouped worker reaches startup catch-up barrier");

        // Delivery 0: tablet's PairingRequest; Deliveries 1..=18: filler so
        // slice 1 yields while startup_draining is still true; Delivery 19:
        // laptop's removal commit in slice 2.
        route_pairing_request(&app, &account_id_hex, &request);
        for index in 0..18u8 {
            route_unknown_group_filler(&app, &account_id_hex, &request, index);
        }
        app.inner
            .relay_plane
            .route_account_delivery_for_test(cgka_traits::TransportDelivery {
                account_id: MemberId::new(hex::decode(&account_id_hex).unwrap()),
                group_id_hint: Some(group),
                message: removal_event.to_transport_message().unwrap(),
                received_at: cgka_traits::Timestamp(unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".into()),
                    plane: cgka_traits::TransportDeliveryPlane::Group,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            });

        tokio::time::timeout(Duration::from_secs(5), pin.wait())
            .await
            .expect("release grouped startup slice 1");

        let mut saw_pending_activity = false;
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                match events.recv().await {
                    Ok(MarmotAppEvent::DeviceLinkActivityChanged {
                        account_id_hex: changed,
                        ..
                    }) if changed == account_id_hex => {
                        if let Ok(Some(attempts)) =
                            runtime.device_link_activity(&account_label).await
                            && attempts
                                .iter()
                                .any(|a| a.state == crate::DeviceLinkAttemptState::Pending)
                        {
                            saw_pending_activity = true;
                        }
                    }
                    Ok(MarmotAppEvent::DeviceUnlinked {
                        account_id_hex: unlinked,
                        ..
                    }) if unlinked == account_id_hex => break,
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        panic!("events closed before DeviceUnlinked")
                    }
                }
            }
        })
        .await
        .expect("grouped device removed offline must unlink on startup drain");

        let after_phone_1059 = relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count();
        assert_eq!(
            after_phone_1059, before_phone_1059,
            "removed grouped device must publish zero kind:1059 pairing answers during startup drain (D67)"
        );
        assert!(
            !saw_pending_activity,
            "grouped device must not announce unvalidated Pending prompt during startup drain"
        );
        boxed(|| runtime.shutdown()).await;
    }

    // Part 3: Fail closed when storage cannot be read.
    {
        let (_relay, [ungrouped]) = alice_devices::<1>().await;
        assert!(ungrouped.client.device_pairing_allowed_during_startup());
        ungrouped.app.close_storage().unwrap();
        assert!(ungrouped.client.trusted_device_group().is_err());
        assert!(
            !ungrouped.client.device_pairing_allowed_during_startup(),
            "storage error must fail closed (never treat errored lookup as ungrouped)"
        );
    }
}

/// mdk#5229: with an unacknowledged, backed-off `PairingRequest` still in
/// `outbox`, (a) a validated `Answer` producing `Reveal` retires the stale
/// `PairingRequest` so `Reveal` publishes immediately without waiting for the
/// 5 s backoff, and (b) peer-originated `Ended { cancel: None }` purges the
/// stale `PairingRequest` without transmitting `PairingCancel` and unblocks a
/// replacement `Start`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn unacknowledged_request_is_retired_by_answer_reveal_and_peer_cancel() {
    let count_attempted_1059 = |relay: &ScriptedPushRelayClient| {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = |relay: &ScriptedPushRelayClient| {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Part (a): Validated Answer producing Reveal retires the backed-off Request.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, laptop]) =
            boxed(|| alice_devices_with_options::<2>(0, false, false, None, Some(clock.clone())))
                .await;
        let (_dir, app, account_label, account_id_hex, runtime) =
            reopen_pairing_phone(laptop).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        let before_attempted = count_attempted_1059(&relay);
        relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
        let started = boxed(|| runtime.start_device_link(&account_label))
            .await
            .unwrap();
        assert_eq!(
            started.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        );
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_attempted + 1,
            true,
            "initial failed PairingRequest attempt must run promptly",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        let attempted_request = relay
            .attempted_events()
            .into_iter()
            .rev()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("failed PairingRequest recorded in attempted_events");
        relay.allow_all_publish_kinds();

        // Phone saw the Request (e.g., via another relay or dropped ACK) and answers it.
        let before_answer_events = relay.published_events.lock().unwrap().len();
        boxed(|| {
            super::canonical_membership::deliver_events(
                &mut phone.client,
                std::slice::from_ref(&attempted_request),
            )
        })
        .await;
        let _ = phone.op(DeviceLinkOp::Read).await;
        let answer_event = relay.published_events.lock().unwrap()[before_answer_events..]
            .iter()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("phone publishes PairingAnswer")
            .clone();
        phone.cursor = relay.published_events.lock().unwrap().len();

        // Route Answer to laptop with wall clock still frozen before the 5 s backoff:
        // Reveal must retire the stale Request and publish immediately.
        let before_reveal_attempted = count_attempted_1059(&relay);
        let before_reveal_published = count_published_1059(&relay);
        route_pairing_request(&app, &account_id_hex, &answer_event);
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_reveal_published + 1,
            false,
            "Reveal must publish immediately without waiting behind backed-off Request",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        assert_eq!(
            count_attempted_1059(&relay),
            before_reveal_attempted + 1,
            "only Reveal must be attempted (stale Request must be retired)"
        );

        let laptop_snapshot = boxed(|| runtime.device_link_snapshot(&account_label))
            .await
            .unwrap();
        let Some(NewDeviceLinkState::Comparing { code: laptop_code }) = laptop_snapshot.new_device
        else {
            panic!(
                "laptop must reach Comparing after Answer, got {:?}",
                laptop_snapshot.new_device
            );
        };
        let phone_snapshot = phone.step(&relay).await;
        let phone_code = phone_snapshot
            .prompts
            .iter()
            .find_map(|prompt| match &prompt.state {
                DeviceLinkPromptState::Comparing { code } => Some(code.clone()),
                _ => None,
            })
            .expect("phone must receive Reveal and enter Comparing");
        assert_eq!(phone_code, laptop_code);

        boxed(|| runtime.shutdown()).await;
    }

    // Part (b): Peer-originated `Ended { cancel: None }` purges the backed-off
    // Request without sending `PairingCancel` and unblocks a replacement `Start`.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, laptop]) =
            boxed(|| alice_devices_with_options::<2>(0, false, false, None, Some(clock.clone())))
                .await;
        let (_dir, app, account_label, account_id_hex, runtime) =
            reopen_pairing_phone(laptop).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        let before_attempted = count_attempted_1059(&relay);
        relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
        let started1 = boxed(|| runtime.start_device_link(&account_label))
            .await
            .unwrap();
        assert_eq!(
            started1.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        );
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_attempted + 1,
            true,
            "session 1 failed PairingRequest attempt must run promptly",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        let attempted_request1 = relay
            .attempted_events()
            .into_iter()
            .rev()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("session 1 failed PairingRequest recorded in attempted_events");
        relay.allow_all_publish_kinds();

        // Phone reads the Request and declines it, producing a peer PairingCancel.
        boxed(|| {
            super::canonical_membership::deliver_events(
                &mut phone.client,
                std::slice::from_ref(&attempted_request1),
            )
        })
        .await;
        let phone_snap = phone.op(DeviceLinkOp::Read).await;
        let prompt_id = phone_snap.prompts[0].prompt_id.clone();
        let before_cancel_events = relay.published_events.lock().unwrap().len();
        let _ = phone
            .op(DeviceLinkOp::Decline {
                prompt_id: prompt_id.clone(),
            })
            .await;
        let cancel_event = relay.published_events.lock().unwrap()[before_cancel_events..]
            .iter()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("phone decline publishes PairingCancel")
            .clone();
        phone.cursor = relay.published_events.lock().unwrap().len();

        let mut events = runtime.subscribe();
        while events.try_recv().is_ok() {}
        let before_peer_cancel_attempted = count_attempted_1059(&relay);
        let before_peer_cancel_published = count_published_1059(&relay);
        route_pairing_request(&app, &account_id_hex, &cancel_event);
        let announced = tokio::time::timeout(
            Duration::from_secs(5),
            link_announced(&mut events, &account_id_hex),
        )
        .await;
        assert_eq!(
            announced,
            Ok(true),
            "peer Cancel must settle session 1 and emit DeviceLinkChanged"
        );
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        let ended = boxed(|| runtime.device_link_snapshot(&account_label))
            .await
            .unwrap();
        assert_eq!(
            ended.new_device,
            Some(NewDeviceLinkState::Ended {
                reason: DeviceLinkEndReason::CancelledElsewhere,
            })
        );
        assert_eq!(
            count_attempted_1059(&relay),
            before_peer_cancel_attempted,
            "peer-originated Ended must not transmit PairingCancel or retry the ended Request"
        );
        assert_eq!(
            count_published_1059(&relay),
            before_peer_cancel_published,
            "peer-originated Ended must publish zero kind:1059 events"
        );

        // Replacement Start (still before session 1's 5 s backoff) must publish immediately.
        let started2 = boxed(|| runtime.start_device_link(&account_label))
            .await
            .unwrap();
        assert_eq!(
            started2.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        );
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_peer_cancel_published + 1,
            false,
            "replacement Start must publish immediately without waiting behind ended session's Request",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        assert_eq!(
            count_attempted_1059(&relay),
            before_peer_cancel_attempted + 1,
            "replacement Start must attempt only its own PairingRequest"
        );
        let phone_snap2 = phone.step(&relay).await;
        assert_eq!(phone_snap2.prompts.len(), 1);
        assert_ne!(phone_snap2.prompts[0].prompt_id, prompt_id);

        boxed(|| runtime.shutdown()).await;
    }
}

/// Bug 1: when an awaited KeyPackage directory read takes >= 5 s, `fetch_after`
/// must count from the post-await wall clock so backoff stays 5 s instead of
/// collapsing to a 1 s busy loop.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slow_key_package_fetch_paces_backoff_from_post_await_clock() {
    struct ClockAdvancingDirectoryFetcher {
        inner: Arc<super::device_group::LimitAndCompletionDirectoryFetcher>,
        clock: ManualSessionClock,
        advance_ms: u64,
    }

    #[async_trait::async_trait]
    impl transport_nostr::DirectoryRelayFetcher for ClockAdvancingDirectoryFetcher {
        async fn fetch_directory_events(
            &self,
            request: transport_nostr::DirectoryFetchRequest,
        ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
            self.clock.advance_ms(self.advance_ms);
            self.inner.fetch_directory_events(request).await
        }

        async fn fetch_directory_events_with_completion(
            &self,
            request: transport_nostr::DirectoryFetchRequest,
        ) -> Result<transport_nostr::DirectoryFetchOutcome, String> {
            self.clock.advance_ms(self.advance_ms);
            self.inner
                .fetch_directory_events_with_completion(request)
                .await
        }
    }

    let clock = ManualSessionClock::from_system_now();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let base_fetcher =
        Arc::new(super::device_group::LimitAndCompletionDirectoryFetcher::new(relay.clone()));
    let slow_fetcher = Arc::new(ClockAdvancingDirectoryFetcher {
        inner: base_fetcher.clone(),
        clock: clock.clone(),
        advance_ms: 6_000,
    });

    let (phone_dir, alice_id, secret) = new_alice_account();
    let mut phone_app = MarmotApp::with_relay_and_config(
        phone_dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone())
    .with_session_clock_for_test(clock.clone());
    phone_app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay.clone(),
        slow_fetcher,
        false,
    );
    super::device_group::remember_test_member_relay_lists(
        &phone_app,
        &alice_id,
        "wss://relay.example",
    );
    let mut phone_client = boxed(|| phone_app.client("alice")).await.unwrap();
    boxed(|| published_key_package(&mut phone_client, &relay)).await;

    let laptop_dir = import_alice(&secret);
    let laptop_app = MarmotApp::with_relay_and_config(
        laptop_dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone())
    .with_session_clock_for_test(clock.clone());
    super::device_group::remember_test_member_relay_lists(
        &laptop_app,
        &alice_id,
        "wss://relay.example",
    );
    let mut laptop_client = boxed(|| laptop_app.client("alice")).await.unwrap();
    boxed(|| published_key_package(&mut laptop_client, &relay)).await;
    let mut laptop = Device {
        _dir: laptop_dir,
        app: laptop_app,
        client: laptop_client,
        cursor: 0,
    };

    // Hide all of laptop's KeyPackages so phone's awaited fetch misses while
    // advancing the wall clock by 6 s (> 5 s KEY_PACKAGE_RETRY_SECS).
    for event in relay.published_events.lock().unwrap().iter() {
        if event.kind == 443 || event.kind == 30443 {
            base_fetcher.hide_event(&event.id);
        }
    }
    let before_request = relay.published_events.lock().unwrap().len();
    laptop.op(DeviceLinkOp::Start).await;
    let request = pairing_request(&relay, before_request, "laptop PairingRequest");
    boxed(|| {
        super::canonical_membership::deliver_events(
            &mut phone_client,
            std::slice::from_ref(&request),
        )
    })
    .await;

    let fetches_before = base_fetcher.key_package_fetch_count();
    let t0 = clock.wall_secs();
    boxed(|| phone_client.drive_device_pairing_at(t0)).await;
    let fetches_after_first = base_fetcher.key_package_fetch_count();
    assert!(
        fetches_after_first > fetches_before,
        "initial drive must fetch KeyPackages"
    );
    let t_after_first = clock.wall_secs();
    assert!(
        t_after_first >= t0 + 6,
        "awaited KeyPackage fetch must have advanced the wall clock past 5 s"
    );

    let mono_now = tokio::time::Instant::now();
    let next_deadline = phone_client
        .device_pairing_next_deadline(t_after_first, mono_now, Duration::from_secs(15))
        .expect("missing KeyPackage must remain owed");
    assert_eq!(
        next_deadline.saturating_duration_since(mono_now),
        Duration::from_secs(5),
        "backoff after a slow awaited KeyPackage fetch must be a full 5 s from post-await time, not 1 s"
    );

    // 3 s after the slow fetch returned (< 5 s), driving again must NOT re-fetch.
    clock.advance_ms(3_000);
    let t_during_backoff = clock.wall_secs();
    boxed(|| phone_client.drive_device_pairing_at(t_during_backoff)).await;
    assert_eq!(
        base_fetcher.key_package_fetch_count(),
        fetches_after_first,
        "must not re-fetch KeyPackages before 5 s have elapsed since the previous fetch finished"
    );

    // 2 s later (5 s after the slow fetch returned), driving MUST re-fetch.
    clock.advance_ms(2_000);
    let t_due = clock.wall_secs();
    boxed(|| phone_client.drive_device_pairing_at(t_due)).await;
    assert!(
        base_fetcher.key_package_fetch_count() > fetches_after_first,
        "must re-fetch KeyPackages once 5 s have elapsed since the previous fetch finished"
    );
}

/// Bug 2: calling `runtime.shutdown()` immediately after `cancel_device_link()`
/// must let the queued/in-flight `PairingCancel` finish publishing within the
/// shutdown grace window so the peer closes the session instead of staying
/// stuck until TTL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_pairing_cancel_after_cancel_device_link() {
    let (relay, [mut phone, laptop]) = alice_devices::<2>().await;
    let Device {
        _dir, app, client, ..
    } = laptop;
    let account_label = client.state.label.clone();
    drop(client);

    let runtime = pairing_runtime(&app, &account_label).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    let before_request = count_published_1059();
    let started = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_request + 1,
        false,
        "PairingRequest must land on relay",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Phone tracks the live request so we can verify it receives PairingCancel.
    let phone_after_req = phone.step(&relay).await;
    assert_eq!(phone_after_req.prompts.len(), 1);
    assert_eq!(
        phone_after_req.prompts[0].state,
        DeviceLinkPromptState::Preparing
    );

    // Hold PairingCancel on the relay, call cancel_device_link(), and
    // immediately invoke runtime.shutdown().
    let before_cancel = count_published_1059();
    let (entered, release) = relay.hold_next_publish_of_kind(1059);
    let cancelled = boxed(|| runtime.cancel_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    let shutdown = tokio::spawn({
        let runtime = runtime.clone();
        async move { boxed(|| runtime.shutdown()).await }
    });

    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("WorkerStop::Shutdown must allow PairingCancel to run instead of aborting it");
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("runtime shutdown must finish promptly once PairingCancel lands")
        .unwrap();

    assert_eq!(
        count_published_1059(),
        before_cancel + 1,
        "PairingCancel must finish publishing during WorkerStop::Shutdown"
    );
    let phone_after_cancel = phone.step(&relay).await;
    assert_eq!(phone_after_cancel.prompts.len(), 1);
    assert_eq!(
        phone_after_cancel.prompts[0].state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere,
        },
        "peer must receive PairingCancel drained during shutdown"
    );
}

/// Regression (mdk#5229): calling `runtime.shutdown()` immediately after
/// `confirm_device_link_match()` returns `Joining` (with the Welcome wait
/// already saved on disk) must drain the queued/in-flight `PairingConfirm`
/// within the shutdown grace window instead of dropping it, so the existing
/// device receives `Confirm` and commits the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_pairing_confirm_after_confirm_device_link_match() {
    let (relay, [mut phone, laptop]) = alice_devices::<2>().await;
    let laptop_slot_hex = laptop.slot_hex();
    let Device {
        _dir, app, client, ..
    } = laptop;
    let account_label = client.state.label.clone();
    let account_id_hex = hex::encode(client.adapter.account_id().as_slice());
    drop(client);

    let runtime = pairing_runtime(&app, &account_label).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // 1. New device starts pairing -> phone answers.
    let before_request = count_published_1059();
    let started = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_request + 1,
        false,
        "PairingRequest must land on relay",
    )
    .await;
    let before_answer = relay.published_events.lock().unwrap().len();
    let _phone_after_req = phone.step(&relay).await;
    let answer = pairing_request(&relay, before_answer, "phone PairingAnswer");

    // 2. Route Answer to new device -> new device sends Reveal -> phone links (sends phone Confirm).
    let before_reveal = count_published_1059();
    route_pairing_request(&app, &account_id_hex, &answer);
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_reveal + 1,
        false,
        "PairingReveal must land on relay",
    )
    .await;
    let phone_prompt = phone.step(&relay).await;
    let (prompt_id, _) = prompt_code(&phone_prompt, &laptop_slot_hex);
    let before_phone_confirm = relay.published_events.lock().unwrap().len();
    let _linking = phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices {
                add_to_all_chats: false,
                bring_history: false,
                ..DeviceLinkChoices::new("Laptop")
            },
        })
        .await;
    let phone_confirm = pairing_request(&relay, before_phone_confirm, "phone PairingConfirm");
    route_pairing_request(&app, &account_id_hex, &phone_confirm);
    boxed(|| runtime.catch_up_accounts()).await.unwrap();
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // 3. Hold new device's PairingConfirm on the relay, confirm match (Joining),
    //    and immediately invoke runtime.shutdown().
    let before_confirm = count_published_1059();
    let (entered, release) = relay.hold_next_publish_of_kind(1059);
    let joining = boxed(|| runtime.confirm_device_link_match(&account_label))
        .await
        .unwrap();
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
    assert_eq!(
        app.inner.welcome_waves_in_flight.count(),
        1,
        "queued PairingConfirm must hold welcome_waves_in_flight across shutdown"
    );

    let shutdown = tokio::spawn({
        let runtime = runtime.clone();
        async move { boxed(|| runtime.shutdown()).await }
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("WorkerStop::Shutdown must allow PairingConfirm to run instead of aborting it");
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("runtime shutdown must finish promptly once PairingConfirm lands")
        .unwrap();

    assert_eq!(
        count_published_1059(),
        before_confirm + 1,
        "PairingConfirm must finish publishing during WorkerStop::Shutdown"
    );
    let _phone_committed = phone.step(&relay).await;
    assert!(
        phone.client.trusted_device_group().unwrap().is_some(),
        "existing device must receive PairingConfirm drained during shutdown and commit the device group"
    );
}

/// An existing device's `PairingConfirm` must NOT be drained across shutdown:
/// its approval session lives only in memory, so draining `Confirm` on teardown
/// would move the new device into `Joining` while leaving nobody alive to
/// commit the Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_device_confirm_is_not_drained_across_shutdown() {
    let (relay, [phone, mut laptop]) = alice_devices::<2>().await;
    let laptop_slot_hex = laptop.slot_hex();
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // 1. Laptop starts -> phone answers -> laptop reveals.
    let before_req = relay.published_events.lock().unwrap().len();
    laptop.op(DeviceLinkOp::Start).await;
    let request = pairing_request(&relay, before_req, "laptop PairingRequest");
    let before_answer = count_published_1059();
    route_pairing_request(&app, &account_id_hex, &request);
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_answer + 1,
        false,
        "phone PairingAnswer must land on relay",
    )
    .await;
    let before_reveal = relay.published_events.lock().unwrap().len();
    let _laptop_comparing = laptop.step(&relay).await;
    let reveal = pairing_request(&relay, before_reveal, "laptop PairingReveal");
    route_pairing_request(&app, &account_id_hex, &reveal);
    boxed(|| runtime.catch_up_accounts()).await.unwrap();
    let snap = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    let (prompt_id, _) = prompt_code(&snap, &laptop_slot_hex);

    // 2. Hold existing-device PairingConfirm on the relay, tap Link, verify it
    //    does NOT acquire welcome_waves_in_flight, and shutdown cancels it
    //    immediately without waiting for relay release.
    let before_confirm = count_published_1059();
    let (entered, _release) = relay.hold_next_publish_of_kind(1059);
    boxed(|| {
        runtime.link_device(
            &account_label,
            &prompt_id,
            DeviceLinkChoices {
                add_to_all_chats: false,
                bring_history: false,
                ..DeviceLinkChoices::new("Laptop")
            },
        )
    })
    .await
    .unwrap();
    assert_eq!(
        app.inner.welcome_waves_in_flight.count(),
        0,
        "existing-device PairingConfirm must not hold welcome_waves_in_flight"
    );
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("existing-device Confirm must reach the held relay");
    tokio::time::timeout(Duration::from_secs(5), boxed(|| runtime.shutdown()))
        .await
        .expect("shutdown must cancel existing-device Confirm immediately without waiting");
    assert_eq!(
        count_published_1059(),
        before_confirm,
        "existing-device Confirm must not publish during shutdown"
    );
}

/// Bug 3: existing-device `Decline`, `ReportPromptMismatch`, and inbound peer
/// cancellation, as well as cancelling a new-device `Joining` link, must purge
/// any backed-off/stale `Answer`/`Confirm` entries from the pairing outbox so
/// stale messages never block `Cancel` or leak after termination.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn existing_device_decline_mismatch_peer_cancel_and_cancelled_joining_purge_stale_outbox() {
    let count_attempted_1059 = |relay: &ScriptedPushRelayClient| {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = |relay: &ScriptedPushRelayClient| {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Part (a): Existing-device `Decline` purges a backed-off `Answer` and
    // publishes `Cancel` immediately without waiting 5 s or retrying `Answer`.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [phone, mut laptop]) =
            boxed(|| alice_devices_with_options::<2>(0, false, false, None, Some(clock.clone())))
                .await;
        let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        let before_req = relay.published_events.lock().unwrap().len();
        laptop.op(DeviceLinkOp::Start).await;
        let request = pairing_request(&relay, before_req, "laptop Request for decline test");

        let before_answer_attempted = count_attempted_1059(&relay);
        relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
        route_pairing_request(&app, &account_id_hex, &request);
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_answer_attempted + 1,
            true,
            "initial Answer attempt must fail and enter 5 s backoff",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        relay.allow_all_publish_kinds();

        let snap = boxed(|| runtime.device_link_snapshot(&account_label))
            .await
            .unwrap();
        let prompt_id = snap.prompts[0].prompt_id.clone();

        let before_decline_attempted = count_attempted_1059(&relay);
        let before_decline_published = count_published_1059(&relay);
        boxed(|| runtime.decline_device_link(&account_label, &prompt_id))
            .await
            .unwrap();
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_decline_published + 1,
            false,
            "Decline must purge backed-off Answer and publish Cancel immediately",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        assert_eq!(
            count_attempted_1059(&relay),
            before_decline_attempted + 1,
            "Decline must publish only Cancel, never retry stale Answer"
        );
        let laptop_after = laptop.step(&relay).await;
        assert_eq!(
            laptop_after.new_device,
            Some(NewDeviceLinkState::Ended {
                reason: DeviceLinkEndReason::CancelledElsewhere,
            })
        );
        boxed(|| runtime.shutdown()).await;
    }

    // Part (b): Existing-device `ReportPromptMismatch` after an unacked
    // `Answer` publishes only `Cancel(CodesDiffer)` immediately without
    // retrying the stale `Answer`.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [phone, mut laptop]) =
            boxed(|| alice_devices_with_options::<2>(0, false, false, None, Some(clock.clone())))
                .await;
        let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        let before_req = relay.published_events.lock().unwrap().len();
        laptop.op(DeviceLinkOp::Start).await;
        let request = pairing_request(&relay, before_req, "laptop Request for mismatch test");

        let before_answer_attempted = count_attempted_1059(&relay);
        relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
        route_pairing_request(&app, &account_id_hex, &request);
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_answer_attempted + 1,
            true,
            "initial Answer attempt must fail and enter 5 s backoff",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        let attempted_answer = relay
            .attempted_events()
            .into_iter()
            .rev()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("failed Answer recorded in attempted_events");
        relay.allow_all_publish_kinds();

        // Deliver the unacked Answer to laptop so laptop emits Reveal.
        let before_reveal = relay.published_events.lock().unwrap().len();
        boxed(|| {
            super::canonical_membership::deliver_events(
                &mut laptop.client,
                std::slice::from_ref(&attempted_answer),
            )
        })
        .await;
        let _ = laptop.op(DeviceLinkOp::Read).await;
        let reveal_event = relay.published_events.lock().unwrap()[before_reveal..]
            .iter()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("laptop publishes Reveal")
            .clone();
        laptop.cursor = relay.published_events.lock().unwrap().len();

        route_pairing_request(&app, &account_id_hex, &reveal_event);
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        let snap = boxed(|| runtime.device_link_snapshot(&account_label))
            .await
            .unwrap();
        let prompt_id = snap.prompts[0].prompt_id.clone();

        let before_mismatch_attempted = count_attempted_1059(&relay);
        let before_mismatch_published = count_published_1059(&relay);
        boxed(|| runtime.report_device_link_prompt_mismatch(&account_label, &prompt_id))
            .await
            .unwrap();
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_mismatch_published + 1,
            false,
            "ReportPromptMismatch must publish Cancel(CodesDiffer) immediately",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        assert_eq!(
            count_attempted_1059(&relay),
            before_mismatch_attempted + 1,
            "ReportPromptMismatch must publish only Cancel(CodesDiffer)"
        );
        let laptop_after = laptop.step(&relay).await;
        assert_eq!(
            laptop_after.new_device,
            Some(NewDeviceLinkState::Ended {
                reason: DeviceLinkEndReason::CodesDiffer,
            })
        );
        boxed(|| runtime.shutdown()).await;
    }

    // Part (c): Inbound peer cancellation on existing device purges a backed-off
    // `Answer` so advancing past 5 s publishes zero stale events.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [phone, mut laptop]) =
            boxed(|| alice_devices_with_options::<2>(0, false, false, None, Some(clock.clone())))
                .await;
        let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        let before_req = relay.published_events.lock().unwrap().len();
        laptop.op(DeviceLinkOp::Start).await;
        let request = pairing_request(&relay, before_req, "laptop Request for peer cancel test");

        let before_answer_attempted = count_attempted_1059(&relay);
        relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
        route_pairing_request(&app, &account_id_hex, &request);
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_answer_attempted + 1,
            true,
            "initial Answer attempt must fail and enter 5 s backoff",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        relay.allow_all_publish_kinds();

        // Laptop cancels; route its Cancel to phone.
        let before_cancel = relay.published_events.lock().unwrap().len();
        laptop.op(DeviceLinkOp::Cancel).await;
        let cancel_event = relay.published_events.lock().unwrap()[before_cancel..]
            .iter()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("laptop publishes PairingCancel")
            .clone();

        let before_route_attempted = count_attempted_1059(&relay);
        let before_route_published = count_published_1059(&relay);
        route_pairing_request(&app, &account_id_hex, &cancel_event);
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        // Advance well past the 5 s backoff: stale Answer must NOT retry.
        clock.advance_ms(10_000);
        tokio::time::advance(Duration::from_secs(10)).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        assert_eq!(
            count_attempted_1059(&relay),
            before_route_attempted,
            "inbound peer cancel on existing device must purge backed-off Answer"
        );
        assert_eq!(count_published_1059(&relay), before_route_published);
        boxed(|| runtime.shutdown()).await;
    }

    // Part (d): Cancelling a new device while `Joining` purges its backed-off
    // `Confirm` so advancing past 5 s publishes zero stale `Confirm` events.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, laptop]) =
            boxed(|| alice_devices_with_options::<2>(0, false, false, None, Some(clock.clone())))
                .await;
        let laptop_slot = laptop.slot_hex();
        let (_dir, app, account_label, account_id_hex, runtime) =
            reopen_pairing_phone(laptop).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        // Reach Comparing on both sides.
        let before_start = count_published_1059(&relay);
        boxed(|| runtime.start_device_link(&account_label))
            .await
            .unwrap();
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_start + 1,
            false,
            "laptop PairingRequest lands",
        )
        .await;
        let before_answer = relay.published_events.lock().unwrap().len();
        let _ = phone.step(&relay).await;
        let answer = relay.published_events.lock().unwrap()[before_answer..]
            .iter()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("phone publishes Answer")
            .clone();

        let before_reveal = count_published_1059(&relay);
        route_pairing_request(&app, &account_id_hex, &answer);
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_reveal + 1,
            false,
            "laptop publishes Reveal",
        )
        .await;
        let phone_comparing = phone.step(&relay).await;
        let prompt_id = phone_comparing
            .prompt_for_slot(&laptop_slot)
            .expect("phone sees laptop prompt")
            .prompt_id
            .clone();

        // Phone confirms (publishes Confirm); route phone's Confirm to laptop.
        let before_phone_confirm = relay.published_events.lock().unwrap().len();
        let _ = phone
            .op(DeviceLinkOp::Link {
                prompt_id,
                choices: DeviceLinkChoices::new("Laptop"),
            })
            .await;
        let phone_confirm = relay.published_events.lock().unwrap()[before_phone_confirm..]
            .iter()
            .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .expect("phone publishes Confirm")
            .clone();
        route_pairing_request(&app, &account_id_hex, &phone_confirm);
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        // Fail kind:1059 while laptop confirms match (entering Joining with Confirm backed off).
        let before_laptop_confirm = count_attempted_1059(&relay);
        relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
        let joining_snap = boxed(|| runtime.confirm_device_link_match(&account_label))
            .await
            .unwrap();
        assert_eq!(joining_snap.new_device, Some(NewDeviceLinkState::Joining));
        wait_for_relay_kind_count(
            &relay,
            transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            before_laptop_confirm + 1,
            true,
            "laptop Confirm attempt enters 5 s backoff",
        )
        .await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        relay.allow_all_publish_kinds();

        // Cancel while Joining: must purge the backed-off Confirm.
        let before_cancel_attempted = count_attempted_1059(&relay);
        let before_cancel_published = count_published_1059(&relay);
        let cancelled = boxed(|| runtime.cancel_device_link(&account_label))
            .await
            .unwrap();
        assert_eq!(
            cancelled.new_device,
            Some(NewDeviceLinkState::Ended {
                reason: DeviceLinkEndReason::Cancelled,
            })
        );
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();

        clock.advance_ms(10_000);
        tokio::time::advance(Duration::from_secs(10)).await;
        boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
            .await
            .unwrap();
        assert_eq!(
            count_attempted_1059(&relay),
            before_cancel_attempted,
            "cancelling Joining must purge backed-off Confirm so it never retries"
        );
        assert_eq!(count_published_1059(&relay), before_cancel_published);
        boxed(|| runtime.shutdown()).await;
    }
}

/// Bug 6: a hung detached pairing outbox publish (here an external signer that
/// never responds on the first `PairingAnswer`) must hit the bounded overall
/// publish timeout, clear the single-flight slot, retry after backoff, and
/// unblock subsequent pairing traffic (including a fresh `Start`).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn hung_detached_pairing_publish_times_out_and_unblocks_subsequent_start() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [phone, mut laptop]) = boxed(|| {
        alice_devices_with_options::<2>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    let before_request = relay.published_events.lock().unwrap().len();
    laptop.op(DeviceLinkOp::Start).await;
    let request = pairing_request(&relay, before_request, "laptop PairingRequest");

    // Hang the first PairingAnswer inside the external signer indefinitely
    // (never notify `hold.release`).
    let hold = signer.hold_next_pairing_answer();
    let before_hung_published = count_published_1059();
    route_pairing_request(&app, &account_id_hex, &request);
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("detached PairingAnswer must enter held external signer");

    // Queue a fresh `Start` behind the hung detached Answer publish.
    let started = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    assert_eq!(
        count_published_1059(),
        before_hung_published,
        "nothing published while first Answer is hung"
    );

    // Advance past PAIRING_OUTBOX_SIGN_TIMEOUT (180 s): the hung signer
    // publish times out, clears the single-flight slot, and backs off 5 s.
    let timeout_secs = crate::client::device_pairing::PAIRING_OUTBOX_SIGN_TIMEOUT.as_secs() + 1;
    clock.advance_ms(timeout_secs * 1_000);
    tokio::time::advance(Duration::from_secs(timeout_secs)).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Advance past the 5 s retry backoff: the retried Answer succeeds (no
    // longer held) and immediately unblocks the queued fresh `Start` Request.
    clock.advance_ms(6_000);
    tokio::time::advance(Duration::from_secs(6)).await;
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_hung_published + 2,
        false,
        "after hung publish times out, retried Answer and queued Start must both publish",
    )
    .await;

    boxed(|| runtime.shutdown()).await;
}

/// After signing completes, a hung relay publish must time out at
/// `PAIRING_OUTBOX_PUBLISH_TIMEOUT` (30 s) rather than waiting for
/// `PAIRING_OUTBOX_SIGN_TIMEOUT` (180 s) or the 10-minute session TTL, then
/// clear the single-flight slot and succeed on the next retry.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn detached_pairing_relay_publish_times_out_at_publish_timeout_not_sign_timeout() {
    let clock = ManualSessionClock::from_system_now();
    let (relay, [phone]) =
        boxed(|| alice_devices_with_options::<1>(0, false, false, None, Some(clock.clone()))).await;
    let (_dir, _app, account_label, _account_id_hex, runtime) = reopen_pairing_phone(phone).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Hold the first relay publish indefinitely after signing finishes.
    let (entered, _never_release) = relay.hold_next_publish_of_kind(1059);
    let before_published = count_published_1059();
    boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("detached PairingRequest must reach held relay publish");

    // Advance just past PAIRING_OUTBOX_PUBLISH_TIMEOUT (30 s) — well below
    // PAIRING_OUTBOX_SIGN_TIMEOUT (180 s) — so the hung relay attempt times out
    // and backs off 5 s.
    let publish_timeout_secs =
        crate::client::device_pairing::PAIRING_OUTBOX_PUBLISH_TIMEOUT.as_secs() + 1;
    assert!(
        publish_timeout_secs < crate::client::device_pairing::PAIRING_OUTBOX_SIGN_TIMEOUT.as_secs()
    );
    clock.advance_ms(publish_timeout_secs * 1_000);
    tokio::time::advance(Duration::from_secs(publish_timeout_secs)).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Advance past the 5 s retry backoff: the second attempt is not held and
    // lands promptly.
    clock.advance_ms(6_000);
    tokio::time::advance(Duration::from_secs(6)).await;
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_published + 1,
        false,
        "retried PairingRequest must publish after 30 s relay timeout clears the single-flight slot",
    )
    .await;

    boxed(|| runtime.shutdown()).await;
}

/// A slow manual external-signer approval (e.g. 100 s on Amber/NIP-46, past
/// the 30 s relay timeout but within `PAIRING_OUTBOX_SIGN_TIMEOUT`) must still
/// complete and publish on the first signer request without timing out.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slow_external_signer_approval_within_sign_timeout_publishes_once() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [phone, mut laptop]) = boxed(|| {
        alice_devices_with_options::<2>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    let before_request = relay.published_events.lock().unwrap().len();
    laptop.op(DeviceLinkOp::Start).await;
    let request = pairing_request(&relay, before_request, "laptop PairingRequest");

    let hold = signer.hold_next_pairing_answer();
    let before_published = count_published_1059();
    route_pairing_request(&app, &account_id_hex, &request);
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("detached PairingAnswer must enter held external signer");

    // Advance 100 s (> 30 s relay timeout, < 180 s signing timeout): signer
    // approval is still active and has not been aborted or retried.
    clock.advance_ms(100_000);
    tokio::time::advance(Duration::from_secs(100)).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    assert_eq!(count_published_1059(), before_published);

    // User approves in the external signer at 100 s -> publishes immediately.
    hold.release.notify_waiters();
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_published + 1,
        false,
        "100 s manual signer approval must publish on the single in-flight attempt",
    )
    .await;

    boxed(|| runtime.shutdown()).await;
}

/// Cancelling a Welcome wait (`Joining`) while the detached `Confirm` publish
/// is still held inside an external signer must withdraw the expectation,
/// purge/abort the in-flight `Confirm`, preserve the cancelled outcome, and
/// never publish the old `Confirm` once the signer eventually releases.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelling_welcome_wait_while_confirm_signer_is_held_keeps_old_confirmation_unsent() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [laptop, mut phone]) = boxed(|| {
        alice_devices_with_options::<2>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let laptop_slot = laptop.slot_hex();
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(laptop).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_attempted_1059 = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Reach Comparing on both sides.
    let before_start = count_published_1059();
    boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_start + 1,
        false,
        "laptop PairingRequest lands",
    )
    .await;
    let before_answer = relay.published_events.lock().unwrap().len();
    let _ = phone.step(&relay).await;
    let answer = relay.published_events.lock().unwrap()[before_answer..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("phone publishes Answer")
        .clone();

    let before_reveal = count_published_1059();
    route_pairing_request(&app, &account_id_hex, &answer);
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_reveal + 1,
        false,
        "laptop publishes Reveal",
    )
    .await;
    let phone_comparing = phone.step(&relay).await;
    let prompt_id = phone_comparing
        .prompt_for_slot(&laptop_slot)
        .expect("phone sees laptop prompt")
        .prompt_id
        .clone();

    // Phone confirms (publishes Confirm); route phone's Confirm to laptop.
    let before_phone_confirm = relay.published_events.lock().unwrap().len();
    let _ = phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    let phone_confirm = relay.published_events.lock().unwrap()[before_phone_confirm..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("phone publishes Confirm")
        .clone();
    route_pairing_request(&app, &account_id_hex, &phone_confirm);
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Hold laptop's Confirm inside the external signer before publication, then
    // confirm match (entering Joining) and wait for the detached Confirm to
    // enter the held signer.
    let hold = signer.hold_next_pairing_confirm();
    let before_confirm_attempted = count_attempted_1059();
    let before_confirm_published = count_published_1059();
    let joining_snap = boxed(|| runtime.confirm_device_link_match(&account_label))
        .await
        .unwrap();
    assert_eq!(joining_snap.new_device, Some(NewDeviceLinkState::Joining));
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("detached laptop Confirm must enter held external signer");
    assert_eq!(
        count_attempted_1059(),
        before_confirm_attempted,
        "held Confirm must not reach relay before cancellation"
    );
    assert_eq!(count_published_1059(), before_confirm_published);

    // Cancel while Joining: withdraws the Welcome expectation and immediately
    // cancels the in-flight Confirm's CancellationToken without waiting for
    // the worker's next `PairingOutboxRuns::adopt` turn.
    let cancelled = boxed(|| runtime.cancel_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );

    // Release the held signer immediately (before any worker round-trip
    // reaches `PairingOutboxRuns::adopt`): the cancelled old Confirm must
    // never be attempted or published, and the cancelled outcome must remain.
    hold.release.notify_waiters();
    tokio::task::yield_now().await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    assert_eq!(
        count_attempted_1059(),
        before_confirm_attempted,
        "releasing signer immediately after cancelling Joining must never attempt the old Confirm"
    );
    assert_eq!(
        count_published_1059(),
        before_confirm_published,
        "releasing signer immediately after cancelling Joining must never publish the old Confirm"
    );
    let final_snap = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    assert_eq!(
        final_snap.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        }),
        "cancelled outcome must be preserved after releasing the aborted Confirm signer"
    );

    boxed(|| runtime.shutdown()).await;
}

/// Even if an in-flight detached `Confirm` task is never aborted by
/// `PairingOutboxRuns::adopt` (e.g., its external signer returns mid-command
/// before the worker loop reaches `adopt`), purging the outbox in
/// `DevicePairing` immediately cancels the publish's `CancellationToken` so it
/// exits without ever touching the relay adapter.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn purged_in_flight_confirm_cancels_before_adopt_when_signer_releases() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [mut laptop, mut phone]) = boxed(|| {
        alice_devices_with_options::<2>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let laptop_slot = laptop.slot_hex();

    let count_attempted_1059 = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Reach Comparing on both sides and have phone send its Confirm.
    let _ = laptop.op(DeviceLinkOp::Start).await;
    let _ = phone.step(&relay).await;
    let _ = laptop.step(&relay).await;
    let phone_comparing = phone.step(&relay).await;
    let prompt_id = phone_comparing
        .prompt_for_slot(&laptop_slot)
        .expect("phone sees laptop prompt")
        .prompt_id
        .clone();
    let _ = phone
        .op(DeviceLinkOp::Link {
            prompt_id,
            choices: DeviceLinkChoices::new("Laptop"),
        })
        .await;
    let _ = laptop.step(&relay).await;

    // Detach laptop's pairing outbox and hold laptop's Confirm in the signer.
    laptop.client.detach_pairing_outbox();
    let hold = signer.hold_next_pairing_confirm();
    let before_confirm_attempted = count_attempted_1059();
    let before_confirm_published = count_published_1059();
    let joining_snap = laptop.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining_snap.new_device, Some(NewDeviceLinkState::Joining));

    let prepared = laptop
        .client
        .take_pending_pairing_outbox_publish()
        .expect("detached Confirm must be staged");
    let handle = tokio::spawn(prepared.run());
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("detached Confirm must enter held external signer");

    // Cancel on `laptop.client` directly WITHOUT aborting `handle` (no `adopt`).
    let cancelled = laptop.op(DeviceLinkOp::Cancel).await;
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    assert_eq!(laptop.client.in_flight_pairing_outbox_seq(), None);

    // Release the held signer and let the detached task finish on its own:
    // its immediate `CancellationToken` must stop it before touching the relay.
    hold.release.notify_waiters();
    let (_seq, outcome) = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("cancelled detached Confirm task must finish promptly")
        .unwrap();
    assert!(
        matches!(
            outcome,
            crate::client::device_pairing::PairingOutboxPublishOutcome::Cancelled
        ),
        "cancelled detached Confirm task must return Cancelled without publishing"
    );
    assert_eq!(
        count_attempted_1059(),
        before_confirm_attempted,
        "immediately cancelled Confirm must never touch the relay adapter"
    );
    assert_eq!(
        count_published_1059(),
        before_confirm_published,
        "immediately cancelled Confirm must never publish to the relay"
    );
}

/// When an in-flight detached pairing publish expires past wall-clock
/// `SESSION_TTL_SECS` while its external signer is still held (without the
/// monotonic publish timeout firing), a fresh `start_device_link` must wake
/// `prepare_next_detached_outbox_publish`, retire the expired in-flight entry,
/// abort the stalled task in `PairingOutboxRuns::adopt`, and publish the fresh
/// session's `PairingRequest` cleanly without ever publishing the expired entry.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn expired_in_flight_pairing_publish_retires_while_signer_held_and_lets_fresh_session_publish()
 {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [laptop]) = boxed(|| {
        alice_devices_with_options::<1>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let (_dir, _app, account_label, _account_id_hex, runtime) = reopen_pairing_phone(laptop).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_attempted_1059 = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Session 1: let PairingRequest publish, then hold its PairingCancel inside
    // the external signer so an already-ended session leaves an in-flight
    // outbox entry stalled in the signer.
    let before_session1_request = count_published_1059();
    let started1 = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started1.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_session1_request + 1,
        false,
        "session 1 PairingRequest must land on relay",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let hold = signer.hold_next_pairing_cancel();
    let before_held_cancel_attempted = count_attempted_1059();
    let before_held_cancel_published = count_published_1059();
    let cancelled1 = boxed(|| runtime.cancel_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        cancelled1.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("detached PairingCancel must enter held external signer");
    assert_eq!(count_attempted_1059(), before_held_cancel_attempted);
    assert_eq!(count_published_1059(), before_held_cancel_published);

    // Advance only the wall-clock session clock past SESSION_TTL_SECS while
    // keeping tokio monotonic time well below PAIRING_OUTBOX_PUBLISH_TIMEOUT
    // and keeping the first entry's signer hold held.
    clock.advance_ms((marmot_pairing::SESSION_TTL_SECS + 1) * 1_000);
    let tokio_before_fresh_start = tokio::time::Instant::now();
    let before_fresh_events = relay.published_events.lock().unwrap().len();

    let started2 = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started2.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_held_cancel_published + 1,
        false,
        "fresh session PairingRequest must publish after expired in-flight entry retires",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    assert!(
        tokio::time::Instant::now().duration_since(tokio_before_fresh_start)
            < crate::client::device_pairing::PAIRING_OUTBOX_PUBLISH_TIMEOUT,
        "fresh session must publish via wall-clock TTL retirement, not the 30 s publish timeout"
    );
    let fresh_event = relay.published_events.lock().unwrap()[before_fresh_events..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("fresh session published kind:1059 pairing event")
        .clone();
    let inbound = transport_nostr_adapter::pairing::unwrap_pairing_message(
        Arc::new(signer.keys.clone()),
        &fresh_event,
    )
    .await
    .unwrap()
    .expect("fresh kind:1059 must decode as a pairing message");
    assert!(
        matches!(inbound.message, marmot_pairing::PairingMessage::Request(_)),
        "published event must be the fresh session's PairingRequest, got {:?}",
        inbound.message
    );
    assert_eq!(count_attempted_1059(), before_held_cancel_attempted + 1);
    assert_eq!(count_published_1059(), before_held_cancel_published + 1);

    // Release and drop the old hold after the fresh session published: the
    // aborted expired entry must never publish either.
    hold.release.notify_waiters();
    drop(hold);
    tokio::task::yield_now().await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    assert_eq!(
        count_attempted_1059(),
        before_held_cancel_attempted + 1,
        "expired in-flight entry must never be attempted after its signer hold releases"
    );
    assert_eq!(
        count_published_1059(),
        before_held_cancel_published + 1,
        "expired in-flight entry must never publish after its signer hold releases"
    );

    boxed(|| runtime.shutdown()).await;
}

/// Calling `runtime.sign_out()` (which stops the account worker via
/// `WorkerStop::Alone(Ok(()))`) right after `cancel_device_link()` must drain
/// a held/staged `PairingCancel` within the grace window so the peer closes
/// its prompt cleanly instead of remaining stuck until TTL.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn sign_out_drains_pairing_cancel_after_cancel_device_link() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [laptop, mut phone]) = boxed(|| {
        alice_devices_with_options::<2>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let (_dir, app, account_label, _account_id_hex, runtime) = reopen_pairing_phone(laptop).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    let before_request = count_published_1059();
    let started = boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        started.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_request + 1,
        false,
        "PairingRequest must land on relay",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Deliver Request to phone so phone tracks the active prompt.
    let phone_after_req = phone.step(&relay).await;
    assert_eq!(phone_after_req.prompts.len(), 1);
    assert_eq!(
        phone_after_req.prompts[0].state,
        DeviceLinkPromptState::Preparing
    );

    // Hold PairingCancel inside the external signer, cancel the link, then
    // sign out the account (`WorkerStop::Alone(Ok(()))`).
    let before_cancel = count_published_1059();
    let hold = signer.hold_next_pairing_cancel();
    let cancelled = boxed(|| runtime.cancel_device_link(&account_label))
        .await
        .unwrap();
    assert_eq!(
        cancelled.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::Cancelled,
        })
    );
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("detached PairingCancel must enter held external signer");

    let signing_out = tokio::spawn({
        let runtime = runtime.clone();
        let account_label = account_label.clone();
        async move {
            boxed(|| {
                runtime.sign_out(
                    &account_label,
                    crate::SignOutOptions {
                        delete_key_packages: false,
                    },
                )
            })
            .await
        }
    });

    // Wait for sign_out to persist signed_out and signal the worker to stop,
    // then advance paused time slightly (< WELCOME_WAVE_SHUTDOWN_WAIT) to
    // verify WorkerStop::Alone(Ok(())) is actively draining PairingCancel
    // instead of aborting it immediately.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !app
            .account_home()
            .account(&account_label)
            .unwrap()
            .signed_out
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sign_out must mark account signed out and signal worker");
    tokio::time::advance(Duration::from_millis(100)).await;
    assert!(
        !signing_out.is_finished(),
        "sign_out must wait within the grace window for in-flight PairingCancel"
    );

    hold.release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(5), signing_out)
        .await
        .expect("sign_out must finish promptly once PairingCancel lands")
        .unwrap()
        .unwrap();

    assert_eq!(
        count_published_1059(),
        before_cancel + 1,
        "PairingCancel must finish publishing during sign_out (WorkerStop::Alone(Ok(())))"
    );
    let phone_after_cancel = phone.step(&relay).await;
    assert_eq!(phone_after_cancel.prompts.len(), 1);
    assert_eq!(
        phone_after_cancel.prompts[0].state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere,
        },
        "phone must receive PairingCancel drained during sign_out"
    );

    boxed(|| runtime.shutdown()).await;
}

/// Raising the `sign_out_and_wipe` fence (`begin_signing_out`) must cancel any
/// pending detached pairing publish immediately while the account worker stays
/// live for remote wipe cleanup — even a `PairingCancel` that ordinary
/// `sign_out` drains cleanly.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn sign_out_and_wipe_cancels_pending_pairing_send_when_wipe_fence_starts() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [laptop]) = boxed(|| {
        alice_devices_with_options::<1>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(laptop).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_attempted_1059 = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Publish PairingRequest so cancel stages a detached PairingCancel.
    let before_request = count_published_1059();
    boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_request + 1,
        false,
        "PairingRequest must land on relay",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Hold the detached PairingCancel inside the external signer, and hold the
    // stage-2 KeyPackage deletion (kind:5) on the relay so the worker remains
    // live while the wipe fence is active.
    let before_cancel_attempted = count_attempted_1059();
    let before_cancel_published = count_published_1059();
    let cancel_hold = signer.hold_next_pairing_cancel();
    let (wipe_kp_entered, wipe_kp_release) = relay.hold_next_publish_of_kind(5);

    boxed(|| runtime.cancel_device_link(&account_label))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), cancel_hold.entered.notified())
        .await
        .expect("detached PairingCancel must enter held external signer");

    let wiping = tokio::spawn({
        let runtime = runtime.clone();
        let account_label = account_label.clone();
        async move { boxed(|| runtime.sign_out_and_wipe(&account_label)).await }
    });

    tokio::time::timeout(Duration::from_secs(5), wipe_kp_entered.notified())
        .await
        .expect(
            "sign_out_and_wipe must raise the wipe fence and reach stage 2 while worker is live",
        );
    assert!(
        app.signing_out(&account_id_hex),
        "wipe fence must be active while stage 2 runs on the live worker"
    );

    // Release the held signer while the worker is still live in stage 2: the
    // pending PairingCancel must already have been cancelled by the wipe fence
    // and must never reach the relay.
    cancel_hold.release.notify_waiters();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    assert_eq!(
        count_attempted_1059(),
        before_cancel_attempted,
        "pending detached pairing send must cancel immediately when sign_out_and_wipe sets the wipe fence"
    );
    assert_eq!(
        count_published_1059(),
        before_cancel_published,
        "pending detached pairing send must not publish after the wipe fence is set"
    );

    wipe_kp_release.notify_one();
    let wipe_outcome = tokio::time::timeout(Duration::from_secs(5), wiping)
        .await
        .expect("sign_out_and_wipe must complete once stage 2 releases")
        .unwrap()
        .unwrap();
    assert!(wipe_outcome.local_cleanup.completed);
    assert_eq!(
        count_attempted_1059(),
        before_cancel_attempted,
        "completed sign_out_and_wipe must never attempt the cancelled pairing send"
    );

    boxed(|| runtime.shutdown()).await;
}

/// If a Rust caller drops `sign_out_and_wipe` right after `begin_signing_out`
/// before the detached pairing publisher ever polls to observe the fence, the
/// wipe guard's drop must NOT un-cancel already-prepared sends: releasing the
/// signer afterwards must still cancel the original attempt so it never
/// reaches the relay.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn sign_out_and_wipe_dropped_before_publisher_polls_still_cancels_pending_pairing_send() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [laptop]) = boxed(|| {
        alice_devices_with_options::<1>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(laptop).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_attempted_1059 = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };
    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Publish PairingRequest so cancel stages a detached PairingCancel.
    let before_request = count_published_1059();
    boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_request + 1,
        false,
        "PairingRequest must land on relay",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Hold the detached PairingCancel inside the external signer.
    let before_cancel_attempted = count_attempted_1059();
    let before_cancel_published = count_published_1059();
    let cancel_hold = signer.hold_next_pairing_cancel();

    boxed(|| runtime.cancel_device_link(&account_label))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), cancel_hold.entered.notified())
        .await
        .expect("detached PairingCancel must enter held external signer");

    // Poll `sign_out_and_wipe` once on this current-thread runtime so it raises
    // the wipe fence (`begin_signing_out`) and parks awaiting the worker, then
    // drop the future BEFORE yielding to the scheduler so `SigningOut::drop`
    // clears `signing_out` before the publisher task ever gets polled.
    {
        let mut wipe = boxed(|| runtime.sign_out_and_wipe(&account_label));
        let poll = futures::FutureExt::now_or_never(wipe.as_mut());
        assert!(
            poll.is_none(),
            "sign_out_and_wipe must park on its first poll after raising the wipe fence"
        );
        assert!(
            app.signing_out(&account_id_hex),
            "wipe fence must be active immediately after first poll"
        );
    }
    assert!(
        !app.signing_out(&account_id_hex),
        "dropping sign_out_and_wipe must clear the active signing_out mark"
    );

    // Release the held signer and advance both clocks past the 5 s retry
    // deadline: the wipe-cancelled entry must be removed on settlement (dropping
    // the shutdown hold too) and never retried or published after the dropped wipe.
    cancel_hold.release.notify_waiters();
    tokio::task::yield_now().await;
    clock.advance_ms(10_000);
    tokio::time::advance(Duration::from_secs(10)).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    assert_eq!(
        app.inner.welcome_waves_in_flight.count(),
        0,
        "wipe-cancelled PairingCancel must release welcome_waves_in_flight on settlement"
    );
    assert_eq!(
        count_attempted_1059(),
        before_cancel_attempted,
        "wipe-cancelled pairing entry must be removed instead of retrying after 5 s backoff"
    );
    assert_eq!(
        count_published_1059(),
        before_cancel_published,
        "wipe-cancelled pairing entry must never publish after wipe guard drops"
    );

    boxed(|| runtime.shutdown()).await;
    assert_eq!(
        count_attempted_1059(),
        before_cancel_attempted,
        "shutdown after dropped wipe must never publish the cancelled original attempt"
    );
}

/// On the account worker's reconnect client-replacement path, a queued or
/// in-flight `PairingCancel` must drain within the grace window before the
/// worker drops and replaces its client, so the peer closes its prompt cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_client_replacement_drains_queued_pairing_cancel() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [laptop, mut phone]) = boxed(|| {
        alice_devices_with_options::<2>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    let (_dir, _app, account_label, account_id_hex, runtime) = reopen_pairing_phone(laptop).await;
    let account_id = MemberId::new(hex::decode(&account_id_hex).unwrap());
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    let before_request = count_published_1059();
    boxed(|| runtime.start_device_link(&account_label))
        .await
        .unwrap();
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_request + 1,
        false,
        "PairingRequest must land on relay",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let phone_after_req = phone.step(&relay).await;
    assert_eq!(phone_after_req.prompts.len(), 1);
    assert_eq!(
        phone_after_req.prompts[0].state,
        DeviceLinkPromptState::Preparing
    );

    // Hold PairingCancel inside the external signer, cancel the link, then
    // force a notification-consumer exit so the worker enters client
    // replacement on the reconnect path.
    let before_cancel = count_published_1059();
    let hold = signer.hold_next_pairing_cancel();
    boxed(|| runtime.cancel_device_link(&account_label))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), hold.entered.notified())
        .await
        .expect("detached PairingCancel must enter held external signer");

    let mut events = runtime.subscribe();
    let subscriptions_before = relay.inbox_subscription_count(&account_id);
    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();

    // Wait for the worker to observe the receive failure and enter reconnect
    // client-replacement teardown while PairingCancel is still held in the
    // external signer: it must wait in `drain_cancels_until` rather than
    // dropping the old client immediately.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.message.starts_with("runtime receive failed") =>
                {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before receive failure")
                }
            }
        }
    })
    .await
    .expect("consumer exit must fail worker receive");
    tokio::task::yield_now().await;
    assert_eq!(
        relay.inbox_subscription_count(&account_id),
        subscriptions_before,
        "reconnect client replacement must wait within the grace window for in-flight PairingCancel"
    );
    assert_eq!(count_published_1059(), before_cancel);

    hold.release.notify_waiters();
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_cancel + 1,
        false,
        "PairingCancel must publish before client replacement drops the old client",
    )
    .await;

    // Wait for the replacement client to reconnect and become ready.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if relay.inbox_subscription_count(&account_id) > subscriptions_before {
                match boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
                    .await
                {
                    Ok(()) => break,
                    Err(AppError::TransportClosed) => {}
                    Err(err) => panic!("unexpected worker error during reconnect: {err:?}"),
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker must finish reconnecting after draining PairingCancel");

    let phone_after_cancel = phone.step(&relay).await;
    assert_eq!(phone_after_cancel.prompts.len(), 1);
    assert_eq!(
        phone_after_cancel.prompts[0].state,
        DeviceLinkPromptState::Ended {
            reason: DeviceLinkEndReason::CancelledElsewhere,
        },
        "phone must receive PairingCancel drained before reconnect client replacement"
    );

    boxed(|| runtime.shutdown()).await;
}

/// When a device move completes while its `PairingMessage::Confirm` relay
/// acknowledgment is still pending in the single-flight outbox slot, finishing
/// the move must purge the session's outbox so a late publish error cannot
/// requeue the old confirmation or delay the next link.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn completed_move_purges_pending_confirm_so_late_publish_error_does_not_delay_next_link() {
    let (
        relay,
        [
            mut original,
            mut moving,
            mut destination,
            mut destination_sibling,
        ],
    ) = alice_devices::<4>().await;
    let old = link(&relay, &mut original, &mut moving, "Moving").await;
    let target = link(
        &relay,
        &mut destination,
        &mut destination_sibling,
        "Destination sibling",
    )
    .await;
    assert_ne!(old, target);

    boxed(|| published_key_package(&mut moving.client, &relay)).await;
    let _slot = choose_link(&relay, &mut destination, &mut moving).await;
    boxed(|| deliver_new(&mut moving.client, &relay, &mut moving.cursor)).await;

    // Detach pairing outbox before confirming the move so Confirm stays in the
    // single-flight slot simulating an unacknowledged relay publish.
    moving.client.detach_pairing_outbox();
    let joining = moving.op(DeviceLinkOp::ConfirmMatch).await;
    assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));
    let confirm_publish = moving
        .client
        .take_pending_pairing_outbox_publish()
        .expect("detached move Confirm must be staged");
    let confirm_seq = confirm_publish.seq();
    assert_eq!(
        moving.client.in_flight_pairing_outbox_seq(),
        Some(confirm_seq)
    );

    // Deliver Confirm to the relay (so destination can add moving) WITHOUT
    // settling `confirm_seq` on `moving.client`, leaving the relay ACK pending.
    let (_seq, outcome) = confirm_publish.run().await;
    assert!(matches!(
        outcome,
        crate::client::device_pairing::PairingOutboxPublishOutcome::Sent
    ));
    let _ = destination.step(&relay).await;
    boxed(|| deliver_new(&mut moving.client, &relay, &mut moving.cursor)).await;

    // Complete the move (`Joined` -> `Made`), invoking `note_move_link_made`.
    boxed(|| {
        moving
            .client
            .drive_device_group_moves(crate::unix_now_seconds())
    })
    .await
    .unwrap();
    assert_eq!(
        moving.client.in_flight_pairing_outbox_seq(),
        None,
        "completing a move must purge its session outbox and clear the in-flight Confirm slot"
    );
    let linked = moving.op(DeviceLinkOp::Read).await;
    assert_eq!(linked.new_device, Some(NewDeviceLinkState::Linked));

    // Deliver a late publish error for the finished move's Confirm: it must be
    // ignored instead of requeuing the old Confirm with retry backoff.
    moving.client.settle_pairing_outbox_publish(
        confirm_seq,
        crate::client::device_pairing::PairingOutboxPublishOutcome::Failed(AppError::Publish(
            "late relay acknowledgment failure".into(),
        )),
        true,
    );

    // Publish a fresh KeyPackage (joining `target` consumed the previous one)
    // and start the next link: its PairingRequest must stage immediately
    // without waiting behind a requeued Confirm.
    boxed(|| published_key_package(&mut moving.client, &relay)).await;
    let next_start = moving.op(DeviceLinkOp::Start).await;
    assert_eq!(
        next_start.new_device,
        Some(NewDeviceLinkState::WaitingForAnswer)
    );
    let next_publish = moving
        .client
        .take_pending_pairing_outbox_publish()
        .expect("next link Request must stage immediately without delay from the completed move");
    let before_next_events = relay.published_events.lock().unwrap().len();
    let (next_seq, next_outcome) = next_publish.run().await;
    assert!(matches!(
        next_outcome,
        crate::client::device_pairing::PairingOutboxPublishOutcome::Sent
    ));
    moving
        .client
        .settle_pairing_outbox_publish(next_seq, next_outcome, true);

    let keys = moving
        .app
        .account_home()
        .load_signing_keys("alice")
        .unwrap();
    let published = relay.published_events.lock().unwrap()[before_next_events..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
        .expect("next link published kind:1059 event")
        .clone();
    let inbound =
        transport_nostr_adapter::pairing::unwrap_pairing_message(Arc::new(keys), &published)
            .await
            .unwrap()
            .expect("published event must decode as a pairing message");
    assert!(
        matches!(inbound.message, marmot_pairing::PairingMessage::Request(_)),
        "next staged publish must be the new PairingRequest, not a requeued Confirm, got {:?}",
        inbound.message
    );
}

/// An in-flight detached pairing publish must enforce its entry's wall-clock
/// expiry (`expires_at`) at relay handoff: (a) if wrapping crossed expiry,
/// handoff skips the relay immediately without waiting for a worker drive;
/// (b) if remaining wall-clock TTL at handoff is shorter than the 30 s attempt
/// timeout, a stalled relay publish aborts at the entry's wall-clock expiry
/// rather than waiting the full 30 s timeout.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn in_flight_pairing_publish_aborts_at_wall_clock_expiry_without_waiting_full_timeout() {
    let clock = ManualSessionClock::from_system_now();
    let signer = TestExternalAccountSigner::new(nostr::prelude::Keys::generate());
    let (relay, [mut laptop]) = boxed(|| {
        alice_devices_with_options::<1>(0, false, false, Some(&signer), Some(clock.clone()))
    })
    .await;
    laptop.client.detach_pairing_outbox();

    let count_attempted_1059 = || {
        relay
            .attempted_events()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // (a) Wrapping crosses wall-clock expiry -> relay handoff skips publish
    // immediately with zero relay attempts and without any worker drive.
    let _ = laptop.op(DeviceLinkOp::Start).await;
    let req_pub = laptop
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Request staged");
    let (req_seq, req_outcome) = req_pub.run().await;
    assert!(matches!(
        req_outcome,
        crate::client::device_pairing::PairingOutboxPublishOutcome::Sent
    ));
    laptop
        .client
        .settle_pairing_outbox_publish(req_seq, req_outcome, true);

    let before_expired_cancel = count_attempted_1059();
    let signer_hold = signer.hold_next_pairing_cancel();
    let _ = laptop.op(DeviceLinkOp::Cancel).await;
    let cancel_pub = laptop
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Cancel staged");
    let cancel_handle = tokio::spawn(cancel_pub.run());
    tokio::time::timeout(Duration::from_secs(5), signer_hold.entered.notified())
        .await
        .expect("Cancel entered external signer");

    // Cross wall-clock expiry without advancing tokio time and without driving
    // the worker, then let wrapping complete.
    clock.advance_secs(marmot_pairing::SESSION_TTL_SECS + 1);
    signer_hold.release.notify_waiters();
    let (cancel_seq, cancel_outcome) = tokio::time::timeout(Duration::from_secs(5), cancel_handle)
        .await
        .expect("expired Cancel must finish immediately at relay handoff")
        .unwrap();
    assert!(
        matches!(
            cancel_outcome,
            crate::client::device_pairing::PairingOutboxPublishOutcome::Expired
        ),
        "entry expired during wrapping must return Expired at relay handoff"
    );
    assert_eq!(
        count_attempted_1059(),
        before_expired_cancel,
        "expired entry must be skipped at relay handoff without touching the relay"
    );
    laptop
        .client
        .settle_pairing_outbox_publish(cancel_seq, cancel_outcome, true);

    // (b) Entry retried with only 4 s remaining before wall-clock expiry ->
    // stalled relay publish aborts at the 4 s wall-clock expiry rather than
    // waiting PAIRING_OUTBOX_PUBLISH_TIMEOUT (30 s) or another worker drive.
    relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    let _ = laptop.op(DeviceLinkOp::Start).await;
    let first_attempt = laptop
        .client
        .take_pending_pairing_outbox_publish()
        .expect("fresh Request staged");
    let (first_seq, first_outcome) = first_attempt.run().await;
    assert!(matches!(
        first_outcome,
        crate::client::device_pairing::PairingOutboxPublishOutcome::Failed(_)
    ));
    laptop
        .client
        .settle_pairing_outbox_publish(first_seq, first_outcome, true);

    // Advance wall clock to 4 s before SESSION_TTL_SECS expiry, allow
    // publishing, and hold the relay indefinitely.
    relay.allow_all_publish_kinds();
    clock.advance_secs(marmot_pairing::SESSION_TTL_SECS - 4);
    let (relay_entered, _relay_release) =
        relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);

    let _ = laptop.op(DeviceLinkOp::Read).await;
    let retry_pub = laptop
        .client
        .take_pending_pairing_outbox_publish()
        .expect("retry Request staged with 4 s remaining TTL");
    let handoff_started = tokio::time::Instant::now();
    let retry_handle = tokio::spawn(retry_pub.run());
    tokio::time::timeout(Duration::from_secs(5), relay_entered.notified())
        .await
        .expect("retry Request must reach held relay");

    let (retry_seq, retry_outcome) = tokio::time::timeout(Duration::from_secs(10), retry_handle)
        .await
        .expect("in-flight publish must abort at its wall-clock expiry rather than waiting 30 s")
        .unwrap();
    assert!(
        matches!(
            retry_outcome,
            crate::client::device_pairing::PairingOutboxPublishOutcome::Expired
        ),
        "in-flight publish crossing expires_at must return Expired"
    );
    assert!(
        handoff_started.elapsed() <= Duration::from_secs(5),
        "in-flight publish must abort at remaining wall-clock TTL (~4 s), took {:?}",
        handoff_started.elapsed()
    );
    assert!(
        handoff_started.elapsed() < crate::client::device_pairing::PAIRING_OUTBOX_PUBLISH_TIMEOUT
    );
    laptop
        .client
        .settle_pairing_outbox_publish(retry_seq, retry_outcome, true);
    assert_eq!(laptop.client.in_flight_pairing_outbox_seq(), None);
}

/// Regression (mdk#5229 / L3): `MarmotAppRuntime::shutdown` with NO Welcome
/// wave must keep the relay plane open continuously across consecutive ready
/// `PairingCancel` publishes — `welcome_waves_in_flight` must not dip to zero
/// between cancel #1 finishing and cancel #2 starting, and must drop promptly
/// once the last cancel settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_shutdown_keeps_relay_plane_open_across_multiple_pairing_cancels_without_welcome_wave()
 {
    let (relay, [phone, mut dev1, mut dev2]) = boxed(alice_devices::<3>).await;
    let (_dir, app, account_label, account_id_hex, runtime) = reopen_pairing_phone(phone).await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    let count_published_1059 = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
            .count()
    };

    // Publish two independent PairingRequests from two new devices.
    let before_req1 = relay.published_events.lock().unwrap().len();
    let _ = dev1.op(DeviceLinkOp::Start).await;
    let req1 = pairing_request(&relay, before_req1, "dev1 PairingRequest");

    let before_req2 = relay.published_events.lock().unwrap().len();
    let _ = dev2.op(DeviceLinkOp::Start).await;
    let req2 = pairing_request(&relay, before_req2, "dev2 PairingRequest");

    // Route dev1's request to the live account worker and wait for prompt #1
    // (and its Answer publish) to settle.
    let before_ans1 = count_published_1059();
    route_pairing_request(&app, &account_id_hex, &req1);
    wait_for_relay_kind_count(
        &relay,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        before_ans1 + 1,
        false,
        "phone must answer dev1 PairingRequest before decline",
    )
    .await;
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();
    let snap1 = boxed(|| runtime.device_link_snapshot(&account_label))
        .await
        .unwrap();
    assert_eq!(snap1.prompts.len(), 1);
    let prompt1_id = snap1.prompts[0].prompt_id.clone();

    // Hold Cancel #1 on the relay while declining prompt #1.
    let before_cancels = count_published_1059();
    let (cancel1_entered, cancel1_release) =
        relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    boxed(|| runtime.decline_device_link(&account_label, &prompt1_id))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), cancel1_entered.notified())
        .await
        .expect("Cancel #1 must reach held relay");

    // While Cancel #1 is held in flight, route dev2's request (no longer
    // competing with declined prompt #1) and decline prompt #2 so Cancel #2
    // is queued behind Cancel #1 in the detached outbox.
    route_pairing_request(&app, &account_id_hex, &req2);
    let prompt2_id = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snap = boxed(|| runtime.device_link_snapshot(&account_label))
                .await
                .unwrap();
            if let Some(prompt) = snap.prompts.iter().find(|p| p.prompt_id != prompt1_id) {
                break prompt.prompt_id.clone();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("phone must surface dev2 prompt while Cancel #1 is in flight");
    boxed(|| runtime.decline_device_link(&account_label, &prompt2_id))
        .await
        .unwrap();
    boxed(|| crate::worker_fences::worker_round_trip(&runtime, &account_label))
        .await
        .unwrap();

    // Begin real `MarmotAppRuntime::shutdown` with NO Welcome wave in flight.
    let workers =
        runtime.stall_shutdown_for_test(crate::runtime::ShutdownTestPhase::AccountWorkers);
    let stopping = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.shutdown().await }
    });

    tokio::time::timeout(Duration::from_secs(5), workers.wait_until_entered())
        .await
        .expect("shutdown must reach the account-workers/relay-plane phase");
    let teardown = runtime.stall_shutdown_for_test(crate::runtime::ShutdownTestPhase::RelayPlane);
    assert!(
        !teardown.was_entered(),
        "relay plane must stay open while Cancel #1 is in flight and Cancel #2 is queued"
    );

    // Arm the hold for Cancel #2 before releasing Cancel #1, then let shutdown
    // drive the account worker from Cancel #1 into Cancel #2.
    let (cancel2_entered, cancel2_release) =
        relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    workers.release();
    cancel1_release.notify_one();

    tokio::time::timeout(Duration::from_secs(5), cancel2_entered.notified())
        .await
        .expect("Cancel #2 must reach the relay after Cancel #1 settles during shutdown");
    tokio::task::yield_now().await;
    assert!(
        !teardown.was_entered(),
        "relay plane must NOT begin teardown between Cancel #1 finishing and Cancel #2 settling"
    );

    cancel2_release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), teardown.wait_until_entered())
        .await
        .expect("relay plane must tear down promptly once Cancel #2 settles");
    teardown.release();
    tokio::time::timeout(Duration::from_secs(5), stopping)
        .await
        .expect("runtime.shutdown must complete after both cancels settle")
        .unwrap();

    assert_eq!(
        count_published_1059(),
        before_cancels + 2,
        "both queued PairingCancel events must publish during graceful shutdown without a Welcome wave"
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Deterministic unit proof for `DevicePairing::cancel_shutdown_hold` (mdk#5229):
/// (a) `welcome_waves_in_flight` stays >= 1 across Cancel #1's `run().await`
///     completing (before `settle_pairing_outbox_publish` runs) whenever
///     Cancel #2 is still queued;
/// (b) `welcome_waves_in_flight` stays >= 1 across a 5 s backoff on a failed
///     cancel so shutdown right after backoff maturity never races, while
///     shutdown before maturity discards the backed-off entry and drops the
///     hold to 0 immediately;
/// (c) a `PairingCancel` queued behind an in-flight non-cancel `PairingAnswer`
///     acquires `welcome_waves_in_flight == 1` synchronously on enqueue and
///     `prepare_next_pairing_cancel_for_shutdown` skips the non-cancel to
///     stage the cancel;
/// (d) if directory storage is closed (as during `shutdown_and_close`),
///     `prepare_next_pairing_cancel_for_shutdown` fails closed without falling
///     back to the app's default relay and drops the hold to 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_cancel_shutdown_hold_stays_continuous_across_handoff_backoff_non_cancel_and_closed_directory()
 {
    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut dev1, mut dev2]) =
        boxed(|| alice_devices_with_options::<3>(0, false, false, None, Some(clock.clone()))).await;
    phone.client.detach_pairing_outbox();
    let account_id_hex = phone
        .app
        .account_home()
        .account(&phone.client.state.label)
        .unwrap()
        .account_id_hex;
    let account_id = MemberId::new(hex::decode(&account_id_hex).unwrap());

    let before_req1 = relay.published_events.lock().unwrap().len();
    let _ = dev1.op(DeviceLinkOp::Start).await;
    let req1 = pairing_request(&relay, before_req1, "dev1 request");
    let before_req2 = relay.published_events.lock().unwrap().len();
    let _ = dev2.op(DeviceLinkOp::Start).await;
    let req2 = pairing_request(&relay, before_req2, "dev2 request");

    let make_delivery = |event: &NostrTransportEvent| cgka_traits::TransportDelivery {
        account_id: account_id.clone(),
        group_id_hint: None,
        message: event.to_transport_message().unwrap(),
        received_at: cgka_traits::Timestamp(clock.wall_secs()),
        source: cgka_traits::TransportDeliverySource {
            transport: cgka_traits::transport::TransportSource("nostr".into()),
            plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    };

    // (a) Queue Cancel #1 (in-flight) and Cancel #2 (behind it): after Cancel #1's
    // `PreparedPairingOutboxPublish::run().await` finishes and drops BEFORE
    // `settle_pairing_outbox_publish` runs, `welcome_waves_in_flight` must stay 1.
    let d1 = make_delivery(&req1);
    boxed(|| phone.client.ingest_received_delivery(d1))
        .await
        .unwrap();
    let snap1 = phone.op(DeviceLinkOp::Read).await;
    let _ans1 = phone
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Answer #1 staged");
    let _ = phone
        .op(DeviceLinkOp::Decline {
            prompt_id: snap1.prompts[0].prompt_id.clone(),
        })
        .await;
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 1);
    let cancel1 = phone
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Cancel #1 staged");
    assert!(cancel1.is_cancel());

    // Ingest and decline req2 while Cancel #1 is still in flight -> Cancel #2 queued behind it.
    let d2 = make_delivery(&req2);
    boxed(|| phone.client.ingest_received_delivery(d2))
        .await
        .unwrap();
    let snap2 = phone.op(DeviceLinkOp::Read).await;
    let prompt2 = snap2
        .prompts
        .iter()
        .find(|p| p.prompt_id != snap1.prompts[0].prompt_id)
        .expect("prompt #2 surfaced")
        .prompt_id
        .clone();
    let _ = phone.op(DeviceLinkOp::Decline { prompt_id: prompt2 }).await;
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 1);

    let (seq1, out1) = cancel1.run().await;
    assert_eq!(
        phone.app.inner.welcome_waves_in_flight.count(),
        1,
        "welcome_waves_in_flight must NOT dip to 0 when Cancel #1 drops before settle while Cancel #2 is queued"
    );
    phone
        .client
        .settle_pairing_outbox_publish(seq1, out1, false);
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 1);
    phone.client.prepare_next_pairing_cancel_for_shutdown();
    let cancel2 = phone
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Cancel #2 staged");
    assert!(cancel2.is_cancel());

    // (b) Fail Cancel #2 so it enters 5 s backoff: hold stays 1 across backoff,
    // and shutdown before backoff maturity drops the entry & releases the hold.
    relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    let (seq2, out2) = cancel2.run().await;
    assert!(matches!(
        out2,
        crate::client::device_pairing::PairingOutboxPublishOutcome::Failed(_)
    ));
    phone
        .client
        .settle_pairing_outbox_publish(seq2, out2, false);
    assert_eq!(
        phone.app.inner.welcome_waves_in_flight.count(),
        1,
        "unexpired backed-off PairingCancel must keep shutdown hold armed across retry backoff"
    );
    phone.client.prepare_next_pairing_cancel_for_shutdown();
    assert_eq!(
        phone.app.inner.welcome_waves_in_flight.count(),
        0,
        "shutdown discarding a still-backed-off PairingCancel must drop the hold immediately"
    );
    relay.allow_all_publish_kinds();

    // (c) Cancel queued behind an in-flight non-cancel PairingAnswer acquires
    // `welcome_waves_in_flight == 1` immediately and shutdown skips the non-cancel.
    let _ = dev1.op(DeviceLinkOp::Cancel).await;
    let _ = dev2.op(DeviceLinkOp::Cancel).await;
    let account_bytes: [u8; 32] = hex::decode(&account_id_hex).unwrap().try_into().unwrap();
    let signer: Arc<dyn transport_nostr_peeler::MarmotNostrSigner> =
        Arc::new(phone.app.account_home().load_signing_keys("alice").unwrap());

    let before_req3 = relay.published_events.lock().unwrap().len();
    let _ = dev1.op(DeviceLinkOp::Start).await;
    let req3 = pairing_request(&relay, before_req3, "dev1 request 3");

    let d3 = make_delivery(&req3);
    boxed(|| phone.client.ingest_received_delivery(d3))
        .await
        .unwrap();
    let snap3 = phone.op(DeviceLinkOp::Read).await;
    let prompt3 = snap3
        .prompt_for_slot(&dev1.slot_hex())
        .expect("prompt #3 surfaced")
        .prompt_id
        .clone();
    let ans3 = phone
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Answer #3 staged");
    assert!(!ans3.is_cancel());
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 0);

    // Keep Answer #3 in flight (`in_flight_outbox_seq == Some(ans3.seq())`) and
    // ingest an unpairable PQ request without a paired primary slot so `phone`
    // queues `PairingCancel(CannotLink)` behind in-flight `Answer #3`.
    let (_pq_kp4, event_id4, kp_ref4) =
        super::device_group::publish_pq_key_package_event(&phone.app, "alice", &relay, 0xCC);
    let now4 = clock.wall_secs();
    let (_new_pairing4, request4) = marmot_pairing::NewDevicePairing::start(
        marmot_pairing::AccountKey::new(account_bytes),
        marmot_pairing::KeyPackageEventId::new(event_id4),
        marmot_pairing::KeyPackageRef::new(kp_ref4).unwrap(),
        now4,
    );
    let req4 = transport_nostr_adapter::pairing::wrap_pairing_message(
        signer.clone(),
        &marmot_pairing::PairingMessage::Request(request4),
        now4,
    )
    .await
    .unwrap();
    let d4 = make_delivery(&req4);
    boxed(|| phone.client.ingest_received_delivery(d4))
        .await
        .unwrap();
    let mut observed_hold_before_flush = None;
    let mut observe_hold = |client: &mut AppClient| {
        observed_hold_before_flush = Some(client.app.inner.welcome_waves_in_flight.count());
    };
    let _snap4 = boxed(|| {
        phone
            .client
            .device_link_live(DeviceLinkOp::Read, Some(&mut observe_hold))
    })
    .await
    .unwrap();
    assert_eq!(
        observed_hold_before_flush,
        Some(1),
        "DevicePairing::send must acquire shutdown hold synchronously BEFORE flush_pairing_outbox / note_device_link_view"
    );
    assert_eq!(
        phone.client.in_flight_pairing_outbox_seq(),
        Some(ans3.seq()),
        "Answer #3 must still be the in-flight non-cancel entry"
    );
    assert_eq!(
        phone.app.inner.welcome_waves_in_flight.count(),
        1,
        "queuing Cancel #4 behind in-flight non-cancel Answer #3 must acquire shutdown hold immediately"
    );
    phone.client.prepare_next_pairing_cancel_for_shutdown();
    let staged_cancel4 = phone
        .client
        .take_pending_pairing_outbox_publish()
        .expect("shutdown must skip non-cancel Answer #3 and stage Cancel #4");
    assert!(staged_cancel4.is_cancel());
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 1);
    let (seq4, out4) = staged_cancel4.run().await;
    phone
        .client
        .settle_pairing_outbox_publish(seq4, out4, false);
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 0);

    // Clear answered prompt #3 so part (d) can stage a fresh Answer #5.
    let _ = phone.op(DeviceLinkOp::Decline { prompt_id: prompt3 }).await;
    let cancel3 = phone
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Cancel #3 staged");
    let (seq3, out3) = cancel3.run().await;
    phone
        .client
        .settle_pairing_outbox_publish(seq3, out3, false);
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 0);

    // (d) With app/directory storage closed (as during `shutdown_and_close`),
    // `prepare_next_pairing_cancel_for_shutdown` must fail closed without
    // falling back to the app default relay and drop the live hold from 1 to 0.
    let _ = dev1.op(DeviceLinkOp::Cancel).await;
    let before_req5 = relay.published_events.lock().unwrap().len();
    let _ = dev1.op(DeviceLinkOp::Start).await;
    let req5 = pairing_request(&relay, before_req5, "dev1 request 5");
    let d5 = make_delivery(&req5);
    boxed(|| phone.client.ingest_received_delivery(d5))
        .await
        .unwrap();
    let _snap5 = phone.op(DeviceLinkOp::Read).await;
    let _ans5 = phone
        .client
        .take_pending_pairing_outbox_publish()
        .expect("Answer #5 staged");
    let (_pq_kp6, event_id6, kp_ref6) =
        super::device_group::publish_pq_key_package_event(&phone.app, "alice", &relay, 0xDD);
    let now6 = clock.wall_secs();
    let (_new_pairing6, request6) = marmot_pairing::NewDevicePairing::start(
        marmot_pairing::AccountKey::new(account_bytes),
        marmot_pairing::KeyPackageEventId::new(event_id6),
        marmot_pairing::KeyPackageRef::new(kp_ref6).unwrap(),
        now6,
    );
    let req6 = transport_nostr_adapter::pairing::wrap_pairing_message(
        signer,
        &marmot_pairing::PairingMessage::Request(request6),
        now6,
    )
    .await
    .unwrap();
    let d6 = make_delivery(&req6);
    boxed(|| phone.client.ingest_received_delivery(d6))
        .await
        .unwrap();
    let _snap6 = phone.op(DeviceLinkOp::Read).await;
    assert_eq!(phone.app.inner.welcome_waves_in_flight.count(), 1);
    phone.app.close_storage().unwrap();
    phone.client.prepare_next_pairing_cancel_for_shutdown();
    assert_eq!(
        phone.client.in_flight_pairing_outbox_seq(),
        None,
        "shutdown prepare must clear stale non-cancel in_flight_outbox_seq when no cancel can be staged"
    );
    assert!(
        phone.client.take_pending_pairing_outbox_publish().is_none(),
        "shutdown prepare against closed directory storage must discard entry instead of publishing to default relay"
    );
    assert_eq!(
        phone.app.inner.welcome_waves_in_flight.count(),
        0,
        "discarding unpreparable cancel on closed directory must release shutdown hold"
    );
}
