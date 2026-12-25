//! New sign-ins (mdk#2628 item 3.2, D29): a fresh, valid KeyPackage of this
//! account in a slot neither this device nor its device group's roster knows.
//!
//! - **Evidence.** A check reads every slot of the account with the inviter's
//!   read and keeps what an inviter would add: each slot's newest publication,
//!   not deleted, valid, current profile, fresh. Nothing else raises a prompt,
//!   and a `client` tag only labels one. A check that reached no relay proves
//!   nothing.
//! - **When.** After a randomized 5–45 s startup delay when opened, then every
//!   six hours plus 0–30 min jitter, on a live KeyPackage of this account
//!   from the directory subscription or a Welcome delivery naming another
//!   KeyPackage of this account (nudges only: the check's read is the
//!   evidence), and when the host asks. A KeyPackage is addressable, so one
//!   a Welcome names is still served only as its slot's newest publication,
//!   which the check reads. A nudge before the first check counts for
//!   nothing: the first check comes after its startup delay and takes the
//!   baseline.
//! - **Before or after this device.** This device's first check takes a
//!   baseline: every slot its read returns, whether or not the slot counts
//!   then, is a device that was here first ("do you still have it?"). Every
//!   other slot is a new sign-in ("Was this you?"). Publication times,
//!   freshness included, never decide which, since the key holder chooses
//!   them.
//! - **Answers.** Not now keeps it listed. Reject records the slot as
//!   rejected (`not_me`) in the trusted device group's roster, in one commit
//!   made once that group is quiet. A device with no device group keeps the
//!   rejection here; it goes into the founding roster when this device
//!   creates one, and is committed once this device trusts one it joined. A
//!   slot the roster cannot name (a `d` that is not 32 bytes of lowercase
//!   hex) is rejected here only. Linking is device pairing's (3.3b).
//! - **Keeping a rejection.** A device keeps its rejection until the roster
//!   holds the slot as a device, which means the user confirmed a link of
//!   it. Until then it commits the rejection again whenever the roster has
//!   no entry for the slot, and it never replaces an entry.
//! - **Slots.** A slot is its `d` exactly as published, compared as bytes the
//!   way relays compare it. A rejection names the slot alone, never its
//!   KeyPackage: whoever holds the account key can copy any KeyPackage, a
//!   real device's included, into a slot the user rejects.
//! - **Any one device's answer.** A prompt for a slot another device linked or
//!   rejected stays up, saying so, until dismissed. That answer holds only
//!   while the roster does: a sign-in dismissed here is listed again once the
//!   roster has no entry for its slot.
//! - **Removed.** A slot the roster records as `removed` held a device the
//!   user linked and removed, which answers its sign-in for good: the sign-in
//!   goes, unless this device rejected it, and once the record expires no
//!   publication from before the removal, allowing the directory's future
//!   skew, lists it again. A removed device
//!   comes back only in a new slot, so a later publication in the old one is
//!   a new sign-in.
//! - **Gone.** A sign-in whose slot a complete read finds holding no valid
//!   KeyPackage, fresh or not, stays listed, marked as no longer signed in.
//!   A stale publication never signs a slot out, and only a complete read
//!   changes that mark.
//!
//! - **This device's own slot** (3.4, `foundation/key-packages.md`, "A
//!   publication the device did not make"). The same read asks every relay
//!   for this device's slot alone, so the account's other slots cannot page
//!   it out. A current publication there that this device never authored,
//!   compared by event id and whatever it holds, is `OwnSlotForeign`: the
//!   runtime replaces it with a newer KeyPackage of its own, or deletes it by
//!   id when it is dated too far ahead to outrank (D63). A relay that
//!   accepted this device's current publication and, read to its end,
//!   serves nothing in the slot was emptied by a deletion; the runtime
//!   publishes a new KeyPackage there too, at most once a day and, with a
//!   device group, only while its roster lists this device. Only a relay's
//!   finished read shows it empty, even when no relay returned anything
//!   else. A finished read that finds the relay serving this device's
//!   previous publication instead reopens fanout of the still-current
//!   signed event to that relay. An incomplete read still acts on what it
//!   found, and the check runs again within the hour.
//! - **A KeyPackage this device did not make** (3.7b). Before it replaces a
//!   foreign publication there, the device raises the compromise warning,
//!   on this device only, for each valid current-profile KeyPackage of the
//!   account in one whose LeafNode signature key is not this device's. This
//!   device's signature key never changes, so a copy of a KeyPackage it made
//!   (from before a restored backup, or before its device group) never
//!   warns; nor does an invalid publication. A copy of this device's own
//!   KeyPackage gains whoever published it nothing: only this device can
//!   open a Welcome to it.
//!
//! Everything here runs only while device groups are on.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DeviceRosterV1, DeviceSlotId, RejectedSlotReasonV1, RejectedSlotV1,
    derive_suite_slot,
};
use cgka_traits::storage::MaintenanceStorage as _;
use cgka_traits::{
    DEFAULT_CIPHERSUITE_ID, KeyPackageLifecycleState, MessageId, Timestamp, TransportEndpoint,
    TransportFanoutAttemptState,
};
use marmot_session::{ForeignSlotOutcome, ForeignSlotPublication};
use nostr_directory::{AccountKeyPackageSlots, Directory, OwnSlotRead, SlotKeyPackage};
use storage_sqlite::{
    ObservedSignIn, PqKeyHash, SignInAnswer, SignInCheck, SignInPqKey, SignInRecord,
    SqliteAppStorage,
};

use super::device_group::device_slot;
use super::{AppClient, LaneStep};
use crate::{AppError, MarmotApp};
use transport_nostr::MarmotRelayPlane;
use transport_nostr_peeler::EventVersion;

/// How often a running device reads its account's slots.
const SIGN_IN_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Randomized jitter added on top of [`SIGN_IN_CHECK_INTERVAL`].
const SIGN_IN_CHECK_JITTER_MAX: Duration = Duration::from_secs(30 * 60);
/// How soon a check that failed runs again.
const SIGN_IN_CHECK_RETRY: Duration = Duration::from_secs(10 * 60);
/// Randomized jitter added on top of [`SIGN_IN_CHECK_RETRY`].
const SIGN_IN_CHECK_RETRY_JITTER_MAX: Duration = Duration::from_secs(2 * 60);
/// The least time between two checks a live KeyPackage asked for.
const SIGN_IN_NUDGE_INTERVAL: Duration = Duration::from_secs(60);
/// Maximum delay before retrying when some relay did not finish reading this
/// device's own slot (the check runs again within the hour).
const OWN_SLOT_READ_RETRY_MAX: Duration = Duration::from_secs(60 * 60);
/// Randomized jitter window within [`OWN_SLOT_READ_RETRY_MAX`].
const OWN_SLOT_READ_RETRY_JITTER_MAX: Duration = Duration::from_secs(10 * 60);
/// Base delay before retrying an incomplete own-slot read, leaving room for
/// [`OWN_SLOT_READ_RETRY_JITTER_MAX`] so the retry always stays within one hour.
const OWN_SLOT_READ_RETRY: Duration = Duration::from_secs(
    OWN_SLOT_READ_RETRY_MAX
        .as_secs()
        .saturating_sub(OWN_SLOT_READ_RETRY_JITTER_MAX.as_secs()),
);
/// Randomized delay before the first sign-in / own-slot read after opening an
/// account, breaking exact 0 ms startup beacons while staying under a minute.
pub(crate) const SIGN_IN_STARTUP_JITTER_MIN: Duration = Duration::from_secs(5);
pub(crate) const SIGN_IN_STARTUP_JITTER_MAX: Duration = Duration::from_secs(45);

/// A sign-in this device does not recognize, as the host lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnrecognizedSignIn {
    /// The sign-in's KeyPackage slot (the Nostr `d`) as published: 64
    /// lowercase hex characters for every well-formed slot. Answers name it by
    /// this.
    pub slot_id_hex: String,
    /// The client name the sign-in reports for itself; empty when it reports
    /// none. Display only.
    pub client: String,
    /// When it appeared, in Unix seconds: its earliest publication this device
    /// saw, never later than when this device first saw it.
    pub appeared_at: u64,
    /// When it last refreshed its KeyPackage, in Unix seconds. That is all a
    /// device outside the device group can know of it.
    pub last_seen_at: u64,
    /// This device's first check found it: a device that was signed in before
    /// this one. Its prompt asks whether the user still has it, not whether
    /// it was them.
    pub before_this_device: bool,
    /// Whether its slot still holds a fresh, valid KeyPackage. A complete
    /// read that finds none clears it; the sign-in stays listed.
    pub signed_in: bool,
    pub state: UnrecognizedSignInState,
    /// This device retains a made approval for this slot, which its current
    /// selected device roster no longer lists. Informational only: this does
    /// not authenticate the currently publishing key or prove permanent loss.
    /// False means no affirmative local context, not that it was never linked.
    pub previously_linked_here: bool,
    /// Its newest KeyPackage carries another post-quantum key than the
    /// account's, or none (mdk#4241): contacts who pinned the account's key
    /// see a key change, hold its invites and leave it out of theirs. Linking
    /// it from this device hands it the account's key. Set only while this
    /// device holds that key in a post-quantum device group, so linking
    /// would fix it, and never once another device linked or rejected it.
    pub other_pq_key: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnrecognizedSignInState {
    /// Waiting for an answer.
    Prompt,
    /// Answered Not now: listed with no prompt.
    NotNow,
    /// Another device linked it, while its prompt here waited. Dismiss ends
    /// the prompt. `linked_by_slot_id_hex` is the linking device's slot.
    LinkedElsewhere {
        linked_by_slot_id_hex: Option<String>,
    },
    /// Another device rejected it, while its prompt here waited. Dismiss
    /// ends the prompt.
    RejectedElsewhere,
}

/// An answer to an unrecognized sign-in. Linking it is device pairing's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInResponse {
    /// Keep it listed, with no prompt.
    NotNow,
    /// It was not the user: record its slot as rejected.
    Reject,
    /// End a prompt another device already answered.
    Dismiss,
}

/// How a check classified one slot. Only [`SlotOutcome::Unrecognized`]
/// reaches the host; Scene 8's warning (3.7) reads the others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SlotOutcome {
    /// This device's slot, holding a KeyPackage it made.
    OwnSlot,
    /// This device's slot, holding a KeyPackage it did not make.
    OwnSlotForeign,
    /// A roster device's slot.
    KnownDevice,
    /// A derived secondary slot paired with a primary or roster/own slot.
    PairedSecondary,
    /// A slot the roster or this device rejected.
    Rejected,
    Unrecognized,
}

/// What one check found: each slot's outcome, by slot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SignInCheckReport {
    pub(crate) slots: BTreeMap<String, SlotOutcome>,
    pub(crate) complete: bool,
    /// Every relay finished reading this device's own slot, or there was
    /// none to read.
    pub(crate) own_slot_complete: bool,
    /// What the runtime did about publications in this device's slot that
    /// it did not make.
    pub(crate) foreign: ForeignSlotOutcome,
    /// A relay that accepted this device's current publication serves
    /// nothing in its slot, so the runtime made a new KeyPackage due.
    pub(crate) refilling: bool,
}

/// When an account's devices next check for sign-ins. Ephemeral: a new
/// client defers its initial read by `[5 s, 45 s]` when jitter is enabled
/// (or runs immediately otherwise) and records trusted roster removals on its
/// first maintenance pass before session maintenance can expire them.
#[derive(Debug, Default)]
pub(crate) struct SignInSchedule {
    due: Option<Instant>,
    pub(crate) last: Option<Instant>,
    /// The account worker reads the slots beside the writer (mdk#3466): a
    /// due check asks it for a read instead of reading here.
    detached: bool,
    /// A due check the worker has not taken yet. It stays due until the
    /// worker's read settles, so each maintenance pass asks again and the
    /// worker joins the read in flight.
    requested: bool,
    /// The worker's read is in flight. A nudge waits until its continuation
    /// has restarted the schedule, and then brings the next check forward,
    /// as it did while the read held the worker: the read may have started
    /// before what nudged it.
    reading: bool,
    /// Whether this client has already persisted `removed` roster slots from
    /// its trusted device group on startup, before session maintenance can
    /// expire them while the initial network slot read is jitter-deferred.
    removals_recorded: bool,
    /// Test-only: force `jittered_sign_in_delay` to pick the upper bound of
    /// its jitter window so maximum-jitter deadlines are asserted deterministically.
    #[cfg(test)]
    pub(crate) force_max_jitter: bool,
}

impl SignInSchedule {
    /// Initial schedule when an account client opens: randomized `[5 s, 45 s]`
    /// startup delay when `jitter_enabled` is true, or immediate otherwise.
    pub(crate) fn new_startup(jitter_enabled: bool) -> Self {
        if !jitter_enabled {
            return Self::default();
        }
        let min_ms = u64::try_from(SIGN_IN_STARTUP_JITTER_MIN.as_millis()).unwrap_or(0);
        let max_ms = u64::try_from(SIGN_IN_STARTUP_JITTER_MAX.as_millis()).unwrap_or(min_ms);
        let delay_ms =
            cgka_traits::EntropySource::sample_inclusive(&cgka_traits::OsEntropy, min_ms, max_ms);
        Self {
            due: Some(Instant::now() + Duration::from_millis(delay_ms)),
            ..Self::default()
        }
    }

    /// When the next check comes due, in unix seconds as of `now_unix` and
    /// `now`, brought forward a minute after the last when `nudged`
    /// (mdk#3265). `Some(0)` before the first check when unjittered. `None`
    /// while the worker's read is requested or in flight: its settling
    /// re-reads what maintenance owes.
    pub(crate) fn next_due_unix(&self, nudged: bool, now: Instant, now_unix: u64) -> Option<u64> {
        if self.requested || self.reading {
            return None;
        }
        let Some(mut due) = self.due else {
            return Some(0);
        };
        // A nudge before the first check does not pull the startup jitter back to 0 ms.
        if nudged && let Some(last) = self.last {
            due = due.min(last + SIGN_IN_NUDGE_INTERVAL);
        }
        let ahead = due.saturating_duration_since(now);
        Some(now_unix.saturating_add(ahead.as_secs() + u64::from(ahead.subsec_nanos() > 0)))
    }
}

#[cfg(all(test, feature = "test-policy-overrides"))]
impl SignInSchedule {
    /// Move the schedule back by `by`, as if that much time passed.
    pub(crate) fn rewind(&mut self, by: Duration) {
        self.last = self.last.and_then(|last| last.checked_sub(by));
        self.due = self.due.and_then(|due| due.checked_sub(by));
    }
}

/// Live KeyPackages of local accounts, from the directory subscription, and
/// Welcome deliveries naming another KeyPackage of the account, that their
/// clients have not checked yet. Only an account whose client has checked is
/// tracked, so other accounts' KeyPackages cost nothing.
#[derive(Debug, Default)]
pub(crate) struct SignInNudges(std::sync::Mutex<BTreeMap<String, bool>>);

impl SignInNudges {
    /// A KeyPackage `account_id_hex` published arrived live, or a Welcome
    /// named one this device did not publish. Returns `true` only when a
    /// tracked local account transitions from unnudged to nudged, so other
    /// accounts' KeyPackages and repeated nudges before the next check emit
    /// no worker wake.
    pub(crate) fn nudge(&self, account_id_hex: &str) -> bool {
        if let Ok(mut accounts) = self.0.lock()
            && let Some(nudged) = accounts.get_mut(account_id_hex)
        {
            return !std::mem::replace(nudged, true);
        }
        false
    }

    /// Whether a KeyPackage of `account_id_hex` arrived since the last
    /// [`Self::take`], without taking it.
    pub(crate) fn peek(&self, account_id_hex: &str) -> bool {
        self.0
            .lock()
            .is_ok_and(|accounts| accounts.get(account_id_hex).copied().unwrap_or(false))
    }

    /// Whether a KeyPackage of `account_id_hex` arrived since the last call.
    /// The first call starts tracking the account.
    fn take(&self, account_id_hex: &str) -> bool {
        self.0.lock().is_ok_and(|mut accounts| {
            std::mem::take(accounts.entry(account_id_hex.to_owned()).or_default())
        })
    }
}

/// One own slot's durable publication state (primary or derived secondary).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnSlotState {
    slot: String,
    current: Option<(String, u64)>,
    events: BTreeSet<String>,
    targets: Vec<TransportEndpoint>,
    accepted: Vec<TransportEndpoint>,
}

/// This device's slot(s), every publication it made that may still be served
/// there, by event id, the relays its current one went to, and which of
/// them accepted it. A relay that accepts it while a read is out may have
/// answered that read before it did, so the read is not judged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnKeyPackages {
    slot: Option<String>,
    current: Option<(String, u64)>,
    events: BTreeSet<String>,
    targets: Vec<TransportEndpoint>,
    accepted: Vec<TransportEndpoint>,
    secondary: BTreeMap<u16, OwnSlotState>,
}

impl AppClient {
    /// Check for sign-ins when one is due: after the randomized 5–45 s startup
    /// window, every six hours (+0–30 min jitter) after the last, and within a
    /// minute of a live KeyPackage of this account once the baseline has run.
    /// Records trusted roster removals locally before session maintenance can
    /// drop expired entries even while the startup network read is deferred.
    /// Then commit any rejection the roster still lacks.
    pub(crate) async fn drive_sign_ins(&mut self) {
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            return;
        }
        // Record any `removed` roster entries before this pass's session
        // maintenance can expire them (e.g. after upgrading from pre-0211),
        // even while startup jitter defers the network slot read. Runs once
        // per opened client against the trusted roster so settled passes take
        // no SQLite writer.
        if !self.sign_in_schedule.removals_recorded {
            match self.record_trusted_sign_in_removals() {
                Ok(recorded) => self.sign_in_schedule.removals_recorded = recorded,
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::client::sign_ins",
                        method = "drive_sign_ins",
                        error_kind = error.privacy_safe_kind(),
                        "could not record removed devices' slots; the check retries"
                    );
                }
            }
        }
        let now = Instant::now();
        let account_id_hex = hex::encode(self.runtime.self_id().as_slice());
        if !self.sign_in_schedule.reading && self.app.inner.sign_in_nudges.take(&account_id_hex) {
            // A nudge before the first check counts for nothing: keep the
            // startup jitter window intact until the baseline read runs.
            if let Some(last) = self.sign_in_schedule.last {
                let earliest = last + SIGN_IN_NUDGE_INTERVAL;
                self.sign_in_schedule.due = Some(
                    self.sign_in_schedule
                        .due
                        .map_or(earliest, |due| due.min(earliest)),
                );
            }
        }
        if self.sign_in_schedule.due.is_none_or(|due| now >= due) {
            if self.sign_in_schedule.detached {
                // The worker reads beside the writer and runs the rest of
                // the check, the schedule's included, once the read returns.
                self.sign_in_schedule.requested = true;
            } else {
                let report = self.check_sign_ins().await;
                self.scheduled_sign_in_check_ended(now, report.as_ref());
            }
        }
        self.commit_sign_in_rejections_best_effort().await;
    }

    /// Read every slot of the account and record each unrecognized one. See
    /// the module docs for what counts. The read runs here, for a client
    /// no account worker owns; the worker runs it beside the writer
    /// ([`Self::start_sign_in_slot_read`], [`Self::finish_sign_in_slot_read`]).
    pub(crate) async fn check_sign_ins(&mut self) -> Result<SignInCheckReport, AppError> {
        let Some(mut start) = self.begin_sign_in_slot_read()? else {
            return Ok(SignInCheckReport::default());
        };
        let mut again = false;
        loop {
            let SlotReadStart { own, read } = start;
            let result = read
                .run(None)
                .await
                .expect("an uncancelled read returns its result");
            match self.finish_sign_in_slot_read(own, result, again).await {
                SlotReadEnd::Checked(report) => return report,
                SlotReadEnd::ReadAgain(next) => {
                    start = *next;
                    again = true;
                }
                SlotReadEnd::Unjudged => {
                    return Err(AppError::DeviceGroupRefused("key_packages_changed"));
                }
            }
        }
    }

    /// Begin a slot read: record the removed slots of the trusted roster
    /// ([`Self::record_sign_in_removals`]), then take the look
    /// ([`Self::start_sign_in_slot_read`]). The write comes before the read,
    /// which can fail, so a removal this device has not recorded yet, as
    /// after an upgrade, is recorded before the same maintenance pass can
    /// drop its expired record. It writes only while the roster has one.
    pub(crate) fn begin_sign_in_slot_read(&mut self) -> Result<Option<SlotReadStart>, AppError> {
        if !self.app.device_groups_enabled() {
            return Ok(None);
        }
        if self.record_trusted_sign_in_removals()? {
            self.sign_in_schedule.removals_recorded = true;
        }
        self.start_sign_in_slot_read()
    }

    /// Record the removed slots of the trusted roster, if this device trusts
    /// a device group ([`Self::record_sign_in_removals`]). Returns `true` when
    /// a trusted roster was observed and recorded.
    fn record_trusted_sign_in_removals(&mut self) -> Result<bool, AppError> {
        let Some((_, roster)) = self.trusted_device_roster()? else {
            return Ok(false);
        };
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        self.record_sign_in_removals(&storage, &roster)?;
        Ok(true)
    }

    /// The look before a slot read: this device's own KeyPackages, and the
    /// read's inputs. It changes nothing, in memory or in storage. `None`
    /// while device groups are off, when there is nothing to check.
    pub(crate) fn start_sign_in_slot_read(&self) -> Result<Option<SlotReadStart>, AppError> {
        if !self.app.device_groups_enabled() {
            return Ok(None);
        }
        let own = self.own_key_packages()?;
        let own_secondary_slots = own
            .secondary
            .values()
            .map(|state| state.slot.clone())
            .collect();
        let read = SlotRead {
            directory: self.app.directory(),
            relay_plane: self.app.inner.relay_plane.clone(),
            account_id_hex: hex::encode(self.runtime.self_id().as_slice()),
            own_slot: own.slot.clone(),
            own_secondary_slots,
            step: self.lane_step(crate::RuntimePerformanceOperation::SignInSlotRead),
        };
        Ok(Some(SlotReadStart { own, read }))
    }

    /// A slot read's continuation, on the writer. It judges the read only
    /// if this device's own KeyPackages are as they were when it started;
    /// otherwise it reads once more, and after a second change it records
    /// nothing. Today's checks run against current state.
    pub(crate) async fn finish_sign_in_slot_read(
        &mut self,
        own: OwnKeyPackages,
        read: SlotReadResult,
        again: bool,
    ) -> SlotReadEnd {
        if !self.app.device_groups_enabled() {
            return SlotReadEnd::Checked(Ok(SignInCheckReport::default()));
        }
        let read = match read {
            Ok(read) => read,
            Err(error) => return SlotReadEnd::Checked(Err(error)),
        };
        let current = match self.own_key_packages() {
            Ok(current) => current,
            Err(error) => return SlotReadEnd::Checked(Err(error)),
        };
        if current != own {
            if again {
                return SlotReadEnd::Unjudged;
            }
            return match self.begin_sign_in_slot_read() {
                Ok(Some(start)) => SlotReadEnd::ReadAgain(Box::new(start)),
                Ok(None) => SlotReadEnd::Checked(Ok(SignInCheckReport::default())),
                Err(error) => SlotReadEnd::Checked(Err(error)),
            };
        }
        SlotReadEnd::Checked(self.judge_sign_in_slot_read(current, read).await)
    }

    /// Classify a read of every slot of the account against this device's
    /// own KeyPackages, record each unrecognized one, and act on its own
    /// slot(s). See the module docs for what counts.
    async fn judge_sign_in_slot_read(
        &mut self,
        own: OwnKeyPackages,
        mut read: AccountKeyPackageSlots,
    ) -> Result<SignInCheckReport, AppError> {
        let trusted = self.trusted_device_roster()?;
        if !read.reached {
            // A relay whose own read finished still shows the slot empty,
            // though no relay returned any of the account's publications.
            let roster = trusted.as_ref().map(|(_, roster)| roster);
            self.refill_own_slots(&own, &read, roster)?;
            return Err(AppError::DeviceGroupRefused("key_packages_unreachable"));
        }
        for (slot_hex, suites) in &read.observed_slot_ciphersuites {
            self.observed_account_slot_ciphersuites
                .entry(slot_hex.clone())
                .or_default()
                .extend(suites.iter().copied());
        }
        let (device_group_id, roster) = match trusted {
            Some((group_id, roster)) => (Some(group_id), Some(roster)),
            None => (None, None),
        };
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if let Some(roster) = roster.as_ref() {
            self.record_sign_in_removals(&storage, roster)?;
        }
        let existing_sign_ins = storage.sign_ins()?;
        let rejected_here = rejected_slots_here(&existing_sign_ins);
        let sign_in_removals = storage.sign_in_removals()?;
        let own_sig_keys = self.runtime.own_signature_keys()?;
        let own_slot_bytes = own.slot.as_deref().and_then(roster_slot);
        let mut roster_leaf_suites: BTreeMap<DeviceSlotId, BTreeSet<u16>> = BTreeMap::new();
        if let (Some(group_id), Some(roster)) = (device_group_id.as_ref(), roster.as_ref()) {
            for slot in roster.devices.keys() {
                if let Ok(suites) = self
                    .runtime
                    .sibling_leaf_advertised_ciphersuites(group_id, roster, slot)
                {
                    roster_leaf_suites.insert(*slot, suites.into_iter().collect());
                }
            }
        }

        let own_slot_complete = read.own_slot.as_ref().is_none_or(|own| own.complete)
            && read.own_secondary_slots.values().all(|own| own.complete);
        let mut report = SignInCheckReport {
            slots: BTreeMap::new(),
            complete: read.complete,
            own_slot_complete,
            foreign: ForeignSlotOutcome::default(),
            refilling: false,
        };

        let mut unrecognized_primaries: Vec<(DeviceSlotId, SlotKeyPackage)> = Vec::new();
        let mut non_canonical_unrecognized: Vec<SlotKeyPackage> = Vec::new();
        let mut remaining_secondaries: Vec<(DeviceSlotId, SlotKeyPackage)> = Vec::new();

        for slot_kp in std::mem::take(&mut read.all_valid_key_packages) {
            let slot_hex = slot_kp.fetched.key_package_id.as_str();
            let event_id_hex = slot_kp.fetched.key_package_event_id.as_str();
            let classify_slot = || {
                classify(
                    slot_hex,
                    event_id_hex,
                    &own,
                    roster.as_ref(),
                    &rejected_here,
                )
            };
            if own.slot.as_deref() == Some(slot_hex) {
                report.slots.insert(slot_hex.to_owned(), classify_slot());
                continue;
            }
            let mut recognized = |outcome: SlotOutcome| {
                if slot_kp.fresh && outcome != SlotOutcome::Unrecognized {
                    report.slots.insert(slot_hex.to_owned(), outcome.clone());
                }
                outcome
            };
            if slot_kp.ciphersuite == DEFAULT_CIPHERSUITE_ID {
                if recognized(classify_slot()) == SlotOutcome::Unrecognized {
                    if let Some(bytes) = roster_slot(slot_hex) {
                        unrecognized_primaries.push((bytes, slot_kp));
                    } else {
                        non_canonical_unrecognized.push(slot_kp);
                    }
                }
                continue;
            }
            let cs = slot_kp.ciphersuite;
            let Some(derived_bytes) = roster_slot(slot_hex) else {
                if recognized(classify_slot()) == SlotOutcome::Unrecognized {
                    non_canonical_unrecognized.push(slot_kp);
                }
                continue;
            };
            // Condition 1: own derived slot when locally supported or authored by our key.
            if let Some(own_bytes) = own_slot_bytes
                && derive_suite_slot(&own_bytes, cs) == derived_bytes
            {
                let authored_by_us_sig = own_sig_keys
                    .iter()
                    .any(|key| key.as_slice() == slot_kp.leaf_signature_key.as_slice());
                if own.secondary.contains_key(&cs) || authored_by_us_sig {
                    let outcome = match own.secondary.get(&cs) {
                        Some(state) if state.events.contains(event_id_hex) => SlotOutcome::OwnSlot,
                        Some(_) => SlotOutcome::OwnSlotForeign,
                        None => SlotOutcome::OwnSlot,
                    };
                    report.slots.insert(slot_hex.to_owned(), outcome);
                    continue;
                }
            }
            // Direct slot check against rejected slots before Condition 2/3.
            if roster
                .as_ref()
                .is_some_and(|r| r.rejected_slots.contains_key(&derived_bytes))
                || rejected_here.contains(slot_hex)
            {
                recognized(SlotOutcome::Rejected);
                continue;
            }
            // Condition 2: roster device whose current device-group leaf advertises `cs`.
            if roster.as_ref().is_some_and(|r| {
                r.devices.keys().any(|slot| {
                    derive_suite_slot(slot, cs) == derived_bytes
                        && roster_leaf_suites
                            .get(slot)
                            .is_some_and(|suites| suites.contains(&cs))
                })
            }) {
                recognized(SlotOutcome::KnownDevice);
                continue;
            }
            // Condition 3: rejected slot or remembered removal up to removal timestamp.
            let is_rejected_or_removed =
                roster.as_ref().is_some_and(|r| {
                    r.rejected_slots
                        .keys()
                        .any(|slot| derive_suite_slot(slot, cs) == derived_bytes)
                }) || rejected_here.iter().any(|rejected_hex| {
                    roster_slot(rejected_hex)
                        .is_some_and(|slot| derive_suite_slot(&slot, cs) == derived_bytes)
                }) || sign_in_removals.iter().any(|(removed_hex, removed_at)| {
                    roster_slot(removed_hex).is_some_and(|slot| {
                        derive_suite_slot(&slot, cs) == derived_bytes
                            && slot_kp.fetched.created_at <= *removed_at
                    })
                });
            if is_rejected_or_removed {
                recognized(SlotOutcome::Rejected);
                continue;
            }
            remaining_secondaries.push((derived_bytes, slot_kp));
        }

        struct PrimaryCandidate {
            bytes: DeviceSlotId,
            kp: SlotKeyPackage,
            paired_fresh: bool,
            paired_max_created_at: u64,
            paired_fallback_client: Option<String>,
        }
        let mut primaries: Vec<PrimaryCandidate> = unrecognized_primaries
            .into_iter()
            .map(|(bytes, kp)| PrimaryCandidate {
                bytes,
                kp,
                paired_fresh: false,
                paired_max_created_at: 0,
                paired_fallback_client: None,
            })
            .collect();

        let known_or_rejected = |slot_hex: &str, bytes: &DeviceSlotId| {
            own.slot.as_deref() == Some(slot_hex)
                || own.secondary.values().any(|state| state.slot == slot_hex)
                || roster.as_ref().is_some_and(|r| {
                    r.devices.contains_key(bytes) || r.rejected_slots.contains_key(bytes)
                })
                || rejected_here.contains(slot_hex)
        };
        let present_primary_slots: BTreeSet<&str> = primaries
            .iter()
            .map(|primary| primary.kp.fetched.key_package_id.as_str())
            .collect();
        let active_listed_primaries: Vec<(DeviceSlotId, String)> = existing_sign_ins
            .iter()
            .filter(|record| {
                record.answer != SignInAnswer::Rejected
                    && record.ciphersuite == DEFAULT_CIPHERSUITE_ID
                    && !present_primary_slots.contains(record.slot_id_hex.as_str())
            })
            .filter_map(|record| {
                let bytes = roster_slot(&record.slot_id_hex)?;
                (!known_or_rejected(&record.slot_id_hex, &bytes))
                    .then(|| (bytes, record.slot_id_hex.clone()))
            })
            .collect();

        let mut effective_present_slots = read.current_slots.clone();
        let mut effective_returned_slots = read.returned_slots.clone();
        // This device's own slots are never a device that was here before it:
        // a fresh device publishes every suite's KeyPackage before its first
        // check, and a later foreign publication in one of them is a new
        // sign-in.
        if let Some(slot) = own.slot.as_deref() {
            effective_returned_slots.remove(slot);
        }
        for state in own.secondary.values() {
            effective_returned_slots.remove(state.slot.as_str());
        }
        let mut unrecognized = Vec::new();
        let mut paired_secondary_slots = Vec::new();

        let mut observe =
            |report: &mut SignInCheckReport, kp: SlotKeyPackage, fallback, paired_at| {
                let fetched = kp.fetched;
                let pq_key_hash = pq_key_hash(&fetched);
                let slot_hex = fetched.key_package_id;
                unrecognized.push(ObservedSignIn {
                    slot_id_hex: slot_hex.clone(),
                    client: kp.client.or(fallback).unwrap_or_default(),
                    published_at: fetched.created_at.max(paired_at),
                    key_package_event_id_hex: fetched.key_package_event_id,
                    pq_key_hash,
                    key_package_ref_hex: fetched.key_package_ref_hex,
                    ciphersuite: kp.ciphersuite,
                });
                report.slots.insert(slot_hex, SlotOutcome::Unrecognized);
            };

        for (sec_bytes, sec_kp) in remaining_secondaries {
            let cs = sec_kp.ciphersuite;
            if let Some(primary) = primaries.iter_mut().find(|primary| {
                primary.bytes != sec_bytes
                    && derive_suite_slot(&primary.bytes, cs) == sec_bytes
                    && primary.kp.advertised_ciphersuites.contains(&cs)
            }) {
                let sec_slot_hex = sec_kp.fetched.key_package_id;
                paired_secondary_slots.push((sec_slot_hex.clone(), cs));
                report
                    .slots
                    .insert(sec_slot_hex, SlotOutcome::PairedSecondary);
                primary.paired_fresh |= sec_kp.fresh;
                primary.paired_max_created_at =
                    primary.paired_max_created_at.max(sec_kp.fetched.created_at);
                if primary.paired_fallback_client.is_none() {
                    primary.paired_fallback_client = sec_kp.client;
                }
                continue;
            }
            if let Some((_, listed_primary_hex)) = active_listed_primaries
                .iter()
                .find(|(bytes, _)| *bytes != sec_bytes && derive_suite_slot(bytes, cs) == sec_bytes)
            {
                let sec_slot_hex = sec_kp.fetched.key_package_id;
                paired_secondary_slots.push((sec_slot_hex.clone(), cs));
                report
                    .slots
                    .insert(sec_slot_hex, SlotOutcome::PairedSecondary);
                effective_present_slots.insert(listed_primary_hex.clone());
                effective_returned_slots.insert(listed_primary_hex.clone());
                continue;
            }
            if sec_kp.fresh {
                observe(&mut report, sec_kp, None, 0);
            }
        }
        for primary in primaries {
            if primary.kp.fresh || primary.paired_fresh {
                observe(
                    &mut report,
                    primary.kp,
                    primary.paired_fallback_client,
                    primary.paired_max_created_at,
                );
            }
        }
        for slot_kp in non_canonical_unrecognized {
            if slot_kp.fresh {
                observe(&mut report, slot_kp, None, 0);
            }
        }

        if storage.dismiss_paired_secondary_sign_ins(&paired_secondary_slots)? {
            self.unrecognized_sign_ins_changed = true;
        }
        if storage.record_sign_in_check(&SignInCheck {
            unrecognized: &unrecognized,
            present_slots: &effective_present_slots,
            returned_slots: &effective_returned_slots,
            complete: read.complete,
            now: self.wall_now_seconds(),
        })? {
            self.unrecognized_sign_ins_changed = true;
        }
        tracing::debug!(
            target: "marmot_app::client::sign_ins",
            method = "check_sign_ins",
            unrecognized = unrecognized.len(),
            complete = read.complete,
            "checked the account's key packages for new sign-ins"
        );

        let now = self.wall_now_seconds();
        let primary_own_slots =
            own.slot
                .as_deref()
                .zip(read.own_slot.as_ref())
                .map(|(slot, own_read)| {
                    (
                        DEFAULT_CIPHERSUITE_ID,
                        slot,
                        own.current.as_ref(),
                        &own.events,
                        &own.accepted,
                        own_read,
                    )
                });
        let secondary_own_slots = own.secondary.iter().filter_map(|(&cs, sec)| {
            read.own_secondary_slots.get(&sec.slot).map(|own_read| {
                (
                    cs,
                    sec.slot.as_str(),
                    sec.current.as_ref(),
                    &sec.events,
                    &sec.accepted,
                    own_read,
                )
            })
        });
        let own_slots: Vec<_> = primary_own_slots
            .into_iter()
            .chain(secondary_own_slots)
            .collect();

        for &(cs, slot_hex, _, events, _, own_read) in &own_slots {
            let foreign = foreign_slot_publications_for(own_read, events);
            if !foreign.is_empty() {
                report
                    .slots
                    .insert(slot_hex.to_owned(), SlotOutcome::OwnSlotForeign);
                // Warn before replacing, so a failed write leaves the
                // publication for the next check to find.
                let not_made = key_packages_not_made_here_for(
                    own_read
                        .current
                        .iter()
                        .filter(|publication| !events.contains(&publication.event_id)),
                    &own_sig_keys,
                );
                if !not_made.is_empty()
                    && storage.record_foreign_own_slot_key_packages(slot_hex, &not_made, now)?
                {
                    self.compromise_warning_changed = true;
                }
                let outcome = self
                    .runtime
                    .replace_foreign_slot_publications_for(cs, &foreign)
                    .await;
                if outcome.is_err() || outcome.as_ref().is_ok_and(|o| o.replacing) {
                    self.key_package_lifecycle_changed = true;
                }
                let outcome = outcome?;
                report.foreign.replacing |= outcome.replacing;
                report.foreign.beyond_skew += outcome.beyond_skew;
                report.foreign.deleted += outcome.deleted;
            } else if !own_read.current.is_empty() {
                report
                    .slots
                    .insert(slot_hex.to_owned(), SlotOutcome::OwnSlot);
            }
        }
        for (derived_slot_hex, publications) in &read.observed_own_derived_slots {
            let not_made = key_packages_not_made_here_for(publications, &own_sig_keys);
            if !not_made.is_empty()
                && storage.record_foreign_own_slot_key_packages(derived_slot_hex, &not_made, now)?
            {
                self.compromise_warning_changed = true;
            }
        }

        let refilled = self.refill_own_slots(&own, &read, roster.as_ref());
        if refilled.is_err() || refilled.as_ref().is_ok_and(|suites| !suites.is_empty()) {
            self.key_package_lifecycle_changed = true;
        }
        let refilled_suites = refilled?;
        report.refilling = !refilled_suites.is_empty();
        let mut replaying = false;
        if let Some(primary_slot_hex) = own.slot.as_deref()
            && self.listed_as_device(primary_slot_hex, roster.as_ref())?
        {
            for (cs, slot_hex, current, events, accepted, own_read) in own_slots {
                if !refilled_suites.contains(&cs)
                    && let Some((current_id, current_at)) = current
                    && report.slots.get(slot_hex) == Some(&SlotOutcome::OwnSlot)
                {
                    let stale = own_read
                        .current
                        .iter()
                        .filter(|publication| {
                            events.contains(&publication.event_id)
                                && EventVersion::new(*current_at, current_id)
                                    > EventVersion::new(
                                        publication.created_at,
                                        &publication.event_id,
                                    )
                        })
                        .flat_map(|publication| &publication.complete_endpoints);
                    let targets = matching_publication_targets(accepted, stale);
                    replaying |= self
                        .runtime
                        .replay_key_package_to_stale_relays_for(cs, &targets)?;
                }
            }
        }
        if report.foreign.replacing || report.refilling || replaying {
            self.key_package_lifecycle_changed = true;
        }
        Ok(report)
    }

    /// Publish a new KeyPackage into each active own slot (primary and
    /// derived secondary) when a relay that accepted its current publication,
    /// read to its end, serves nothing there, while the device group lists
    /// this device's primary slot. See the module docs.
    fn refill_own_slots(
        &mut self,
        own: &OwnKeyPackages,
        read: &AccountKeyPackageSlots,
        roster: Option<&DeviceRosterV1>,
    ) -> Result<BTreeSet<u16>, AppError> {
        let Some(primary_slot_hex) = own.slot.as_deref() else {
            return Ok(BTreeSet::new());
        };
        if !self.listed_as_device(primary_slot_hex, roster)? {
            return Ok(BTreeSet::new());
        }
        let mut refilled = BTreeSet::new();
        if let Some(own_read) = read.own_slot.as_ref()
            && self.runtime.refill_emptied_slot_for(
                DEFAULT_CIPHERSUITE_ID,
                &matching_publication_targets(&own.targets, &own_read.empty),
            )?
        {
            refilled.insert(DEFAULT_CIPHERSUITE_ID);
        }
        for (&cs, sec) in &own.secondary {
            if let Some(own_read) = read.own_secondary_slots.get(&sec.slot)
                && self.runtime.refill_emptied_slot_for(
                    cs,
                    &matching_publication_targets(&sec.targets, &own_read.empty),
                )?
            {
                refilled.insert(cs);
            }
        }
        Ok(refilled)
    }

    /// Whether this device's device group lets it refill its slot: always
    /// with no trusted device group, and with one only while its trusted
    /// roster lists this device's slot as a device. A copy that ended, as
    /// one does when this device's siblings remove it (3.6b), lists nothing.
    /// Once the device forgets such a copy, nothing here remembers it: what
    /// a removed device does with its slot is 3.6b's (its own side).
    fn listed_as_device(
        &self,
        slot_hex: &str,
        roster: Option<&DeviceRosterV1>,
    ) -> Result<bool, AppError> {
        if let Some(roster) = roster {
            return Ok(roster_slot(slot_hex).is_some_and(|slot| roster.devices.contains_key(&slot)));
        }
        Ok(self.trusted_device_group()?.is_none())
    }

    /// Check now, for the host, and restart the schedule from this check as
    /// a scheduled check would. Returns the sign-ins listed after it. A read
    /// that reached no relay is `key_packages_unreachable` and leaves the
    /// schedule alone, and so does a check while maintenance is paused, which
    /// cannot replace a foreign publication in this device's slot.
    pub(crate) async fn check_sign_ins_now(&mut self) -> Result<Vec<UnrecognizedSignIn>, AppError> {
        let now = Instant::now();
        let report = self.check_sign_ins().await;
        self.host_sign_in_check_ended(now, report)
    }

    /// The account worker reads the slots beside the writer from now on.
    pub(crate) fn detach_sign_in_reads(&mut self) {
        self.sign_in_schedule.detached = true;
    }

    /// The worker's read began or settled. While one is in flight, a nudge
    /// waits for the check after it.
    pub(crate) fn sign_in_reading(&mut self, reading: bool) {
        self.sign_in_schedule.reading = reading;
    }

    /// Whether a due check asked for a read since the last call.
    pub(crate) fn take_sign_in_check_request(&mut self) -> bool {
        std::mem::take(&mut self.sign_in_schedule.requested)
    }

    /// Whether a scheduled check would run now: with device groups on and
    /// maintenance running, as [`Self::drive_sign_ins`] requires.
    pub(crate) fn scheduled_sign_in_check_may_run(&self) -> bool {
        self.app.device_groups_enabled() && !self.runtime.maintenance_is_paused()
    }

    fn jittered_sign_in_delay(&self, base: Duration, max_jitter: Duration) -> Duration {
        if max_jitter.is_zero()
            || self
                .runtime
                .maintenance_timing()
                .contention_jitter_max
                .is_zero()
        {
            return base;
        }
        let max_ms = u64::try_from(max_jitter.as_millis()).unwrap_or(u64::MAX);
        #[cfg(test)]
        let jitter_ms = if self.sign_in_schedule.force_max_jitter {
            max_ms
        } else {
            cgka_traits::EntropySource::sample_inclusive(&cgka_traits::OsEntropy, 0, max_ms)
        };
        #[cfg(not(test))]
        let jitter_ms =
            cgka_traits::EntropySource::sample_inclusive(&cgka_traits::OsEntropy, 0, max_ms);
        base.saturating_add(Duration::from_millis(jitter_ms))
    }

    fn next_sign_in_check_after(&self, report: &SignInCheckReport) -> Duration {
        let base = next_check_after(report);
        let max_jitter = if report.own_slot_complete {
            SIGN_IN_CHECK_JITTER_MAX
        } else {
            OWN_SLOT_READ_RETRY_JITTER_MAX
        };
        self.jittered_sign_in_delay(base, max_jitter)
    }

    /// The scheduled check's tail: restart the schedule from the check, as
    /// [`Self::drive_sign_ins`] does.
    pub(crate) fn scheduled_sign_in_check_ended(
        &mut self,
        started: Instant,
        report: Result<&SignInCheckReport, &AppError>,
    ) {
        let next = match report {
            Ok(report) => self.next_sign_in_check_after(report),
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::client::sign_ins",
                    method = "check_sign_ins",
                    error_kind = error.privacy_safe_kind(),
                    "could not check the account's key packages for new sign-ins; retrying later"
                );
                self.jittered_sign_in_delay(SIGN_IN_CHECK_RETRY, SIGN_IN_CHECK_RETRY_JITTER_MAX)
            }
        };
        self.sign_in_schedule.last = Some(started);
        self.sign_in_schedule.due = Some(started + next);
    }

    /// A host check's tail, as [`Self::check_sign_ins_now`] ends: restart
    /// the schedule unless maintenance is paused, and answer with the
    /// sign-ins listed after the check.
    pub(crate) fn host_sign_in_check_ended(
        &mut self,
        started: Instant,
        report: Result<SignInCheckReport, AppError>,
    ) -> Result<Vec<UnrecognizedSignIn>, AppError> {
        let report = report?;
        if !self.runtime.maintenance_is_paused() {
            let next = self.next_sign_in_check_after(&report);
            self.sign_in_schedule.last = Some(started);
            self.sign_in_schedule.due = Some(started + next);
        }
        self.unrecognized_sign_ins()
    }

    /// Commit any rejection the roster still lacks, as each check does.
    pub(crate) async fn commit_sign_in_rejections_best_effort(&mut self) {
        if let Err(error) = self.commit_sign_in_rejections().await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: "marmot_app::client::sign_ins",
                method = "commit_sign_in_rejections",
                error_kind = error.privacy_safe_kind(),
                "could not record sign-in rejections in the device group; retrying later"
            );
        }
    }

    /// The sign-ins this device does not recognize, the earliest to appear
    /// first. Empty while device groups are off.
    pub(crate) fn unrecognized_sign_ins(&mut self) -> Result<Vec<UnrecognizedSignIn>, AppError> {
        if !self.app.device_groups_enabled() {
            return Ok(Vec::new());
        }
        let own = self.own_key_packages()?;
        let own_slot = own.slot.clone();
        let trusted = self.trusted_device_roster()?;
        let roster = trusted.as_ref().map(|(_, roster)| roster);
        let exceptions = self.old_move_sibling_exceptions()?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let records = storage.sign_ins()?;
        let rejected_here = rejected_slots_here(&records);
        let mut suppressed_secondary: BTreeSet<(u16, String)> = BTreeSet::new();
        for (&cs, state) in &own.secondary {
            suppressed_secondary.insert((cs, state.slot.clone()));
        }
        let mut roster_rejected_bases = BTreeSet::new();
        if let Some((group_id, roster)) = trusted.as_ref() {
            for slot in roster.devices.keys() {
                if let Ok(suites) = self
                    .runtime
                    .sibling_leaf_advertised_ciphersuites(group_id, roster, slot)
                {
                    for cs in suites {
                        if cs != DEFAULT_CIPHERSUITE_ID {
                            suppressed_secondary
                                .insert((cs, hex::encode(derive_suite_slot(slot, cs))));
                        }
                    }
                }
            }
            roster_rejected_bases.extend(roster.rejected_slots.keys().copied());
        }
        let mut local_rejected_bases = BTreeSet::new();
        for rejected_hex in &rejected_here {
            if let Some(slot) = roster_slot(rejected_hex) {
                local_rejected_bases.insert(slot);
            }
        }
        let is_suppressed_secondary = |record: &SignInRecord| {
            // Decoded `0x0001` KeyPackages are never secondary slots, even if
            // placed at `derive_suite_slot(base, cs)`.
            if record.ciphersuite == DEFAULT_CIPHERSUITE_ID {
                return false;
            }
            let cs = record.ciphersuite;
            if suppressed_secondary.contains(&(cs, record.slot_id_hex.clone())) {
                return true;
            }
            let Some(derived) = roster_slot(&record.slot_id_hex) else {
                return false;
            };
            roster_rejected_bases
                .iter()
                .chain(local_rejected_bases.iter())
                .any(|base| derive_suite_slot(base, cs) == derived)
        };
        let prior = trusted
            .as_ref()
            .map_or_else(BTreeSet::new, |(group, roster)| {
                self.previously_linked_sign_in_slots(&storage, group, roster, &records)
            });
        // The flag is advice: a device group this device cannot read yet
        // leaves it off rather than failing the list.
        let account_pq_key = self.account_pq_key_to_hand_over().unwrap_or_else(|error| {
            tracing::debug!(
                target: "marmot_app::client::sign_ins",
                method = "unrecognized_sign_ins",
                error_kind = error.privacy_safe_kind(),
                "could not read the account's post-quantum key"
            );
            None
        });
        Ok(records
            .into_iter()
            .filter_map(|record| {
                if exceptions.contains(&record.slot_id_hex) || is_suppressed_secondary(&record) {
                    return None;
                }
                let state = listed_state(&record, roster, own_slot.as_deref())?;
                let previously_linked_here = prior.contains(&record.slot_id_hex);
                // Another device's answer ends what this one recorded: a
                // check no longer refreshes a slot the roster holds.
                let unanswered = matches!(
                    state,
                    UnrecognizedSignInState::Prompt | UnrecognizedSignInState::NotNow
                );
                let other_pq_key = unanswered
                    && account_pq_key.is_some_and(|account| match record.pq_key {
                        SignInPqKey::NotRecorded => false,
                        SignInPqKey::Absent => true,
                        SignInPqKey::Key(key) => key != account,
                    });
                Some(UnrecognizedSignIn {
                    slot_id_hex: record.slot_id_hex,
                    client: record.client,
                    appeared_at: record.appeared_at,
                    last_seen_at: record.last_published_at,
                    before_this_device: record.before_this_device,
                    signed_in: record.signed_in,
                    state,
                    previously_linked_here,
                    other_pq_key,
                })
            })
            .collect())
    }

    /// Local display context only. Missing or unreadable old evidence never
    /// changes sign-in eligibility, raises a new error, or authorizes repair.
    fn previously_linked_sign_in_slots(
        &self,
        storage: &SqliteAppStorage,
        group: &cgka_traits::GroupId,
        roster: &DeviceRosterV1,
        records: &[SignInRecord],
    ) -> BTreeSet<String> {
        let mut prior = BTreeSet::new();
        if !self.device_group_settled(group) {
            return prior;
        }
        let facts = self.remembered_tag_keys(group).and_then(|keys| {
            self.stored_group(group)
                .map(|selected| (keys, selected.map(|group| group.device_roster_departures)))
        });
        let (keys, departures) = match facts {
            Ok((keys, Some(departures))) => (keys, departures),
            Ok((_, None)) => return prior,
            Err(_) => {
                tracing::warn!(target: "marmot_app::client::sign_ins", method = "prior_link_context",
                    "prior-link display context could not be read");
                return prior;
            }
        };
        let group_hex = hex::encode(group.as_slice());
        let mut unreadable = 0usize;
        for record in records {
            let Some(slot) = roster_slot(&record.slot_id_hex) else {
                continue;
            };
            if roster.devices.contains_key(&slot) || roster.rejected_slots.contains_key(&slot) {
                continue;
            }
            let context = (|| -> Result<bool, AppError> {
                let Some(link) = storage
                    .device_link(&group_hex, &record.slot_id_hex)?
                    .filter(|link| link.outcome == storage_sqlite::DeviceLinkOutcome::Linked)
                else {
                    return Ok(false);
                };
                if storage.has_device_removal(&group_hex, &record.slot_id_hex)? {
                    return Ok(false);
                }
                let key = hex::decode(link.leaf_signature_key_hex)?;
                if key.is_empty() {
                    return Ok(false);
                }
                Ok(!keys.iter().any(|known| {
                    known.slot == slot && known.held_as_removed && known.tag_signature_key == key
                }) && !departures.iter().any(|departure| {
                    // A founding approval and its roster entry can take
                    // different clock readings. Older same-key evidence
                    // also withholds this optional display context.
                    departure.slot == slot && departure.tag_signature_key.as_ref() == Some(&key)
                }))
            })();
            match context {
                Ok(true) => {
                    prior.insert(record.slot_id_hex.clone());
                }
                Ok(false) => {}
                Err(_) => unreadable += 1,
            }
        }
        if unreadable > 0 {
            tracing::warn!(target: "marmot_app::client::sign_ins", method = "prior_link_context",
                unavailable_count = unreadable, "some prior-link display context could not be read");
        }
        prior
    }

    /// Answer the unrecognized sign-in in `slot_id_hex`. A rejection is
    /// recorded here first, then committed to the device group's roster when
    /// one is trusted and quiet; maintenance retries what this call could not.
    pub(crate) async fn answer_sign_in(
        &mut self,
        slot_id_hex: &str,
        response: SignInResponse,
    ) -> Result<(), AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("roster_unsupported"));
        }
        let listed = self
            .unrecognized_sign_ins()?
            .into_iter()
            .find(|sign_in| sign_in.slot_id_hex == slot_id_hex)
            .ok_or(AppError::DeviceGroupRefused("sign_in_unknown"))?;
        let answered_elsewhere = matches!(
            listed.state,
            UnrecognizedSignInState::LinkedElsewhere { .. }
                | UnrecognizedSignInState::RejectedElsewhere
        );
        let (from, to): (&[SignInAnswer], _) = match response {
            SignInResponse::Dismiss if answered_elsewhere => {
                (&[SignInAnswer::Unanswered], SignInAnswer::Dismissed)
            }
            SignInResponse::Dismiss => {
                return Err(AppError::DeviceGroupRefused("sign_in_unanswered"));
            }
            _ if answered_elsewhere => {
                return Err(AppError::DeviceGroupRefused("sign_in_answered_elsewhere"));
            }
            // A dismissed sign-in is listed again once the roster drops the
            // answer it saw.
            SignInResponse::NotNow => (
                &[SignInAnswer::Unanswered, SignInAnswer::Dismissed],
                SignInAnswer::NotNow,
            ),
            SignInResponse::Reject => (
                &[
                    SignInAnswer::Unanswered,
                    SignInAnswer::NotNow,
                    SignInAnswer::Dismissed,
                ],
                SignInAnswer::Rejected,
            ),
        };
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if !storage.answer_sign_in(&listed.slot_id_hex, from, to, self.wall_now_seconds())? {
            return Err(AppError::DeviceGroupRefused("sign_in_answered"));
        }
        self.unrecognized_sign_ins_changed = true;
        if to == SignInAnswer::Rejected {
            self.note_compromise_warning_due();
        }
        if to == SignInAnswer::Rejected
            && let Err(error) = self.commit_sign_in_rejections().await
        {
            // Maintenance commits it 15 s on (mdk#3265).
            self.device_group_work_changed = true;
            tracing::warn!(
                target: "marmot_app::client::sign_ins",
                method = "answer_sign_in",
                error_kind = error.privacy_safe_kind(),
                "recorded a sign-in rejection; the device group's roster gets it later"
            );
        }
        Ok(())
    }

    /// Start this device without the devices its first check found (D54,
    /// Scene 3): Not now for each of them, now and for one first listed
    /// later. It rejects nothing and raises no warning, so one of them can
    /// still link this device. Refused before the first check
    /// (`sign_ins_unchecked`) and once this device trusts a device group
    /// (`device_group_exists`).
    pub(crate) fn start_fresh(&mut self) -> Result<(), AppError> {
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("roster_unsupported"));
        }
        if self.trusted_device_group()?.is_some() {
            return Err(AppError::DeviceGroupRefused("device_group_exists"));
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        match storage.start_fresh(self.wall_now_seconds())? {
            None => Err(AppError::DeviceGroupRefused("sign_ins_unchecked")),
            Some(changed) => {
                self.unrecognized_sign_ins_changed |= changed;
                Ok(())
            }
        }
    }

    /// Whether this device started fresh and still trusts no device group,
    /// so the host can say that only chats it is invited to from now on are
    /// here. False while device groups are off.
    pub(crate) fn started_fresh(&self) -> Result<bool, AppError> {
        if !self.app.device_groups_enabled() || self.trusted_device_group()?.is_some() {
            return Ok(false);
        }
        Ok(self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .started_fresh()?)
    }

    /// Commit every rejection this device made that the trusted device
    /// group's roster lacks, in one roster update through the runtime's
    /// rejected-slot write, once that group can take a commit from this
    /// device. A rejection the roster records is settled here, and one of a
    /// slot the roster holds as a device ends: the user confirmed a link of
    /// it. With no trusted device group, rejections stay here.
    pub(crate) async fn commit_sign_in_rejections(&mut self) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let records = storage.sign_ins()?;
        let pending: Vec<_> = records
            .iter()
            .filter(|record| record.roster_pending)
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        let Some((group_id, roster)) = self.trusted_device_roster()? else {
            return Ok(());
        };
        let mut rejections = Vec::new();
        for record in pending {
            if linked(record, &roster) {
                end_rejection(&storage, record, self.wall_now_seconds())?;
                continue;
            }
            if self.moving_rejection_is_carried(record)? {
                continue;
            }
            match rejected_slot(record, &roster)? {
                Some(rejection) => rejections.push(rejection),
                None => {
                    storage.settle_sign_in_rejection(&record.slot_id_hex)?;
                }
            }
        }
        if rejections.is_empty() {
            return Ok(());
        }
        let held = self.epoch_gap_held_groups()?;
        let context = Self::local_human_action_context(
            "reject_sign_in",
            vec!["app_component"],
            vec![DEVICE_ROSTER_COMPONENT_ID],
            None,
        );
        let effects = self
            .runtime
            .reject_device_slots(&group_id, &held, rejections, context)
            .await?;
        self.observe_drained_session_events(&effects).await?;
        Ok(())
    }

    /// Whether the unrecognized sign-ins may have changed since the last
    /// call. Set at open, by a check or answer that changed them, and with
    /// every roster change ([`Self::note_device_roster_changed`]).
    pub(crate) fn take_unrecognized_sign_ins_changed(&mut self) -> bool {
        std::mem::take(&mut self.unrecognized_sign_ins_changed) && self.app.device_groups_enabled()
    }

    /// The device group changed, or convergence superseded a roster update
    /// this device made. A rejection of a slot the roster now holds as a
    /// device ends at once: the user confirmed that link, and if branch
    /// selection drops it before the next pass, the device asks again rather
    /// than restore the rejection. Every other rejection is checked against
    /// the roster again, so one the roster lost is committed anew. A rejection
    /// settled from another device's commit is lost if that commit later
    /// loses convergence, and that device may never come back to repair it.
    /// A slot the roster records as `removed` is recorded here, so its
    /// sign-in goes and stays gone once the record does.
    pub(crate) fn recheck_sign_in_rejections(&mut self) {
        let ended = self.trusted_device_roster().and_then(|roster| {
            let Some((_, roster)) = roster else {
                return Ok(());
            };
            let storage = self.app.account_storage(&self.state.label)?.app_storage();
            self.record_sign_in_removals(&storage, &roster)?;
            for record in storage.sign_ins()? {
                if record.answer == SignInAnswer::Rejected && linked(&record, &roster) {
                    end_rejection(&storage, &record, self.wall_now_seconds())?;
                }
            }
            Ok(())
        });
        let rearmed = ended.and_then(|()| {
            Ok(self
                .app
                .account_storage(&self.state.label)?
                .app_storage()
                .rearm_sign_in_rejections()?)
        });
        if let Err(error) = rearmed {
            tracing::warn!(
                target: "marmot_app::client::sign_ins",
                method = "recheck_sign_in_rejections",
                error_kind = error.privacy_safe_kind(),
                "could not recheck sign-in rejections after a device group change"
            );
        }
    }

    /// Record each slot `roster` records as `removed`, so its sign-in goes
    /// and stays gone once the record does ([`removed_slots`]).
    fn record_sign_in_removals(
        &mut self,
        storage: &SqliteAppStorage,
        roster: &DeviceRosterV1,
    ) -> Result<(), AppError> {
        let removed = removed_slots(roster, self.app.inner.config.directory_max_future_skew);
        if storage.record_sign_in_removals(&removed)? {
            self.unrecognized_sign_ins_changed = true;
        }
        Ok(())
    }

    /// Whether this device rejected the sign-in whose KeyPackage it found in
    /// `published_slot`, its `d` as published, which a link records in the
    /// roster as `slot` ([`rejects_slot`]). It keeps that rejection until the
    /// roster holds the slot as a device, whether or not it has a device
    /// group and whether or not the roster has the rejection yet, and does
    /// not link the slot meanwhile (device-group.md, "Before answering").
    pub(crate) fn rejected_sign_in_here(
        &self,
        published_slot: &str,
        slot: &DeviceSlotId,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        Ok(rejects_slot(&storage.sign_ins()?, published_slot, slot))
    }

    /// Rejections this device made while it had no device group, for the
    /// founding roster of the one it creates: every one but `linking`, the
    /// slot the user just confirmed, which the founding Add lists as a device
    /// (D41). Pairing refuses to link a slot this device rejected, so
    /// `linking` is among them only when the user rejected it after
    /// confirming its link, and the link overrides that rejection
    /// ("Answers"). The commit that settles them reads that roster.
    pub(crate) fn founding_sign_in_rejections(
        &self,
        roster: &mut DeviceRosterV1,
        linking: &DeviceSlotId,
    ) -> Result<(), AppError> {
        if !self.app.device_groups_enabled() {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        for record in storage.sign_ins()? {
            if !record.roster_pending {
                continue;
            }
            if let Some((slot, rejected)) = rejected_slot(&record, roster)?
                && slot != *linking
            {
                roster.rejected_slots.insert(slot, rejected);
            }
        }
        Ok(())
    }

    fn own_key_packages(&self) -> Result<OwnKeyPackages, AppError> {
        let mut lifecycles = self
            .app
            .account_storage(&self.state.label)?
            .list_key_package_lifecycles()?
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        let Some(primary_lifecycle) = lifecycles.remove(&DEFAULT_CIPHERSUITE_ID) else {
            return Ok(OwnKeyPackages::default());
        };
        let primary_state = own_slot_state_from_lifecycle(primary_lifecycle);
        let primary_slot = (!primary_state.slot.is_empty()).then_some(primary_state.slot);
        let primary_slot_bytes = primary_slot.as_deref().and_then(roster_slot);
        let mut secondary = BTreeMap::new();
        if let Some(primary_bytes) = primary_slot_bytes {
            for ciphersuite in self.runtime.secondary_ciphersuite_ids() {
                let derived_hex = hex::encode(derive_suite_slot(&primary_bytes, ciphersuite));
                let state = match lifecycles.get(&ciphersuite).cloned() {
                    Some(mut lifecycle) => {
                        if lifecycle.stable_slot_id.is_empty() {
                            lifecycle.stable_slot_id = derived_hex;
                        }
                        own_slot_state_from_lifecycle(lifecycle)
                    }
                    None => OwnSlotState {
                        slot: derived_hex,
                        ..Default::default()
                    },
                };
                secondary.insert(ciphersuite, state);
            }
        }
        Ok(OwnKeyPackages {
            // A Welcome join before this device's first publication records
            // its slot empty: there is no slot of its own to read yet.
            slot: primary_slot,
            current: primary_state.current,
            events: primary_state.events,
            targets: primary_state.targets,
            accepted: primary_state.accepted,
            secondary,
        })
    }
}

fn own_slot_state_from_lifecycle(lifecycle: KeyPackageLifecycleState) -> OwnSlotState {
    let events = lifecycle
        .authored_event_id
        .iter()
        .chain(
            lifecycle
                .pending_replacement
                .iter()
                .filter_map(|pending| pending.signed_event.as_ref())
                .map(|artifact| &artifact.id),
        )
        .chain(
            lifecycle
                .retained_private_material
                .iter()
                .filter_map(|material| material.authored_event_id.as_ref()),
        )
        .map(|event_id| hex::encode(event_id.as_slice()))
        .collect();
    OwnSlotState {
        slot: lifecycle.stable_slot_id,
        current: lifecycle
            .authored_event_id
            .zip(lifecycle.authored_event_created_at)
            .map(|(id, created_at)| (hex::encode(id.as_slice()), created_at.0)),
        events,
        accepted: lifecycle
            .publication_targets
            .iter()
            .filter(|target| target.state == TransportFanoutAttemptState::Accepted)
            .map(|target| target.endpoint.clone())
            .collect(),
        targets: lifecycle
            .publication_targets
            .into_iter()
            .map(|target| target.endpoint)
            .collect(),
    }
}

/// How long after a check the next one is due: within the hour while some
/// relay did not finish reading this device's own slot.
fn next_check_after(report: &SignInCheckReport) -> Duration {
    if report.own_slot_complete {
        SIGN_IN_CHECK_INTERVAL
    } else {
        OWN_SLOT_READ_RETRY
    }
}

/// The slots this device rejected.
fn rejected_slots_here(records: &[SignInRecord]) -> BTreeSet<String> {
    records
        .iter()
        .filter(|record| record.answer == SignInAnswer::Rejected)
        .map(|record| record.slot_id_hex.clone())
        .collect()
}

/// Whether one of `records` rejects linking a KeyPackage published in
/// `published_slot`, which a link records in the roster as `slot`. A
/// rejection names its slot as published, so a rejection of another spelling
/// of a device's slot leaves that device linkable. One the roster can name
/// also refuses any other spelling a link would record as that slot, since
/// that link would end it.
fn rejects_slot(records: &[SignInRecord], published_slot: &str, slot: &DeviceSlotId) -> bool {
    records.iter().any(|record| {
        record.answer == SignInAnswer::Rejected
            && (record.slot_id_hex == published_slot
                || roster_slot(&record.slot_id_hex) == Some(*slot))
    })
}

/// How a check classifies the publication `event_id_hex` in `slot_hex`.
/// In this device's own slot only the publication counts: one this device
/// did not author is foreign,
/// whatever KeyPackage it holds, its own earlier ones included.
fn classify(
    slot_hex: &str,
    event_id_hex: &str,
    own: &OwnKeyPackages,
    roster: Option<&DeviceRosterV1>,
    rejected_slots: &BTreeSet<String>,
) -> SlotOutcome {
    if own.slot.as_deref() == Some(slot_hex) {
        return if own.events.contains(event_id_hex) {
            SlotOutcome::OwnSlot
        } else {
            SlotOutcome::OwnSlotForeign
        };
    }
    let slot = roster_slot(slot_hex);
    if roster
        .is_some_and(|roster| slot.is_some_and(|slot| roster.rejected_slots.contains_key(&slot)))
    {
        return SlotOutcome::Rejected;
    }
    if roster.is_some_and(|roster| slot.is_some_and(|slot| roster.devices.contains_key(&slot))) {
        return SlotOutcome::KnownDevice;
    }
    // A rejection names the slot alone: its KeyPackage may be a real
    // device's, copied into the slot the user rejected.
    if rejected_slots.contains(slot_hex) {
        SlotOutcome::Rejected
    } else {
        SlotOutcome::Unrecognized
    }
}

/// The current publications in this device's slot whose event id was not
/// authored by this device.
fn foreign_slot_publications_for(
    read: &OwnSlotRead,
    authored_events: &BTreeSet<String>,
) -> Vec<ForeignSlotPublication> {
    read.current
        .iter()
        .filter(|publication| !authored_events.contains(&publication.event_id))
        .filter_map(|publication| {
            Some(ForeignSlotPublication {
                event_id: MessageId::new(hex::decode(&publication.event_id).ok()?),
                created_at: Timestamp(publication.created_at),
            })
        })
        .collect()
}

/// The `KeyPackageRef` of each valid KeyPackage of the account in a foreign
/// publication in one of this device's own slots whose LeafNode signature key
/// is not among `own_signature_keys`.
fn key_packages_not_made_here_for<'a>(
    publications: impl IntoIterator<Item = &'a nostr_directory::SlotPublication>,
    own_signature_keys: &[Vec<u8>],
) -> Vec<String> {
    publications
        .into_iter()
        .filter_map(|publication| publication.key_package.as_ref())
        .filter(|key_package| {
            !own_signature_keys
                .iter()
                .any(|key| key.as_slice() == key_package.leaf_signature_key.as_slice())
        })
        .map(|key_package| key_package.key_package_ref_hex.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Match read endpoints to the relay spelling used in the lifecycle.
fn matching_publication_targets<'a>(
    targets: &[TransportEndpoint],
    read_endpoints: impl IntoIterator<Item = &'a TransportEndpoint>,
) -> Vec<TransportEndpoint> {
    let read_endpoints = read_endpoints
        .into_iter()
        .map(|relay| transport_nostr::canonical_relay(relay.as_str()))
        .collect::<BTreeSet<_>>();
    targets
        .iter()
        .filter(|target| {
            read_endpoints.contains(&transport_nostr::canonical_relay(target.as_str()))
        })
        .cloned()
        .collect()
}

/// The `0x8011` key of a KeyPackage the directory validated, if it carries one.
fn pq_key_hash(fetched: &nostr_directory::FetchedKeyPackage) -> Option<PqKeyHash> {
    let metadata = marmot_session::key_package_metadata(&fetched.key_package).ok()?;
    super::peer_pq_keys::key_hash(metadata.pq_pubkey.as_deref())
}

/// The roster's name for `slot_hex`: only a `d` of 32 bytes in lowercase
/// hex, so no other spelling of a device's slot passes for it.
fn roster_slot(slot_hex: &str) -> Option<DeviceSlotId> {
    device_slot(slot_hex)
        .ok()
        .filter(|slot| hex::encode(slot) == slot_hex)
}

/// How `record` is listed, if it is. A sign-in this device rejected is not,
/// nor one it dismissed while the roster has an entry for its slot. One
/// another device answered keeps its prompt, saying so, only while that
/// prompt waited here for a new sign-in; a device the user removed is no
/// such answer and leaves the list. A device that was
/// here before this one, or a sign-in this device put off or linked itself,
/// leaves the list once the roster answers it.
fn listed_state(
    record: &SignInRecord,
    roster: Option<&DeviceRosterV1>,
    own_slot: Option<&str>,
) -> Option<UnrecognizedSignInState> {
    let waiting = match record.answer {
        SignInAnswer::Unanswered => UnrecognizedSignInState::Prompt,
        SignInAnswer::NotNow => UnrecognizedSignInState::NotNow,
        SignInAnswer::Rejected => return None,
        // Another device's answer, or a link that ended this device's
        // rejection, holds only while the roster does: then ask again.
        SignInAnswer::Dismissed => {
            if roster
                .zip(roster_slot(&record.slot_id_hex))
                .is_some_and(|(roster, slot)| {
                    roster.devices.contains_key(&slot) || roster.rejected_slots.contains_key(&slot)
                })
            {
                return None;
            }
            UnrecognizedSignInState::Prompt
        }
    };
    let Some((roster, slot)) = roster.zip(roster_slot(&record.slot_id_hex)) else {
        return Some(waiting);
    };
    let keeps_prompt = waiting == UnrecognizedSignInState::Prompt && !record.before_this_device;
    if let Some(device) = roster.devices.get(&slot) {
        let linked_by = device.linked_by.map(hex::encode);
        return (keeps_prompt && linked_by.as_deref() != own_slot).then_some(
            UnrecognizedSignInState::LinkedElsewhere {
                linked_by_slot_id_hex: linked_by,
            },
        );
    }
    if let Some(rejected) = roster.rejected_slots.get(&slot) {
        // A `removed` slot held a device the user linked and then removed:
        // no one said it was not them, so there is nothing to ask or report.
        return (keeps_prompt && rejected.reason == RejectedSlotReasonV1::NotMe)
            .then_some(UnrecognizedSignInState::RejectedElsewhere);
    }
    Some(waiting)
}

/// Each slot `roster` records as `removed`, as a sign-in names it, with the
/// time through which a publication there is the removed device's: that
/// record's `rejected_at`, plus `skew`, the future skew the directory accepts
/// from a publisher's clock. The user linked the device and removed it.
fn removed_slots(roster: &DeviceRosterV1, skew: Duration) -> Vec<(String, u64)> {
    roster
        .rejected_slots
        .iter()
        .filter(|(_, rejected)| rejected.reason == RejectedSlotReasonV1::Removed)
        .map(|(slot, rejected)| {
            (
                hex::encode(slot),
                rejected.rejected_at.saturating_add(skew.as_secs()),
            )
        })
        .collect()
}

/// Whether the roster holds `record`'s slot as a device: the user confirmed
/// a link of it, which ends a rejection of it.
fn linked(record: &SignInRecord, roster: &DeviceRosterV1) -> bool {
    roster_slot(&record.slot_id_hex).is_some_and(|slot| roster.devices.contains_key(&slot))
}

/// End `record`'s rejection: a link of its slot overrode it. The sign-in is
/// listed again if the roster later has no entry for the slot.
fn end_rejection(
    storage: &SqliteAppStorage,
    record: &SignInRecord,
    now: u64,
) -> Result<(), AppError> {
    storage.answer_sign_in(
        &record.slot_id_hex,
        &[SignInAnswer::Rejected],
        SignInAnswer::Dismissed,
        now,
    )?;
    Ok(())
}

/// The rejected slot that records `record`'s rejection, if the roster has no
/// entry for its slot: a rejection never replaces a device or another
/// rejected slot, a `removed` one included. A slot the roster cannot name
/// stays rejected here only.
fn rejected_slot(
    record: &SignInRecord,
    roster: &DeviceRosterV1,
) -> Result<Option<(DeviceSlotId, RejectedSlotV1)>, AppError> {
    let Some(slot) = roster_slot(&record.slot_id_hex) else {
        return Ok(None);
    };
    if roster.devices.contains_key(&slot) || roster.rejected_slots.contains_key(&slot) {
        return Ok(None);
    }
    let rejected_at = record
        .answered_at
        .ok_or(AppError::DeviceGroupRefused("sign_in_unknown"))?;
    Ok(Some((
        slot,
        RejectedSlotV1 {
            reason: RejectedSlotReasonV1::NotMe,
            rejected_at,
            tag_signature_key: None,
        },
    )))
}

/// A slot read's result: every slot of the account, as its relays serve it.
pub(crate) type SlotReadResult = Result<AccountKeyPackageSlots, AppError>;

/// A slot read the look began: this device's own KeyPackages as they were,
/// and the read.
pub(crate) struct SlotReadStart {
    own: OwnKeyPackages,
    read: SlotRead,
}

impl SlotReadStart {
    /// Run the read beside the writer.
    pub(crate) fn spawn(self) -> RunningSlotRead {
        let cancel = CancellationToken::new();
        let task = tokio::spawn(self.read.run(Some(cancel.clone())));
        RunningSlotRead {
            own: self.own,
            ends_on_drop: EndOnDrop {
                cancel,
                abort: task.abort_handle(),
            },
            task,
        }
    }
}

/// What a slot read's continuation decided.
pub(crate) enum SlotReadEnd {
    /// Today's check ran, against current state.
    Checked(Result<SignInCheckReport, AppError>),
    /// This device's own KeyPackages changed during the read: read again.
    ReadAgain(Box<SlotReadStart>),
    /// They changed again during that read: nothing was recorded.
    Unjudged,
}

/// A slot read's inputs. The read runs beside the writer and holds only
/// these: the directory's public handle, the relay plane for its endpoint
/// filter, the account id, this device's slot and the read's telemetry
/// step. It holds nothing of the client: no engine, session, account
/// storage, published read state or subscription.
struct SlotRead {
    directory: Directory<MarmotApp>,
    relay_plane: MarmotRelayPlane,
    account_id_hex: String,
    own_slot: Option<String>,
    own_secondary_slots: Vec<String>,
    step: LaneStep,
}

impl SlotRead {
    /// Read every slot. With `cancel`, the read stops between stages and
    /// returns `None`; see [`crate::read_account_key_package_slots_with_secondary`].
    async fn run(self, cancel: Option<CancellationToken>) -> Option<SlotReadResult> {
        let SlotRead {
            directory,
            relay_plane,
            account_id_hex,
            own_slot,
            own_secondary_slots,
            step,
        } = self;
        let read = crate::read_account_key_package_slots_with_secondary(
            &directory,
            &relay_plane,
            &account_id_hex,
            own_slot.as_deref(),
            &own_secondary_slots,
            cancel.as_ref(),
        )
        .await?;
        step.finish(&read);
        Some(read)
    }
}

/// A slot read running beside the writer. Dropped unended, it ends its task:
/// a worker aborted at shutdown's timeout drops its reads with it, as it
/// dropped the read it once awaited inline.
pub(crate) struct RunningSlotRead {
    own: OwnKeyPackages,
    task: JoinHandle<Option<SlotReadResult>>,
    ends_on_drop: EndOnDrop,
}

/// Cancels a read and aborts its task when dropped. A no-op once the task
/// has ended.
struct EndOnDrop {
    cancel: CancellationToken,
    abort: AbortHandle,
}

impl Drop for EndOnDrop {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.abort.abort();
    }
}

impl RunningSlotRead {
    /// The read's result once its task ends. Cancel-safe.
    pub(crate) async fn result(&mut self) -> SlotReadResult {
        match (&mut self.task).await {
            Ok(Some(read)) => read,
            Ok(None) => Err(AppError::BlockingTask("sign-in slot read cancelled".into())),
            Err(error) => Err(AppError::BlockingTask(
                if error.is_panic() {
                    "sign-in slot read panicked"
                } else {
                    "sign-in slot read cancelled"
                }
                .to_owned(),
            )),
        }
    }

    /// This device's own KeyPackages as they were when the read started.
    pub(crate) fn into_own(self) -> OwnKeyPackages {
        self.own
    }

    /// Stop the read at its next stage, without waiting for it.
    pub(crate) fn cancel(&self) {
        self.ends_on_drop.cancel.cancel();
    }

    /// Whether the read's task has ended.
    pub(crate) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Stop the read at its next stage and wait for its task to end.
    pub(crate) async fn end(self) {
        let RunningSlotRead {
            task, ends_on_drop, ..
        } = self;
        ends_on_drop.cancel.cancel();
        let _ = task.await;
        drop(ends_on_drop);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::app_components::DeviceEntryV1;

    fn slot(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn key_package(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn record(byte: u8, answer: SignInAnswer, before_this_device: bool) -> SignInRecord {
        SignInRecord {
            slot_id_hex: slot(byte),
            before_this_device,
            client: String::new(),
            appeared_at: 1,
            last_published_at: 2,
            key_package_event_id_hex: String::new(),
            key_package_ref_hex: key_package(byte),
            signed_in: true,
            answer,
            answered_at: (answer != SignInAnswer::Unanswered).then_some(3),
            roster_pending: answer == SignInAnswer::Rejected,
            ciphersuite: cgka_traits::DEFAULT_CIPHERSUITE_ID,
            pq_key: storage_sqlite::SignInPqKey::NotRecorded,
        }
    }

    /// The roster: this device (slot 1) linked slot 2, announcing
    /// KeyPackage 2; slot 3 and KeyPackage 9 are rejected.
    fn roster() -> DeviceRosterV1 {
        let mut roster = DeviceRosterV1::default();
        roster.devices.insert([1; 32], DeviceEntryV1::default());
        roster.devices.insert(
            [2; 32],
            DeviceEntryV1 {
                linked_by: Some([1; 32]),
                announced_key_package: Some(vec![2; 32]),
                ..DeviceEntryV1::default()
            },
        );
        roster.devices.insert(
            [4; 32],
            DeviceEntryV1 {
                linked_by: Some([2; 32]),
                ..DeviceEntryV1::default()
            },
        );
        roster.rejected_slots.insert(
            [3; 32],
            RejectedSlotV1 {
                reason: RejectedSlotReasonV1::NotMe,
                rejected_at: 1,
                tag_signature_key: None,
            },
        );
        roster
    }

    fn event(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    /// An empty relay is matched to the publication target that names it,
    /// however either spells it, and a relay this device never published
    /// to is no target.
    #[test]
    fn an_emptied_relay_is_named_as_its_publication_target() {
        let endpoint = |url: &str| TransportEndpoint(url.to_owned());
        let targets = [
            endpoint("wss://relay.example"),
            endpoint("wss://kept.example"),
        ];
        assert_eq!(
            matching_publication_targets(
                &targets,
                &[
                    endpoint("WSS://Relay.Example:443/"),
                    endpoint("wss://elsewhere.example")
                ],
            ),
            [endpoint("wss://relay.example")]
        );
        assert!(matching_publication_targets(&targets, &[]).is_empty());
    }

    #[test]
    fn a_slot_is_classified_by_its_slot_and_publication() {
        let own = OwnKeyPackages {
            slot: Some(slot(1)),
            events: BTreeSet::from([event(1)]),
            ..Default::default()
        };
        let roster = roster();
        let none = BTreeSet::new();
        let classify = |slot_byte, event_byte, roster| {
            super::classify(&slot(slot_byte), &event(event_byte), &own, roster, &none)
        };
        // In this device's own slot only the publication counts.
        assert_eq!(classify(1, 1, Some(&roster)), SlotOutcome::OwnSlot);
        assert_eq!(classify(1, 7, Some(&roster)), SlotOutcome::OwnSlotForeign);
        assert_eq!(classify(1, 7, None), SlotOutcome::OwnSlotForeign);
        // Every listed device is known, whether its entry announces a
        // KeyPackage or not.
        for slot_byte in [2, 4] {
            assert_eq!(
                classify(slot_byte, 7, Some(&roster)),
                SlotOutcome::KnownDevice
            );
        }
        assert_eq!(classify(3, 3, Some(&roster)), SlotOutcome::Rejected);
        assert_eq!(classify(5, 5, Some(&roster)), SlotOutcome::Unrecognized);
        assert_eq!(classify(2, 2, None), SlotOutcome::Unrecognized);
        // A slot is its `d` as published: another spelling of a device's slot
        // is not that device.
        let mut with_letters = roster.clone();
        with_letters
            .devices
            .insert([0xab; 32], DeviceEntryV1::default());
        for (spelling, outcome) in [
            (slot(0xab), SlotOutcome::KnownDevice),
            (slot(0xab).to_uppercase(), SlotOutcome::Unrecognized),
        ] {
            assert_eq!(
                super::classify(&spelling, &event(7), &own, Some(&with_letters), &none),
                outcome
            );
        }
        // A local rejection names only its slot, never the publication.
        let here = rejected_slots_here(&[record(5, SignInAnswer::Rejected, false)]);
        for (slot_byte, event_byte, outcome) in [
            (5, 6, SlotOutcome::Rejected),
            (6, 5, SlotOutcome::Unrecognized),
        ] {
            assert_eq!(
                super::classify(&slot(slot_byte), &event(event_byte), &own, None, &here),
                outcome
            );
        }
    }

    #[test]
    fn only_a_waiting_new_sign_in_keeps_its_prompt_once_another_device_answers() {
        let roster = roster();
        let own = slot(1);
        let listed = |byte, answer, before| {
            listed_state(&record(byte, answer, before), Some(&roster), Some(&own))
        };
        use SignInAnswer::*;
        use UnrecognizedSignInState as State;
        assert_eq!(
            listed(4, Unanswered, false),
            Some(State::LinkedElsewhere {
                linked_by_slot_id_hex: Some(slot(2))
            })
        );
        assert_eq!(listed(3, Unanswered, false), Some(State::RejectedElsewhere));
        // This device linked it.
        assert_eq!(listed(2, Unanswered, false), None);
        // A device that was here before this one, or one put off.
        assert_eq!(listed(4, Unanswered, true), None);
        assert_eq!(listed(3, Unanswered, true), None);
        assert_eq!(listed(4, NotNow, false), None);
        assert_eq!(listed(3, NotNow, false), None);
        // Answered here. A dismissal holds only while the roster has an entry
        // for the slot.
        assert_eq!(listed(5, Rejected, false), None);
        assert_eq!(listed(3, Dismissed, false), None);
        assert_eq!(listed(4, Dismissed, false), None);
        assert_eq!(listed(5, Dismissed, false), Some(State::Prompt));
        assert_eq!(
            listed_state(&record(3, Dismissed, false), None, Some(&own)),
            Some(State::Prompt)
        );
        // Unknown to the roster.
        assert_eq!(listed(5, Unanswered, true), Some(State::Prompt));
        assert_eq!(listed(5, NotNow, false), Some(State::NotNow));
        assert_eq!(
            listed_state(&record(4, Unanswered, false), None, Some(&own)),
            Some(State::Prompt)
        );
        // A slot the roster cannot name stays listed.
        let mut unnamed = record(4, Unanswered, false);
        unnamed.slot_id_hex = "not-a-slot".into();
        assert_eq!(
            listed_state(&unnamed, Some(&roster), Some(&own)),
            Some(State::Prompt)
        );
    }

    #[test]
    fn a_rejection_the_roster_lacks_becomes_its_slot() {
        let roster = roster();
        let rejected = rejected_slot(&record(5, SignInAnswer::Rejected, false), &roster).unwrap();
        assert_eq!(
            rejected,
            Some((
                [5; 32],
                RejectedSlotV1 {
                    reason: RejectedSlotReasonV1::NotMe,
                    rejected_at: 3,
                    tag_signature_key: None,
                }
            ))
        );
        // Recorded already, linked by another device, or a slot the roster
        // cannot name: nothing to commit.
        for byte in [3, 4, 6] {
            let mut rejected = record(byte, SignInAnswer::Rejected, false);
            if byte == 6 {
                rejected.slot_id_hex = "not-a-slot".into();
            }
            assert_eq!(rejected_slot(&rejected, &roster).unwrap(), None);
        }
    }

    /// Pairing links no KeyPackage from a slot this device rejected, as
    /// published, nor one whose link the roster would record as a slot this
    /// device rejected. A rejection of another spelling of a device's slot
    /// leaves that device linkable, and an answer other than Reject refuses
    /// nothing.
    #[test]
    fn a_rejection_refuses_its_slot_as_published_and_as_the_roster_names_it() {
        // Bytes whose hex has letters, so the two spellings differ.
        let upper = |byte: u8| slot(byte).to_uppercase();
        let mut alias = record(0xa7, SignInAnswer::Rejected, false);
        alias.slot_id_hex = upper(0xa7);
        let records = [
            record(0xa5, SignInAnswer::Rejected, false),
            alias,
            record(0xa8, SignInAnswer::NotNow, false),
            record(0xa9, SignInAnswer::Dismissed, false),
        ];
        assert!(rejects_slot(&records, &slot(0xa5), &[0xa5; 32]));
        assert!(rejects_slot(&records, &upper(0xa5), &[0xa5; 32]));
        assert!(rejects_slot(&records, &upper(0xa7), &[0xa7; 32]));
        assert!(!rejects_slot(&records, &slot(0xa7), &[0xa7; 32]));
        for byte in [0xa8, 0xa9] {
            assert!(!rejects_slot(&records, &slot(byte), &[byte; 32]));
        }
    }

    #[test]
    fn a_nudge_counts_only_for_an_account_that_checked() {
        let nudges = SignInNudges::default();
        nudges.nudge("aa");
        assert!(!nudges.take("aa"));
        nudges.nudge("aa");
        assert!(nudges.take("aa"));
        assert!(!nudges.take("aa"));
        nudges.nudge("bb");
        assert!(!nudges.take("bb"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn incomplete_own_slot_read_retries_within_one_hour_even_at_max_jitter() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _, _) = crate::client::fixture::app(&dir, "wss://sign-ins.example");
        let mut client = app.client("alice").await.unwrap();
        let started = Instant::now();

        // At maximum jitter, both scheduled and host-initiated incomplete
        // own-slot checks must schedule the next check within one hour.
        let incomplete = SignInCheckReport {
            own_slot_complete: false,
            ..Default::default()
        };
        client.sign_in_schedule.force_max_jitter = true;
        client.scheduled_sign_in_check_ended(started, Ok(&incomplete));
        let scheduled_max_due = client
            .sign_in_schedule
            .next_due_unix(false, started, 100)
            .unwrap();
        assert_eq!(
            scheduled_max_due,
            100 + 3_600,
            "scheduled incomplete check at max jitter must stay within one hour"
        );
        client
            .host_sign_in_check_ended(started, Ok(incomplete.clone()))
            .unwrap();
        let host_max_due = client
            .sign_in_schedule
            .next_due_unix(false, started, 100)
            .unwrap();
        assert_eq!(
            host_max_due,
            100 + 3_600,
            "host-initiated incomplete check at max jitter must stay within one hour"
        );

        client.sign_in_schedule.force_max_jitter = false;
        for (complete, base, jitter) in [(true, 21_600, 1_800), (false, 3_000, 600)] {
            let report = SignInCheckReport {
                own_slot_complete: complete,
                ..Default::default()
            };
            assert_eq!(next_check_after(&report), Duration::from_secs(base));
            let mut saw_jitter = false;
            for _ in 0..32 {
                client.scheduled_sign_in_check_ended(started, Ok(&report));
                let due = client
                    .sign_in_schedule
                    .next_due_unix(false, started, 100)
                    .unwrap();
                assert!(
                    (100 + base..=100 + base + jitter).contains(&due),
                    "complete={complete}, due={due}"
                );
                saw_jitter |= due > 100 + base;
            }
            assert!(
                saw_jitter,
                "no jitter in 32 scheduled checks, complete={complete}"
            );
        }
        assert_eq!(OWN_SLOT_READ_RETRY_JITTER_MAX, Duration::from_secs(600));
    }
}
