//! The runner over real account storage, against a model relay and a fake
//! live-tail source (or, in one test, an account's real live tails). The host
//! runs worker turns inline and reads the tails once at the start of each debt
//! turn, as the account worker will. Its engine marks every staged event it
//! is handed as seen, unless a test says it keeps no trace of it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use cgka_traits::transport::{
    Timestamp as TransportTime, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::{
    MemberId, MessageId, TransportDelivery, TransportDeliveryPlane, TransportDeliverySource,
};
use nostr::prelude::{Event, EventId, Keys, Kind, PublicKey, Signature, Tag, Timestamp};
use storage_sqlite::{
    RecoveryCoverageProof, RecoveryCoverageRange, RecoveryCoverageSlice, RecoveryRelayCaps,
    RecoveryStagedSlice, RecoveryUnit, RecoveryUnitBreak, RecoveryUnitOutcome, RecoveryUnitState,
    SqlCipherKey, SqliteAccountStorage, SqliteAppStorage, StoredAccountState,
    TransportReconciliationRoute,
};
use tokio::sync::Notify;
use tokio::time::Instant;
use transport_nostr_adapter::compare::{CompareRelay, CompareReply, IdsReply, LocalItem};
use transport_nostr_adapter::sweep::{
    ClosedReason, GroupBatchSliceQuery, INTERRUPT_GRACE, RelayCaps, SecondReply, SliceQuery,
    SliceReply, SweepEnd, SweepPolicy, SweepRange, SweepRelay, SweepRoute, UnreachableKind,
};

use super::admission::{Admission, Drained, LiveFence, Stalled};
use super::policy::{
    RUNNER_BACKOFF_BASE_SECS, RUNNER_PROBE_BASE_SECS, RUNNER_QUANTUM, RUNNER_RECHECK_INTERVAL_SECS,
    RUNNER_REQUEST_TIMEOUT, RUNNER_UNREACHABLE_RETRY_SECS,
};
use super::quantum::{SinkStop, classify};
use super::select::{Survey, survey};
use super::*;
use crate::client::AppClient;
use crate::runtime::account_worker::recovery_credits::{
    self, RecoveryCreditPool, available_credits, hold_all_credits_for_test,
};

mod audit_rows;
mod comparison;
mod epoch_gap;
mod held_frames_priority;
mod inbox;

const RELAY: &str = "wss://a.example";
const OTHER_RELAY: &str = "wss://b.example";
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
const GROUP_MESSAGE_KIND: u16 = 445;
const GIFT_WRAP_KIND: u16 = 1059;
/// The account's public key: its inbox's `#p`, and the recipient of the
/// deliveries the host routes.
const INBOX_KEY: [u8; 32] = [0xAA; 32];

type Route = TransportReconciliationRoute;
type Outcome = RecoveryUnitOutcome;
/// What an engine took from staging, in order: `(created_at, event id)`.
type AdmittedLog = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

fn group(byte: u8) -> Route {
    Route::Group([byte; 32])
}

fn range(since: u64, until: u64) -> RecoveryCoverageRange {
    RecoveryCoverageRange {
        since_seconds: since,
        until_seconds: until,
    }
}

fn unit_key(route: &Route, relay: &str) -> UnitKey {
    UnitKey {
        route: route.clone(),
        relay: relay.to_owned(),
    }
}

fn required(route: &Route, relays: &[&str]) -> RunnerRoute {
    RunnerRoute {
        route: route.clone(),
        group_id: None,
        local_epoch: None,
        required: relays.iter().map(|relay| (*relay).to_owned()).collect(),
        best_effort: Vec::new(),
        unrecoverable: false,
        window: false,
        goal_until: None,
        welcome_floor: None,
    }
}

fn caps(max_limit: u32, negentropy: bool) -> RelayCaps {
    RelayCaps {
        max_limit: Some(max_limit),
        negentropy,
    }
}

/// No pause between requests, so multi-slice sweeps finish quickly.
fn test_policy() -> RecoveryRunnerPolicy {
    RecoveryRunnerPolicy {
        sweep: SweepPolicy {
            min_request_interval: Duration::ZERO,
            ..SweepPolicy::default()
        },
        ..RecoveryRunnerPolicy::default()
    }
}

/// One account's encrypted database.
struct Account {
    _dir: tempfile::TempDir,
    _storage: SqliteAccountStorage,
    app: SqliteAppStorage,
    /// What its engine took from staging, in order: `(created_at, event id)`.
    admitted: AdmittedLog,
}

const ACCOUNT_DB: &str = "account.db";

fn account_key() -> SqlCipherKey {
    // A raw key skips SQLCipher's passphrase derivation, which dominates a
    // test's run time in debug builds.
    SqlCipherKey::raw([7; 32])
}

fn account() -> Account {
    // Open independently of an app constructor without enabling the process-wide allocator.
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let storage =
        SqliteAccountStorage::open_encrypted(dir.path().join(ACCOUNT_DB), &account_key()).unwrap();
    let app = storage.app_storage();
    Account {
        _dir: dir,
        _storage: storage,
        app,
        admitted: Arc::default(),
    }
}

impl Account {
    /// A second connection to the database, only to inject write faults.
    fn fault_connection(&self) -> rusqlite::Connection {
        let connection = rusqlite::Connection::open(self._dir.path().join(ACCOUNT_DB)).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &connection,
            &account_key(),
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        connection
    }

    fn goal(&self, route: &Route, since: u64) {
        self.app
            .widen_recovery_coverage_goals(
                std::slice::from_ref(route),
                since,
                storage_sqlite::CopyFloorReason::Clamp,
            )
            .unwrap();
    }

    /// A live REQ's EOSE proved `[since, until]` on `relay`.
    fn live_boundary(&self, route: &Route, relay: &str, since: u64, until: u64) {
        self.app
            .record_recovery_coverage(
                &[RecoveryCoverageSlice {
                    route,
                    relay,
                    since_seconds: since,
                    until_seconds: until,
                    proof: RecoveryCoverageProof::LiveBoundary,
                }],
                until,
            )
            .unwrap();
    }

    /// The unit's last re-check pass finished at `at`, so none falls due for
    /// 24 hours: for tests about debt alone. An idle runner still wakes for
    /// it then.
    fn rechecked(&self, route: &Route, relay: &str, at: u64) {
        let revision = self
            .app
            .recovery_unit(route, relay)
            .unwrap()
            .map_or(0, |unit| unit.recheck.revision);
        assert!(
            self.app
                .record_recovery_recheck(route, relay, revision, 0, true, at)
                .unwrap()
        );
    }

    fn debt(&self, route: &Route, relay: &str, until: u64) -> Vec<RecoveryCoverageRange> {
        self.app.recovery_unit_debt(route, relay, until).unwrap()
    }

    fn unit(&self, route: &Route, relay: &str) -> RecoveryUnit {
        self.app
            .recovery_unit(route, relay)
            .unwrap()
            .expect("the runner touched the unit")
    }

    /// Every range a unit keeps fenced: `(route, relay, range)`.
    fn fences(&self) -> Vec<(Route, String, RecoveryCoverageRange)> {
        self.app
            .recovery_unit_fences()
            .unwrap()
            .into_iter()
            .map(|fence| (fence.route, fence.relay, fence.range))
            .collect()
    }

    /// What the engine took from staging, in order.
    fn admitted(&self) -> Vec<(u64, Vec<u8>)> {
        self.admitted.lock().unwrap().clone()
    }

    /// How many distinct events the engine took from staging.
    fn admitted_events(&self) -> u64 {
        let admitted = self.admitted();
        admitted
            .iter()
            .map(|(_, event_id)| event_id)
            .collect::<BTreeSet<_>>()
            .len() as u64
    }

    /// Events still staged, from `relay` on `route`'s group alone.
    fn staged_from(&self, routes: &[Route], relay: &str) -> u64 {
        self.app
            .staged_recovery_usage(routes, Some(relay))
            .unwrap()
            .events
    }

    /// `relay` already swept `[since, until]` and staged `events`.
    fn swept(&self, route: &Route, relay: &str, events: &[Event], since: u64, until: u64) {
        let deliveries = events.iter().map(delivery).collect::<Vec<_>>();
        self.app
            .stage_recovery_slice(
                &RecoveryStagedSlice {
                    route,
                    relay,
                    events: &deliveries,
                    fetched_bytes: 0,
                    covered: &[range(since, until)],
                    proof: RecoveryCoverageProof::SweepSlice,
                    mark: self.app.recovery_coverage_mark().unwrap(),
                },
                until.saturating_add(1),
            )
            .unwrap();
    }

    /// The last second the ledger covers on `relay`.
    fn covered_through(&self, route: &Route, relay: &str) -> u64 {
        self.app
            .recovery_coverage_ranges(route, relay)
            .unwrap()
            .iter()
            .map(|proved| proved.range.until_seconds)
            .max()
            .expect("something is covered")
    }
}

/// Unix seconds: real time at creation, plus Tokio time since (paused or
/// not), plus whatever the test advanced by hand.
#[derive(Clone)]
struct Clock {
    base: u64,
    start: Instant,
    offset: Arc<AtomicU64>,
    frozen: bool,
}

impl Clock {
    fn new() -> Self {
        Self {
            base: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            start: Instant::now(),
            offset: Arc::new(AtomicU64::new(0)),
            frozen: false,
        }
    }

    /// A deterministic clock that advances only via [`Self::advance`], never
    /// drifting with wall-clock elapsed seconds.
    fn frozen(now: u64) -> Self {
        Self {
            base: now,
            start: Instant::now(),
            offset: Arc::new(AtomicU64::new(0)),
            frozen: true,
        }
    }

    fn now(&self) -> u64 {
        let elapsed = if self.frozen {
            0
        } else {
            self.start.elapsed().as_secs()
        };
        self.base + self.offset.load(Ordering::SeqCst) + elapsed
    }

    fn advance(&self, seconds: u64) {
        self.offset.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Advance to `at`, if it is still ahead.
    fn advance_to(&self, at: u64) {
        self.advance(at.saturating_sub(self.now()));
    }
}

static PUBKEY: LazyLock<PublicKey> = LazyLock::new(|| Keys::generate().public_key());

fn event(group: [u8; 32], created_at: u64) -> Event {
    tagged(GROUP_MESSAGE_KIND, "h", group, created_at)
}

/// A gift wrap to `recipient`.
fn wrap(recipient: [u8; 32], created_at: u64) -> Event {
    tagged(GIFT_WRAP_KIND, "p", recipient, created_at)
}

fn tagged(kind: u16, tag: &str, value: [u8; 32], created_at: u64) -> Event {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&next.to_be_bytes());
    Event::new(
        EventId::from_byte_array(id),
        *PUBKEY,
        Timestamp::from_secs(created_at),
        Kind::from(kind),
        [Tag::parse([tag, hex::encode(value).as_str()]).unwrap()],
        "",
        Signature::from_byte_array([1; 64]),
    )
}

/// The value of the event's first `tag` tag.
fn tag_value(event: &Event, tag: &str) -> Option<Vec<u8>> {
    event.tags.iter().find_map(|candidate| {
        let parts = candidate.as_slice();
        (parts.len() >= 2 && parts[0] == tag)
            .then(|| hex::decode(&parts[1]).ok())
            .flatten()
    })
}

/// Whether the event belongs to `route`, as a relay filters it.
fn on_route(route: SweepRoute, event: &Event) -> bool {
    let (kind, tag, value) = match route {
        SweepRoute::Group { nostr_group_id } => (GROUP_MESSAGE_KIND, "h", nostr_group_id),
        SweepRoute::Inbox { pubkey } => (GIFT_WRAP_KIND, "p", pubkey),
    };
    event.kind == Kind::from(kind) && tag_value(event, tag).as_deref() == Some(value.as_slice())
}

/// The ledger route a wire route names.
fn ledger_route(route: SweepRoute) -> Route {
    match route {
        SweepRoute::Group { nostr_group_id } => Route::Group(nostr_group_id),
        SweepRoute::Inbox { .. } => Route::Inbox,
    }
}

/// One event every `step` seconds in `[since, until)`.
fn every(group: [u8; 32], since: u64, until: u64, step: u64) -> Vec<Event> {
    (since..until)
        .step_by(usize::try_from(step).unwrap())
        .map(|at| event(group, at))
        .collect()
}

fn group_tag(event: &Event) -> Option<Vec<u8>> {
    tag_value(event, "h")
}

fn delivery(event: &Event) -> TransportDelivery {
    let at = TransportTime(event.created_at.as_secs());
    let account_id = MemberId::new(INBOX_KEY.to_vec());
    let (envelope, plane) = match group_tag(event) {
        Some(transport_group_id) => (
            TransportEnvelope::GroupMessage { transport_group_id },
            TransportDeliveryPlane::Group,
        ),
        None => (
            TransportEnvelope::Welcome {
                recipient: account_id.clone(),
            },
            TransportDeliveryPlane::AccountInbox,
        ),
    };
    TransportDelivery {
        account_id,
        group_id_hint: None,
        message: TransportMessage {
            id: MessageId::new(event.id.to_bytes().to_vec()),
            payload: event.id.to_bytes().to_vec(),
            timestamp: at,
            causal_deps: Vec::new(),
            source: TransportSource("nostr".to_owned()),
            envelope,
        },
        received_at: at,
        source: TransportDeliverySource {
            transport: TransportSource("nostr".to_owned()),
            plane,
            endpoint: None,
            subscription_id: Some("recovery".to_owned()),
            wire: None,
        },
    }
}

/// Live tails as the relay plane would report them: where each standing tail
/// starts.
#[derive(Default)]
struct TailSource {
    standing: Mutex<BTreeMap<UnitKey, u64>>,
}

impl TailSource {
    fn stand(&self, route: &Route, relay: &str, from: u64) {
        self.standing
            .lock()
            .unwrap()
            .insert(unit_key(route, relay), from);
    }

    /// The tail's generation broke: nothing tells the runner.
    fn lapse(&self, route: &Route, relay: &str) {
        self.standing
            .lock()
            .unwrap()
            .remove(&unit_key(route, relay));
    }

    /// One read, as `live_tails` takes it: a snapshot for one turn.
    fn read(&self) -> Tails {
        Tails(self.standing.lock().unwrap().clone())
    }
}

struct Tails(BTreeMap<UnitKey, u64>);

impl LiveTailRead for Tails {
    fn history_end(&self, route: &Route, relay: &str) -> Option<u64> {
        self.0
            .get(&unit_key(route, relay))
            .map(|from| from.saturating_sub(1))
    }
}

/// Holds requests from one index on until it opens.
struct Gate {
    hold_from: AtomicUsize,
    waiting: AtomicUsize,
    opened: Notify,
}

/// Counts one held request while it waits, dropped or not.
struct Held<'a>(&'a AtomicUsize);

impl<'a> Held<'a> {
    fn new(waiting: &'a AtomicUsize) -> Self {
        waiting.fetch_add(1, Ordering::SeqCst);
        Self(waiting)
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Gate {
    fn new() -> Self {
        Self {
            hold_from: AtomicUsize::new(usize::MAX),
            waiting: AtomicUsize::new(0),
            opened: Notify::new(),
        }
    }

    fn hold_from(&self, index: usize) {
        self.hold_from.store(index, Ordering::SeqCst);
    }

    fn open(&self) {
        self.hold_from.store(usize::MAX, Ordering::SeqCst);
        self.opened.notify_waiters();
    }

    fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    async fn pass(&self, index: usize) {
        let mut held = None;
        loop {
            let opened = self.opened.notified();
            tokio::pin!(opened);
            opened.as_mut().enable();
            if index < self.hold_from.load(Ordering::SeqCst) {
                return;
            }
            held.get_or_insert_with(|| Held::new(&self.waiting));
            opened.await;
        }
    }
}

/// Requests in flight across relays, and the most seen at once.
#[derive(Default)]
struct InFlight {
    now: AtomicUsize,
    max: AtomicUsize,
}

struct Flight<'a>(&'a InFlight);

impl InFlight {
    fn enter(&self) -> Flight<'_> {
        let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.max.fetch_max(now, Ordering::SeqCst);
        Flight(self)
    }

    fn now(&self) -> usize {
        self.now.load(Ordering::SeqCst)
    }

    fn max(&self) -> usize {
        self.max.load(Ordering::SeqCst)
    }
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A relay that answers as strfry does: inclusive `since`/`until`, newest
/// first, at most its cap per REQ, every event of a second through NIP-77
/// when it has it.
struct ModelRelay {
    url: &'static str,
    /// What its NIP-11 document says; `None` when it cannot be read.
    published: Option<RelayCaps>,
    cap: usize,
    negentropy: bool,
    events: Vec<Event>,
    reachable: AtomicBool,
    /// Requests, by index, that get `rate-limited:` back.
    limited: Range<usize>,
    /// Event bytes each request reads before it waits out the gate, as a
    /// second's completed chunks are read before a later one is held.
    read_before_reply: u64,
    /// What `interrupt` answers. An interrupted request ends at once and
    /// reports `read_until_cut` more bytes: what it read before the cut.
    interruptible: bool,
    read_until_cut: u64,
    /// Bytes read that `take_fetched_bytes` has not reported yet.
    unreported: AtomicU64,
    latency: Duration,
    requests: AtomicUsize,
    queries: Mutex<Vec<SliceQuery>>,
    seconds: Mutex<Vec<u64>>,
    gate: Gate,
    in_flight: Arc<InFlight>,
    /// When set, every request is checked against the ledger: one that starts
    /// inside a range this relay already proved is a refetch.
    ledger: Option<SqliteAppStorage>,
    refetches: Mutex<Vec<u64>>,
    /// Every NIP-77 comparison's window, in order.
    comparisons: Mutex<Vec<SweepRange>>,
    /// Every id fetched by id, in order.
    fetched_ids: Mutex<Vec<EventId>>,
    /// It refuses every read of an inbox's gift wraps, as a relay that
    /// restricts kind 1059 to authenticated recipients does.
    refusing_inbox: bool,
    /// How many second fetches still find a listed id gone.
    withholding: AtomicUsize,
    /// Opt-in multi-`#h` quiet-sweep batching support for batching tests.
    group_batching: bool,
    batch_queries: Mutex<Vec<GroupBatchSliceQuery>>,
    /// Extra events (unrelated `#h`, tagless, etc.) appended to batched replies
    /// before capping.
    extra_batch_events: Mutex<Vec<Event>>,
    /// Force `more: true` on the next batched reply.
    force_batch_more: AtomicBool,
    /// Force a non-rate-limit `CLOSED` on batched replies while set.
    force_batch_closed: AtomicBool,
}

impl ModelRelay {
    fn new(url: &'static str, caps: RelayCaps) -> Self {
        Self {
            url,
            published: Some(caps),
            cap: caps.max_limit.map_or(500, |cap| cap as usize),
            negentropy: caps.negentropy,
            events: Vec::new(),
            reachable: AtomicBool::new(true),
            limited: 0..0,
            read_before_reply: 0,
            interruptible: false,
            read_until_cut: 0,
            unreported: AtomicU64::new(0),
            latency: Duration::ZERO,
            requests: AtomicUsize::new(0),
            queries: Mutex::new(Vec::new()),
            seconds: Mutex::new(Vec::new()),
            gate: Gate::new(),
            in_flight: Arc::default(),
            ledger: None,
            refetches: Mutex::new(Vec::new()),
            comparisons: Mutex::new(Vec::new()),
            fetched_ids: Mutex::new(Vec::new()),
            refusing_inbox: false,
            withholding: AtomicUsize::new(0),
            group_batching: false,
            batch_queries: Mutex::new(Vec::new()),
            extra_batch_events: Mutex::new(Vec::new()),
            force_batch_more: AtomicBool::new(false),
            force_batch_closed: AtomicBool::new(false),
        }
    }

    fn with_group_batching(mut self) -> Self {
        self.group_batching = true;
        self
    }

    fn with_extra_batch_events(self, events: Vec<Event>) -> Self {
        *self.extra_batch_events.lock().unwrap() = events;
        self
    }

    /// Its next `fetches` second fetches each find an id it listed gone, as
    /// an event deleted or expired between the listing and the fetch.
    fn withholding_ids(self, fetches: usize) -> Self {
        self.withholding.store(fetches, Ordering::SeqCst);
        self
    }

    fn refusing_inbox(mut self) -> Self {
        self.refusing_inbox = true;
        self
    }

    fn with_events(mut self, events: Vec<Event>) -> Self {
        self.events = events;
        self
    }

    fn with_latency(mut self, latency: Duration) -> Self {
        self.latency = latency;
        self
    }

    fn unreachable(self) -> Self {
        self.reachable.store(false, Ordering::SeqCst);
        self
    }

    fn rate_limiting(self) -> Self {
        self.rate_limiting_requests(0..usize::MAX)
    }

    fn rate_limiting_requests(mut self, requests: Range<usize>) -> Self {
        self.limited = requests;
        self
    }

    fn reading_before_reply(mut self, bytes: u64) -> Self {
        self.read_before_reply = bytes;
        self
    }

    fn interruptible(mut self, read_until_cut: u64) -> Self {
        self.interruptible = true;
        self.read_until_cut = read_until_cut;
        self
    }

    fn checking(mut self, account: &Account) -> Self {
        self.ledger = Some(account.app.clone());
        self
    }

    fn sharing(mut self, in_flight: &Arc<InFlight>) -> Self {
        self.in_flight = in_flight.clone();
        self
    }

    fn build(self) -> Arc<Self> {
        Arc::new(self)
    }

    fn set_reachable(&self, reachable: bool) {
        self.reachable.store(reachable, Ordering::SeqCst);
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn queries(&self) -> Vec<SliceQuery> {
        self.queries.lock().unwrap().clone()
    }

    fn batch_queries(&self) -> Vec<GroupBatchSliceQuery> {
        self.batch_queries.lock().unwrap().clone()
    }

    fn seconds(&self) -> Vec<u64> {
        self.seconds.lock().unwrap().clone()
    }

    fn refetches(&self) -> Vec<u64> {
        self.refetches.lock().unwrap().clone()
    }

    fn comparisons(&self) -> Vec<SweepRange> {
        self.comparisons.lock().unwrap().clone()
    }

    fn fetched_ids(&self) -> Vec<EventId> {
        self.fetched_ids.lock().unwrap().clone()
    }

    fn matching(&self, route: SweepRoute, since: u64, until: u64) -> Vec<Event> {
        let mut matching = self
            .events
            .iter()
            .filter(|event| {
                let at = event.created_at.as_secs();
                at >= since && at <= until && on_route(route, event)
            })
            .cloned()
            .collect::<Vec<_>>();
        matching.sort_by_key(|event| std::cmp::Reverse(event.created_at));
        matching
    }

    fn check_uncovered(&self, route: SweepRoute, since: u64) {
        let Some(app) = &self.ledger else {
            return;
        };
        let proved = app
            .recovery_coverage_ranges(&ledger_route(route), self.url)
            .unwrap();
        if proved.iter().any(|proved| {
            proved.range.since_seconds <= since && since <= proved.range.until_seconds
        }) {
            self.refetches.lock().unwrap().push(since);
        }
    }

    /// Wait out the gate and the latency, unless `cut` interrupts the wait.
    /// What the relay says instead of an answer, if anything.
    async fn arrive(&self, cut: &CancellationToken) -> Option<ClosedOrUnreachable> {
        let index = self.requests.fetch_add(1, Ordering::SeqCst);
        self.unreported
            .fetch_add(self.read_before_reply, Ordering::SeqCst);
        let wait = async {
            self.gate.pass(index).await;
            if !self.latency.is_zero() {
                tokio::time::sleep(self.latency).await;
            }
        };
        tokio::select! {
            () = wait => {}
            () = cut.cancelled(), if self.interruptible => {
                self.unreported
                    .fetch_add(self.read_until_cut, Ordering::SeqCst);
                return Some(ClosedOrUnreachable::Unreachable);
            }
        }
        if !self.reachable.load(Ordering::SeqCst) {
            Some(ClosedOrUnreachable::Unreachable)
        } else if self.limited.contains(&index) {
            Some(ClosedOrUnreachable::RateLimited)
        } else {
            None
        }
    }

    async fn fetch_slice(&self, query: SliceQuery, cut: &CancellationToken) -> SliceReply {
        let _flight = self.in_flight.enter();
        self.check_uncovered(query.route, query.since);
        self.queries.lock().unwrap().push(query);
        match self.arrive(cut).await {
            Some(ClosedOrUnreachable::Unreachable) => {
                return SliceReply::Unreachable(UnreachableKind::TimedOut);
            }
            Some(ClosedOrUnreachable::RateLimited) => return SliceReply::Closed(rate_limited()),
            None => {}
        }
        let matching = self.matching(query.route, query.since, query.until);
        let limit = query
            .limit
            .map_or(usize::MAX, |limit| limit as usize)
            .min(self.cap);
        let received = matching.len().min(limit);
        SliceReply::Answered {
            events: matching.into_iter().take(limit).collect(),
            received,
            more: false,
        }
    }

    async fn fetch_group_batch_slice(
        &self,
        query: GroupBatchSliceQuery,
        cut: &CancellationToken,
    ) -> SliceReply {
        let _flight = self.in_flight.enter();
        self.batch_queries.lock().unwrap().push(query.clone());
        match self.arrive(cut).await {
            Some(ClosedOrUnreachable::Unreachable) => {
                return SliceReply::Unreachable(UnreachableKind::TimedOut);
            }
            Some(ClosedOrUnreachable::RateLimited) => return SliceReply::Closed(rate_limited()),
            None => {}
        }
        let mut matching = Vec::new();
        for &group_id in &query.nostr_group_ids {
            matching.extend(self.matching(
                SweepRoute::Group {
                    nostr_group_id: group_id,
                },
                query.since,
                query.until,
            ));
        }
        if self.force_batch_closed.load(Ordering::SeqCst) {
            return SliceReply::Closed(ClosedReason::from_message("unsupported: multi-#h filter"));
        }
        matching.extend(self.extra_batch_events.lock().unwrap().iter().cloned());
        matching.sort_by_key(|event| (std::cmp::Reverse(event.created_at), event.id));
        matching.dedup_by_key(|event| event.id);
        let limit = query
            .limit
            .map_or(usize::MAX, |limit| limit as usize)
            .min(self.cap);
        let received = matching.len().min(limit);
        let more = self.force_batch_more.swap(false, Ordering::SeqCst);
        SliceReply::Answered {
            events: matching.into_iter().take(limit).collect(),
            received,
            more,
        }
    }

    async fn fetch_second(
        &self,
        route: SweepRoute,
        second: u64,
        cut: &CancellationToken,
    ) -> SecondReply {
        let _flight = self.in_flight.enter();
        self.seconds.lock().unwrap().push(second);
        match self.arrive(cut).await {
            Some(ClosedOrUnreachable::Unreachable) => {
                return SecondReply::Unreachable(UnreachableKind::TimedOut);
            }
            Some(ClosedOrUnreachable::RateLimited) => return SecondReply::Closed(rate_limited()),
            None => {}
        }
        if !self.negentropy {
            SecondReply::Unproven
        } else if self
            .withholding
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            SecondReply::Inconclusive
        } else {
            SecondReply::Complete(self.matching(route, second, second))
        }
    }

    /// A NIP-77 comparison as strfry answers it: its set for the window is
    /// every matching event, newest first, as far as the limit.
    async fn compare(
        &self,
        route: SweepRoute,
        window: SweepRange,
        local: &[LocalItem],
        limit: usize,
        cut: &CancellationToken,
    ) -> CompareReply {
        let _flight = self.in_flight.enter();
        self.comparisons.lock().unwrap().push(window);
        match self.arrive(cut).await {
            Some(ClosedOrUnreachable::Unreachable) => {
                return CompareReply::Unreachable(UnreachableKind::TimedOut);
            }
            Some(ClosedOrUnreachable::RateLimited) => return CompareReply::Closed(rate_limited()),
            None => {}
        }
        if !self.negentropy {
            return CompareReply::Unsupported;
        }
        if self.refusing_inbox && matches!(route, SweepRoute::Inbox { .. }) {
            return CompareReply::Closed(restricted());
        }
        let held = local.iter().map(|item| item.id).collect::<BTreeSet<_>>();
        let set = self
            .matching(route, window.since, window.until)
            .into_iter()
            .take(limit)
            .collect::<Vec<_>>();
        CompareReply::Compared {
            relay_set: set.len(),
            missing: set
                .iter()
                .map(|event| event.id)
                .filter(|id| !held.contains(id))
                .collect(),
        }
    }

    async fn fetch_ids(
        &self,
        route: SweepRoute,
        window: SweepRange,
        ids: &[EventId],
        cut: &CancellationToken,
    ) -> IdsReply {
        let _flight = self.in_flight.enter();
        self.fetched_ids.lock().unwrap().extend_from_slice(ids);
        match self.arrive(cut).await {
            Some(ClosedOrUnreachable::Unreachable) => {
                return IdsReply::Unreachable(UnreachableKind::TimedOut);
            }
            Some(ClosedOrUnreachable::RateLimited) => return IdsReply::Closed(rate_limited()),
            None => {}
        }
        let asked = ids.iter().collect::<BTreeSet<_>>();
        IdsReply::Answered(
            self.matching(route, window.since, window.until)
                .into_iter()
                .filter(|event| asked.contains(&event.id))
                .collect(),
        )
    }
}

enum ClosedOrUnreachable {
    RateLimited,
    Unreachable,
}

fn rate_limited() -> ClosedReason {
    ClosedReason::from_message("rate-limited: slow down")
}

fn restricted() -> ClosedReason {
    ClosedReason::from_message("restricted: gift wraps are for their recipient")
}

/// The sweep's view of a model relay, with the caps the runner planned.
struct Swept {
    relay: Arc<ModelRelay>,
    caps: RelayCaps,
    /// Interrupts this quantum's requests.
    cut: CancellationToken,
}

#[async_trait]
impl SweepRelay for Swept {
    fn caps(&self) -> RelayCaps {
        self.caps
    }

    async fn fetch_slice(&self, query: SliceQuery) -> SliceReply {
        self.relay.fetch_slice(query, &self.cut).await
    }

    fn supports_group_batch_slice(&self) -> bool {
        self.relay.group_batching
    }

    async fn fetch_group_batch_slice(&self, query: GroupBatchSliceQuery) -> Option<SliceReply> {
        if !self.relay.group_batching {
            return None;
        }
        Some(self.relay.fetch_group_batch_slice(query, &self.cut).await)
    }

    async fn fetch_second(&self, route: SweepRoute, second: u64, _cap: Option<u32>) -> SecondReply {
        self.relay.fetch_second(route, second, &self.cut).await
    }

    fn take_fetched_bytes(&self) -> u64 {
        self.relay.unreported.swap(0, Ordering::SeqCst)
    }

    fn interrupt(&self) -> bool {
        self.cut.cancel();
        self.relay.interruptible
    }
}

/// The comparison's view of a model relay.
struct Compared {
    relay: Arc<ModelRelay>,
    caps: RelayCaps,
    /// Interrupts this quantum's requests.
    cut: CancellationToken,
}

#[async_trait]
impl CompareRelay for Compared {
    fn caps(&self) -> RelayCaps {
        self.caps
    }

    async fn compare(
        &self,
        route: SweepRoute,
        window: SweepRange,
        local: &[LocalItem],
        limit: usize,
    ) -> CompareReply {
        self.relay
            .compare(route, window, local, limit, &self.cut)
            .await
    }

    async fn fetch_ids(&self, route: SweepRoute, window: SweepRange, ids: &[EventId]) -> IdsReply {
        self.relay.fetch_ids(route, window, ids, &self.cut).await
    }

    fn take_fetched_bytes(&self) -> u64 {
        self.relay.unreported.swap(0, Ordering::SeqCst)
    }

    fn interrupt(&self) -> bool {
        self.cut.cancel();
        self.relay.interruptible
    }
}

struct TestHost {
    app: SqliteAppStorage,
    clock: Clock,
    routes: Mutex<Vec<RunnerRoute>>,
    tails: TailSource,
    /// The live REQs' counts each debt turn reads.
    counts: Mutex<Vec<LiveCount>>,
    /// Routes of groups with actual buffered live frames held behind
    /// a fence (simulating `ReplayAdmissionStatus::held_frame_routes`).
    held_frames: Mutex<BTreeSet<Route>>,
    admitted: AdmittedLog,
    /// Events the engine keeps no trace of.
    no_trace: Mutex<BTreeSet<Vec<u8>>>,
    /// Events the engine refuses for their group's resources.
    refused: Mutex<BTreeSet<Vec<u8>>>,
    /// Events no installed subscription routes yet.
    unrouted: Mutex<BTreeSet<Vec<u8>>>,
    /// Events whose ingest fails locally.
    failing_ingests: Mutex<BTreeSet<Vec<u8>>>,
    /// How many seconds of the host's clock each ingest and each debt turn
    /// takes.
    ingest_seconds: AtomicU64,
    debt_turn_seconds: AtomicU64,
    /// A laggard every admission is checked against: each admitted event's
    /// second, with the first second the laggard owed then.
    laggard: Mutex<Option<UnitKey>>,
    behind: Mutex<Vec<(u64, Option<u64>)>>,
    /// When set, debt turns read this client's real live tails instead.
    client: Option<Arc<AppClient>>,
    relays: BTreeMap<&'static str, Arc<ModelRelay>>,
    debt_turns: AtomicUsize,
    /// Delay before a worker answers a debt turn, as competing commands cause.
    debt_turn_latency: Mutex<Duration>,
    largest_admission_batch: AtomicUsize,
    /// How long a NIP-11 read takes.
    caps_latency: Mutex<Duration>,
    /// Optional gate holding NIP-11 `relay_caps` reads deterministically.
    caps_gate: Gate,
    caps_calls: AtomicUsize,
    /// Every NIP-11 read is unknown, as a relay that serves no document.
    caps_unknown: AtomicBool,
    /// Worker turns still to fail, against `closed`.
    failing_turns: AtomicUsize,
    /// Debt turns to let through, then debt turns whose preparation fails
    /// against `closed` before their closure runs.
    failing_preparations: Mutex<(usize, usize)>,
    /// Debt turns to let through, then one that fails after its closure
    /// succeeds.
    failing_fence: Mutex<Option<usize>>,
    /// Whether the recorder keeps v5 rows, as debt turns say.
    audits: AtomicBool,
    closed: OnceLock<Account>,
    /// The relay pool's connection generations, by relay.
    connections: watch::Sender<BTreeMap<String, u64>>,
    /// Audit rows the runner's turns recorded, each with its group.
    audited: Mutex<Vec<(Option<Vec<u8>>, AuditEventKind)>>,
    /// What the last survey found catching up.
    catching_up: Mutex<Option<BTreeSet<Route>>>,
}

impl TestHost {
    fn new(
        account: &Account,
        clock: &Clock,
        routes: Vec<RunnerRoute>,
        relays: &[&Arc<ModelRelay>],
    ) -> Arc<Self> {
        Self::reading(
            account.app.clone(),
            None,
            &account.admitted,
            clock,
            routes,
            relays,
        )
    }

    /// A host over `client`'s account whose debt turns read its live tails.
    fn on_client(
        app: SqliteAppStorage,
        client: AppClient,
        clock: &Clock,
        routes: Vec<RunnerRoute>,
        relays: &[&Arc<ModelRelay>],
    ) -> Arc<Self> {
        Self::reading(
            app,
            Some(Arc::new(client)),
            &Arc::default(),
            clock,
            routes,
            relays,
        )
    }

    fn reading(
        app: SqliteAppStorage,
        client: Option<Arc<AppClient>>,
        admitted: &AdmittedLog,
        clock: &Clock,
        routes: Vec<RunnerRoute>,
        relays: &[&Arc<ModelRelay>],
    ) -> Arc<Self> {
        Arc::new(Self {
            app,
            clock: clock.clone(),
            routes: Mutex::new(routes),
            tails: TailSource::default(),
            counts: Mutex::default(),
            held_frames: Mutex::default(),
            admitted: admitted.clone(),
            no_trace: Mutex::default(),
            refused: Mutex::default(),
            unrouted: Mutex::default(),
            failing_ingests: Mutex::default(),
            ingest_seconds: AtomicU64::new(0),
            debt_turn_seconds: AtomicU64::new(0),
            laggard: Mutex::default(),
            behind: Mutex::default(),
            client,
            relays: relays
                .iter()
                .map(|relay| (relay.url, Arc::clone(relay)))
                .collect(),
            debt_turns: AtomicUsize::new(0),
            debt_turn_latency: Mutex::new(Duration::ZERO),
            largest_admission_batch: AtomicUsize::new(0),
            caps_latency: Mutex::new(Duration::ZERO),
            caps_gate: Gate::new(),
            caps_calls: AtomicUsize::new(0),
            caps_unknown: AtomicBool::new(false),
            failing_turns: AtomicUsize::new(0),
            failing_preparations: Mutex::default(),
            failing_fence: Mutex::default(),
            audits: AtomicBool::new(true),
            closed: OnceLock::new(),
            connections: watch::channel(BTreeMap::new()).0,
            audited: Mutex::default(),
            catching_up: Mutex::default(),
        })
    }

    fn debt_turns(&self) -> usize {
        self.debt_turns.load(Ordering::SeqCst)
    }

    fn set_counts(&self, counts: Vec<LiveCount>) {
        *self.counts.lock().unwrap() = counts;
    }

    fn set_held_frames(&self, held_frames: BTreeSet<Route>) {
        *self.held_frames.lock().unwrap() = held_frames;
    }

    /// Each fenced group's release point, as one debt turn reads it.
    async fn fences(&self) -> Vec<(Vec<Route>, u64)> {
        self.debt_turn(|_, admission| admission.live_fences())
            .await
            .unwrap()
            .unwrap()
            .into_iter()
            .map(
                |LiveFence {
                     routes,
                     release_before,
                 }| (routes, release_before),
            )
            .collect()
    }

    async fn survey(&self, policy: RecoveryRunnerPolicy) -> Survey {
        self.debt_turn(move |turn, admission| {
            let given_up = admission.given_up_groups()?;
            survey(
                turn,
                &policy,
                &Stalled::default(),
                admission,
                &given_up,
                None,
            )
        })
        .await
        .unwrap()
        .unwrap()
    }

    /// The pool's `relay` connects again (or for the first time).
    fn connect(&self, relay: &str) {
        self.connections.send_modify(|open| {
            *open.entry(relay.to_owned()).or_default() += 1;
        });
    }

    /// Keeps the row, unless the recorder keeps none ([`Self::audits`]).
    fn record_audit(&self, group: Option<&[u8]>, kind: AuditEventKind) {
        if !self.audits.load(Ordering::SeqCst) {
            return;
        }
        self.audited
            .lock()
            .unwrap()
            .push((group.map(<[u8]>::to_vec), kind));
    }

    /// The audit rows recorded so far, each with its group, taken.
    fn take_audited(&self) -> Vec<(Option<Vec<u8>>, AuditEventKind)> {
        std::mem::take(&mut *self.audited.lock().unwrap())
    }

    /// The next `turns` worker turns (not debt turns) run on a closed
    /// database, so every storage call in them fails.
    fn fail_next_turns(&self, turns: usize) {
        self.closed.get_or_init(|| {
            let closed = account();
            closed._storage.close().unwrap();
            closed
        });
        self.failing_turns.store(turns, Ordering::SeqCst);
    }

    /// After `skip` debt turns, the next `turns` fail in their preparation,
    /// as the account host's does when a write before the turn's closure
    /// fails.
    fn fail_debt_preparations(&self, skip: usize, turns: usize) {
        self.closed.get_or_init(|| {
            let closed = account();
            closed._storage.close().unwrap();
            closed
        });
        *self.failing_preparations.lock().unwrap() = (skip, turns);
    }

    /// After `skip` debt turns, the next fails after its closure succeeds,
    /// as the account host's does when its fence read fails.
    fn fail_fence_read(&self, skip: usize) {
        self.closed.get_or_init(|| {
            let closed = account();
            closed._storage.close().unwrap();
            closed
        });
        *self.failing_fence.lock().unwrap() = Some(skip);
    }

    async fn run_debt_turn<T, F>(&self, housekeeping: bool, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let now = self.clock.now();
        if housekeeping {
            let failing = {
                let mut failing = self.failing_preparations.lock().unwrap();
                match &mut *failing {
                    (0, 0) => false,
                    (0, turns) => {
                        *turns -= 1;
                        true
                    }
                    (skip, _) => {
                        *skip -= 1;
                        false
                    }
                }
            };
            let app = if failing {
                &self.closed.get().expect("a closed database").app
            } else {
                &self.app
            };
            if let Err(error) = app.arm_due_recovery_probes(now, policy::RUNNER_MAX_BROKEN_PROBES) {
                return Some(Err(error));
            }
        }
        let tails: Box<dyn LiveTailRead> = match &self.client {
            Some(client) => client.recovery_runner_live_tails(&self.app, now).await,
            None => Box::new(self.tails.read()),
        };
        let answer = {
            let routes = self.routes.lock().unwrap().clone();
            let counts = self.counts.lock().unwrap().clone();
            let held_frames = self.held_frames.lock().unwrap().clone();
            let audit = |group: Option<&[u8]>, kind| self.record_audit(group, kind);
            let debt = DebtTurn {
                app: &self.app,
                routes: &routes,
                now,
                tails: &*tails,
                live_counts: &counts,
                live_held_frames: &held_frames,
                inbox: INBOX_KEY,
                audit: &audit,
                audits: self.audits.load(Ordering::SeqCst),
                repair_until: None,
            };
            let mut admission = Admission::new(&debt);
            turn(&debt, &mut admission)
        };
        let fence_fails = {
            let mut failing = self.failing_fence.lock().unwrap();
            match &mut *failing {
                Some(0) => failing.take().is_some(),
                Some(skip) => {
                    *skip -= 1;
                    false
                }
                None => false,
            }
        };
        let answer = match answer {
            Ok(_) if fence_fails => {
                let closed = &self.closed.get().expect("a closed database").app;
                Err(closed
                    .arm_due_recovery_probes(now, policy::RUNNER_MAX_BROKEN_PROBES)
                    .expect_err("a closed database fails"))
            }
            answer => answer,
        };
        self.debt_turns.fetch_add(1, Ordering::SeqCst);
        self.clock
            .advance(self.debt_turn_seconds.load(Ordering::SeqCst));
        let latency = *self.debt_turn_latency.lock().unwrap();
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        Some(answer)
    }
}

#[async_trait]
impl RunnerHost for TestHost {
    async fn turn<T, F>(&self, turn: F) -> Option<T>
    where
        F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
        T: Send + 'static,
    {
        let failing = self
            .failing_turns
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |turns| {
                turns.checked_sub(1)
            })
            .is_ok();
        let app = if failing {
            &self.closed.get().expect("a closed database").app
        } else {
            &self.app
        };
        let audit = |group: Option<&[u8]>, kind| self.record_audit(group, kind);
        Some(turn(&WorkerTurn {
            app,
            now: self.clock.now(),
            audit: &audit,
        }))
    }

    async fn debt_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run_debt_turn(true, turn).await
    }

    async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run_debt_turn(false, turn).await
    }

    async fn relay_caps(&self, relay: &str) -> Option<RelayCaps> {
        let index = self.caps_calls.fetch_add(1, Ordering::SeqCst);
        self.caps_gate.pass(index).await;
        let latency = *self.caps_latency.lock().unwrap();
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        if self.caps_unknown.load(Ordering::SeqCst) {
            return None;
        }
        self.relays.get(relay).and_then(|relay| relay.published)
    }

    fn sweep_relay(
        &self,
        relay: &str,
        caps: Option<RelayCaps>,
        _request_timeout: Duration,
    ) -> Option<Box<dyn SweepRelay>> {
        let relay = self.relays.get(relay)?.clone();
        Some(Box::new(Swept {
            relay,
            caps: caps.unwrap_or_default(),
            cut: CancellationToken::new(),
        }))
    }

    fn compare_relay(
        &self,
        relay: &str,
        caps: RelayCaps,
        _request_timeout: Duration,
    ) -> Option<Box<dyn CompareRelay>> {
        let relay = self.relays.get(relay)?.clone();
        Some(Box::new(Compared {
            relay,
            caps,
            cut: CancellationToken::new(),
        }))
    }

    async fn deliveries(&self, _relay: &str, event: Event) -> Option<Vec<TransportDelivery>> {
        let unrouted = self
            .unrouted
            .lock()
            .unwrap()
            .contains(event.id.as_bytes().as_slice());
        (!unrouted).then(|| vec![delivery(&event)])
    }

    async fn admit_staged(
        &self,
        deliveries: Vec<TransportDelivery>,
    ) -> Option<Vec<Result<Admitted, &'static str>>> {
        self.largest_admission_batch
            .fetch_max(deliveries.len(), Ordering::SeqCst);
        let mut outcomes = Vec::with_capacity(deliveries.len());
        for delivery in deliveries {
            self.clock
                .advance(self.ingest_seconds.load(Ordering::SeqCst));
            let at = delivery.message.timestamp.0;
            let event_id = delivery.message.id.as_slice().to_vec();
            if self.no_trace.lock().unwrap().contains(&event_id) {
                outcomes.push(Ok(Admitted::NoTrace));
                break;
            }
            if self.refused.lock().unwrap().contains(&event_id) {
                outcomes.push(Ok(Admitted::Refused));
                continue;
            }
            if self.failing_ingests.lock().unwrap().contains(&event_id) {
                outcomes.push(Err("storage"));
                break;
            }
            if let Some(laggard) = self.laggard.lock().unwrap().as_ref() {
                let now = self.clock.now();
                let owed_until = self
                    .tails
                    .read()
                    .owed_until(&laggard.route, &laggard.relay, now);
                let owed = self
                    .app
                    .recovery_unit_debt(&laggard.route, &laggard.relay, owed_until)
                    .unwrap()
                    .first()
                    .map(|range| range.since_seconds);
                self.behind.lock().unwrap().push((at, owed));
            }
            self.app
                .save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                    &StoredAccountState {
                        label: "runner".to_owned(),
                        seen_events: vec![hex::encode(&event_id)],
                        ..StoredAccountState::default()
                    },
                    100_000,
                    0,
                    &[],
                    &[],
                )
                .unwrap();
            self.admitted.lock().unwrap().push((at, event_id));
            outcomes.push(Ok(Admitted::Kept));
        }
        Some(outcomes)
    }

    fn now_seconds(&self) -> u64 {
        self.clock.now()
    }

    fn relay_connections(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
        Some(self.connections.subscribe())
    }

    fn surveyed(&self, catching_up: BTreeSet<Route>) {
        *self.catching_up.lock().unwrap() = Some(catching_up);
    }
}

fn runner(
    host: &Arc<TestHost>,
    policy: RecoveryRunnerPolicy,
) -> (RecoveryRunner<TestHost>, RecoveryRunnerHandle) {
    RecoveryRunner::new(
        host.clone(),
        policy,
        recovery_credits::private_recovery_credit_pool_for_test(),
    )
}

fn runner_sharing(
    host: &Arc<TestHost>,
    credits: &Arc<RecoveryCreditPool>,
) -> (RecoveryRunner<TestHost>, RecoveryRunnerHandle) {
    RecoveryRunner::new(host.clone(), test_policy(), credits.clone())
}

fn ran(step: Step) -> QuantumSummary {
    match step {
        Step::Ran(summary) => summary,
        Step::Raced => panic!("expected a quantum; the unit raced"),
        Step::Idle { .. } => panic!("expected a quantum; the runner was idle"),
        Step::Stopped => panic!("expected a quantum; the runner stopped"),
    }
}

fn idle(step: Step) -> Option<u64> {
    match step {
        Step::Idle { next_due } => next_due,
        Step::Ran(_) => panic!("expected the runner to be idle; it ran a quantum"),
        Step::Raced => panic!("expected the runner to be idle; the unit raced"),
        Step::Stopped => panic!("expected the runner to be idle; it stopped"),
    }
}

/// Step until the runner is idle, at most `steps` times.
async fn run_until_idle(runner: &mut RecoveryRunner<TestHost>, steps: usize) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    for _ in 0..steps {
        match runner.step().await {
            Step::Ran(summary) => outcomes.push(summary.outcome),
            Step::Raced => {}
            Step::Idle { .. } => return outcomes,
            Step::Stopped => panic!("the runner stopped"),
        }
    }
    panic!("the runner was still busy after {steps} steps");
}

async fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

const WAIT: Duration = Duration::from_secs(10);

/// An hour of history whose oldest second holds three events, over a cap of
/// two on a relay without NIP-77: every sweep stalls on that second.
fn stalling_relay(group: [u8; 32], floor: u64) -> ModelRelay {
    ModelRelay::new(RELAY, caps(2, false))
        .with_events((0..3).map(|_| event(group, floor)).collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_never_charges_an_idle_connected_account_for_its_own_tail() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(every([1; 32], t0 - DAY, t0, 10 * 60))
        .checking(&account)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    // The live REQ opened an hour ago: its EOSE proved the day before, and its
    // tail has stood since.
    let opened = t0 - HOUR;
    account.goal(&route, t0 - DAY);
    account.live_boundary(&route, RELAY, t0 - DAY, opened - 1);
    host.tails.stand(&route, RELAY, opened);
    let (mut runner, _handle) = runner(&host, test_policy());

    for _ in 0..3 {
        assert_eq!(idle(runner.step().await), None);
        clock.advance(10 * 60);
    }

    assert_eq!(
        host.debt_turns(),
        6,
        "each step read the tails again, to admit and to survey"
    );
    assert!(relay.queries().is_empty());
    assert!(account.app.recovery_unit(&route, RELAY).unwrap().is_none());
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .attempts,
        0
    );
    // The ledger alone owes the tail's seconds; only the tail spares them.
    assert_eq!(
        account
            .debt(&route, RELAY, clock.now())
            .first()
            .map(|range| range.since_seconds),
        Some(opened)
    );
}

/// The test above against the account's real live tails: while its live
/// REQs stand nothing is owed, and once the relay client reports another
/// connection the tails lapse and their seconds are owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_never_charges_an_idle_connected_account_for_its_real_tail() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::{
        Fixture, fixture, relay, routes,
    };
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let Fixture {
        _dir,
        relay: scripted,
        client,
        storage,
        ..
    } = fixture().await;
    let app = storage.app_storage();
    let url: &'static str = Box::leak(relay().into_boxed_str());
    let groups = routes(&client)
        .into_iter()
        .filter(|route| matches!(route, Route::Group(_)))
        .collect::<Vec<_>>();
    assert!(!groups.is_empty());
    let clock = Clock::new();
    app.widen_recovery_coverage_goals(
        &groups,
        clock.now() - DAY,
        storage_sqlite::CopyFloorReason::Clamp,
    )
    .unwrap();
    let model = ModelRelay::new(url, caps(500, true)).build();
    let host = TestHost::on_client(
        app.clone(),
        client,
        &clock,
        groups.iter().map(|route| required(route, &[url])).collect(),
        &[&model],
    );
    let (mut runner, _handle) = runner(&host, test_policy());

    for _ in 0..2 {
        assert_eq!(idle(runner.step().await), None);
        clock.advance(HOUR);
    }
    assert!(model.queries().is_empty());
    assert_eq!(app.recovery_account_usage(clock.now()).unwrap().attempts, 0);

    scripted.connection_attempt.fetch_add(1, Ordering::SeqCst);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    let first = model.queries()[0];
    assert!(
        first.since >= before,
        "only the tail's seconds are owed; the live boundary proved the rest"
    );
}

/// A user-directed repair must revisit history inside a healthy live tail:
/// an event restored by the relay need not be delivered again on the open REQ.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_explicit_repair_revisits_a_healthy_live_tail() {
    use crate::client::history_recovery::recovery_coverage::scenario_tests::{
        Fixture, fixture, relay, routes,
    };
    let Fixture {
        _dir,
        client,
        storage,
        ..
    } = fixture().await;
    let app = storage.app_storage();
    let url: &'static str = Box::leak(relay().into_boxed_str());
    let route = routes(&client)
        .into_iter()
        .find(|route| matches!(route, Route::Group(_)))
        .unwrap();
    let Route::Group(group_key) = route.clone() else {
        unreachable!()
    };
    let clock = Clock::new();
    let now = clock.now();
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&route),
        now - DAY,
        storage_sqlite::CopyFloorReason::Clamp,
    )
    .unwrap();
    let model = ModelRelay::new(url, caps(500, true))
        .with_events(vec![event(group_key, now)])
        .build();
    let host = TestHost::on_client(
        app,
        client,
        &clock,
        vec![required(&route, &[url])],
        &[&model],
    );
    let (mut runner, _handle) = runner(&host, test_policy());
    assert_eq!(idle(runner.step().await), None);
    assert!(
        model.queries().is_empty(),
        "ordinary idle recovery honors the live tail"
    );
    let end = runner
        .repair(&super::PassBound::within(Duration::from_secs(5)))
        .await;
    assert!(matches!(
        end,
        super::RepairEnd::Covered | super::RepairEnd::Unproven
    ));
    assert_eq!(
        host.admitted.lock().unwrap().len(),
        1,
        "explicit repair must fetch and admit the event inside the healthy tail"
    );
    let queries = model.queries().len();
    clock.advance(60);
    assert!(matches!(runner.step().await, Step::Idle { .. }));
    assert_eq!(
        model.queries().len(),
        queries,
        "an explicit request must not destroy the healthy tail for later idle recovery"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_owes_a_broken_generation_tail_until_a_reconnect_or_a_proof() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(every([1; 32], t0 - DAY, t0, 10 * 60))
        .checking(&account)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    let opened = t0 - HOUR;
    account.goal(&route, t0 - DAY);
    account.rechecked(&route, RELAY, t0);
    account.live_boundary(&route, RELAY, t0 - DAY, opened - 1);
    host.tails.stand(&route, RELAY, opened);
    let (mut runner, handle) = runner(&host, test_policy());
    assert_eq!(idle(runner.step().await), None);

    // The generation breaks, with no event: the next read owes its seconds,
    // and a fetch proves them.
    host.tails.lapse(&route, RELAY);
    let at = clock.now();
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(relay.queries()[0].since, opened);
    assert!(account.debt(&route, RELAY, at).is_empty());
    let proved = account.covered_through(&route, RELAY);

    // The next generation's tail stands from there, so nothing is owed.
    host.tails.stand(&route, RELAY, proved + 1);
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );

    // It breaks too, and the relay reconnects half an hour later. The new
    // tail starts at the reconnect's EOSE, so only the downtime is owed.
    host.tails.lapse(&route, RELAY);
    clock.advance(30 * 60);
    let reconnected = clock.now();
    host.tails.stand(&route, RELAY, reconnected);
    let turns = host.debt_turns();
    let swept = relay.queries().len();
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert!(
        host.debt_turns() > turns,
        "the reconnect's step read the tails"
    );
    let downtime = relay.queries().split_off(swept);
    assert_eq!(downtime[0].since, proved + 1);
    assert_eq!(
        downtime.iter().map(|query| query.until).max(),
        Some(reconnected - 1)
    );
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );
    assert!(relay.refetches().is_empty());
}

/// Eight quiet relays owe a route with no live tail and no epoch gap, and
/// answer in turn while the wall clock moves (mdk#3538). Each background
/// drain fetches through when it first saw a unit, so the next second never
/// keeps the drain going; a wake starts the next one from then.
// A paused clock (current-thread only) moves only when the test advances it.
#[tokio::test(start_paused = true)]
async fn recovery_runner_empty_sweeps_without_a_tail_finish_as_the_clock_advances() {
    let account = account();
    let clock = Clock::new();
    let route = group(1);
    let start = clock.now();
    account.goal(&route, start - 100);
    let endpoints = [
        RELAY,
        OTHER_RELAY,
        "wss://c.example",
        "wss://d.example",
        "wss://e.example",
        "wss://f.example",
        "wss://g.example",
        "wss://h.example",
    ];
    let relays = endpoints.map(|url| ModelRelay::new(url, caps(500, false)).build());
    let host = TestHost::new(
        &account,
        &clock,
        vec![shared(&route, &endpoints)],
        &relays.each_ref(),
    );
    let (mut runner, handle) = runner(&host, test_policy());
    for _ in &relays {
        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        clock.advance(1);
    }
    assert_eq!(idle(runner.step().await), None);
    for relay in &relays {
        let queries = relay.queries();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].until, start);
    }

    // A wake is new evidence: the next drain owes each relay through now.
    clock.advance(60);
    handle.bump();
    run_until_idle(&mut runner, relays.len() + 1).await;
    for relay in &relays {
        let queries = relay.queries();
        assert_eq!(queries.len(), 2);
        assert_eq!(queries[1].since, start + 1);
    }
}

/// Hosts read only which groups and whether the inbox are catching up, so a
/// survey publishes routes: one relay of a route catching up while another
/// still owes changes nothing a host can see, and owes it no
/// `RecoveryStatusChanged` (mdk#3538).
// A paused clock (current-thread only) keeps every step in the same second.
#[tokio::test(start_paused = true)]
async fn recovery_runner_publishes_what_is_catching_up_by_route() {
    let account = account();
    let clock = Clock::new();
    let route = group(1);
    account.goal(&route, clock.now() - 100);
    let relays = [RELAY, OTHER_RELAY].map(|url| ModelRelay::new(url, caps(500, false)).build());
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY, OTHER_RELAY])],
        &relays.each_ref(),
    );
    let published = || host.catching_up.lock().unwrap().clone();
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    let both_owe = published();
    assert_eq!(both_owe, Some(BTreeSet::from([route.clone()])));
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(published(), both_owe, "the route is still catching up");
    assert_eq!(idle(runner.step().await), None);
    assert_eq!(published(), Some(BTreeSet::new()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_begins_on_tails_read_after_its_credit_wait() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    // The live REQ's generation broke an hour ago: everything since is owed.
    let opened = t0 - HOUR;
    account.goal(&route, t0 - DAY);
    account.live_boundary(&route, RELAY, t0 - DAY, opened - 1);
    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let held = hold_all_credits_for_test(&credits);
    let (mut runner, _handle) = runner_sharing(&host, &credits);
    let stepping = tokio::spawn(async move { matches!(runner.step().await, Step::Raced) });

    wait_until("the survey", WAIT, || host.debt_turns() == 2).await;
    // While it waits for a credit, the relay reconnects and its new tail
    // stands over the whole debt.
    host.tails.stand(&route, RELAY, opened);
    drop(held);

    assert!(stepping.await.unwrap(), "begin found nothing owed");
    assert_eq!(host.debt_turns(), 3);
    assert!(relay.queries().is_empty());
    assert!(account.app.recovery_unit(&route, RELAY).unwrap().is_none());
    assert_eq!(available_credits(&credits), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_cancelled_or_crashed_mid_sweep_requests_no_slice_twice() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - 6 * DAY;
    // Six days at an event an hour, over a cap of twenty: many slices.
    let events = every([1; 32], floor, t0, HOUR);
    let total = events.len() as u64;
    let relay = ModelRelay::new(RELAY, caps(20, true))
        .with_events(events)
        .checking(&account)
        .build();
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let host = || {
        let host = TestHost::new(
            &account,
            &clock,
            vec![required(&route, &[RELAY])],
            &[&relay],
        );
        host.tails.stand(&route, RELAY, t0);
        host
    };

    // Cancelled: the fourth request waits until the runner shuts down.
    relay.gate.hold_from(3);
    let (mut first, handle) = runner_sharing(&host(), &credits);
    let stepping = tokio::spawn(async move { ran(first.step().await).outcome });
    wait_until("the fourth request", WAIT, || relay.gate.waiting() == 1).await;
    handle.shutdown();
    assert_eq!(stepping.await.unwrap(), Outcome::Advanced);

    // Crashed: a new runner's task is dropped while a request waits.
    relay.gate.hold_from(relay.requests() + 2);
    let (second, _handle) = runner_sharing(&host(), &credits);
    let task = second.spawn();
    wait_until("a held request", WAIT, || relay.gate.waiting() == 1).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    relay.gate.open();

    // A third runner resumes from the ledger's cursor and finishes.
    let (mut third, _handle) = runner_sharing(&host(), &credits);
    let outcomes = run_until_idle(&mut third, 20).await;
    assert!(outcomes.iter().all(|outcome| *outcome == Outcome::Advanced));

    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
    assert_eq!(
        relay.refetches(),
        Vec::<u64>::new(),
        "a proven slice was fetched again"
    );
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
    assert_eq!(account.admitted_events(), total, "every event was admitted");
    assert_eq!(available_credits(&credits), 2);
}

/// A runner aborted mid-quantum leaves its attempt open, and its owner's
/// refund settles it as unanswered: the charge goes back, the unit keeps its
/// retry state and the relay gets no verdict. A runner whose quantum settles
/// leaves nothing open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_refunds_the_attempt_an_aborted_quantum_left_open() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - DAY;
    let relay = ModelRelay::new(RELAY, caps(20, true))
        .with_events(every([1; 32], floor, t0, HOUR))
        .checking(&account)
        .build();
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&route, RELAY, t0);
    let attempts = || {
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .attempts
    };

    relay.gate.hold_from(0);
    let (aborted, _handle) = runner(&host, test_policy());
    let open = aborted.open_attempts();
    let task = aborted.spawn();
    wait_until("a held request", WAIT, || relay.gate.waiting() == 1).await;
    assert_eq!(attempts(), 1, "the quantum began");
    assert!(!open.is_empty());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());

    open.refund(&account.app, &test_policy().unit, clock.now());
    assert!(open.is_empty());
    assert_eq!(attempts(), 0, "the refund gave the charge back");
    let unit = account.app.recovery_unit(&route, RELAY).unwrap().unwrap();
    assert_eq!(
        (
            unit.no_progress,
            unit.backoff_step,
            unit.next_attempt_at_seconds
        ),
        (0, 0, 0),
        "the unit keeps its retry state"
    );
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!(
        (health.unreachable_streak, health.cooldown),
        (0, None),
        "the relay gets no verdict"
    );

    relay.gate.open();
    let (mut settled, _handle) = runner(&host, test_policy());
    let open = settled.open_attempts();
    let outcomes = run_until_idle(&mut settled, 20).await;
    assert!(!outcomes.is_empty());
    assert!(open.is_empty(), "every quantum settled");
}

// A paused clock (Tokio allows one only on the current-thread runtime) makes
// each request take exactly its latency, so every quantum is cut at a known
// point.
#[tokio::test(start_paused = true)]
async fn recovery_runner_serves_held_groups_first_then_small_debts_and_every_group_each_round() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (large, small, held) = (group(1), group(2), group(3));
    // An event an hour everywhere: sixty days for the large group, an hour
    // for the small one and two for the held one.
    let mut events = every([1; 32], t0 - 60 * DAY, t0, HOUR);
    events.extend(every([2; 32], t0 - HOUR, t0, HOUR));
    events.extend(every([3; 32], t0 - 2 * HOUR, t0, HOUR));
    let relay = ModelRelay::new(RELAY, caps(100, true))
        .with_events(events)
        .with_latency(Duration::from_secs(1))
        .build();
    // A best-effort relay owes the small group too; its class comes last.
    let other = ModelRelay::new(OTHER_RELAY, caps(100, true)).build();
    account.goal(&large, t0 - 60 * DAY);
    account.goal(&small, t0 - HOUR);
    account.goal(&held, t0 - 2 * HOUR);
    let mut routes = [&large, &small, &held]
        .map(|route| required(route, &[RELAY]))
        .to_vec();
    routes[1].best_effort = vec![OTHER_RELAY.to_owned()];
    let host = TestHost::new(&account, &clock, routes, &[&relay, &other]);
    // The held group's tail stands, so its first quantum ends its debt. No
    // other tail stands, and new evidence wakes the runner before every step:
    // each wake owes the large and small groups their newest seconds again,
    // so the small debt never runs out.
    host.tails.stand(&held, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());
    handle.set_hints(PriorityHints {
        held: BTreeSet::from([held.clone()]),
        window: BTreeSet::new(),
    });

    let name = |route: &Route| match route {
        route if *route == large => "large",
        route if *route == small => "small",
        _ => "held",
    };
    let mut served = Vec::new();
    for _ in 0..6 {
        handle.bump();
        let summary = ran(runner.step().await);
        assert_eq!(summary.outcome, Outcome::Advanced);
        assert_eq!(summary.key.relay, RELAY);
        served.push(name(&summary.key.route));
    }

    // Among background groups (with no open window or inbox debt), the held
    // group goes first although it owes more than the small one. Then each
    // round serves the small debt first and the large one next, while the
    // best-effort relay waits for the class above it to clear.
    assert_eq!(
        served,
        ["held", "small", "large", "small", "large", "small"]
    );
    assert!(
        !account.debt(&large, RELAY, t0).is_empty(),
        "the large group still owes after two rounds"
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_serves_an_open_conversation_before_smaller_debts() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (open, closed) = (group(1), group(2));
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    account.goal(&open, t0 - DAY);
    account.goal(&closed, t0 - HOUR);
    let routes = vec![
        RunnerRoute {
            window: true,
            ..required(&open, &[RELAY])
        },
        required(&closed, &[RELAY]),
    ];
    let host = TestHost::new(&account, &clock, routes, &[&relay]);
    for route in [&open, &closed] {
        host.tails.stand(route, RELAY, t0 + 1);
    }
    let (mut runner, handle) = runner(&host, test_policy());

    // Without the window the hour would go first, as the smaller debt.
    assert_eq!(ran(runner.step().await).key.route, open);
    // New evidence for the open conversation arrives after this background
    // window began, while the closed conversation still has work queued.
    clock.advance(5);
    host.tails.lapse(&open, RELAY);
    handle.bump();
    assert_eq!(ran(runner.step().await).key.route, open);
    assert_eq!(account.covered_through(&open, RELAY), clock.now());
    assert_eq!(ran(runner.step().await).key.route, closed);
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_serves_open_conversations_and_inbox_before_background_fenced_groups() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (open_held, open_plain, bg_held, bg_plain) = (group(1), group(2), group(3), group(4));
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let other = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    // Give higher-priority routes larger debts than lower-priority routes so
    // the serving order proves class precedence rather than smallest-debt order.
    account.goal(&open_held, t0 - 4 * HOUR);
    account.goal(&open_plain, t0 - 3 * HOUR);
    account.goal(&Route::Inbox, t0 - 2 * HOUR);
    account.goal(&bg_held, t0 - HOUR);
    account.goal(&bg_plain, t0 - 30 * 60);
    let routes = vec![
        RunnerRoute {
            window: true,
            best_effort: vec![OTHER_RELAY.to_owned()],
            ..required(&open_held, &[RELAY])
        },
        RunnerRoute {
            window: true,
            ..required(&open_plain, &[RELAY])
        },
        required(&Route::Inbox, &[RELAY]),
        required(&bg_held, &[RELAY]),
        required(&bg_plain, &[RELAY]),
    ];
    let host = TestHost::new(&account, &clock, routes, &[&relay, &other]);
    for route in [&open_held, &open_plain, &Route::Inbox, &bg_held, &bg_plain] {
        host.tails.stand(route, RELAY, t0 + 1);
    }
    host.tails.stand(&open_held, OTHER_RELAY, t0 + 1);
    let (mut runner, handle) = runner(&host, test_policy());
    handle.set_hints(PriorityHints {
        held: BTreeSet::from([open_held.clone(), bg_held.clone()]),
        window: BTreeSet::new(),
    });

    let mut served = Vec::new();
    for _ in 0..6 {
        let summary = ran(runner.step().await);
        assert_eq!(summary.outcome, Outcome::Advanced);
        served.push((summary.key.route, summary.key.relay));
    }

    assert_eq!(
        served,
        vec![
            (open_held.clone(), RELAY.to_owned()),
            (Route::Inbox, RELAY.to_owned()),
            (open_plain, RELAY.to_owned()),
            (bg_held, RELAY.to_owned()),
            (bg_plain, RELAY.to_owned()),
            (open_held, OTHER_RELAY.to_owned()),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_accounts_share_two_credits() {
    let clock = Clock::new();
    let t0 = clock.now();
    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let in_flight = Arc::new(InFlight::default());
    let mut accounts = Vec::new();
    for byte in 1..=3 {
        let account = account();
        let route = group(byte);
        account.goal(&route, t0 - DAY);
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(every([byte; 32], t0 - DAY, t0, HOUR))
            .sharing(&in_flight)
            .build();
        relay.gate.hold_from(0);
        let host = TestHost::new(
            &account,
            &clock,
            vec![required(&route, &[RELAY])],
            &[&relay],
        );
        host.tails.stand(&route, RELAY, t0);
        let (runner, handle) = runner_sharing(&host, &credits);
        let task = runner.spawn();
        accounts.push((account, route, relay, handle, task));
    }

    wait_until("two quanta in flight", WAIT, || in_flight.now() == 2).await;
    // The third account waits for a credit, not for its relay.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(in_flight.now(), 2);
    assert_eq!(available_credits(&credits), 0);
    for (_, _, relay, _, _) in &accounts {
        relay.gate.open();
    }
    for (account, route, _, _, _) in &accounts {
        wait_until("every account caught up", WAIT, || {
            account.debt(route, RELAY, t0 - 1).is_empty()
        })
        .await;
    }

    assert_eq!(in_flight.max(), 2);
    for (_, _, _, handle, task) in accounts {
        handle.shutdown();
        task.await.unwrap();
    }
    assert_eq!(available_credits(&credits), 2);
}

/// A quantum whose proven slices an un-cover took back during the fetch
/// (post-join collection, imported loss) did not fail on its relay: it is
/// unanswered, keeps no backoff, and is due again at once, so its debt holds
/// the frontier instead of leaving it for a backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_retries_at_once_when_an_uncover_takes_back_its_proof() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(every([1; 32], floor, t0, 10 * 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    relay.gate.hold_from(0);
    let (outcome, ()) = tokio::join!(async { ran(runner.step().await).outcome }, async {
        wait_until("a held request", WAIT, || relay.gate.waiting() == 1).await;
        account
            .app
            .uncover_recovery_coverage(
                std::slice::from_ref(&route),
                floor,
                storage_sqlite::CopyFloorReason::Loss,
            )
            .unwrap();
        relay.gate.open();
    });
    assert_eq!(outcome, Outcome::Unanswered);
    let unit = account.unit(&route, RELAY);
    assert_eq!(unit.no_progress, 0);
    assert!(unit.next_attempt_at_seconds <= clock.now(), "due at once");

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
}

/// A unit records the second its sweep stopped on only when its relay
/// cannot prove it: asking again stops there too. With no document that
/// means the relay's own NIP-77 answer said so (mdk#3264). A
/// failed read sweeps on the caps recorded last, an answer cut short at the
/// quantum's deadline may still return history, and a quantum that gets past
/// the second clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_saturates_a_unit_only_on_an_unprovable_second() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let policy = RecoveryRunnerPolicy {
        quantum: Duration::from_millis(300),
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&host, policy);
    let saturated = || account.unit(&route, RELAY).saturated_second;
    let due = || clock.advance_to(account.unit(&route, RELAY).next_attempt_at_seconds);

    host.caps_unknown.store(true, Ordering::SeqCst);
    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    assert_eq!(saturated(), Some(floor), "no document, and no NIP-77 proof");

    host.caps_unknown.store(false, Ordering::SeqCst);
    due();
    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    assert_eq!(saturated(), Some(floor), "stopped on the second");

    host.caps_unknown.store(true, Ordering::SeqCst);
    due();
    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    assert_eq!(saturated(), Some(floor), "the caps it published last");
    host.caps_unknown.store(false, Ordering::SeqCst);

    // The relay answers the first slice, then holds the next request past
    // the quantum's deadline.
    relay.gate.hold_from(relay.requests() + 1);
    due();
    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    assert_eq!(saturated(), None, "only cut short");
    relay.gate.open();

    // Live traffic proves that second, and the next quantum proves the rest.
    account.live_boundary(&route, RELAY, floor, floor);
    due();
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(saturated(), None);
}

/// An id the relay listed for a second and then did not return (an event
/// deleted or expired in between) is not a second the relay cannot prove:
/// the next attempt, under the same caps, may prove it. The unit saturates
/// nothing, and its stranded group stays fenced until that attempt does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_keeps_fencing_a_second_whose_listed_ids_were_withheld() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let busy = t0 - 30 * 60;
    let requested = t0 - 20 * 60;
    let relay = ModelRelay::new(RELAY, caps(2, true))
        .with_events((0..3).map(|_| event([1; 32], busy)).collect())
        .withholding_ids(1)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    account.live_boundary(&route, RELAY, floor, busy - 1);
    host.tails.stand(&route, RELAY, requested);
    host.set_counts(vec![LiveCount {
        routes: vec![route.clone()],
        relay: RELAY.to_owned(),
        since: busy,
        oldest_seen: Some(t0 - 25 * 60),
    }]);
    let (mut runner, _handle) = runner(&host, test_policy());
    let held = vec![(vec![route.clone()], busy)];
    assert_eq!(host.fences().await, held);

    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
    let unit = account.unit(&route, RELAY);
    assert_eq!(unit.saturated_second, None);
    assert_eq!(host.fences().await, held, "the next attempt may prove it");

    clock.advance_to(unit.next_attempt_at_seconds);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert!(account.debt(&route, RELAY, requested - 1).is_empty());
    run_until_idle(&mut runner, 10).await;
    assert!(host.fences().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_breaks_a_unit_after_six_answers_without_progress() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    for answer in 1..=5 {
        assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);
        let unit = account.unit(&route, RELAY);
        assert_eq!(
            (unit.state, unit.no_progress),
            (RecoveryUnitState::Active, answer)
        );
        assert_eq!(
            idle(runner.step().await),
            Some(unit.next_attempt_at_seconds)
        );
        clock.advance_to(unit.next_attempt_at_seconds);
    }
    assert_eq!(ran(runner.step().await).outcome, Outcome::NoProgress);

    let unit = account.unit(&route, RELAY);
    assert_eq!(
        unit.state,
        RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress)
    );
    // It waits for evidence or its probe, an hour on, not its old backoff.
    let due = unit.park.unwrap().parked_at_seconds + RUNNER_PROBE_BASE_SECS;
    assert_eq!(unit.next_attempt_at_seconds, due);
    let requests = relay.requests();
    clock.advance_to(due - 1);
    assert_eq!(idle(runner.step().await), Some(due));
    assert_eq!(relay.requests(), requests);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_rearms_nothing_on_an_unknown_caps_read() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());
    let broken = RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress);
    let state = || {
        let unit = account.app.recovery_unit(&route, RELAY).unwrap();
        unit.map(|unit| unit.state)
    };
    while state() != Some(broken) {
        match runner.step().await {
            Step::Ran(summary) => assert_eq!(summary.outcome, Outcome::NoProgress),
            Step::Idle { next_due } => clock.advance_to(next_due.unwrap()),
            Step::Raced | Step::Stopped => panic!("the unit runs until it breaks"),
        }
    }
    let requests = relay.requests();
    // Only its timed probe is ahead.
    let probe = Some(account.unit(&route, RELAY).next_attempt_at_seconds);

    // The relay reconnects without a document: no evidence its caps changed.
    host.caps_unknown.store(true, Ordering::SeqCst);
    handle.relay_reconnected(RELAY);
    assert_eq!(idle(runner.step().await), probe);
    assert_eq!(account.unit(&route, RELAY).state, broken);
    // Nor is reading the caps it was planned with.
    host.caps_unknown.store(false, Ordering::SeqCst);
    handle.relay_reconnected(RELAY);
    assert_eq!(idle(runner.step().await), probe);
    assert_eq!(account.unit(&route, RELAY).state, broken);
    assert_eq!(relay.requests(), requests, "a broken unit fetches nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_cools_a_relay_after_three_unreachable_answers() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (first, second) = (group(1), group(2));
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .unreachable()
        .build();
    let routes = vec![required(&first, &[RELAY]), required(&second, &[RELAY])];
    let host = TestHost::new(&account, &clock, routes, &[&relay]);
    for route in [&first, &second] {
        account.goal(route, t0 - HOUR);
        host.tails.stand(route, RELAY, t0);
    }
    let (mut runner, handle) = runner(&host, test_policy());

    let served = [ran(runner.step().await), ran(runner.step().await)];
    assert!(
        served
            .iter()
            .all(|summary| summary.outcome == Outcome::Unreachable)
    );
    let retries = [&first, &second].map(|route| account.unit(route, RELAY).next_attempt_at_seconds);
    assert_eq!(idle(runner.step().await), retries.iter().min().copied());
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!((health.unreachable_streak, health.cooldown), (2, None));

    clock.advance_to(retries[0].max(retries[1]));
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (_, until) = health.cooldown.expect("the third answer cools the relay");
    assert_eq!(idle(runner.step().await), Some(until));

    // A reconnect arms a bounded probe and clears each unit's short unreachable
    // wait; the first unit's probe answer clears the durable cooldown so the
    // second unit advances immediately without advancing the clock.
    relay.set_reachable(true);
    handle.relay_reconnected(RELAY);
    let resumed = [ran(runner.step().await), ran(runner.step().await)];
    assert!(
        resumed
            .iter()
            .all(|summary| !summary.recheck && summary.outcome == Outcome::Advanced)
    );
    assert_eq!(
        resumed
            .iter()
            .map(|summary| summary.key.route.clone())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([first, second])
    );
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!((health.unreachable_streak, health.cooldown), (0, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_reconnect_unblocks_fenced_unit_before_unreachable_retry_wait() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .unreachable()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());

    // A brief outage settles one Unreachable attempt: per-unit 30s retry wait,
    // no relay cooldown yet.
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    let retry_at = account.unit(&route, RELAY).next_attempt_at_seconds;
    assert!(retry_at >= t0 + RUNNER_UNREACHABLE_RETRY_SECS);
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!((health.unreachable_streak, health.cooldown), (1, None));
    assert_eq!(idle(runner.step().await), Some(retry_at));

    // The relay reconnects 5s later (well before the 30s retry wait) and its
    // live REQ arms a live capture fence on the route.
    clock.advance(5);
    let reconnected_at = clock.now();
    assert!(reconnected_at < retry_at);
    relay.set_reachable(true);
    let since = t0 - 30;
    host.tails.stand(&route, RELAY, reconnected_at);
    host.set_counts(vec![LiveCount {
        routes: vec![route.clone()],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(t0),
    }]);
    assert_eq!(host.fences().await, vec![(vec![route.clone()], since)]);

    // Reconnect clears the per-unit wait immediately so the runner drains the
    // fenced unit and releases the live fence without waiting for `retry_at`.
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert!(clock.now() < retry_at);
    assert!(
        host.fences().await.is_empty(),
        "draining the reconnected unit must release the live fence immediately"
    );
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!((health.unreachable_streak, health.cooldown), (0, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_pauses_the_account_at_its_hourly_cap() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let groups = [group(1), group(2), group(3)];
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let routes = groups
        .iter()
        .map(|route| required(route, &[RELAY]))
        .collect();
    let host = TestHost::new(&account, &clock, routes, &[&relay]);
    for route in &groups {
        account.goal(route, t0 - HOUR);
        host.tails.stand(route, RELAY, t0);
    }
    let mut policy = test_policy();
    policy.unit.max_attempts_per_hour = 2;
    let (mut runner, _handle) = runner(&host, policy);

    let served = [ran(runner.step().await), ran(runner.step().await)];
    assert!(
        served
            .iter()
            .all(|summary| summary.outcome == Outcome::Advanced)
    );
    let requests = relay.requests();
    let until = account
        .app
        .recovery_account_paused_until(&policy.unit, clock.now())
        .unwrap()
        .expect("two attempts reach the cap");
    assert_eq!(idle(runner.step().await), Some(until));
    assert_eq!(runner.reported_pause, Some(until));
    assert_eq!(relay.requests(), requests);
    // Once per pause: the next step while paused records nothing more.
    assert_eq!(idle(runner.step().await), Some(until));
    let audited = host
        .take_audited()
        .into_iter()
        .map(|(_, kind)| kind)
        .filter(|kind| matches!(kind, AuditEventKind::RecoveryRunnerPaused { .. }))
        .collect::<Vec<_>>();
    let [
        AuditEventKind::RecoveryRunnerPaused {
            cap,
            attempts,
            paused_for_secs,
            pauses,
            ..
        },
    ] = audited.as_slice()
    else {
        panic!("one pause row");
    };
    assert_eq!(
        (*cap, *attempts, *paused_for_secs),
        (RecoveryRunnerCap::Attempts, 2, until - clock.now())
    );
    assert!(*pauses >= 1 && recovery_runner_counts().account_pauses >= *pauses);
    let waiting = groups
        .iter()
        .find(|route| served.iter().all(|summary| summary.key.route != **route))
        .unwrap();
    assert!(account.app.recovery_unit(waiting, RELAY).unwrap().is_none());

    clock.advance_to(until);
    let summary = ran(runner.step().await);
    assert_eq!(
        (&summary.key.route, summary.outcome),
        (waiting, Outcome::Advanced)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_catches_up_a_cap_only_relay_by_count_proofs() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - 3 * DAY;
    let events = every([1; 32], floor, t0, 20 * 60);
    let total = events.len() as u64;
    let relay = ModelRelay::new(RELAY, caps(50, false))
        .with_events(events)
        .checking(&account)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    let outcomes = run_until_idle(&mut runner, 10).await;

    assert!(!outcomes.is_empty());
    assert!(outcomes.iter().all(|outcome| *outcome == Outcome::Advanced));
    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
    assert!(relay.seconds().is_empty(), "no second needed its id set");
    assert!(
        account
            .app
            .recovery_coverage_ranges(&route, RELAY)
            .unwrap()
            .iter()
            .all(|proved| proved.proof == RecoveryCoverageProof::SweepSlice)
    );
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
    assert_eq!(account.admitted_events(), total, "every event was admitted");
    let unit = account.unit(&route, RELAY);
    assert_eq!(
        (unit.state, unit.no_progress),
        (RecoveryUnitState::Active, 0)
    );
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!(
        health.caps,
        Some(RecoveryRelayCaps {
            max_limit: Some(50),
            negentropy: false,
        })
    );
    assert!(relay.refetches().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_tries_a_best_effort_relay_once_per_new_debt() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let other = ModelRelay::new(OTHER_RELAY, caps(500, true))
        .unreachable()
        .build();
    let routes = vec![RunnerRoute {
        best_effort: vec![OTHER_RELAY.to_owned()],
        ..required(&route, &[RELAY])
    }];
    let host = TestHost::new(&account, &clock, routes, &[&relay, &other]);
    account.goal(&route, t0 - HOUR);
    account.rechecked(&route, RELAY, t0);
    host.tails.stand(&route, RELAY, t0);
    host.tails.stand(&route, OTHER_RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());

    let first = ran(runner.step().await);
    assert_eq!(
        (first.key.relay.as_str(), first.best_effort, first.outcome),
        (RELAY, false, Outcome::Advanced)
    );
    let second = ran(runner.step().await);
    assert_eq!(
        (
            second.key.relay.as_str(),
            second.best_effort,
            second.outcome
        ),
        (OTHER_RELAY, true, Outcome::Unreachable)
    );
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS),
        "one attempt per debt"
    );
    assert!(
        account
            .app
            .recovery_unit(&route, OTHER_RELAY)
            .unwrap()
            .is_none()
    );
    let health = account.app.recovery_relay_health(OTHER_RELAY).unwrap();
    assert!(
        health.is_none_or(|health| health.unreachable_streak == 0 && health.cooldown.is_none())
    );
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .attempts,
        1
    );

    // A reconnect is new evidence: one more attempt.
    handle.relay_reconnected(OTHER_RELAY);
    let third = ran(runner.step().await);
    assert_eq!(
        (third.key.relay.as_str(), third.outcome),
        (OTHER_RELAY, Outcome::Unreachable)
    );
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_explicit_pass_serves_each_due_unit_once() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let groups = [group(1), group(2), group(3)];
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let other = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    let mut routes: Vec<RunnerRoute> = groups
        .iter()
        .map(|route| required(route, &[RELAY]))
        .collect();
    routes[1].best_effort = vec![OTHER_RELAY.to_owned()];
    let host = TestHost::new(&account, &clock, routes, &[&relay, &other]);
    // No tails stand, so a unit owes its newest seconds again right after its
    // quantum. The pass still serves it once, a held group's included, and
    // reaches the classes below it.
    for route in &groups {
        account.goal(route, t0 - HOUR);
        account.rechecked(route, RELAY, t0);
    }
    let (mut runner, handle) = runner(&host, test_policy());
    handle.set_hints(PriorityHints {
        held: BTreeSet::from([groups[0].clone()]),
        window: BTreeSet::new(),
    });

    let report = runner.run_pass(Duration::from_secs(30)).await;
    assert_eq!(
        report,
        PassReport {
            quanta: 4,
            advanced: 4
        }
    );

    clock.advance(60);
    let report = runner.run_pass(Duration::from_secs(30)).await;
    assert_eq!(
        report,
        PassReport {
            quanta: 4,
            advanced: 4
        }
    );
}

// A paused clock (Tokio allows one only on the current-thread runtime) lets
// the rate-limit waits and the caps reads pass without the test waiting.
#[tokio::test(start_paused = true)]
async fn recovery_runner_cools_a_relay_that_only_says_rate_limited() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .rate_limiting()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    // The starting values: the waits double until one would outlast the
    // quantum, which then ends without an answer.
    let (mut runner, _handle) = runner(&host, RecoveryRunnerPolicy::default());

    let summary = ran(runner.step().await);
    assert_eq!(summary.outcome, Outcome::RateLimited);
    assert!(
        relay.requests() > 1,
        "it waited the limit out in the quantum"
    );
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (_, until) = health.cooldown.expect("the relay cools down");
    assert_eq!(idle(runner.step().await), Some(until));
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .attempts,
        1
    );
}

/// One route on a relay that stalls on its oldest second (every reply is
/// full, so none proves a slice) and rate limits the requests in `limited`,
/// stepped once at the starting values.
async fn step_against_rate_limits(
    limited: Range<usize>,
    hold_from: Option<usize>,
) -> (Account, Arc<ModelRelay>, QuantumSummary) {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor)
        .rate_limiting_requests(limited)
        .build();
    if let Some(index) = hold_from {
        relay.gate.hold_from(index);
    }
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, RecoveryRunnerPolicy::default());
    let summary = ran(runner.step().await);
    (account, relay, summary)
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_cools_a_relay_rate_limited_after_an_answer() {
    // The first reply answers; every later one is rate limited until the
    // quantum runs out.
    let (account, relay, summary) = step_against_rate_limits(1..usize::MAX, None).await;

    assert_eq!(summary.outcome, Outcome::RateLimited);
    assert!(relay.requests() > 2);
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert!(health.cooldown.is_some(), "the relay cools down");
    assert_eq!(account.unit(&group(1), RELAY).no_progress, 0);
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_settles_an_answer_after_a_rate_limit_as_answered() {
    // The first request is rate limited, the second answers, and the third
    // is still in flight when the quantum runs out.
    let (account, relay, summary) = step_against_rate_limits(0..1, Some(2)).await;

    assert_eq!(summary.outcome, Outcome::NoProgress);
    assert_eq!(relay.gate.waiting(), 0, "the cut request was dropped");
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert!(
        health.cooldown.is_none(),
        "an answer cleared the rate limit"
    );
    assert_eq!(account.unit(&group(1), RELAY).no_progress, 1);
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_reads_a_pass_cut_during_a_rate_limit_as_preempted() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .rate_limiting_requests(0..1)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let policy = RecoveryRunnerPolicy::default();
    let (mut runner, _handle) = runner(&host, policy);

    // The pass ends inside the first rate-limit wait: a preemption, not the
    // relay's verdict, so nothing is charged and nothing cools.
    let budget = policy.sweep.rate_limit_backoff / 2;
    assert_eq!(
        runner.run_pass(budget).await,
        PassReport {
            quanta: 1,
            advanced: 0
        }
    );
    assert_eq!(relay.requests(), 1);
    let unit = account.unit(&route, RELAY);
    assert_eq!((unit.no_progress, unit.backoff_step), (0, 0));
    let health = account.app.recovery_relay_health(RELAY).unwrap();
    assert!(health.is_none_or(|health| health.cooldown.is_none()));
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .attempts,
        0
    );

    // A full quantum waits the limit out.
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_retries_a_failed_reconnect_before_the_cooldown_ends() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let mut policy = test_policy();
    policy.unit.cooldown_base_seconds = HOUR;
    for _ in 0..policy.unit.cooldown_after_unreachable {
        account
            .app
            .settle_recovery_unit(&route, RELAY, Outcome::Unreachable, &policy.unit, t0)
            .unwrap();
    }
    let cooling = || {
        account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .unwrap()
            .cooldown
            .is_some()
    };
    assert!(cooling());
    let (runner, handle) = runner(&host, policy);
    let task = runner.spawn();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(relay.requests(), 0, "every unit is cooling");

    // The reconnect's write fails once. The task retries it on the local
    // backoff, not at the end of the hour-long cooldown it should end.
    host.fail_next_turns(1);
    let started = Instant::now();
    handle.relay_reconnected(RELAY);
    wait_until("the reconnect", Duration::from_secs(5 * 60), || !cooling()).await;
    wait_until("the sweep", WAIT, || relay.requests() > 0).await;
    assert!(started.elapsed() < Duration::from_secs(60));

    handle.shutdown();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_hears_the_pools_reconnects() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let mut policy = test_policy();
    policy.unit.cooldown_base_seconds = HOUR;
    for _ in 0..policy.unit.cooldown_after_unreachable {
        account
            .app
            .settle_recovery_unit(&route, RELAY, Outcome::Unreachable, &policy.unit, t0)
            .unwrap();
    }
    let cooling = || {
        account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .unwrap()
            .cooldown
            .is_some()
    };
    // The pool publishes the relay's URL as it parsed it, with a slash.
    let published = format!("{RELAY}/");
    // A connection made before the runner first looks ends nothing.
    host.connect(&published);
    let (runner, handle) = runner(&host, policy);
    let task = runner.spawn();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(cooling());
    assert_eq!(relay.requests(), 0, "every unit is cooling");

    // The pool connects it again: the idle task wakes, ends the cooldown,
    // and the survey that follows reads the tails.
    let turns = host.debt_turns();
    host.connect(&published);
    wait_until("the reconnect", WAIT, || !cooling()).await;
    wait_until("the sweep", WAIT, || relay.requests() > 0).await;
    assert!(host.debt_turns() > turns);

    handle.shutdown();
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_counts_a_best_effort_attempt_only_when_it_reached_the_relay() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (route, unrelated) = (group(1), group(2));
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let other = ModelRelay::new(OTHER_RELAY, caps(500, true))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let routes = vec![RunnerRoute {
        best_effort: vec![OTHER_RELAY.to_owned()],
        ..required(&route, &[RELAY])
    }];
    let host = TestHost::new(&account, &clock, routes, &[&relay, &other]);
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    host.tails.stand(&route, RELAY, t0);
    host.tails.stand(&route, OTHER_RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());
    assert_eq!(ran(runner.step().await).key.relay, RELAY);

    // Its staging write fails: a local failure, not the one attempt. It runs
    // again once the local hold ends.
    host.fail_next_turns(1);
    let failed = ran(runner.step().await);
    assert_eq!(
        (failed.key.relay.as_str(), failed.outcome),
        (OTHER_RELAY, Outcome::LocalFailure)
    );
    assert!(idle(runner.step().await).is_some(), "held, not done");
    clock.advance(RecoveryRunnerPolicy::default().local_failure_backoff_seconds(1));
    other.set_reachable(false);
    let tried = ran(runner.step().await);
    assert_eq!(
        (tried.key.relay.as_str(), tried.outcome),
        (OTHER_RELAY, Outcome::Unreachable)
    );
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS),
        "one attempt per debt"
    );

    // A loss on another route moves the account's un-cover mark but changes
    // nothing this relay owes.
    account.goal(&unrelated, floor);
    account.live_boundary(&unrelated, RELAY, floor, t0);
    let mark = account.app.recovery_coverage_mark().unwrap();
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&unrelated),
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    assert_ne!(account.app.recovery_coverage_mark().unwrap(), mark);
    assert_eq!(
        idle(runner.step().await),
        Some(t0 + RUNNER_RECHECK_INTERVAL_SECS)
    );

    // Debt before its first owed second is new evidence. The required relay
    // owes it too, and its class goes first.
    other.set_reachable(true);
    account.goal(&route, floor - HOUR);
    assert_eq!(ran(runner.step().await).key.relay, RELAY);
    let renewed = ran(runner.step().await);
    assert_eq!(renewed.key.relay, OTHER_RELAY);
}

#[test]
fn recovery_runner_sizes_a_route_last_seen_empty_by_its_span() {
    let (quiet, busy) = (group(1), group(2));
    let candidate = |route: &Route, owed_seconds: u64| select::Candidate {
        key: unit_key(route, RELAY),
        group_id: None,
        best_effort: false,
        fetch_until: None,
        owed_seconds,
        position: 0,
        first_until: owed_seconds.saturating_sub(1),
        last_served_at: None,
        due_at: 0,
        route_demoted: false,
        route_due_at: 0,
        relay_unreachable_streak: 0,
        relay_cooldown: None,
        relay_observed_cap: None,
        blocked: false,
        recheck: false,
    };
    let mut memory = select::Memory::default();
    let policy = test_policy();
    // The quiet route's last quantum proved an hour with no events.
    let report = quantum::QuantumReport {
        end: SweepEnd::Finished,
        requests: 1,
        answers: 1,
        rate_limited: false,
        unstaged_bytes: 0,
        fetched_bytes: 0,
        newly_covered_seconds: HOUR,
        proved_seconds: HOUR,
        proved_events: 0,
        events_fetched: 0,
        events_staged: 0,
        delta: HOUR,
        observed_cap: None,
        stop: None,
    };
    memory.settled(
        &candidate(&quiet, HOUR),
        Some(&report),
        Outcome::Advanced,
        0,
        &policy,
    );

    // A month of quiet owes more than a minute of the busy route, which has
    // no rate yet.
    let survey = select::Survey {
        candidates: vec![candidate(&quiet, 30 * DAY), candidate(&busy, 60)],
        rechecks: Vec::new(),
        paused_until: None,
        fenced: BTreeSet::new(),
        held_frames: BTreeSet::new(),
        window: BTreeSet::new(),
        catching_up: BTreeSet::new(),
        probe_due: None,
        epoch_gap_groups: BTreeSet::new(),
    };
    let select::PickMany::Units {
        units: mut picked, ..
    } = select::pick_many(
        survey,
        &mut memory,
        &PriorityHints::default(),
        0,
        true,
        &BTreeSet::new(),
        &BTreeSet::new(),
        1,
        1,
    )
    else {
        panic!("a unit is due");
    };
    let first = picked.pop().unwrap().primary;
    assert_eq!(first.key.route, busy);
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_bounds_caps_reads_by_the_pass_and_shutdown() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    *host.caps_latency.lock().unwrap() = Duration::from_secs(HOUR);
    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let budget = Duration::from_secs(5);

    // A pass ends at its deadline inside the quantum's caps read, with its
    // credit released and nothing charged.
    let (mut runner, handle) = runner_sharing(&host, &credits);
    let started = Instant::now();
    assert_eq!(runner.run_pass(budget).await, PassReport::default());
    assert!(started.elapsed() < 2 * budget);
    assert_eq!(available_credits(&credits), 2);
    assert_eq!(relay.requests(), 0);
    assert!(account.app.recovery_unit(&route, RELAY).unwrap().is_none());

    // Likewise inside a reconnect's caps read, which waits for the next step.
    handle.relay_reconnected(RELAY);
    let started = Instant::now();
    assert_eq!(runner.run_pass(budget).await, PassReport::default());
    assert!(started.elapsed() < 2 * budget);
    assert!(runner.reconnected().contains(RELAY));

    // A shutdown ends either read.
    let stop = |handle: RecoveryRunnerHandle| {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            handle.shutdown();
        })
    };
    let stopping = stop(handle);
    assert!(matches!(runner.step().await, Step::Stopped));
    stopping.await.unwrap();
    assert!(runner.reconnected().contains(RELAY));
    let (mut runner, handle) = runner_sharing(&host, &credits);
    let stopping = stop(handle);
    assert!(matches!(runner.step().await, Step::Stopped));
    stopping.await.unwrap();
    assert_eq!(available_credits(&credits), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_charges_returned_bytes_to_required_units_alone() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    // The required relay stalls on its oldest second, so every reply it sends
    // is discarded and no slice is staged.
    let relay = stalling_relay([1; 32], floor).build();
    // The best-effort relay proves the whole hour.
    let other = ModelRelay::new(OTHER_RELAY, caps(500, true))
        .with_events(every([1; 32], floor + 1, t0, 60))
        .build();
    let routes = vec![RunnerRoute {
        best_effort: vec![OTHER_RELAY.to_owned()],
        ..required(&route, &[RELAY])
    }];
    let host = TestHost::new(&account, &clock, routes, &[&relay, &other]);
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    host.tails.stand(&route, OTHER_RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());
    let usage = || account.app.recovery_account_usage(clock.now()).unwrap();

    let first = ran(runner.step().await);
    assert_eq!(
        (first.key.relay.as_str(), first.outcome),
        (RELAY, Outcome::NoProgress)
    );
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
    let charged = usage().event_bytes;
    assert!(charged > 0, "discarded replies are charged");

    let second = ran(runner.step().await);
    assert_eq!(
        (second.key.relay.as_str(), second.outcome),
        (OTHER_RELAY, Outcome::Advanced)
    );
    assert!(account.app.staged_recovery_total().unwrap().events > 0);
    assert_eq!(usage().event_bytes, charged, "best effort is never charged");
    assert_eq!(usage().attempts, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_leaves_a_slice_owed_while_its_events_route_nowhere() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let events = every([1; 32], floor, t0, 10 * 60);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(events.clone())
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    // The account was just given the relay: its installed subscriptions do
    // not route the group there yet.
    host.unrouted
        .lock()
        .unwrap()
        .extend(events.iter().map(|event| event.id.to_bytes().to_vec()));
    let (mut runner, _handle) = runner(&host, test_policy());
    let usage = || account.app.recovery_account_usage(clock.now()).unwrap();

    // A local failure: the relay is not blamed, and the unit waits out a
    // local hold rather than fetching the same slice again at once.
    assert_eq!(ran(runner.step().await).outcome, Outcome::LocalFailure);
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
    assert!(
        !account.debt(&route, RELAY, t0 - 1).is_empty(),
        "nothing it fetched covers the hour"
    );
    assert!(usage().event_bytes > 0, "its bytes are charged");
    let due = idle(runner.step().await).expect("the unit is retried");

    // Once the subscriptions catch up, the retry stages and covers it.
    host.unrouted.lock().unwrap().clear();
    clock.advance_to(due);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(
        account.app.staged_recovery_total().unwrap().events,
        events.len() as u64
    );
    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
}

#[tokio::test(start_paused = true)]
async fn recovery_runner_charges_what_a_dropped_request_already_read() {
    const READ: u64 = 4096;
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    // The first request reads, then outlasts the quantum: an id fetch whose
    // earlier chunks completed and whose next one never comes back.
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .reading_before_reply(READ)
        .build();
    relay.gate.hold_from(0);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);
    assert_eq!(relay.gate.waiting(), 0, "the deadline dropped the request");
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .event_bytes,
        READ
    );
}

// The paused clock (Tokio allows one only on the current-thread runtime)
// runs the quantum out without the test waiting in real time.
#[tokio::test(start_paused = true)]
async fn recovery_runner_charges_the_reply_a_cut_request_was_reading() {
    const READ: u64 = 4096;
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    // The first request is still reading when the quantum runs out; its
    // relay ends it when interrupted and reports what it read.
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .interruptible(READ)
        .build();
    relay.gate.hold_from(0);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    let started = Instant::now();
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);
    assert!(
        started.elapsed() < RUNNER_QUANTUM + INTERRUPT_GRACE,
        "the interrupted request ended within the grace"
    );
    assert_eq!(relay.gate.waiting(), 0);
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .event_bytes,
        READ
    );
}

// The paused clock (Tokio allows one only on the current-thread runtime)
// keeps the quantum's deadline away while the stop waits for the request.
#[tokio::test(start_paused = true)]
async fn recovery_runner_charges_the_reply_a_stopped_request_was_reading() {
    const READ: u64 = 4096;
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    // The first request is still reading when the runner is stopped, as an
    // explicit caller's cancel stops it; its relay ends it when interrupted
    // and reports what it read.
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .interruptible(READ)
        .build();
    relay.gate.hold_from(0);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());

    let stop = async {
        // Busy, so the paused clock never runs the quantum out first.
        while relay.gate.waiting() == 0 {
            tokio::task::yield_now().await;
        }
        handle.shutdown();
    };
    let (step, ()) = tokio::join!(runner.step(), stop);
    assert_eq!(ran(step).outcome, Outcome::Unanswered);
    assert_eq!(relay.gate.waiting(), 0, "the stop ended the request");
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .event_bytes,
        READ
    );
}

// The paused clock (Tokio allows one only on the current-thread runtime)
// waits out the rate limit and the quantum without the test doing so.
#[tokio::test(start_paused = true)]
async fn recovery_runner_reads_a_cut_retry_after_a_rate_limit_as_rate_limited() {
    const READ: u64 = 4096;
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    // The first request is rate limited; the retry is still reading when the
    // quantum runs out. Its interrupted end is no answer: the rate limit
    // never cleared.
    let relay = stalling_relay([1; 32], floor)
        .rate_limiting_requests(0..1)
        .interruptible(READ)
        .build();
    relay.gate.hold_from(1);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, RecoveryRunnerPolicy::default());

    assert_eq!(ran(runner.step().await).outcome, Outcome::RateLimited);
    assert_eq!(relay.requests(), 2);
    let health = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert!(health.cooldown.is_some(), "the relay cools down");
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .event_bytes,
        READ
    );
}

// A paused clock (Tokio allows one only on the current-thread runtime) lets
// the task's retry timer fire without the test waiting in real time.
#[tokio::test(start_paused = true)]
async fn recovery_runner_task_wakes_on_a_bump_and_at_its_retry_time() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, floor);
    let (runner, handle) = runner(&host, test_policy());
    let task = runner.spawn();

    tokio::time::sleep(Duration::from_secs(HOUR)).await;
    assert_eq!(relay.requests(), 0, "nothing is owed, so the task sleeps");

    // The generation breaks, and whoever sees it bumps the runner.
    host.tails.lapse(&route, RELAY);
    handle.bump();
    let backoff = |step: u32| {
        account
            .app
            .recovery_unit(&route, RELAY)
            .unwrap()
            .is_some_and(|unit| unit.backoff_step == step)
    };
    wait_until("the bumped quantum", WAIT, || backoff(1)).await;
    let first = account.unit(&route, RELAY).last_served_at_seconds.unwrap();

    // It answered without progress; the task wakes at the retry time alone.
    wait_until("the retry", Duration::from_secs(5 * 60), || backoff(2)).await;
    let second = account.unit(&route, RELAY).last_served_at_seconds.unwrap();
    assert!(second >= first + RUNNER_BACKOFF_BASE_SECS);

    handle.shutdown();
    task.await.unwrap();
}

// The account's own wake sender (the routing's) wakes a runner built on it,
// and the spawned task answers a pass until it stops. Paused as above.
#[tokio::test(start_paused = true)]
async fn recovery_runner_task_wakes_on_its_accounts_sender_and_answers_passes() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = stalling_relay([1; 32], floor).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, floor);
    let wake = tokio::sync::watch::channel(0).0;
    let (runner, handle) = RecoveryRunner::waking_on(
        host.clone(),
        test_policy(),
        recovery_credits::private_recovery_credit_pool_for_test(),
        wake.clone(),
    );
    let task = runner.spawn();

    tokio::time::sleep(Duration::from_secs(HOUR)).await;
    assert_eq!(relay.requests(), 0, "nothing is owed, so the task sleeps");
    host.tails.lapse(&route, RELAY);
    wake.send_modify(|bumps| *bumps += 1);
    wait_until("the woken quantum", WAIT, || {
        account
            .app
            .recovery_unit(&route, RELAY)
            .unwrap()
            .is_some_and(|unit| unit.last_served_at_seconds.is_some())
    })
    .await;

    assert!(handle.run_pass(WAIT).await.is_some());
    handle.shutdown();
    task.await.unwrap();
    assert!(
        handle.run_pass(WAIT).await.is_none(),
        "a stopped runner runs no pass"
    );
}

#[test]
fn recovery_runner_classifies_every_sweep_end() {
    use SweepEnd as End;
    let refused = ClosedReason(None);
    let timed_out = End::Unreachable(UnreachableKind::TimedOut);
    let disconnected = End::Unreachable(UnreachableKind::Disconnected);
    let local = Some(SinkStop::Local);
    let stale = Some(SinkStop::StaleMark);
    let gone = Some(SinkStop::WorkerGone);
    let unrouted = Some(SinkStop::Unrouted);
    // (end, answered, last reply rate limited, newly covered, sink stop, still
    // owed)
    let cases = [
        (
            (End::Finished, true, false, 0, None, true),
            Outcome::NoProgress,
        ),
        (
            (End::Finished, true, false, 0, None, false),
            Outcome::NothingOwed,
        ),
        (
            (End::Finished, true, false, 9, None, false),
            Outcome::Advanced,
        ),
        (
            (End::DeadlineReached, false, false, 0, None, true),
            Outcome::Unanswered,
        ),
        (
            (End::DeadlineReached, false, true, 0, None, true),
            Outcome::RateLimited,
        ),
        // Answers before the rate limit do not clear it.
        (
            (End::DeadlineReached, true, true, 0, None, true),
            Outcome::RateLimited,
        ),
        (
            (End::DeadlineReached, true, false, 0, None, true),
            Outcome::NoProgress,
        ),
        (
            (End::DeadlineReached, true, false, 9, None, true),
            Outcome::Advanced,
        ),
        (
            (End::DeadlineReached, true, true, 9, None, true),
            Outcome::Advanced,
        ),
        (
            (End::Cancelled, false, false, 0, None, true),
            Outcome::Unanswered,
        ),
        (
            (End::Cancelled, true, false, 0, None, true),
            Outcome::Unanswered,
        ),
        (
            (End::Cancelled, true, false, 9, None, true),
            Outcome::Advanced,
        ),
        (
            (
                End::SaturatedSecond { second: 7 },
                true,
                false,
                0,
                None,
                true,
            ),
            Outcome::NoProgress,
        ),
        (
            (End::RateLimited, true, true, 0, None, true),
            Outcome::RateLimited,
        ),
        // Progress outranks a relay's later verdict; the next quantum
        // without progress applies it.
        (
            (End::RateLimited, true, true, 9, None, true),
            Outcome::Advanced,
        ),
        (
            (End::Refused(refused), true, false, 0, None, true),
            Outcome::Refused,
        ),
        (
            (timed_out, false, false, 0, None, true),
            Outcome::Unreachable,
        ),
        (
            (disconnected, false, false, 0, None, true),
            Outcome::Unreachable,
        ),
        (
            (End::SinkFailed, true, false, 0, local, true),
            Outcome::LocalFailure,
        ),
        // A local failure outranks progress.
        (
            (End::SinkFailed, true, false, 9, local, true),
            Outcome::LocalFailure,
        ),
        (
            (End::SinkFailed, true, false, 0, stale, true),
            Outcome::Unanswered,
        ),
        (
            (End::SinkFailed, true, false, 9, stale, true),
            Outcome::Advanced,
        ),
        (
            (End::SinkFailed, true, false, 0, gone, true),
            Outcome::Unanswered,
        ),
        // An event no installed subscription routes yet is local too.
        (
            (End::SinkFailed, true, false, 0, unrouted, true),
            Outcome::LocalFailure,
        ),
        (
            (End::SinkFailed, true, false, 9, unrouted, true),
            Outcome::LocalFailure,
        ),
        (
            (End::StoreFailed, true, false, 0, None, true),
            Outcome::LocalFailure,
        ),
        (
            (End::StoreFailed, true, false, 9, None, true),
            Outcome::LocalFailure,
        ),
    ];
    for ((end, answered, rate_limited, newly, stop, still_owed), expected) in cases {
        assert_eq!(
            classify(end, answered, rate_limited, newly, stop, still_owed),
            expected,
            "{end:?}, answered {answered}, rate limited {rate_limited}, newly {newly}, \
             stop {stop:?}, owed {still_owed}"
        );
    }
}

#[test]
fn recovery_runner_policy_holds_the_starting_values() {
    let policy = RecoveryRunnerPolicy::default();
    assert!(
        RUNNER_QUANTUM > RUNNER_REQUEST_TIMEOUT,
        "a cut before any answer is a preemption, never a slow relay"
    );
    assert_eq!(
        (policy.quantum, policy.request_timeout),
        (RUNNER_QUANTUM, RUNNER_REQUEST_TIMEOUT)
    );
    assert_eq!(
        (
            policy.unit.backoff_base_seconds,
            policy.unit.backoff_cap_seconds,
            policy.unit.break_after_no_progress
        ),
        (30, HOUR, 6)
    );
    assert_eq!(
        (
            policy.unit.probe_base_seconds,
            policy.unit.probe_cap_seconds,
            policy.unit.max_broken_probes,
        ),
        (HOUR, 24 * HOUR, 10)
    );
    assert_eq!(
        (
            policy.unit.slow_route_demote_streak,
            policy.unit.slow_route_backoff_streak,
            policy.unit.slow_route_backoff_base_seconds,
            policy.unit.slow_route_backoff_cap_seconds,
            policy.slow_route_low_yield_bytes,
            policy.slow_route_low_yield_max_new_seconds,
            policy.unit.max_route_attempts_per_hour,
            policy.unit.max_route_event_bytes_per_hour,
        ),
        (2, 4, 30, 30 * 60, 1024 * 1024, 60, 600, 128 * 1024 * 1024)
    );
    assert_eq!(
        (
            policy.unit.cooldown_after_unreachable,
            policy.unit.cooldown_base_seconds,
            policy.unit.cooldown_cap_seconds
        ),
        (3, 60, HOUR)
    );
    assert_eq!(
        (
            policy.unit.max_attempts_per_hour,
            policy.unit.max_event_bytes_per_hour
        ),
        (7_200, 256 * 1024 * 1024)
    );
    assert_eq!(
        (
            policy.staging.group_events,
            policy.staging.group_bytes,
            policy.staging.account_bytes
        ),
        (2_048, 8 * 1024 * 1024, 64 * 1024 * 1024)
    );
    assert_eq!(policy.admission_per_turn, 16);
    assert_eq!(policy.fences_per_unit, 8);
    assert_eq!(policy.unit.recheck_interval_seconds, 24 * HOUR);
    assert_eq!(policy.unit.recheck_after_cooldown_seconds, HOUR);
    assert_eq!(policy.unit.recheck_cooldown_skew_seconds, 15 * 60);
    let holds = (1..=8)
        .map(|failures| policy.local_failure_backoff_seconds(failures))
        .collect::<Vec<_>>();
    assert_eq!(holds, [1, 2, 4, 8, 16, 32, 60, 60]);
}

fn ids(events: &[Event]) -> Vec<Vec<u8>> {
    events
        .iter()
        .map(|event| event.id.to_bytes().to_vec())
        .collect()
}

/// For a paused clock: a five-minute slice holds five of these events, and a
/// 4 s request fits twice in a 10 s quantum, so each quantum proves ten
/// minutes. Without NIP-77, so it sweeps where the account holds events.
fn slow_relay(url: &'static str, events: Vec<Event>) -> ModelRelay {
    ModelRelay::new(url, caps(10, false))
        .with_events(events)
        .with_latency(Duration::from_secs(4))
}

fn five_minute_slices() -> RecoveryRunnerPolicy {
    let mut policy = test_policy();
    policy.sweep.initial_delta = 5 * 60;
    policy
}

fn blocked(survey: Survey) -> BTreeMap<String, bool> {
    survey
        .candidates
        .into_iter()
        .map(|candidate| (candidate.key.relay, candidate.blocked))
        .collect()
}

// A paused clock, as above.
#[tokio::test(start_paused = true)]
async fn recovery_runner_admits_nothing_newer_ahead_of_a_laggards_older_commit() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    // An event a minute for an hour, which A swept before. B holds a commit
    // half a minute past minute 25 that A never had.
    let events = every([1; 32], floor, t0, 60);
    let commit = event([1; 32], floor + 25 * 60 + 30);
    let mut held_by_b = events.clone();
    held_by_b.push(commit.clone());
    let a = ModelRelay::new(RELAY, caps(500, true)).build();
    let b = slow_relay(OTHER_RELAY, held_by_b).build();
    account.goal(&route, floor);
    account.swept(&route, RELAY, &events, floor, t0 - 1);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY, OTHER_RELAY])],
        &[&a, &b],
    );
    host.tails.stand(&route, RELAY, t0);
    host.tails.stand(&route, OTHER_RELAY, t0);
    *host.laggard.lock().unwrap() = Some(unit_key(&route, OTHER_RELAY));
    let (mut runner, _handle) = runner(&host, five_minute_slices());

    // B's first quantum proves ten minutes. A's hour waited for it.
    let first = ran(runner.step().await);
    assert_eq!(
        (first.key.relay.as_str(), first.outcome),
        (OTHER_RELAY, Outcome::Advanced)
    );
    assert!(account.admitted().is_empty());
    let reached = account.covered_through(&route, OTHER_RELAY);
    assert!(reached < commit.created_at.as_secs());

    // The next step admits A's events below B's position, and none newer.
    ran(runner.step().await);
    let early = account.admitted();
    assert!(!early.is_empty());
    assert!(early.iter().all(|(at, _)| *at <= reached));

    // B takes six healthy progressing 10-minute deadline-reached quanta to
    // cover the full hour: progressing deadline quanta demote behind smaller
    // groups without inserting sleep backoff, so the loop drains continuously
    // with zero clock jumps.
    while matches!(runner.step().await, Step::Ran(_) | Step::Raced) {}
    let behind = host.behind.lock().unwrap().clone();
    assert!(
        behind
            .iter()
            .all(|(at, owed)| owed.is_none_or(|owed| *at < owed)),
        "an event went in ahead of history B still owed"
    );
    assert!(behind.iter().any(|(_, owed)| owed.is_some()));
    let mut all = events
        .iter()
        .chain([&commit])
        .map(|event| (event.created_at.as_secs(), event.id.to_bytes().to_vec()))
        .collect::<Vec<_>>();
    all.sort();
    assert_eq!(account.admitted(), all, "oldest first, the commit in place");
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_fence_waits_for_fetched_history_admission() {
    let account = account();
    let clock = Clock::new();
    let now = clock.now();
    let (capture, empty) = (group(1), group(2));
    for route in [&capture, &empty] {
        account.goal(route, now - 100);
    }
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&capture, &[RELAY]), required(&empty, &[RELAY])],
        &[&relay],
    );
    for route in [&capture, &empty] {
        host.tails.stand(route, RELAY, now);
    }
    host.set_counts(vec![
        LiveCount {
            routes: vec![capture.clone()],
            relay: RELAY.into(),
            since: now - 100,
            oldest_seen: Some(now - 50),
        },
        LiveCount {
            routes: vec![empty.clone()],
            relay: RELAY.into(),
            since: now - 100,
            oldest_seen: None,
        },
    ]);
    let (mut owner, _) = runner(&host, test_policy());
    owner
        .admit(None)
        .await
        .unwrap_or_else(|_| panic!("admission stopped"));
    assert_eq!(
        account.fences(),
        vec![(capture.clone(), RELAY.into(), range(now - 100, now - 50))]
    );
    let older = event([1; 32], now - 90);
    account.swept(&capture, RELAY, &[older], now - 100, now - 1);
    account.swept(
        &empty,
        RELAY,
        &[event([2; 32], now - 90)],
        now - 100,
        now - 1,
    );
    host.set_counts(Vec::new()); // A restart forgets counts, not durable capture or staging.
    assert_eq!(
        host.fences().await,
        vec![(vec![capture.clone()], now - 90)],
        "coverage proves fetching, not admission; an empty count still must not fence"
    );
    owner
        .admit(None)
        .await
        .unwrap_or_else(|_| panic!("admission stopped"));
    assert_eq!(account.admitted_events(), 2);
    assert!(
        host.fences().await.is_empty(),
        "seen staging retires the capture fence"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_fences_live_frames_below_a_non_empty_count_alone() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (fenced, quiet) = (group(1), group(2));
    let floor = t0 - HOUR;
    // One live REQ per relay, from `since`, requested at `requested`. A's sent
    // nothing; B's oldest event came at `oldest`, which proves what follows.
    let since = t0 - 30 * 60;
    let oldest = t0 - 25 * 60;
    let requested = t0 - 20 * 60;
    let a = ModelRelay::new(RELAY, caps(500, true)).build();
    let b = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    for route in [&fenced, &quiet] {
        account.goal(route, floor);
    }
    account.live_boundary(&fenced, RELAY, floor, since - 1);
    account.live_boundary(&fenced, OTHER_RELAY, floor, since - 1);
    account.live_boundary(&fenced, OTHER_RELAY, oldest + 1, requested - 1);
    // The quiet group's earlier REQ proved five minutes more, so it owes less.
    account.live_boundary(&quiet, RELAY, floor, since + 5 * 60 - 1);
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&fenced, &[RELAY, OTHER_RELAY]),
            required(&quiet, &[RELAY]),
        ],
        &[&a, &b],
    );
    for (route, relay) in [(&fenced, RELAY), (&fenced, OTHER_RELAY), (&quiet, RELAY)] {
        host.tails.stand(route, relay, requested);
    }
    host.set_counts(vec![
        LiveCount {
            routes: vec![fenced.clone(), quiet.clone()],
            relay: RELAY.to_owned(),
            since,
            oldest_seen: None,
        },
        LiveCount {
            routes: vec![fenced.clone()],
            relay: OTHER_RELAY.to_owned(),
            since,
            oldest_seen: Some(oldest),
        },
    ]);

    // The empty count's range is owed in both groups and holds nothing. B's
    // capture holds the fenced group's frames from `since` on.
    assert_eq!(
        account.debt(&quiet, RELAY, requested - 1),
        vec![range(since + 5 * 60, requested - 1)]
    );
    assert_eq!(
        account.debt(&fenced, RELAY, requested - 1),
        vec![range(since, requested - 1)]
    );
    assert_eq!(host.fences().await, vec![(vec![fenced.clone()], since)]);
    assert_eq!(
        host.survey(test_policy()).await.fenced,
        BTreeSet::from([fenced.clone()])
    );

    // An admission turn keeps B's capture, so a restart, which forgets the
    // counts, still holds the frames.
    let (mut runner, _handle) = runner(&host, test_policy());
    assert!(matches!(
        runner.admit(None).await,
        Ok(Drained { due: None, .. })
    ));
    assert_eq!(
        account.fences(),
        vec![(fenced.clone(), OTHER_RELAY.to_owned(), range(since, oldest))]
    );
    host.set_counts(Vec::new());
    assert_eq!(host.fences().await, vec![(vec![fenced.clone()], since)]);

    // The held group goes first, although the quiet one owes less.
    let first = ran(runner.step().await);
    assert_eq!(
        (&first.key.route, first.key.relay.as_str()),
        (&fenced, RELAY)
    );

    // B cannot be reached: it leaves the frontier and, while A still serves
    // the group, stops fencing, but keeps its capture.
    b.set_reachable(false);
    let second = ran(runner.step().await);
    assert_eq!(
        (&second.key.route, second.key.relay.as_str(), second.outcome),
        (&fenced, OTHER_RELAY, Outcome::Unreachable)
    );
    assert!(host.fences().await.is_empty());
    assert_eq!(account.fences().len(), 1);

    // Back, it sweeps the capture, and the fence is gone for good.
    b.set_reachable(true);
    clock.advance(RUNNER_UNREACHABLE_RETRY_SECS);
    run_until_idle(&mut runner, 10).await;
    assert!(account.debt(&fenced, OTHER_RELAY, requested - 1).is_empty());
    assert!(account.debt(&quiet, RELAY, requested - 1).is_empty());
    assert!(account.fences().is_empty());
    assert!(host.fences().await.is_empty());
}

/// One group on A and B. A's live REQ counted nothing from `since`; B's
/// oldest event came at `oldest`, so B's capture holds the group's frames
/// from `since`. Times are minutes before now.
struct TwoSources {
    account: Account,
    clock: Clock,
    route: Route,
    a: Arc<ModelRelay>,
    b: Arc<ModelRelay>,
    host: Arc<TestHost>,
    since: u64,
}

impl TwoSources {
    fn new() -> Self {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let route = group(1);
        let floor = t0 - HOUR;
        let since = t0 - 30 * 60;
        let oldest = t0 - 25 * 60;
        let requested = t0 - 20 * 60;
        let a = ModelRelay::new(RELAY, caps(500, true)).build();
        let b = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
        account.goal(&route, floor);
        account.live_boundary(&route, RELAY, floor, since - 1);
        account.live_boundary(&route, OTHER_RELAY, floor, since - 1);
        account.live_boundary(&route, OTHER_RELAY, oldest + 1, requested - 1);
        let host = TestHost::new(
            &account,
            &clock,
            vec![required(&route, &[RELAY, OTHER_RELAY])],
            &[&a, &b],
        );
        for relay in [RELAY, OTHER_RELAY] {
            host.tails.stand(&route, relay, requested);
        }
        host.set_counts(
            [(RELAY, None), (OTHER_RELAY, Some(oldest))]
                .into_iter()
                .map(|(relay, oldest_seen)| LiveCount {
                    routes: vec![route.clone()],
                    relay: relay.to_owned(),
                    since,
                    oldest_seen,
                })
                .collect(),
        );
        Self {
            account,
            clock,
            route,
            a,
            b,
            host,
            since,
        }
    }

    fn held(&self) -> Vec<(Vec<Route>, u64)> {
        vec![(vec![self.route.clone()], self.since)]
    }

    /// Settle a quantum on `relay` with `outcome`, stopped or not on the
    /// first second the relay owes because the relay cannot prove it.
    fn settle(&self, relay: &str, outcome: Outcome, saturated: bool) -> RecoveryUnit {
        let first_owed = self
            .account
            .debt(&self.route, relay, self.clock.now())
            .first()
            .map(|range| range.since_seconds);
        self.account
            .app
            .settle_recovery_unit_saturated(
                &self.route,
                relay,
                outcome,
                first_owed.filter(|_| saturated),
                &test_policy().unit,
                self.clock.now(),
            )
            .unwrap()
    }
}

/// A group none of whose sources serves it keeps its fence while a relay
/// that owes it may still return its history: through unreachable spells and
/// answers cut short. Opening live frames ahead of that history can put it
/// past the ratchet's out-of-order window. A relay stopped on a second it
/// cannot prove gives nothing more by being asked again, and a broken unit's
/// debt is parked, so once neither relay pursues its debt, the frames go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_keeps_a_stranded_groups_fence_while_its_relays_may_return_history() {
    let case = TwoSources::new();
    let policy = test_policy();
    let (mut runner, _handle) = runner(&case.host, policy);
    assert!(matches!(
        runner.admit(None).await,
        Ok(Drained { due: None, .. })
    ));
    assert_eq!(case.host.fences().await, case.held());

    // Neither relay can be reached. With no source left to serve the group,
    // B's capture still holds its frames, and the runner still serves it
    // first.
    case.a.set_reachable(false);
    case.b.set_reachable(false);
    for _ in 0..2 {
        assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    }
    assert_eq!(case.host.fences().await, case.held());
    assert_eq!(
        case.host.survey(policy).await.fenced,
        BTreeSet::from([case.route.clone()])
    );

    // Both answer, but each answer is cut short before proving anything: the
    // next attempt may return the history. Still held.
    for relay in [RELAY, OTHER_RELAY] {
        case.settle(relay, Outcome::NoProgress, false);
    }
    assert_eq!(case.host.fences().await, case.held());

    // A stops on a second it cannot prove; B, whose capture fences, still
    // pursues its debt.
    let a = case.settle(RELAY, Outcome::NoProgress, true);
    assert!(a.saturated_second.is_some());
    assert_eq!(case.host.fences().await, case.held());

    // B breaks, and nothing holds the frames.
    while !matches!(
        case.settle(OTHER_RELAY, Outcome::NoProgress, false).state,
        RecoveryUnitState::Broken(_)
    ) {
        assert_eq!(case.host.fences().await, case.held());
    }
    assert!(case.host.fences().await.is_empty());
}

/// A relay that stopped on a second it cannot prove leaves the frontier
/// even when its quantum advanced first, so a group whose relays all did is
/// let go in the same pass: holding it would only wait for the units to
/// break. Once that second is proven another way, the relay owes history it
/// can return again, and its capture fences once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_lets_a_group_go_once_its_relays_stop_on_unprovable_seconds() {
    let case = TwoSources::new();
    let (mut runner, _handle) = runner(&case.host, test_policy());
    assert!(matches!(
        runner.admit(None).await,
        Ok(Drained { due: None, .. })
    ));
    assert!(
        case.settle(RELAY, Outcome::Advanced, true)
            .saturated_second
            .is_some()
    );
    assert!(
        case.settle(OTHER_RELAY, Outcome::Advanced, false)
            .saturated_second
            .is_none()
    );
    assert_eq!(case.host.fences().await, case.held(), "B still serves");

    assert!(
        case.settle(OTHER_RELAY, Outcome::Advanced, true)
            .saturated_second
            .is_some()
    );
    assert!(case.host.fences().await.is_empty());

    case.account
        .live_boundary(&case.route, OTHER_RELAY, case.since, case.since);
    assert_eq!(
        case.host.fences().await,
        vec![(vec![case.route.clone()], case.since + 1)]
    );
}

/// A wake-collection runner fetches what its live input waits on: every route
/// of the group whose frames a fence holds, including a retained route whose
/// older debt no capture covers but whose position holds the group's shared
/// frontier, so the captured history is admitted and the frames released.
/// Another group's debt waits for an Advance process or an explicit repair.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_fetches_only_held_groups_in_a_wake_collection_process() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (held, retained, quiet) = (group(1), group(3), group(2));
    let floor = t0 - HOUR;
    let since = t0 - 30 * 60;
    let oldest = t0 - 25 * 60;
    let requested = t0 - 20 * 60;
    let captured = since + 60;
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![event([1; 32], captured)])
        .build();
    for route in [&held, &retained, &quiet] {
        account.goal(route, floor);
    }
    account.live_boundary(&held, RELAY, floor, since - 1);
    account.live_boundary(&held, RELAY, oldest + 1, requested - 1);
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            shared(&held, &[RELAY]),
            shared(&retained, &[RELAY]),
            required(&quiet, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&held, &retained] {
        host.tails.stand(route, RELAY, requested);
    }
    host.set_counts(vec![LiveCount {
        routes: vec![held.clone()],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(oldest),
    }]);
    host.set_held_frames(BTreeSet::from([held.clone()]));
    let policy = RecoveryRunnerPolicy {
        wake_scope: WakeScope::HeldFramesOnly,
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&host, policy);
    assert_eq!(
        host.fences().await,
        vec![(vec![held.clone(), retained.clone()], since)]
    );
    run_until_idle(&mut runner, 20).await;
    assert!(account.debt(&held, RELAY, requested - 1).is_empty());
    assert!(account.debt(&retained, RELAY, requested - 1).is_empty());
    assert_eq!(account.admitted_events(), 1);
    assert!(host.fences().await.is_empty());
    assert_eq!(
        account
            .debt(&quiet, RELAY, t0)
            .first()
            .map(|owed| owed.since_seconds),
        Some(floor)
    );
}

/// A source with nothing left to fetch still serves its group, whatever its
/// last answer, so a failed peer's capture fences nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_lets_a_failed_source_go_while_a_peer_owes_nothing() {
    let case = TwoSources::new();
    let (mut runner, _handle) = runner(&case.host, test_policy());
    case.b.set_reachable(false);
    run_until_idle(&mut runner, 10).await;
    assert!(
        case.account
            .debt(&case.route, RELAY, case.since + 10 * 60 - 1)
            .is_empty()
    );
    assert!(case.host.fences().await.is_empty());

    case.settle(RELAY, Outcome::NoProgress, true);
    assert!(case.host.fences().await.is_empty());
}

/// Two generations of one relay's live REQ, each with a non-empty count, and
/// between their captures history the relay owes that no count left
/// unproven. Times are minutes before now.
struct TwoCaptures {
    account: Account,
    route: Route,
    host: Arc<TestHost>,
    first: RecoveryCoverageRange,
    /// The owed history between the captures starts here.
    between: u64,
    second: RecoveryCoverageRange,
}

impl TwoCaptures {
    fn new(clock: &Clock) -> Self {
        let account = account();
        let t0 = clock.now();
        let route = group(1);
        let at = |minutes: u64| t0 - minutes * 60;
        let first = range(at(50), at(45));
        let second = range(at(30), at(25));
        let between = at(40);
        let b = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
        account.goal(&route, t0 - HOUR);
        account.live_boundary(&route, OTHER_RELAY, t0 - HOUR, first.since_seconds - 1);
        // Each generation's boundary proves from after its oldest event to its
        // request; the second REQ's `since` is past the first's request.
        account.live_boundary(&route, OTHER_RELAY, first.until_seconds + 1, between - 1);
        account.live_boundary(&route, OTHER_RELAY, second.until_seconds + 1, at(20) - 1);
        let host = TestHost::new(
            &account,
            clock,
            vec![required(&route, &[OTHER_RELAY])],
            &[&b],
        );
        host.tails.stand(&route, OTHER_RELAY, at(20));
        Self {
            account,
            route,
            host,
            first,
            between,
            second,
        }
    }

    fn count(&self, capture: RecoveryCoverageRange) -> LiveCount {
        LiveCount {
            routes: vec![self.route.clone()],
            relay: OTHER_RELAY.to_owned(),
            since: capture.since_seconds,
            oldest_seen: Some(capture.until_seconds),
        }
    }

    /// Admit with each generation's count in turn, then restart, which
    /// forgets the counts.
    async fn admit_both_then_restart(&self, runner: &mut RecoveryRunner<TestHost>) {
        for capture in [self.first, self.second] {
            self.host.set_counts(vec![self.count(capture)]);
            assert!(matches!(
                runner.admit(None).await,
                Ok(Drained { due: None, .. })
            ));
        }
        self.host.set_counts(Vec::new());
    }

    fn kept(
        &self,
        ranges: &[RecoveryCoverageRange],
    ) -> Vec<(Route, String, RecoveryCoverageRange)> {
        ranges
            .iter()
            .map(|range| (self.route.clone(), OTHER_RELAY.to_owned(), *range))
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_keeps_every_owed_capture_across_a_restart() {
    let clock = Clock::new();
    let case = TwoCaptures::new(&clock);
    let (mut runner, _handle) = runner(&case.host, test_policy());
    case.admit_both_then_restart(&mut runner).await;
    assert_eq!(case.account.fences(), case.kept(&[case.first, case.second]));
    let held = |release_before| vec![(vec![case.route.clone()], release_before)];
    assert_eq!(case.host.fences().await, held(case.first.since_seconds));

    // The older capture is swept; the newer one still holds the frames from
    // its own start, not from the owed history between them.
    let (since, until) = (case.first.since_seconds, case.first.until_seconds);
    case.account
        .swept(&case.route, OTHER_RELAY, &[], since, until);
    assert_eq!(
        case.account
            .debt(&case.route, OTHER_RELAY, case.second.until_seconds)
            .first()
            .map(|owed| owed.since_seconds),
        Some(case.between)
    );
    assert_eq!(case.host.fences().await, held(case.second.since_seconds));
    assert!(matches!(
        runner.admit(None).await,
        Ok(Drained { due: None, .. })
    ));
    assert_eq!(case.account.fences(), case.kept(&[case.second]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_joins_the_newest_captures_past_its_bound() {
    let clock = Clock::new();
    let case = TwoCaptures::new(&clock);
    let policy = RecoveryRunnerPolicy {
        fences_per_unit: 1,
        ..test_policy()
    };
    let (mut runner, _handle) = runner(&case.host, policy);
    case.admit_both_then_restart(&mut runner).await;
    let joined = range(case.first.since_seconds, case.second.until_seconds);
    assert_eq!(case.account.fences(), case.kept(&[joined]));

    // Joined, it fences more, never less: the owed history between the
    // captures holds the frames too once the older capture is swept.
    let (since, until) = (case.first.since_seconds, case.first.until_seconds);
    case.account
        .swept(&case.route, OTHER_RELAY, &[], since, until);
    assert_eq!(
        case.host.fences().await,
        vec![(vec![case.route.clone()], case.between)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_never_fences_an_idle_connected_account_for_its_own_tail() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .checking(&account)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    // As for the idle account above: the live REQ opened an hour ago, its
    // EOSE proved the day before, and its tail has stood since. The stored
    // events it sent lie inside that tail; another REQ sent nothing.
    let opened = t0 - HOUR;
    account.goal(&route, t0 - DAY);
    account.live_boundary(&route, RELAY, t0 - DAY, opened - 1);
    host.tails.stand(&route, RELAY, opened);
    let count = |oldest_seen| LiveCount {
        routes: vec![route.clone()],
        relay: RELAY.to_owned(),
        since: opened,
        oldest_seen,
    };
    host.set_counts(vec![count(Some(opened + 5 * 60)), count(None)]);
    let (mut runner, _handle) = runner(&host, test_policy());

    for _ in 0..3 {
        assert_eq!(idle(runner.step().await), None);
        assert!(host.fences().await.is_empty());
        assert!(host.survey(test_policy()).await.fenced.is_empty());
        clock.advance(10 * 60);
    }

    assert!(relay.queries().is_empty());
    assert!(
        account.app.recovery_unit(&route, RELAY).unwrap().is_none(),
        "no unit was touched, and none keeps a fence"
    );
}

// A paused clock, as above.
#[tokio::test(start_paused = true)]
async fn recovery_runner_holds_a_full_relay_back_until_the_laggard_advances_or_leaves() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let events = every([1; 32], floor, t0, 60);
    let a = slow_relay(RELAY, events.clone()).build();
    let b = slow_relay(OTHER_RELAY, events).build();
    account.goal(&route, floor);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY, OTHER_RELAY])],
        &[&a, &b],
    );
    host.tails.stand(&route, RELAY, t0);
    host.tails.stand(&route, OTHER_RELAY, t0);
    // Five staged events fill one relay's share of the group.
    let mut policy = five_minute_slices();
    policy.staging.group_events = 5;
    let (mut runner, _handle) = runner(&host, policy);
    let routes = [route.clone()];
    let only = |relay: &str, held: bool| {
        BTreeMap::from([
            (RELAY.to_owned(), relay == RELAY && held),
            (OTHER_RELAY.to_owned(), relay == OTHER_RELAY && held),
        ])
    };

    // A goes first and stages ten events past B, which owes from the floor.
    let first = ran(runner.step().await);
    assert_eq!(
        (first.key.relay.as_str(), first.outcome),
        (RELAY, Outcome::Advanced)
    );
    assert_eq!(account.staged_from(&routes, RELAY), 10);
    assert_eq!(blocked(host.survey(policy).await), only(RELAY, true));

    // So the runner serves B rather than wait on A. Once B reaches A's
    // position, both hold the frontier and A is eligible again.
    let second = ran(runner.step().await);
    assert_eq!(
        (second.key.relay.as_str(), second.outcome),
        (OTHER_RELAY, Outcome::Advanced)
    );
    assert_eq!(blocked(host.survey(policy).await), only(RELAY, false));

    // The next step admits A's events and runs A ahead again.
    let third = ran(runner.step().await);
    assert_eq!(third.key.relay, RELAY);
    assert_eq!(account.admitted_events(), 10);
    assert_eq!(account.staged_from(&routes, RELAY), 10);
    assert_eq!(blocked(host.survey(policy).await), only(RELAY, true));

    // B cannot be reached: it leaves the frontier, so A holds it, full or
    // not, and runs.
    b.set_reachable(false);
    let fourth = ran(runner.step().await);
    assert_eq!(
        (fourth.key.relay.as_str(), fourth.outcome),
        (OTHER_RELAY, Outcome::Unreachable)
    );
    assert_eq!(blocked(host.survey(policy).await), only(RELAY, false));
    let fifth = ran(runner.step().await);
    assert_eq!(fifth.key.relay, RELAY);
    // What A staged past B went in as late input.
    assert_eq!(account.admitted_events(), 20);
}

/// As above, a laggard leaves the frontier once its last quantum made no
/// progress or was refused, and while its relay cools down; the full relay
/// ahead of it is then eligible.
#[tokio::test(start_paused = true)]
async fn recovery_runner_stops_waiting_on_a_laggard_without_progress_refused_or_cooling_down() {
    for outcome in [Outcome::NoProgress, Outcome::Refused, Outcome::RateLimited] {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let route = group(1);
        let floor = t0 - HOUR;
        let events = every([1; 32], floor, t0, 60);
        let a = slow_relay(RELAY, events.clone()).build();
        let b = slow_relay(OTHER_RELAY, events).build();
        account.goal(&route, floor);
        let host = TestHost::new(
            &account,
            &clock,
            vec![required(&route, &[RELAY, OTHER_RELAY])],
            &[&a, &b],
        );
        host.tails.stand(&route, RELAY, t0);
        host.tails.stand(&route, OTHER_RELAY, t0);
        let mut policy = five_minute_slices();
        policy.staging.group_events = 5;
        let (mut runner, _handle) = runner(&host, policy);

        // A goes first, stages past B and waits on it.
        assert_eq!(ran(runner.step().await).key.relay, RELAY);
        assert_eq!(blocked(host.survey(policy).await).get(RELAY), Some(&true));

        account
            .app
            .settle_recovery_unit(&route, OTHER_RELAY, outcome, &policy.unit, clock.now())
            .unwrap();
        assert_eq!(
            blocked(host.survey(policy).await).get(RELAY),
            Some(&false),
            "B still holds the frontier after {outcome:?}"
        );
        if outcome == Outcome::Refused {
            // A loss above A's coverage earns B's park a probe, so B owes
            // from the floor again; broken, it still stays off the frontier.
            let reached = account.covered_through(&route, RELAY);
            account
                .app
                .uncover_recovery_coverage(
                    std::slice::from_ref(&route),
                    reached + 1,
                    storage_sqlite::CopyFloorReason::Loss,
                )
                .unwrap();
            assert!(account.unit(&route, OTHER_RELAY).probe);
            assert_eq!(
                account.debt(&route, OTHER_RELAY, t0 - 1)[0].since_seconds,
                floor
            );
            assert_eq!(
                blocked(host.survey(policy).await).get(RELAY),
                Some(&false),
                "a probing broken unit holds the frontier"
            );
        }
    }
}

/// A route of the MLS group with id `[9; 16]`.
fn shared(route: &Route, relays: &[&str]) -> RunnerRoute {
    RunnerRoute {
        group_id: Some(vec![9; 16]),
        ..required(route, relays)
    }
}

// A paused clock, as above.
#[tokio::test(start_paused = true)]
async fn recovery_runner_shares_one_frontier_across_a_groups_routes() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (current, retained) = (group(1), group(2));
    let floor = t0 - HOUR;
    let half = t0 - 30 * 60;
    // An event every two minutes on each route. A swept the retained route's
    // hour and the first half of the current one's; B, which the retained
    // route alone requires, owes its hour.
    let current_events = every([1; 32], floor, t0, 120);
    let retained_events = every([2; 32], floor, t0, 120);
    let first_half = current_events
        .iter()
        .filter(|event| event.created_at.as_secs() < half)
        .cloned()
        .collect::<Vec<_>>();
    let a = ModelRelay::new(RELAY, caps(500, true))
        .with_events(
            current_events
                .iter()
                .chain(&retained_events)
                .cloned()
                .collect(),
        )
        .build();
    let b = slow_relay(OTHER_RELAY, retained_events.clone()).build();
    for route in [&current, &retained] {
        account.goal(route, floor);
    }
    account.swept(&retained, RELAY, &retained_events, floor, t0 - 1);
    account.swept(&current, RELAY, &first_half, floor, half - 1);
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            shared(&current, &[RELAY]),
            shared(&retained, &[RELAY, OTHER_RELAY]),
        ],
        &[&a, &b],
    );
    for (route, relay) in [
        (&current, RELAY),
        (&retained, RELAY),
        (&retained, OTHER_RELAY),
    ] {
        host.tails.stand(route, relay, t0);
    }
    *host.laggard.lock().unwrap() = Some(unit_key(&retained, OTHER_RELAY));
    // A holds 15 events on the current route and 30 on the retained one:
    // each under the group's share, together over it.
    let mut policy = five_minute_slices();
    policy.staging.group_events = 40;
    assert_eq!(
        account.staged_from(std::slice::from_ref(&current), RELAY),
        15
    );
    assert_eq!(
        account.staged_from(std::slice::from_ref(&retained), RELAY),
        30
    );
    assert_eq!(
        blocked(host.survey(policy).await),
        BTreeMap::from([(RELAY.to_owned(), true), (OTHER_RELAY.to_owned(), false)])
    );

    // B's frontier on the retained route holds back what A staged on the
    // current one too.
    let (mut runner, _handle) = runner(&host, policy);
    let first = ran(runner.step().await);
    assert_eq!(
        (&first.key.route, first.key.relay.as_str()),
        (&retained, OTHER_RELAY)
    );
    assert!(account.admitted().is_empty());

    run_until_idle(&mut runner, 30).await;
    let behind = host.behind.lock().unwrap().clone();
    assert!(
        behind
            .iter()
            .all(|(at, owed)| owed.is_none_or(|owed| *at < owed)),
        "an event went in ahead of history B still owed"
    );
    assert!(behind.iter().any(|(_, owed)| owed.is_some()));
    assert_eq!(account.admitted_events(), 60);
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_gives_back_what_an_unlisted_route_staged() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (gone, listed) = (group(1), group(2));
    let floor = t0 - HOUR;
    let events = every([1; 32], floor, t0, 10 * 60);
    let a = ModelRelay::new(RELAY, caps(500, true)).build();
    let b = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    for route in [&gone, &listed] {
        account.goal(route, floor);
    }
    // A staged an hour on a route the runner no longer lists, and is ahead
    // of B on the one it does.
    account.swept(&gone, RELAY, &events, floor, t0 - 1);
    account.swept(&listed, RELAY, &[], floor, t0 - 30 * 60);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&listed, &[RELAY, OTHER_RELAY])],
        &[&a, &b],
    );
    for relay in [RELAY, OTHER_RELAY] {
        host.tails.stand(&listed, relay, t0);
    }
    let mut policy = test_policy();
    policy.staging.account_bytes = 1;
    assert_eq!(account.staged_from(std::slice::from_ref(&gone), RELAY), 6);
    assert_eq!(
        blocked(host.survey(policy).await).get(RELAY),
        Some(&true),
        "the unlisted route's rows fill the account"
    );

    // Admission gives them back, owed again on their route, so they hold
    // nothing.
    let (mut runner, _handle) = runner(&host, policy);
    assert!(matches!(
        runner.admit(None).await,
        Ok(Drained { due: None, .. })
    ));
    assert!(account.admitted().is_empty());
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
    assert!(!account.debt(&gone, RELAY, t0 - 1).is_empty());
    assert_eq!(blocked(host.survey(policy).await).get(RELAY), Some(&false));
}

/// A group whose copy froze after a sweep staged its history ingests none of
/// it: admission gives it back, owed again, so it holds no bound either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_gives_back_what_a_suspended_group_staged() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (frozen, other) = (group(1), group(2));
    let floor = t0 - HOUR;
    let events = every([1; 32], floor, t0, 10 * 60);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    for route in [&frozen, &other] {
        account.goal(route, floor);
    }
    account.swept(&frozen, RELAY, &events, floor, t0 - 1);
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            RunnerRoute {
                unrecoverable: true,
                ..required(&frozen, &[RELAY])
            },
            required(&other, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&frozen, &other] {
        host.tails.stand(route, RELAY, t0);
    }
    let mut policy = test_policy();
    policy.staging.account_bytes = 1;
    assert_eq!(account.staged_from(std::slice::from_ref(&frozen), RELAY), 6);

    let (mut runner, _handle) = runner(&host, policy);
    assert!(matches!(
        runner.admit(None).await,
        Ok(Drained { due: None, .. })
    ));
    assert!(
        account.admitted().is_empty(),
        "nothing enters the frozen copy"
    );
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
    assert!(!account.debt(&frozen, RELAY, t0 - 1).is_empty());
    assert_eq!(
        blocked(host.survey(policy).await).get(RELAY),
        Some(&false),
        "the other group is not held back by the frozen one's rows"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_holds_a_group_behind_an_event_the_engine_kept_no_trace_of() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (stuck, other) = (group(1), group(2));
    let floor = t0 - HOUR;
    // Both groups' hours were swept and staged already.
    let stuck_events = every([1; 32], floor, t0, 10 * 60);
    let other_events = every([2; 32], floor, t0, 10 * 60);
    for (route, events) in [(&stuck, &stuck_events), (&other, &other_events)] {
        account.goal(route, floor);
        account.swept(route, RELAY, events, floor, t0 - 1);
    }
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&stuck, &[RELAY]), required(&other, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&stuck, RELAY, t0);
    host.tails.stand(&other, RELAY, t0);
    // For now the engine refuses the stuck group's third event.
    host.no_trace
        .lock()
        .unwrap()
        .insert(stuck_events[2].id.to_bytes().to_vec());
    let (mut runner, _handle) = runner(&host, test_policy());
    let admitted = || {
        account
            .admitted()
            .into_iter()
            .map(|(_, event_id)| event_id)
            .collect::<Vec<_>>()
    };

    // The other group goes in whole, the stuck one up to the refused event.
    // That event stays staged, and its group waits behind it.
    let due = idle(runner.step().await).expect("the stuck group is retried");
    let s = ids(&stuck_events);
    let o = ids(&other_events);
    let mut first = vec![s[0].clone(), o[0].clone(), s[1].clone(), o[1].clone()];
    first.extend_from_slice(&o[2..]);
    assert_eq!(admitted(), first);
    assert_eq!(account.staged_from(std::slice::from_ref(&stuck), RELAY), 4);

    // Once the engine takes it, the rest of its group follows in order.
    host.no_trace.lock().unwrap().clear();
    clock.advance_to(due);
    assert_eq!(idle(runner.step().await), None);
    first.extend_from_slice(&s[2..]);
    assert_eq!(admitted(), first);
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
}

/// The engine refuses an event for its group's resources only once it could
/// not open it under any key the group holds, so nothing newer of its group
/// can be opened out of order past it. Holding the group behind it would hold
/// the group's fetches and live frames, and with them the account's cursor,
/// until the group's deferred input drained, which a group whose epoch does
/// not move never does. Admission lets it go instead, still covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_lets_go_of_an_event_refused_for_its_groups_resources() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let events = every([1; 32], floor, t0, 10 * 60);
    account.goal(&route, floor);
    account.swept(&route, RELAY, &events, floor, t0 - 1);
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&route, RELAY, t0);
    // A live REQ's capture spans the staged hour, so its frames wait on it.
    host.set_counts(vec![LiveCount {
        routes: vec![route.clone()],
        relay: RELAY.to_owned(),
        since: floor,
        oldest_seen: Some(t0 - 1),
    }]);
    assert_eq!(host.fences().await, vec![(vec![route.clone()], floor)]);
    host.refused
        .lock()
        .unwrap()
        .insert(events[2].id.to_bytes().to_vec());
    let (mut runner, _handle) = runner(&host, test_policy());
    let reached = account.covered_through(&route, RELAY);

    // Every other event goes in, in order, and nothing is held for a retry.
    assert_eq!(idle(runner.step().await), None);
    let mut expected = ids(&events);
    expected.remove(2);
    assert_eq!(
        account
            .admitted()
            .into_iter()
            .map(|(_, event_id)| event_id)
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(account.app.staged_recovery_total().unwrap().events, 0);
    assert_eq!(account.covered_through(&route, RELAY), reached);
    assert!(host.fences().await.is_empty(), "the live frames go");
}

// A paused clock, as above.
#[tokio::test(start_paused = true)]
async fn recovery_runner_fetches_nothing_for_a_group_held_behind_an_untraced_event() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let events = every([1; 32], floor, t0, 60);
    let relay = slow_relay(RELAY, events.clone()).build();
    account.goal(&route, floor);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&route, RELAY, t0);
    // For now the engine refuses the group's second event.
    host.no_trace
        .lock()
        .unwrap()
        .insert(events[1].id.to_bytes().to_vec());
    let (mut runner, _handle) = runner(&host, five_minute_slices());
    let routes = [route.clone()];

    let first = ran(runner.step().await);
    assert_eq!(first.outcome, Outcome::Advanced);
    let staged = account.staged_from(&routes, RELAY);
    let reached = account.covered_through(&route, RELAY);

    // The next step admits the first event and holds the group behind the
    // second. Nothing more is fetched for it while it cannot drain, though
    // its relay holds the frontier and owes the rest of the hour: not at the
    // hold's end, when admission retries first, and not when admission's own
    // turns outlast the hold, which then still stands for the step's survey.
    let queries = relay.queries().len();
    let due = idle(runner.step().await).expect("the held group is retried");
    clock.advance_to(due - 1);
    assert_eq!(idle(runner.step().await), Some(due));
    host.debt_turn_seconds.store(5, Ordering::SeqCst);
    for _ in 0..3 {
        let due = idle(runner.step().await).expect("the held group is retried");
        clock.advance_to(due);
    }
    host.debt_turn_seconds.store(0, Ordering::SeqCst);
    assert_eq!(relay.queries().len(), queries);
    assert_eq!(account.admitted_events(), 1);
    assert_eq!(account.staged_from(&routes, RELAY), staged - 1);
    assert_eq!(account.covered_through(&route, RELAY), reached);

    // Once the engine takes it, the group drains and the sweep goes on.
    host.no_trace.lock().unwrap().clear();
    let resumed = ran(runner.step().await);
    assert_eq!(
        (resumed.key.relay.as_str(), resumed.outcome),
        (RELAY, Outcome::Advanced)
    );
    assert_eq!(account.admitted_events(), staged);
    assert!(account.covered_through(&route, RELAY) > reached);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_fetches_nothing_while_admission_waits_after_a_local_failure() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (failing, other) = (group(1), group(2));
    let floor = t0 - HOUR;
    let mid = t0 - HOUR / 2;
    // The failing group's hour was swept and staged already. The other group
    // owes its newer half hour, and its older one is due a re-check.
    let failing_events = every([1; 32], floor, t0, 10 * 60);
    account.goal(&failing, floor);
    account.swept(&failing, RELAY, &failing_events, floor, t0 - 1);
    account.goal(&other, floor);
    account.live_boundary(&other, RELAY, floor, mid);
    account
        .app
        .record_recovery_relay_caps(
            RELAY,
            Some(RecoveryRelayCaps {
                max_limit: Some(500),
                negentropy: true,
            }),
            t0,
        )
        .unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(every([2; 32], floor, t0, 10 * 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&failing, &[RELAY]), required(&other, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&failing, RELAY, t0);
    host.tails.stand(&other, RELAY, t0);
    // For now the failing group's first event fails to go in, after longer
    // than the first wait it arms.
    host.failing_ingests
        .lock()
        .unwrap()
        .insert(failing_events[0].id.to_bytes().to_vec());
    host.ingest_seconds.store(5, Ordering::SeqCst);
    let (mut runner, _handle) = runner(&host, test_policy());

    // Admission waits after the failure, and nothing is fetched for any group
    // meanwhile: not the other group's debt, nor its re-check.
    let due = idle(runner.step().await).expect("admission is retried");
    assert!(due > clock.now(), "the wait was born expired");
    assert!(account.admitted().is_empty());
    assert!(relay.queries().is_empty());
    assert!(relay.comparisons().is_empty());
    assert_eq!(
        account.debt(&other, RELAY, t0 - 1),
        [range(mid + 1, t0 - 1)]
    );

    // Once the wait ends and the ingest goes through, the other group's debt
    // runs.
    host.failing_ingests.lock().unwrap().clear();
    clock.advance_to(due);
    let resumed = ran(runner.step().await);
    assert_eq!((&resumed.key.route, resumed.recheck), (&other, false));
    assert_eq!(account.admitted_events(), failing_events.len() as u64);
}

/// An Unrecoverable group's route is suspended: no sweep, re-check or
/// comparison runs for it, nothing is charged, broken or parked, and its debt
/// stays owed. Once the copy is repaired the route is served again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_suspends_an_unrecoverable_groups_route() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![RunnerRoute {
            unrecoverable: true,
            ..required(&route, &[RELAY])
        }],
        &[&relay],
    );
    // No re-check has run, so one would be due at once.
    account.goal(&route, floor);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());
    let owed = account.debt(&route, RELAY, t0 - 1);
    assert!(!owed.is_empty());

    assert_eq!(
        idle(runner.step().await),
        None,
        "a suspended route waits for its repair, not for time"
    );
    clock.advance(DAY);
    assert_eq!(idle(runner.step().await), None);
    assert_eq!(
        runner.run_pass(Duration::from_secs(30)).await,
        PassReport::default()
    );
    // A unit picked before its group froze does not begin.
    let candidate = Candidate {
        key: unit_key(&route, RELAY),
        group_id: None,
        best_effort: false,
        fetch_until: None,
        owed_seconds: 1,
        position: t0 - 1,
        first_until: t0 - 1,
        last_served_at: None,
        due_at: 0,
        route_demoted: false,
        route_due_at: 0,
        relay_unreachable_streak: 0,
        relay_cooldown: None,
        relay_observed_cap: None,
        blocked: false,
        recheck: false,
    };
    let policy = test_policy();
    assert!(
        host.debt_turn(move |turn, admission| {
            select::begin_batch(
                turn,
                admission,
                &candidate,
                &[],
                Some(caps(500, true)),
                true,
                &policy,
                None,
            )
        })
        .await
        .unwrap()
        .unwrap()
        .is_none()
    );
    assert_eq!(relay.requests(), 0);
    assert!(relay.comparisons().is_empty());
    assert!(
        account.app.recovery_unit(&route, RELAY).unwrap().is_none(),
        "never charged, broken or parked"
    );
    assert_eq!(account.debt(&route, RELAY, t0 - 1), owed);

    host.routes.lock().unwrap()[0].unrecoverable = false;
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
}

/// A retained prior route owes history only through its goal's end: the sweep
/// stops there, and once that is covered the route owes nothing more, though
/// no live tail stands after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_owes_a_retained_route_nothing_past_its_goal() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let ceiling = t0 - HOUR / 2;
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![RunnerRoute {
            goal_until: Some(ceiling),
            ..required(&route, &[RELAY])
        }],
        &[&relay],
    );
    account.goal(&route, floor);
    account.rechecked(&route, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    let outcomes = run_until_idle(&mut runner, 10).await;
    assert!(!outcomes.is_empty());
    assert!(outcomes.iter().all(|outcome| *outcome == Outcome::Advanced));
    assert_eq!(account.covered_through(&route, RELAY), ceiling);
    assert!(relay.queries().iter().all(|query| query.until <= ceiling));
    assert_eq!(account.debt(&route, RELAY, ceiling), []);

    let requests = relay.requests();
    clock.advance(60);
    assert!(matches!(runner.step().await, Step::Idle { .. }));
    assert_eq!(relay.requests(), requests);
}

/// An explicit repair's verdict leaves a suspended group's route out, as its
/// notices do: the runner serves none of its debt, so the repair still ends
/// with the other routes' windows covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_repair_leaves_a_suspended_groups_route_out_of_its_verdict() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (served, frozen) = (group(1), group(2));
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&served, &[RELAY]),
            RunnerRoute {
                unrecoverable: true,
                ..required(&frozen, &[RELAY])
            },
        ],
        &[&relay],
    );
    for route in [&served, &frozen] {
        account.goal(route, floor);
        host.tails.stand(route, RELAY, t0);
    }
    let (mut runner, _handle) = runner(&host, test_policy());

    let end = runner
        .repair(&super::PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(matches!(end, super::RepairEnd::Covered));
    assert!(!account.debt(&frozen, RELAY, t0 - 1).is_empty());
}

/// A repair whose every route is suspended judged nothing, so it never ends
/// with the window covered: as today's path certifies only a non-empty set
/// of scopes, it is `CoverageUnproven`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_repair_whose_every_route_is_suspended_is_unproven() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let frozen = group(1);
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![RunnerRoute {
            unrecoverable: true,
            ..required(&frozen, &[RELAY])
        }],
        &[&relay],
    );
    account.goal(&frozen, floor);
    host.tails.stand(&frozen, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    let end = runner
        .repair(&super::PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(matches!(end, super::RepairEnd::Unproven));
}

/// A route none of whose relays was admitted has no required relay, so
/// nothing compared it: a repair never ends with its window covered, as
/// today's path keeps such a scope open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_repair_never_covers_a_route_with_no_required_relay() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (served, unadmitted) = (group(1), group(2));
    let floor = t0 - HOUR;
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&served, &[RELAY]), required(&unadmitted, &[])],
        &[&relay],
    );
    for route in [&served, &unadmitted] {
        account.goal(route, floor);
    }
    host.tails.stand(&served, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    let end = runner
        .repair(&super::PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(matches!(end, super::RepairEnd::Unproven));
    assert_eq!(
        account.covered_through(&served, RELAY),
        t0,
        "explicit repair includes its start second even inside a healthy tail",
    );
}

/// A retained route whose goal ended below the retention floor has nothing
/// a re-check could search, so the survey schedules none, and a repair's
/// verdict waits for none on its relay that compares: the repair ends with
/// the window covered, having compared nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_repair_waits_for_no_recheck_the_survey_never_schedules() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - storage_sqlite::TRANSPORT_RECONCILIATION_RETENTION_SECS;
    account
        .app
        .record_recovery_relay_caps(
            RELAY,
            Some(RecoveryRelayCaps {
                max_limit: Some(500),
                negentropy: true,
            }),
            t0,
        )
        .unwrap();
    let relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![RunnerRoute {
            goal_until: Some(floor - HOUR),
            ..required(&route, &[RELAY])
        }],
        &[&relay],
    );
    account.goal(&route, floor - 2 * HOUR);
    let (mut runner, _handle) = runner(&host, test_policy());

    let end = runner
        .repair(&super::PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(matches!(end, super::RepairEnd::Covered));
    // Its debt below the floor was swept; nothing above it was compared.
    assert!(relay.comparisons().is_empty(), "no re-check");
}

/// An explicit repair judges a retained route's window only through its
/// goal's end, where the runner stops serving it, so the repair ends with
/// it covered though no live tail stands after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_repair_judges_a_retained_route_through_its_goal() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let floor = t0 - HOUR;
    let ceiling = t0 - HOUR / 2;
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(every([1; 32], floor, t0, 60))
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![RunnerRoute {
            goal_until: Some(ceiling),
            ..required(&route, &[RELAY])
        }],
        &[&relay],
    );
    account.goal(&route, floor);
    let (mut runner, _handle) = runner(&host, test_policy());

    let end = runner
        .repair(&super::PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(matches!(end, super::RepairEnd::Covered));
    assert_eq!(account.covered_through(&route, RELAY), ceiling);
}

/// Mobile suspend/resume pauses monotonic timers while wall-clock time jumps
/// forward. Capping `RecoveryRunner::run`'s idle sleep at 15 minutes ensures an
/// overdue deadline wakes within 15 minutes of active runtime, while a runner
/// with `next_due == None` stays quiescent.
#[tokio::test(start_paused = true)]
async fn recovery_runner_caps_idle_sleep_at_fifteen_minutes_across_clock_jump() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    // Sweep-only relay (no NIP-77 re-check schedule) so `next_due` becomes
    // `None` once the overdue probe finishes and covers its debt.
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);

    // Park the unit under a 4-hour timed probe so `next_due` is far ahead.
    let mut policy = test_policy();
    policy.unit.probe_base_seconds = 4 * HOUR;
    policy.unit.probe_cap_seconds = 4 * HOUR;
    account
        .app
        .settle_recovery_unit(&route, RELAY, Outcome::Refused, &policy.unit, t0)
        .unwrap();

    let (runner, handle) = runner(&host, policy);
    let task = runner.spawn();
    wait_until("initial idle survey", WAIT, || host.debt_turns() >= 1).await;
    let turns_before_wake = host.debt_turns();
    assert_eq!(relay.requests(), 0, "probe is 4 hours away");

    // Simulate 4 hours of mobile OS suspend: wall clock jumps past the probe
    // deadline while Tokio's monotonic timer only advances 15 minutes.
    // The wake runs: survey (+1), begin (+2), settle, then post-settle idle survey (+3).
    clock.advance(4 * HOUR);
    let tail_at = clock.now();
    host.tails.stand(&route, RELAY, tail_at);
    tokio::time::advance(Duration::from_secs(15 * 60 + 1)).await;
    wait_until("capped sleep wakes overdue probe", WAIT, || {
        relay.requests() > 0
            && account.covered_through(&route, RELAY) >= tail_at - 1
            && account.unit(&route, RELAY).state == RecoveryUnitState::Active
            && host.debt_turns() >= turns_before_wake + 3
    })
    .await;
    let quiescent_turns = host.debt_turns();

    // Once debt is covered and nothing is scheduled (`next_due == None`), the
    // runner stays completely quiescent across hours of monotonic time.
    tokio::time::advance(Duration::from_secs(2 * HOUR)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        host.debt_turns(),
        quiescent_turns,
        "runner must remain quiescent when next_due is None"
    );

    handle.shutdown();
    task.await.unwrap();
}

/// Rapid 5-second SDK reconnect flaps must not wipe a relay's durable
/// `unreachable_streak` or exponential cooldown before a recovery attempt
/// actually answers: the first reconnect during a cooldown spell gets one
/// bounded probe, and if it fails, further flaps during that spell are ignored
/// until the doubled cooldown expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_flapping_reconnects_do_not_reset_cooldown_backoff() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .unreachable()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());

    // Attempts 1..=3 fail despite 5s reconnect flaps; streak climbs to 3 and
    // enters cooldown instead of resetting to 0 on every reconnect.
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    clock.advance(5);
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    clock.advance(5);
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);

    let cooled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (spell_since, first_until) = cooled.cooldown.expect("third failure enters cooldown");
    assert_eq!((cooled.unreachable_streak, cooled.cooldown_step), (3, 1));
    assert_eq!(idle(runner.step().await), Some(first_until));

    // First reconnect during this outage spell grants one bounded probe.
    // Because the relay is still flapping/unreachable, the probe fails,
    // doubles cooldown (step 1 -> 2), and spends the spell's probe allowance.
    clock.advance(5);
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    let doubled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (same_since, doubled_until) = doubled.cooldown.expect("cooldown stays active and doubles");
    assert_eq!(same_since, spell_since);
    assert_eq!((doubled.unreachable_streak, doubled.cooldown_step), (4, 2));
    assert!(doubled_until > first_until);

    // Subsequent 5s reconnect flaps during the same outage spell send zero
    // requests and keep the exponential cooldown intact.
    let requests_before_flaps = relay.requests();
    for _ in 0..5 {
        clock.advance(5);
        handle.relay_reconnected(RELAY);
        assert_eq!(idle(runner.step().await), Some(doubled_until));
    }
    assert_eq!(
        relay.requests(),
        requests_before_flaps,
        "flapping reconnects must not bypass an active cooldown after the bounded probe failed"
    );

    // A reconnect arriving right after cooldown expiry (while the outage spell
    // is still unanswered) must not erase the spent probe marker: if the
    // ordinary retry then fails and extends cooldown under the same spell,
    // subsequent 5s flaps must still be suppressed.
    clock.advance_to(doubled_until);
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    let tripled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (still_same_since, tripled_until) =
        tripled.cooldown.expect("cooldown stays active and triples");
    assert_eq!(still_same_since, spell_since);
    assert_eq!((tripled.unreachable_streak, tripled.cooldown_step), (5, 3));
    assert!(tripled_until > doubled_until);

    let requests_before_post_expiry_flaps = relay.requests();
    for _ in 0..3 {
        clock.advance(5);
        handle.relay_reconnected(RELAY);
        assert_eq!(idle(runner.step().await), Some(tripled_until));
    }
    assert_eq!(
        relay.requests(),
        requests_before_post_expiry_flaps,
        "expired cooldown must not forget the spent probe marker for the same outage spell"
    );

    // Once the extended cooldown expires and the relay stabilizes, an answer
    // succeeds and clears the durable streak and cooldown.
    clock.advance_to(tripled_until);
    host.tails.stand(&route, RELAY, clock.now());
    relay.set_reachable(true);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    let recovered = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!(
        (
            recovered.unreachable_streak,
            recovered.cooldown_step,
            recovered.cooldown
        ),
        (0, 0, None)
    );
}

/// A reconnect probe that hangs until the quantum deadline (`Outcome::Unanswered`)
/// must spend its one-per-spell probe allowance as soon as the attempt begins,
/// so the runner returns to cooldown instead of spinning back-to-back quanta.
#[tokio::test(start_paused = true)]
async fn recovery_runner_unanswered_reconnect_probe_is_spent_and_does_not_spin() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .unreachable()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());

    // Enter cooldown via three unreachable attempts.
    for _ in 0..3 {
        assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
        clock.advance(5);
        handle.relay_reconnected(RELAY);
    }
    let cooled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (_, cooldown_until) = cooled.cooldown.expect("third failure enters cooldown");

    // Reconnect arms the spell's one probe. Now the relay accepts the
    // connection but hangs without answering until the quantum deadline.
    relay.set_reachable(true);
    relay.gate.hold_from(0);
    clock.advance(5);
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);

    // The probe was spent on begin: the very next step must wait for cooldown
    // instead of immediately running another 10-second quantum.
    assert_eq!(idle(runner.step().await), Some(cooldown_until));
}

/// Relay-wide `observed_cap` evidence learned from one route on an unknown-cap
/// relay proves sparse/1-event routes on the same relay on their first REQ
/// without assuming an unobserved cap or requiring NIP-77.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_shares_relay_observed_cap_across_sparse_routes() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let dense = group(1);
    let sparse = group(2);
    let floor = t0 - HOUR;
    let mut events = (0..12)
        .map(|i| event([1; 32], floor + i * 200))
        .collect::<Vec<_>>();
    events.push(event([2; 32], floor + 600));
    let relay = ModelRelay::new(
        RELAY,
        RelayCaps {
            max_limit: None,
            negentropy: false,
        },
    )
    .with_events(events)
    .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&dense, &[RELAY]), required(&sparse, &[RELAY])],
        &[&relay],
    );
    // Give `dense` smaller debt than `sparse` so `dense` runs first and learns
    // `observed_cap = 12` from real relay replies.
    account.goal(&dense, floor);
    account.goal(&sparse, floor - 10);
    host.tails.stand(&dense, RELAY, t0);
    host.tails.stand(&sparse, RELAY, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    let first = ran(runner.step().await);
    assert_eq!(first.key.route, dense);
    assert_eq!(first.outcome, Outcome::Advanced);
    assert!(
        account
            .unit(&dense, RELAY)
            .observed_cap
            .is_some_and(|cap| cap >= 2),
        "dense route must record observed_cap evidence >= 2"
    );

    // Now the 1-event sparse route inherits that relay-wide observed_cap and
    // finishes cleanly without NIP-77 or breaking on SaturatedSecond.
    let second = ran(runner.step().await);
    assert_eq!(second.key.route, sparse);
    assert_eq!(second.outcome, Outcome::Advanced);
    assert_eq!(
        account.unit(&sparse, RELAY).state,
        RecoveryUnitState::Active
    );
    assert_eq!(account.covered_through(&sparse, RELAY), t0 - 1);
}

/// Within the same priority class, `select::pick` always chooses healthy relays
/// (`unreachable_streak == 0`) ahead of degraded relays (`unreachable_streak > 0`),
/// even when the degraded relay has smaller route debt or an earlier cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_select_prefers_healthy_relays_over_degraded_relays() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let small_route = group(1);
    let large_route = group(2);
    let degraded = ModelRelay::new(RELAY, caps(500, true))
        .unreachable()
        .build();
    let healthy = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&small_route, &[RELAY]),
            required(&large_route, &[OTHER_RELAY]),
        ],
        &[&degraded, &healthy],
    );
    // Give `small_route` (on `RELAY`) much smaller debt and an earlier position
    // than `large_route` (on `OTHER_RELAY`), so `small_route` would normally
    // win on route_size.
    account.goal(&small_route, t0 - 60);
    account.goal(&large_route, t0 - 2 * HOUR);
    host.tails.stand(&small_route, RELAY, t0);
    host.tails.stand(&large_route, OTHER_RELAY, t0);

    // Seed `RELAY` with `unreachable_streak = 1` (degraded, but due now).
    let policy = test_policy();
    account
        .app
        .settle_recovery_unit(
            &small_route,
            RELAY,
            Outcome::Unreachable,
            &policy.unit,
            t0 - RUNNER_UNREACHABLE_RETRY_SECS - 1,
        )
        .unwrap();
    assert_eq!(
        account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .unwrap()
            .unreachable_streak,
        1
    );
    degraded.set_reachable(true);

    let (mut runner, _handle) = runner(&host, policy);
    let first = ran(runner.step().await);
    assert_eq!(
        first.key.relay, OTHER_RELAY,
        "healthy relay must be picked ahead of degraded relay despite larger route debt"
    );
    assert_eq!(first.outcome, Outcome::Advanced);

    // Once the healthy relay's unit is served, the degraded relay still gets
    // served in the same round without starvation.
    let second = ran(runner.step().await);
    assert_eq!(second.key.relay, RELAY);
    assert_eq!(second.outcome, Outcome::Advanced);
}

/// A slow or stalled NIP-11 `relay_caps` HTTP fetch must not hold a scarce
/// `RecoveryCreditPool` permit: while one account waits on `relay_caps`, all
/// recovery credits remain available and another account completes its sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_nip11_caps_fetch_does_not_hold_recovery_credit() {
    let clock = Clock::new();
    let t0 = clock.now();
    let credits = recovery_credits::private_recovery_credit_pool_for_test();

    let slow_account = account();
    let slow_route = group(1);
    slow_account.goal(&slow_route, t0 - HOUR);
    let slow_relay = ModelRelay::new(RELAY, caps(500, true)).build();
    let slow_host = TestHost::new(
        &slow_account,
        &clock,
        vec![required(&slow_route, &[RELAY])],
        &[&slow_relay],
    );
    slow_host.tails.stand(&slow_route, RELAY, t0);
    slow_host.caps_gate.hold_from(0);
    let (mut slow_runner, _slow_handle) = runner_sharing(&slow_host, &credits);

    let fast_account = account();
    let fast_route = group(2);
    fast_account.goal(&fast_route, t0 - HOUR);
    let fast_relay = ModelRelay::new(OTHER_RELAY, caps(500, true)).build();
    let fast_host = TestHost::new(
        &fast_account,
        &clock,
        vec![required(&fast_route, &[OTHER_RELAY])],
        &[&fast_relay],
    );
    fast_host.tails.stand(&fast_route, OTHER_RELAY, t0);
    let (mut fast_runner, _fast_handle) = runner_sharing(&fast_host, &credits);

    let slow_step = tokio::spawn(async move { ran(slow_runner.step().await).outcome });
    wait_until("slow account stalled in NIP-11 relay_caps", WAIT, || {
        slow_host.caps_gate.waiting() == 1
    })
    .await;

    assert_eq!(
        available_credits(&credits),
        2,
        "stalled NIP-11 fetch must consume zero RecoveryCreditPool permits"
    );

    // Hold one of the two credits externally so only one remains; the second
    // account must acquire that single credit and finish while account 1 is
    // still waiting in `relay_caps`.
    let one_held = recovery_credits::acquire_recovery_credit(&credits).await;
    assert_eq!(available_credits(&credits), 1);
    assert_eq!(ran(fast_runner.step().await).outcome, Outcome::Advanced);
    assert!(
        fast_account
            .debt(&fast_route, OTHER_RELAY, t0 - 1)
            .is_empty()
    );
    assert_eq!(slow_host.caps_gate.waiting(), 1);
    drop(one_held);

    // Release NIP-11 fetch and confirm the first account finishes cleanly.
    slow_host.caps_gate.open();
    assert_eq!(slow_step.await.unwrap(), Outcome::Advanced);
    assert!(slow_account.debt(&slow_route, RELAY, t0 - 1).is_empty());
    assert_eq!(available_credits(&credits), 2);
}

/// Multiple quiet group routes on the same relay with overlapping owed windows
/// certify together in ONE multi-`#h` REQ instead of N separate REQs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batches_quiet_group_routes_into_single_req() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let routes: Vec<Route> = (1..=5).map(group).collect();
    let lone_event = event([2; 32], floor + 300);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![lone_event.clone()])
        .with_group_batching()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        routes.iter().map(|r| required(r, &[RELAY])).collect(),
        &[&relay],
    );
    for route in &routes {
        account.goal(route, floor);
        host.tails.stand(route, RELAY, t0);
    }

    let (mut runner, _handle) = runner(&host, test_policy());
    let open = runner.open_attempts();
    let summary = ran(runner.step().await);

    assert_eq!(summary.outcome, Outcome::Advanced);
    assert_eq!(summary.quanta, 5);
    assert_eq!(summary.advanced, 5);
    assert_eq!(
        relay.requests(),
        1,
        "all 5 quiet group routes must certify in a single relay REQ"
    );
    assert!(relay.queries().is_empty(), "zero per-route REQs needed");
    let batch_queries = relay.batch_queries();
    assert_eq!(batch_queries.len(), 1);
    assert_eq!(batch_queries[0].nostr_group_ids.len(), 5);
    assert_eq!(batch_queries[0].since, floor);
    assert_eq!(batch_queries[0].until, t0 - 1);
    for route in &routes {
        assert!(
            account.debt(route, RELAY, t0 - 1).is_empty(),
            "every batched route must be certified"
        );
    }
    assert!(open.is_empty(), "all batched attempts settled cleanly");

    // Next step admits the one staged event and reaches idle without extra REQs.
    assert_eq!(idle(runner.step().await), None);
    assert_eq!(relay.requests(), 1);
    assert_eq!(account.admitted_events(), 1);
}

/// A saturated/capped (or `more`-hinted) batched reply NEVER falsely certifies
/// coverage for any route in the batch and cleanly falls back to per-route
/// sweeps, refunding un-settled peer attempts as `Unanswered`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_saturated_reply_never_certifies_and_falls_back_per_route() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let (g1, g2, g3, g4) = (group(1), group(2), group(3), group(4));
    // Combined events across g1 (3) + g2 (3) + g3 (0) + g4 (0) = 6 >= cap(4),
    // so the initial batch reply hits the cap and cannot prove completeness.
    let mut events = vec![
        event([1; 32], floor + 100),
        event([1; 32], floor + 200),
        event([1; 32], floor + 300),
        event([2; 32], floor + 150),
        event([2; 32], floor + 250),
        event([2; 32], floor + 350),
    ];
    events.sort_by_key(|e| e.created_at);
    let relay = ModelRelay::new(RELAY, caps(4, false))
        .with_events(events)
        .with_group_batching()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&g1, &[RELAY]),
            required(&g2, &[RELAY]),
            required(&g3, &[RELAY]),
            required(&g4, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&g1, &g2, &g3, &g4] {
        account.goal(route, floor);
        host.tails.stand(route, RELAY, t0);
    }

    let (mut runner, _handle) = runner(&host, test_policy());
    let open = runner.open_attempts();

    // Step 1: batch of [g1, g2, g3, g4] saturates at cap=4 -> certifies NOTHING
    // from the batch, falls back to per-route sweep on g1 (3 < 4 -> proves g1),
    // and refunds g2, g3, g4 as Unanswered without certifying them.
    let step1 = ran(runner.step().await);
    assert_eq!(step1.key.route, g1);
    assert_eq!(step1.outcome, Outcome::Advanced);
    assert_eq!(step1.quanta, 1);
    assert_eq!(relay.batch_queries().len(), 1);
    assert_eq!(
        relay.queries().len(),
        1,
        "saturated batch must fall back to per-route fetch_slice for primary"
    );
    assert!(account.debt(&g1, RELAY, t0 - 1).is_empty());
    for peer in [&g2, &g3, &g4] {
        assert!(
            !account.debt(peer, RELAY, t0 - 1).is_empty(),
            "peer must NOT be falsely certified on a saturated batch reply"
        );
    }
    assert!(open.is_empty(), "refunded peers leave zero open attempts");
    // Refunded peers carry zero no-progress backoff.
    for peer in [&g2, &g3, &g4] {
        let unit = account.app.recovery_unit(peer, RELAY).unwrap().unwrap();
        assert_eq!((unit.no_progress, unit.backoff_step), (0, 0));
    }

    // Step 2: saturation cooldown suppresses repeated doomed batch REQs on
    // this relay, so g2 runs directly via a single per-route sweep without
    // burning another batched REQ first.
    let step2 = ran(runner.step().await);
    assert_eq!(step2.key.route, g2);
    assert_eq!(step2.outcome, Outcome::Advanced);
    assert_eq!(
        relay.batch_queries().len(),
        1,
        "saturation cooldown must suppress another doomed batched REQ"
    );
    assert_eq!(relay.queries().len(), 2);
    assert!(account.debt(&g2, RELAY, t0 - 1).is_empty());

    // Step 3: once the saturation cooldown expires on the same runner,
    // batching resumes for [g3, g4] and NIP-67 `more: true` also refuses
    // certification and falls back per-route to g3.
    clock.advance(select::BATCH_SATURATION_COOLDOWN_SECS + 1);
    relay.force_batch_more.store(true, Ordering::SeqCst);
    let step3 = ran(runner.step().await);
    assert_eq!(step3.key.route, g3);
    assert_eq!(step3.outcome, Outcome::Advanced);
    assert_eq!(relay.batch_queries().len(), 2);
    assert_eq!(relay.queries().len(), 3);
    assert!(account.debt(&g3, RELAY, t0 - 1).is_empty());
    assert!(
        !account.debt(&g4, RELAY, t0 - 1).is_empty(),
        "`more: true` batch must NOT falsely certify g4"
    );

    // Step 4: g4 completes cleanly on its own.
    let outcomes = run_until_idle(&mut runner, 5).await;
    assert_eq!(outcomes, vec![Outcome::Advanced]);
    assert!(account.debt(&g4, RELAY, t0 - 1).is_empty());
    assert_eq!(account.admitted_events(), 6);
    assert!(open.is_empty());
}

/// When one busy group saturates a multi-`#h` batch reply, only the busy
/// route(s) that contributed events are excluded from batching for the
/// cooldown — quiet groups on the same relay keep batching together instead of
/// falling back to 1-by-1 per-route sweeps. By contrast, a relay-level
/// non-rate-limit `CLOSED` rejection still suppresses batching relay-wide.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_saturation_excludes_only_busy_routes_so_quiet_groups_keep_batching()
{
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let busy = group(1);
    let quiet: Vec<Route> = (2..=9u8).map(group).collect();
    // Only `busy` has events (5 >= cap 4), so the first batch saturates due
    // solely to `busy`; all 8 quiet groups contribute 0 events.
    let busy_events: Vec<Event> = (0..5u64)
        .map(|i| event([1; 32], floor + 100 + i * 60))
        .collect();
    let relay = ModelRelay::new(RELAY, caps(4, false))
        .with_events(busy_events)
        .with_group_batching()
        .build();
    let mut routes = vec![required(&busy, &[RELAY])];
    routes.extend(quiet.iter().map(|r| required(r, &[RELAY])));
    let host = TestHost::new(&account, &clock, routes, &[&relay]);
    account.goal(&busy, floor);
    host.tails.stand(&busy, RELAY, t0);
    for r in &quiet {
        account.goal(r, floor);
        host.tails.stand(r, RELAY, t0);
    }

    let (mut runner, _handle) = runner(&host, test_policy());

    // Step 1: batch containing [busy, quiet...] saturates on `busy`'s events
    // and falls back to per-route sweep for `busy`.
    let step1 = ran(runner.step().await);
    assert_eq!(step1.key.route, busy);
    assert_eq!(step1.outcome, Outcome::Advanced);
    assert_eq!(relay.batch_queries().len(), 1);
    let per_route_after_busy = relay.queries().len();
    assert!(per_route_after_busy >= 1);

    // Step 2: the 8 quiet groups must still batch together into ONE multi-#h
    // batch REQ rather than falling back to 8 individual per-route sweeps.
    let step2 = ran(runner.step().await);
    assert_eq!(step2.outcome, Outcome::Advanced);
    assert_eq!(
        relay.batch_queries().len(),
        2,
        "quiet groups on the same relay must continue batching after a busy group saturates"
    );
    assert_eq!(
        relay.batch_queries()[1].nostr_group_ids.len(),
        quiet.len(),
        "all 8 quiet groups must ride in one batched REQ"
    );
    assert_eq!(
        relay.queries().len(),
        per_route_after_busy,
        "quiet groups must settle via the batch with zero per-route fallback sweeps"
    );
    for r in &quiet {
        assert!(account.debt(r, RELAY, t0 - 1).is_empty());
    }

    // Contrast: a relay-level non-rate-limit CLOSED on a batch suppresses
    // batching for the whole relay until the cooldown expires.
    clock.advance(60);
    let t1 = clock.now();
    for r in &quiet[..4] {
        host.tails.stand(r, RELAY, t1);
    }
    relay.force_batch_closed.store(true, Ordering::SeqCst);
    let batches_before_closed = relay.batch_queries().len();
    let step_closed = ran(runner.step().await);
    assert_eq!(step_closed.outcome, Outcome::Advanced);
    assert_eq!(
        relay.batch_queries().len(),
        batches_before_closed + 1,
        "first attempt observes relay CLOSED"
    );
    let remaining = run_until_idle(&mut runner, 6).await;
    assert_eq!(remaining.len(), 3);
    assert_eq!(
        relay.batch_queries().len(),
        batches_before_closed + 1,
        "relay-level CLOSED must suppress batching across all routes on the relay"
    );
}

/// An uncover or released receipt arriving while a batched quiet-sweep REQ is
/// in flight (past its pre-I/O `mark`) NEVER falsely certifies the uncovered
/// seconds, while unaffected seconds/routes settle cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_mid_flight_uncover_and_released_receipt_never_falsely_certify() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let (g1, g2) = (group(1), group(2));
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_group_batching()
        .build();
    relay.gate.hold_from(0);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&g1, &[RELAY]), required(&g2, &[RELAY])],
        &[&relay],
    );
    account.goal(&g1, floor);
    account.goal(&g2, floor);
    host.tails.stand(&g1, RELAY, t0);
    host.tails.stand(&g2, RELAY, t0);

    let (mut runner, _handle) = runner(&host, test_policy());
    let open = runner.open_attempts();
    let stepping = tokio::spawn(async move {
        let step = runner.step().await;
        (runner, step)
    });

    wait_until("batched REQ in flight", WAIT, || relay.gate.waiting() == 1).await;
    // While the batched REQ is in flight (after `begin_batch` captured `mark`):
    // 1. Uncover g1's entire window.
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&g1),
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    // 2. Record a released-receipt uncover on a single second of g2.
    let receipt_second = floor + 600;
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&g2),
            receipt_second,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();

    relay.gate.open();
    let (mut runner, step) = stepping.await.unwrap();
    let summary = ran(step);
    assert_eq!(relay.batch_queries().len(), 1);
    assert_eq!(
        summary.outcome,
        Outcome::Unanswered,
        "g1's taken-back proof must settle as Unanswered for immediate retry"
    );
    assert!(
        !account.debt(&g1, RELAY, t0 - 1).is_empty(),
        "g1 uncovered mid-batch must NOT be falsely certified"
    );
    let g2_debt = account.debt(&g2, RELAY, t0 - 1);
    assert!(
        !g2_debt.is_empty()
            && g2_debt
                .iter()
                .any(|r| r.since_seconds <= receipt_second && receipt_second <= r.until_seconds),
        "g2's mid-batch uncovered seconds must remain owed"
    );
    // g2's seconds strictly below `receipt_second` were genuinely proved.
    assert!(
        account.debt(&g2, RELAY, receipt_second - 1).is_empty(),
        "g2's genuinely proved prefix below the mid-batch uncover may certify"
    );
    assert!(open.is_empty());

    // Subsequent step(s) cleanly certify the remaining uncovered ranges.
    let outcomes = run_until_idle(&mut runner, 5).await;
    assert!(!outcomes.is_empty());
    assert!(account.debt(&g1, RELAY, t0 - 1).is_empty());
    assert!(account.debt(&g2, RELAY, t0 - 1).is_empty());
}

/// Mixed events in a batched reply are routed and staged strictly to their own
/// matching `#h` group route; unrelated `#h` events and tagless events are
/// safely ignored and never staged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_routes_mixed_events_strictly_by_h_tag() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let (g1, g2) = (group(1), group(2));

    let e1a = event([1; 32], floor + 100);
    let e1b = event([1; 32], floor + 200);
    let e2a = event([2; 32], floor + 150);
    let e2b = event([2; 32], floor + 250);
    let unrelated = event([99; 32], floor + 175);
    let tagless = Event::new(
        EventId::from_byte_array([0xEE; 32]),
        Keys::generate().public_key(),
        Timestamp::from_secs(floor + 180),
        Kind::from(GROUP_MESSAGE_KIND),
        Vec::<Tag>::new(),
        String::new(),
        Signature::from_slice(&[0u8; 64]).unwrap(),
    );

    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![e1a.clone(), e1b.clone(), e2a.clone(), e2b.clone()])
        .with_extra_batch_events(vec![unrelated.clone(), tagless.clone()])
        .with_group_batching()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&g1, &[RELAY]), required(&g2, &[RELAY])],
        &[&relay],
    );
    account.goal(&g1, floor);
    account.goal(&g2, floor);
    host.tails.stand(&g1, RELAY, t0);
    host.tails.stand(&g2, RELAY, t0);

    let (mut runner, _handle) = runner(&host, test_policy());
    let summary = ran(runner.step().await);
    assert_eq!(summary.outcome, Outcome::Advanced);
    assert_eq!(summary.quanta, 2);
    assert_eq!(relay.batch_queries().len(), 1);
    assert!(relay.queries().is_empty());

    // Inspect staged rows BEFORE admission runs to prove strict per-#h routing.
    let staged_g1 = account
        .app
        .staged_recovery_events(std::slice::from_ref(&g1), t0, 100)
        .unwrap()
        .events;
    let staged_g2 = account
        .app
        .staged_recovery_events(std::slice::from_ref(&g2), t0, 100)
        .unwrap()
        .events;

    let ids = |rows: &[storage_sqlite::StagedRecoveryEvent]| -> BTreeSet<[u8; 32]> {
        rows.iter()
            .map(|row| <[u8; 32]>::try_from(row.delivery.message.id.as_slice()).unwrap())
            .collect()
    };
    assert_eq!(
        ids(&staged_g1),
        BTreeSet::from([e1a.id.to_bytes(), e1b.id.to_bytes()]),
        "g1 staging must contain strictly g1's events"
    );
    assert_eq!(
        ids(&staged_g2),
        BTreeSet::from([e2a.id.to_bytes(), e2b.id.to_bytes()]),
        "g2 staging must contain strictly g2's events"
    );
    assert_eq!(
        account.app.staged_recovery_total().unwrap().events,
        4,
        "unrelated and tagless events must be dropped and never staged"
    );
}

/// Per-relay concurrency lanes in background mode isolate a stalled relay A so
/// healthy relay B completes concurrently, while guaranteeing two units on the
/// SAME relay A never execute concurrently and clean shutdown drains/refunds
/// every open attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_per_relay_lanes_isolate_stalled_relay_and_serialize_same_relay() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let (a1, a2, b1) = (group(1), group(2), group(3));

    let in_flight_a = Arc::new(InFlight::default());
    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .sharing(&in_flight_a)
        .interruptible(0)
        .build();
    relay_a.gate.hold_from(0);
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, false)).build();

    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&a1, &[RELAY]),
            required(&a2, &[RELAY]),
            required(&b1, &[OTHER_RELAY]),
        ],
        &[&relay_a, &relay_b],
    );
    for (route, relay_url) in [(&a1, RELAY), (&a2, RELAY), (&b1, OTHER_RELAY)] {
        account.goal(route, floor);
        host.tails.stand(route, relay_url, t0);
    }

    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let (runner, handle) = runner_sharing(&host, &credits);
    let open = runner.open_attempts();
    let task = runner.spawn();

    // Relay A stalls on its first unit (`a1`), while healthy Relay B must
    // complete `b1` concurrently without waiting on Relay A.
    wait_until("relay A stalled on first unit", WAIT, || {
        relay_a.gate.waiting() == 1
    })
    .await;
    wait_until("healthy relay B finishes concurrently", WAIT, || {
        account.debt(&b1, OTHER_RELAY, t0 - 1).is_empty()
    })
    .await;
    assert_eq!(
        relay_a.gate.waiting(),
        1,
        "relay A is still stalled while relay B finished"
    );
    assert_eq!(
        in_flight_a.max(),
        1,
        "second unit a2 on relay A must NOT run concurrently with a1"
    );

    // Release Relay A: a1 finishes, then a2 runs sequentially (max concurrency
    // on Relay A stays strictly 1).
    relay_a.gate.open();
    wait_until("both units on relay A finish", WAIT, || {
        account.debt(&a1, RELAY, t0 - 1).is_empty() && account.debt(&a2, RELAY, t0 - 1).is_empty()
    })
    .await;
    assert_eq!(
        in_flight_a.max(),
        1,
        "two units on the same relay must never execute concurrently"
    );

    // Now stall Relay A again and verify clean shutdown cancels/drains the
    // lane, settles/refunds its attempt, and releases all recovery credits.
    let attempts_before = account
        .app
        .recovery_account_usage(clock.now())
        .unwrap()
        .attempts;
    relay_a.gate.hold_from(relay_a.requests());
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&a1),
            floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    handle.bump();
    wait_until("relay A stalled again before shutdown", WAIT, || {
        relay_a.gate.waiting() == 1
    })
    .await;

    handle.shutdown();
    task.await.unwrap();
    assert!(
        open.is_empty(),
        "clean shutdown must settle/drain all in-flight lanes"
    );
    assert_eq!(
        available_credits(&credits),
        2,
        "clean shutdown must release all recovery credits"
    );
    assert_eq!(
        account
            .app
            .recovery_account_usage(clock.now())
            .unwrap()
            .attempts,
        attempts_before,
        "cancelled in-flight lane must refund its preempted attempt"
    );
}

/// `ConnectivityRestored` refreshes the one-probe-per-cooldown-spell allowance
/// across relays, while duplicate reconnect flaps within the same outage spell
/// without `ConnectivityRestored` remain strictly capped at 1 probe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_connectivity_restored_refreshes_reconnect_probe_allowance() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .unreachable()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());

    // Three unreachable attempts enter durable cooldown.
    for attempt in 0..3 {
        assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
        if attempt < 2 {
            clock.advance(5);
            handle.relay_reconnected(RELAY);
        }
    }
    let cooled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (spell_since, first_until) = cooled.cooldown.expect("third failure enters cooldown");
    assert_eq!(idle(runner.step().await), Some(first_until));

    // First reconnect during this spell spends the spell's 1-probe allowance.
    clock.advance(5);
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    let doubled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (same_since, doubled_until) = doubled.cooldown.expect("cooldown stays active");
    assert_eq!(same_since, spell_since);

    // Duplicate reconnects without `ConnectivityRestored` remain capped at 0 probes.
    let requests_before_flaps = relay.requests();
    for _ in 0..3 {
        clock.advance(5);
        handle.relay_reconnected(RELAY);
        assert_eq!(idle(runner.step().await), Some(doubled_until));
    }
    assert_eq!(relay.requests(), requests_before_flaps);

    // A genuine `ConnectivityRestored` refreshes the probe allowance so the
    // next reconnect grants 1 fresh probe — and if it fails, further flaps
    // without another `ConnectivityRestored` are again capped.
    clock.advance(5);
    handle.connectivity_restored();
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    assert_eq!(relay.requests(), requests_before_flaps + 1);
    let tripled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (_, tripled_until) = tripled.cooldown.expect("cooldown triples");

    let requests_after_refresh_fail = relay.requests();
    clock.advance(5);
    handle.relay_reconnected(RELAY);
    assert_eq!(idle(runner.step().await), Some(tripled_until));
    assert_eq!(
        relay.requests(),
        requests_after_refresh_fail,
        "flap after refreshed probe failed must stay capped until next ConnectivityRestored"
    );

    // Another `ConnectivityRestored` once the relay is reachable recovers
    // immediately and clears the durable cooldown.
    relay.set_reachable(true);
    clock.advance(5);
    handle.connectivity_restored();
    handle.relay_reconnected(RELAY);
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    let recovered = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    assert_eq!(
        (
            recovered.unreachable_streak,
            recovered.cooldown_step,
            recovered.cooldown
        ),
        (0, 0, None)
    );
}

/// A `rate-limited:` CLOSED on a batched REQ must settle `RateLimited`
/// immediately without firing a second back-to-back per-route REQ, refunding
/// every peer attempt as `Unanswered`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_rate_limited_closed_settles_without_immediate_fallback_req() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let (g1, g2, g3) = (group(1), group(2), group(3));
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .rate_limiting()
        .with_group_batching()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&g1, &[RELAY]),
            required(&g2, &[RELAY]),
            required(&g3, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&g1, &g2, &g3] {
        account.goal(route, floor);
        host.tails.stand(route, RELAY, t0);
    }

    let (mut runner, _handle) = runner(&host, test_policy());
    let open = runner.open_attempts();
    let summary = ran(runner.step().await);

    assert_eq!(summary.outcome, Outcome::RateLimited);
    assert_eq!(
        relay.requests(),
        1,
        "rate-limited batched CLOSED must NOT fire a second immediate per-route REQ"
    );
    assert_eq!(relay.batch_queries().len(), 1);
    assert!(relay.queries().is_empty());
    assert!(open.is_empty());
    for peer in [&g2, &g3] {
        assert!(!account.debt(peer, RELAY, t0 - 1).is_empty());
        let unit = account.app.recovery_unit(peer, RELAY).unwrap().unwrap();
        assert_eq!((unit.no_progress, unit.backoff_step), (0, 0));
    }
}

/// An unreachable batched REQ increments the relay's unreachable streak at most
/// once per physical REQ and refunds every peer attempt as `Unanswered`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_unreachable_increments_streak_once_and_refunds_peers() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let (g1, g2, g3) = (group(1), group(2), group(3));
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .unreachable()
        .with_group_batching()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            required(&g1, &[RELAY]),
            required(&g2, &[RELAY]),
            required(&g3, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&g1, &g2, &g3] {
        account.goal(route, floor);
        host.tails.stand(route, RELAY, t0);
    }

    let (mut runner, _handle) = runner(&host, test_policy());
    let open = runner.open_attempts();
    let summary = ran(runner.step().await);

    assert_eq!(summary.outcome, Outcome::Unreachable);
    assert_eq!(relay.requests(), 1);
    assert_eq!(relay.batch_queries().len(), 1);
    assert!(relay.queries().is_empty());
    assert!(open.is_empty());
    assert_eq!(
        account
            .app
            .recovery_relay_health(RELAY)
            .unwrap()
            .unwrap()
            .unreachable_streak,
        1,
        "unreachable batched REQ must increment relay unreachable_streak only once"
    );
    for peer in [&g2, &g3] {
        let unit = account.app.recovery_unit(peer, RELAY).unwrap().unwrap();
        assert_eq!((unit.no_progress, unit.backoff_step), (0, 0));
    }
}

/// If a route fails locally inside `BatchExecution::Proven`'s per-route
/// `stage_and_settle_batch_route`, it must follow the same `OpenAttempts`
/// contract as `settle_single_debt` and `run_recheck`: its attempt stays open
/// (and keeps its rolling-hour charge until stop or next begin, certifying zero
/// seconds) while sibling routes settle cleanly, clear `OpenAttempts`, and
/// inherit the batch's `fetched_bytes`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_batch_partial_settle_fault_keeps_failing_route_open_and_settles_siblings()
{
    let route_hex = |byte: u8| hex::encode([byte; 32]);

    // Phase 1: sibling route g2 fails on coverage write; g1 and g3 settle cleanly
    // while g2 stays tracked in OpenAttempts and keeps its attempt charge until
    // runner stop or retry.
    {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let floor = t0 - HOUR;
        let (g1, g2, g3) = (group(1), group(2), group(3));
        let ev1 = event([1; 32], floor + 120);
        let ev2 = event([2; 32], floor + 240);
        let expected_batch_bytes = (ev1.as_json().len() + ev2.as_json().len()) as u64;
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(vec![ev1, ev2])
            .with_group_batching()
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            vec![
                required(&g1, &[RELAY]),
                required(&g2, &[RELAY]),
                required(&g3, &[RELAY]),
            ],
            &[&relay],
        );
        for route in [&g1, &g2, &g3] {
            account.goal(route, floor);
            host.tails.stand(route, RELAY, t0);
        }
        let faults = account.fault_connection();
        faults
            .execute_batch(&format!(
                "CREATE TRIGGER fail_g2_coverage BEFORE INSERT ON account_recovery_coverage
                 WHEN NEW.route_id = x'{}'
                 BEGIN SELECT RAISE(ABORT, 'injected g2 coverage fault'); END;",
                route_hex(2)
            ))
            .unwrap();

        let (mut runner, _handle) = runner(&host, test_policy());
        let open = runner.open_attempts();
        let summary = ran(runner.step().await);

        assert_eq!(summary.key.route, g1);
        assert_eq!(summary.outcome, Outcome::Advanced);
        assert_eq!(summary.quanta, 3);
        assert_eq!(summary.advanced, 2);
        assert_eq!(relay.batch_queries().len(), 1);
        assert!(relay.queries().is_empty());
        assert!(account.debt(&g1, RELAY, t0 - 1).is_empty());
        assert!(account.debt(&g3, RELAY, t0 - 1).is_empty());
        assert_eq!(
            account.debt(&g2, RELAY, t0 - 1),
            vec![range(floor, t0 - 1)],
            "failing route g2 must certify zero seconds"
        );
        assert!(!open.contains(&unit_key(&g1, RELAY)));
        assert!(!open.contains(&unit_key(&g3, RELAY)));
        assert!(
            open.contains(&unit_key(&g2, RELAY)),
            "failed batch settle must keep g2 open in OpenAttempts like single-route settles"
        );
        let usage = account.app.recovery_account_usage(clock.now()).unwrap();
        assert_eq!(
            usage.attempts, 3,
            "failed settle retains its rolling-hour attempt charge so repeated local faults still trip the breaker"
        );
        assert_eq!(
            usage.event_bytes, expected_batch_bytes,
            "batch fetched bytes must preserve the exact single total even when sibling g2 fails"
        );

        // Once the fault clears and local backoff elapses, g2's next begin
        // replaces its open attempt and certifies cleanly.
        faults
            .execute_batch("DROP TRIGGER fail_g2_coverage;")
            .unwrap();
        clock.advance(test_policy().local_failure_backoff_seconds(1));
        let retry = ran(runner.step().await);
        assert_eq!(
            (retry.key.route, retry.outcome),
            (g2.clone(), Outcome::Advanced)
        );
        assert!(account.debt(&g2, RELAY, t0 - 1).is_empty());
        assert!(open.is_empty());
        assert_eq!(
            account
                .app
                .recovery_account_usage(clock.now())
                .unwrap()
                .attempts,
            4
        );
    }

    // Phase 2: primary route g1 fails on coverage write; g1 stays open for
    // stop-time refund while sibling g2 settles and inherits `remaining_bytes`.
    {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let floor = t0 - HOUR;
        let (g1, g2) = (group(1), group(2));
        let ev2 = event([2; 32], floor + 180);
        let expected_batch_bytes = ev2.as_json().len() as u64;
        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(vec![ev2])
            .with_group_batching()
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            vec![required(&g1, &[RELAY]), required(&g2, &[RELAY])],
            &[&relay],
        );
        for route in [&g1, &g2] {
            account.goal(route, floor);
            host.tails.stand(route, RELAY, t0);
        }
        let faults = account.fault_connection();
        faults
            .execute_batch(&format!(
                "CREATE TRIGGER fail_g1_coverage BEFORE INSERT ON account_recovery_coverage
                 WHEN NEW.route_id = x'{}'
                 BEGIN SELECT RAISE(ABORT, 'injected g1 coverage fault'); END;",
                route_hex(1)
            ))
            .unwrap();

        let (mut runner, _handle) = runner(&host, test_policy());
        let open = runner.open_attempts();
        let summary = ran(runner.step().await);

        assert_eq!(summary.key.route, g1);
        assert_eq!(summary.outcome, Outcome::LocalFailure);
        assert_eq!(summary.quanta, 2);
        assert_eq!(summary.advanced, 1);
        assert_eq!(account.debt(&g1, RELAY, t0 - 1), vec![range(floor, t0 - 1)]);
        assert!(account.debt(&g2, RELAY, t0 - 1).is_empty());
        assert!(open.contains(&unit_key(&g1, RELAY)));
        assert!(!open.contains(&unit_key(&g2, RELAY)));
        let usage = account.app.recovery_account_usage(clock.now()).unwrap();
        assert_eq!(usage.attempts, 2);
        assert_eq!(
            usage.event_bytes, expected_batch_bytes,
            "batch fetched bytes must preserve the exact single total when primary g1 fails"
        );

        // Stop-time refund reclaims g1's open attempt once storage recovers.
        faults
            .execute_batch("DROP TRIGGER fail_g1_coverage;")
            .unwrap();
        open.refund(&account.app, &test_policy().unit, clock.now());
        assert!(open.is_empty());
        assert_eq!(
            account
                .app
                .recovery_account_usage(clock.now())
                .unwrap()
                .attempts,
            1,
            "stop-time refund must reclaim g1's open attempt charge"
        );
    }
}

/// If a relay reconnect already armed a cooldown probe before a subsequent
/// `ConnectivityRestored` signal arrives, `ConnectivityRestored` must preserve
/// that armed-but-unspent probe grant instead of clearing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_connectivity_restored_preserves_armed_reconnect_probe() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .unreachable()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    account.goal(&route, t0 - HOUR);
    host.tails.stand(&route, RELAY, t0);
    let (mut runner, handle) = runner(&host, test_policy());

    // Enter durable cooldown.
    for attempt in 0..3 {
        assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
        if attempt < 2 {
            clock.advance(5);
            handle.relay_reconnected(RELAY);
        }
    }
    let cooled = account.app.recovery_relay_health(RELAY).unwrap().unwrap();
    let (spell_since, _) = cooled.cooldown.expect("third failure enters cooldown");

    // Reconnect records an armed probe (both storage's reconnect hook and
    // runner memory, as happens when a reconnect is processed while lanes are
    // occupied), then OS `ConnectivityRestored` fires before the probe runs.
    clock.advance(5);
    let _ = account
        .app
        .record_recovery_relay_reconnected(RELAY, &test_policy().unit, clock.now())
        .unwrap();
    runner
        .memory
        .relay_reconnected(RELAY, Some((spell_since, true)));
    relay.set_reachable(true);
    handle.connectivity_restored();

    assert_eq!(
        ran(runner.step().await).outcome,
        Outcome::Advanced,
        "ConnectivityRestored must preserve an already armed reconnect probe"
    );
    assert!(account.debt(&route, RELAY, t0 - 1).is_empty());
}

/// While a slow relay occupies one background lane (`lanes.len() < max_lanes`),
/// another relay whose backoff expires before the slow lane finishes must wake
/// on `next_due` and start concurrently instead of waiting for the slow lane.
#[tokio::test(start_paused = true)]
async fn recovery_runner_partial_lane_fill_wakes_due_relay_while_slow_lane_is_in_flight() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let g1 = group(1);
    let g2 = group(2);
    let relay_a = ModelRelay::new(RELAY, caps(500, false)).build();
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, false))
        .unreachable()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&g1, &[RELAY]), required(&g2, &[OTHER_RELAY])],
        &[&relay_a, &relay_b],
    );
    account.goal(&g1, floor);
    account.goal(&g2, floor);
    host.tails.stand(&g1, RELAY, t0);
    host.tails.stand(&g2, OTHER_RELAY, t0);

    let mut policy = test_policy();
    policy.max_concurrent_relay_lanes = 3;
    policy.quantum = Duration::from_secs(600);
    let delay = policy.unit.unreachable_retry_seconds;

    // Put Relay B on a finite unreachable retry backoff (`t0 + delay`) while
    // Relay A is held at its gate, then make Relay B reachable.
    relay_a.gate.hold_from(0);
    account
        .app
        .begin_recovery_unit_attempt(&g2, OTHER_RELAY, None, t0)
        .unwrap();
    account
        .app
        .settle_recovery_unit(&g2, OTHER_RELAY, Outcome::Unreachable, &policy.unit, t0)
        .unwrap();
    let due_b = account.unit(&g2, OTHER_RELAY).next_attempt_at_seconds;
    assert_eq!(due_b, t0 + delay);
    relay_b.set_reachable(true);

    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let (runner, handle) = RecoveryRunner::new(Arc::clone(&host), policy, Arc::clone(&credits));
    let task = runner.spawn();

    // Relay A enters lane 1 and stalls at its gate; Relay B is not due yet.
    for _ in 0..32 {
        if relay_a.gate.waiting() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        relay_a.gate.waiting(),
        1,
        "relay A should be stalled in lane 1"
    );
    assert_eq!(
        relay_b.requests(),
        0,
        "relay B must not run before its due time"
    );

    // Advance virtual time and test clock past Relay B's due time while Relay A
    // remains stalled in lane 1.
    clock.advance(delay);
    tokio::time::advance(Duration::from_secs(delay + 1)).await;
    for _ in 0..64 {
        if account.debt(&g2, OTHER_RELAY, t0 - 1).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }

    assert_eq!(
        relay_a.gate.waiting(),
        1,
        "relay A must still be stalled when relay B wakes"
    );
    assert!(
        account.debt(&g2, OTHER_RELAY, t0 - 1).is_empty(),
        "relay B must wake at next_due and complete in lane 2 while relay A is still in flight"
    );

    relay_a.gate.open();
    handle.shutdown();
    task.await.unwrap();
}

/// Concurrent per-relay lanes must not deadlock when sharing a capacity-1
/// bounded worker-turn channel (`mpsc::channel(1)`) while `wake` triggers
/// `plan_background_lanes` and a foreground pass arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_concurrent_lanes_do_not_deadlock_on_bounded_turn_channel() {
    type QueuedJob = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>;

    struct BoundedTurnHost {
        inner: Arc<TestHost>,
        turns: mpsc::Sender<QueuedJob>,
    }

    #[async_trait]
    impl RunnerHost for BoundedTurnHost {
        async fn turn<T, F>(&self, turn: F) -> Option<T>
        where
            F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
            T: Send + 'static,
        {
            let (tx, rx) = oneshot::channel();
            let inner = Arc::clone(&self.inner);
            self.turns
                .send(Box::pin(async move {
                    if let Some(value) = inner.turn(turn).await {
                        let _ = tx.send(value);
                    }
                }))
                .await
                .ok()?;
            rx.await.ok()
        }

        async fn debt_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            let (tx, rx) = oneshot::channel();
            let inner = Arc::clone(&self.inner);
            self.turns
                .send(Box::pin(async move {
                    if let Some(value) = inner.debt_turn(turn).await {
                        let _ = tx.send(value);
                    }
                }))
                .await
                .ok()?;
            rx.await.ok()
        }

        async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            let (tx, rx) = oneshot::channel();
            let inner = Arc::clone(&self.inner);
            self.turns
                .send(Box::pin(async move {
                    if let Some(value) = inner.begin_turn(turn).await {
                        let _ = tx.send(value);
                    }
                }))
                .await
                .ok()?;
            rx.await.ok()
        }

        async fn relay_caps(&self, relay: &str) -> Option<RelayCaps> {
            self.inner.relay_caps(relay).await
        }

        fn sweep_relay(
            &self,
            relay: &str,
            caps: Option<RelayCaps>,
            request_timeout: Duration,
        ) -> Option<Box<dyn SweepRelay>> {
            self.inner.sweep_relay(relay, caps, request_timeout)
        }

        fn compare_relay(
            &self,
            relay: &str,
            caps: RelayCaps,
            request_timeout: Duration,
        ) -> Option<Box<dyn CompareRelay>> {
            self.inner.compare_relay(relay, caps, request_timeout)
        }

        async fn deliveries(&self, relay: &str, event: Event) -> Option<Vec<TransportDelivery>> {
            self.inner.deliveries(relay, event).await
        }

        async fn admit_staged(
            &self,
            deliveries: Vec<TransportDelivery>,
        ) -> Option<Vec<Result<Admitted, &'static str>>> {
            self.inner.admit_staged(deliveries).await
        }

        fn now_seconds(&self) -> u64 {
            self.inner.now_seconds()
        }

        fn surveyed(&self, catching_up: BTreeSet<TransportReconciliationRoute>) {
            self.inner.surveyed(catching_up);
        }
    }

    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let floor = t0 - HOUR;
    let g1 = group(1);
    let g2 = group(2);
    let relay_a = ModelRelay::new(RELAY, caps(500, false)).build();
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, false)).build();
    let inner = TestHost::new(
        &account,
        &clock,
        vec![required(&g1, &[RELAY]), required(&g2, &[OTHER_RELAY])],
        &[&relay_a, &relay_b],
    );
    account.goal(&g1, floor);
    account.goal(&g2, floor);
    inner.tails.stand(&g1, RELAY, t0);
    inner.tails.stand(&g2, OTHER_RELAY, t0);

    // Deliberately use capacity 1 (worst-case FIFO contention) so any unpolled
    // in-task lane holding a turn-channel permit deadlocks immediately.
    let (turns_tx, mut turns_rx) = mpsc::channel::<QueuedJob>(1);
    let worker = tokio::spawn(async move {
        while let Some(job) = turns_rx.recv().await {
            job.await;
        }
    });
    let host = Arc::new(BoundedTurnHost {
        inner: Arc::clone(&inner),
        turns: turns_tx,
    });
    let mut policy = test_policy();
    policy.max_concurrent_relay_lanes = 3;
    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let (runner, handle) = RecoveryRunner::new(host, policy, credits);
    let task = runner.spawn();

    // Repeatedly bump while both lanes are active to force `plan_background_lanes`
    // to submit turns concurrently with the two active lanes on the cap-1 channel.
    for _ in 0..8 {
        handle.bump();
        tokio::task::yield_now().await;
    }
    wait_until(
        "both relays drain without deadlocking on cap-1 turns",
        WAIT,
        || {
            account.debt(&g1, RELAY, t0 - 1).is_empty()
                && account.debt(&g2, OTHER_RELAY, t0 - 1).is_empty()
        },
    )
    .await;

    // A foreground pass must also drain cleanly and return without timing out.
    let report = tokio::time::timeout(WAIT, handle.run_pass(Duration::from_secs(5)))
        .await
        .expect("foreground pass must not deadlock")
        .expect("runner stays alive for pass");
    assert_eq!(report.quanta, 0);

    handle.shutdown();
    task.await.unwrap();
    worker.abort();
}

/// In a wake-collection (`CursorPersistence::Frozen`, `WakeScope::HeldFramesOnly`)
/// process where a batched live REQ arms fences across many groups, the runner
/// must fetch ONLY groups that actually have buffered live frames held behind
/// a fence (plus any retained prior routes sharing that group's frontier),
/// leaving quiet groups untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_frozen_batched_live_req_fetches_only_groups_with_held_live_frames() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let (g1, g1_retained, g2, g3) = (group(1), group(4), group(2), group(3));
    let floor = t0 - HOUR;
    let since = t0 - 30 * 60;
    let oldest = t0 - 25 * 60;
    let requested = t0 - 20 * 60;
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .with_events(vec![event([1; 32], since + 60)])
        .build();
    for route in [&g1, &g1_retained, &g2, &g3] {
        account.goal(route, floor);
        account.live_boundary(route, RELAY, floor, since - 1);
        account.live_boundary(route, RELAY, oldest + 1, requested - 1);
    }
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            shared(&g1, &[RELAY]),
            shared(&g1_retained, &[RELAY]),
            required(&g2, &[RELAY]),
            required(&g3, &[RELAY]),
        ],
        &[&relay],
    );
    for route in [&g1, &g1_retained, &g2, &g3] {
        host.tails.stand(route, RELAY, requested);
    }
    // Single batched live REQ covering g1, g2, and g3 arms fences on all three.
    host.set_counts(vec![LiveCount {
        routes: vec![g1.clone(), g2.clone(), g3.clone()],
        relay: RELAY.to_owned(),
        since,
        oldest_seen: Some(oldest),
    }]);
    let policy = RecoveryRunnerPolicy {
        wake_scope: WakeScope::HeldFramesOnly,
        ..test_policy()
    };

    // 1) When the adapter holds ZERO live frames behind the batched fence, a
    // Frozen wake must issue zero recovery REQs (default empty held_frames
    // fails closed without falling back to `survey.fenced`).
    host.set_held_frames(BTreeSet::new());
    let (mut runner, _handle) = runner(&host, policy);
    assert!(run_until_idle(&mut runner, 10).await.is_empty());
    assert_eq!(relay.requests(), 0);

    // 2) Once group 1 actually has a buffered live frame held behind the fence,
    // ONLY group 1 (and its retained route sharing the group frontier) is
    // fetched; quiet groups g2 and g3 remain untouched.
    host.set_held_frames(BTreeSet::from([g1.clone()]));
    let outcomes = run_until_idle(&mut runner, 20).await;
    assert!(!outcomes.is_empty());
    assert!(account.debt(&g1, RELAY, requested - 1).is_empty());
    assert!(account.debt(&g1_retained, RELAY, requested - 1).is_empty());
    assert!(
        !account.debt(&g2, RELAY, requested - 1).is_empty(),
        "quiet group g2 must not be fetched during a Frozen wake"
    );
    assert!(
        !account.debt(&g3, RELAY, requested - 1).is_empty(),
        "quiet group g3 must not be fetched during a Frozen wake"
    );
}

/// A wake-collection (`CursorPersistence::Frozen`, `WakeScope::HeldFramesOnly`)
/// process must not open or advance background epoch-gap visits during short
/// notification wakes, while an explicit repair remains allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_runner_frozen_skips_background_epoch_gap_visits() {
    let account = account();
    account
        .fault_connection()
        .execute_batch("INSERT INTO cgka_groups (id,epoch,record) VALUES (x'0a',1,x'00');")
        .unwrap();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    account.goal(&route, t0 - DAY);
    account.live_boundary(&route, RELAY, t0 - DAY, t0 - 1);
    let mut owned = required(&route, &[RELAY]);
    owned.group_id = Some(vec![0x0a]);
    let relay = ModelRelay::new(RELAY, caps(500, false)).build();
    let host = TestHost::new(&account, &clock, vec![owned], &[&relay]);
    host.tails.stand(&route, RELAY, t0);
    account
        .app
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: "0a".into(),
            stalled_epoch: 1,
        }])
        .unwrap();

    let policy = RecoveryRunnerPolicy {
        wake_scope: WakeScope::HeldFramesOnly,
        ..test_policy()
    };
    host.set_held_frames(BTreeSet::new());
    let (mut runner, _handle) = runner(&host, policy);
    assert!(run_until_idle(&mut runner, 10).await.is_empty());
    assert_eq!(
        relay.requests(),
        0,
        "Frozen wake must not open or sweep background epoch-gap visits"
    );
    let gaps = account.app.recovery_epoch_gaps().unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].visits, 0);
    assert!(!gaps[0].in_progress);

    // Explicit full-history repair under Frozen (`WakeScope::HeldFramesOnly`)
    // remains allowed and opens/advances the epoch-gap visit.
    let end = runner
        .repair(&PassBound::within(Duration::from_secs(60)))
        .await;
    assert!(matches!(end, RepairEnd::Covered));
    let gaps = account.app.recovery_epoch_gaps().unwrap();
    assert!(
        gaps[0].visits >= 1,
        "explicit repair under Frozen must still advance epoch-gap visits"
    );
}

/// A slow `DeadlineReached` group (even when `newly_covered_seconds > 0`)
/// demotes behind healthy groups after 2 slow quanta, stays excluded from
/// quiet-sweep batching, caps to at most 1 concurrent relay lane across 3
/// relays while 2 healthy groups finish unhindered on the remaining lanes, and
/// enters durable exponential backoff after 4 slow quanta; `Inbox` is exempt.
#[tokio::test(start_paused = true)]
async fn slow_deadline_group_demotes_behind_healthy_groups_and_caps_to_one_lane() {
    const THIRD_RELAY: &str = "wss://c.example";
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let slow_route = group(1);
    let healthy_1 = group(2);
    let healthy_2 = group(3);
    let slow_group_id = vec![1u8; 16];

    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_latency(Duration::from_millis(400))
        .with_group_batching()
        .build();
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, false))
        .with_latency(Duration::from_millis(400))
        .with_group_batching()
        .build();
    let relay_c = ModelRelay::new(THIRD_RELAY, caps(500, false))
        .with_latency(Duration::from_millis(400))
        .with_group_batching()
        .build();

    let mut slow_runner_route = required(&slow_route, &[RELAY, OTHER_RELAY, THIRD_RELAY]);
    slow_runner_route.group_id = Some(slow_group_id.clone());

    let host = TestHost::new(
        &account,
        &clock,
        vec![slow_runner_route.clone()],
        &[&relay_a, &relay_b, &relay_c],
    );
    // `slow_route` owes 1 hour with fixed 60s slices: each 1s quantum proves
    // two 400ms slices (`newly_covered_seconds == 120 > 0`, `Outcome::Advanced`)
    // and then hits `SweepEnd::DeadlineReached` on the 3rd slice.
    account.goal(&slow_route, t0 - HOUR);
    for relay in [RELAY, OTHER_RELAY, THIRD_RELAY] {
        host.tails.stand(&slow_route, relay, t0);
    }

    let mut policy = test_policy();
    policy.quantum = Duration::from_secs(1);
    policy.request_timeout = Duration::from_millis(800);
    policy.max_concurrent_relay_lanes = 3;
    policy.sweep.initial_delta = 60;
    policy.sweep.max_delta = 60;

    // 1. Two slow `DeadlineReached` quanta (both `Outcome::Advanced` with
    //    `newly_covered_seconds > 0`) demote `slow_route` without starting
    //    backoff yet.
    let (mut owner, _handle) = runner(&host, policy);
    for expected_streak in 1..=2 {
        let ran_unit = ran(owner.step().await);
        assert_eq!(ran_unit.key.route, slow_route);
        assert_eq!(
            ran_unit.outcome,
            Outcome::Advanced,
            "slow crawl still advances coverage before hitting deadline"
        );
        let sched = account
            .app
            .recovery_route_schedule(&slow_route, &policy.unit, clock.now())
            .unwrap();
        assert_eq!(sched.pacing.slow_streak, expected_streak);
        assert_eq!(sched.pacing.backoff_step, 0);
        assert_eq!(sched.pacing.next_attempt_at_seconds, 0);
    }
    assert!(
        account
            .app
            .recovery_route_schedule(&slow_route, &policy.unit, clock.now())
            .unwrap()
            .is_demoted(&policy.unit),
        "2 consecutive slow DeadlineReached quanta must demote the route"
    );

    // 2. Healthy sibling groups strictly outrank the demoted group on a shared
    //    relay AND the demoted group is excluded from quiet-sweep `batch_peers`.
    account.goal(&healthy_1, t0 - 30);
    account.goal(&healthy_2, t0 - 30);
    host.tails.stand(&healthy_1, RELAY, t0);
    host.tails.stand(&healthy_1, OTHER_RELAY, t0);
    host.tails.stand(&healthy_2, RELAY, t0);
    host.tails.stand(&healthy_2, THIRD_RELAY, t0);

    let mut h1_route = required(&healthy_1, &[RELAY, OTHER_RELAY]);
    h1_route.group_id = Some(vec![2u8; 16]);
    let mut h2_route = required(&healthy_2, &[RELAY, THIRD_RELAY]);
    h2_route.group_id = Some(vec![3u8; 16]);
    *host.routes.lock().unwrap() = vec![
        slow_runner_route.clone(),
        h1_route.clone(),
        h2_route.clone(),
    ];

    {
        let surveyed = host.survey(policy).await;
        let mut memory = select::Memory::default();
        let PickMany::Units { units, .. } = select::pick_many(
            surveyed,
            &mut memory,
            &PriorityHints::default(),
            clock.now(),
            true,
            &BTreeSet::new(),
            &BTreeSet::new(),
            1,
            policy.max_quiet_sweep_batch_routes,
        ) else {
            panic!("expected eligible units");
        };
        assert_eq!(units.len(), 1);
        assert_ne!(
            units[0].primary.key.route, slow_route,
            "healthy groups (class 3) must run ahead of demoted slow group (class 4)"
        );
        assert!(
            units[0]
                .batch_peers
                .iter()
                .all(|peer| peer.key.route != slow_route),
            "demoted slow group must be excluded from quiet-sweep batch_peers"
        );
    }

    // 3. Multi-lane 1-lane cap: with all 3 relays gated and ONLY `slow_route`
    //    present, the spawned runner with `max_concurrent_relay_lanes = 3`
    //    must hold at most 1 concurrent lane for the demoted group; then adding
    //    the 2 healthy groups on the other 2 relays lets them finish unhindered
    //    while `slow_route` remains held in lane 1.
    *host.routes.lock().unwrap() = vec![slow_runner_route.clone()];
    relay_a.gate.hold_from(0);
    relay_b.gate.hold_from(0);
    relay_c.gate.hold_from(0);

    let credits = recovery_credits::private_recovery_credit_pool_for_test();
    let mut lane_policy = policy;
    lane_policy.quantum = Duration::from_secs(60);
    lane_policy.request_timeout = Duration::from_secs(30);
    let (bg_runner, bg_handle) =
        RecoveryRunner::new(Arc::clone(&host), lane_policy, Arc::clone(&credits));
    let bg_task = bg_runner.spawn();

    for _ in 0..64 {
        if relay_a.gate.waiting() + relay_b.gate.waiting() + relay_c.gate.waiting() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        relay_a.gate.waiting() + relay_b.gate.waiting() + relay_c.gate.waiting(),
        1,
        "demoted slow group must be capped to at most 1 concurrent relay lane across 3 relays"
    );
    // `relay_c` is furthest behind (`position == t0 - HOUR`) because steps 1-2
    // advanced `relay_a` and `relay_b`, so `relay_c` holds the single allowed lane.
    assert_eq!(
        relay_c.gate.waiting(),
        1,
        "furthest-behind relay should hold the demoted group's single lane"
    );

    // Open relays A and B and expose the 2 healthy groups there while relay C
    // keeps `slow_route` pinned in lane 1: both healthy groups must finish.
    let mut h1_a = required(&healthy_1, &[RELAY]);
    h1_a.group_id = Some(vec![2u8; 16]);
    let mut h2_b = required(&healthy_2, &[OTHER_RELAY]);
    h2_b.group_id = Some(vec![3u8; 16]);
    host.tails.stand(&healthy_2, OTHER_RELAY, t0);
    *host.routes.lock().unwrap() = vec![slow_runner_route.clone(), h1_a, h2_b];
    relay_a.gate.open();
    relay_b.gate.open();
    bg_handle.bump();

    for _ in 0..64 {
        if account.debt(&healthy_1, RELAY, t0 - 1).is_empty()
            && account.debt(&healthy_2, OTHER_RELAY, t0 - 1).is_empty()
        {
            break;
        }
        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
    }
    assert_eq!(
        relay_c.gate.waiting(),
        1,
        "slow group must still be held in its single lane on relay C"
    );
    assert!(
        account.debt(&healthy_1, RELAY, t0 - 1).is_empty(),
        "healthy group 1 must finish unhindered on relay A"
    );
    assert!(
        account.debt(&healthy_2, OTHER_RELAY, t0 - 1).is_empty(),
        "healthy group 2 must finish unhindered on relay B"
    );

    relay_c.gate.open();
    bg_handle.shutdown();
    bg_task.await.unwrap();

    // 4a. Healthy progressing `DeadlineReached` quanta keep `slow_route`
    //     demoted at streak >= 4 WITHOUT engaging sleep backoff, so a busy
    //     group drains continuously when nothing else is waiting.
    *host.routes.lock().unwrap() = vec![slow_runner_route.clone()];
    account.app.rearm_all_recovery_units().unwrap();
    let (mut owner2, _handle2) = runner(&host, policy);
    for expected_streak in 1..=4 {
        let ran_unit = ran(owner2.step().await);
        assert_eq!(ran_unit.key.route, slow_route);
        assert_eq!(ran_unit.outcome, Outcome::Advanced);
        let sched = account
            .app
            .recovery_route_schedule(&slow_route, &policy.unit, clock.now())
            .unwrap();
        assert_eq!(sched.pacing.slow_streak, expected_streak);
        assert_eq!(
            sched.pacing.backoff_step, 0,
            "progressing DeadlineReached quanta must demote without imposing sleep backoff"
        );
        assert_eq!(sched.pacing.next_attempt_at_seconds, 0);
    }
    assert!(
        account
            .app
            .recovery_route_schedule(&slow_route, &policy.unit, clock.now())
            .unwrap()
            .is_demoted(&policy.unit)
    );
    // Step 5 runs immediately with zero sleep backoff while idle.
    let step5 = ran(owner2.step().await);
    assert_eq!(step5.key.route, slow_route);
    assert_eq!(step5.outcome, Outcome::Advanced);

    // 4b. True low-yield quanta (`fetched_bytes >= slow_route_low_yield_bytes`
    //     with `< slow_route_low_yield_max_new_seconds` covered) engage
    //     durable exponential route backoff once `slow_streak >= 4`, AND
    //     opening the group's conversation window (`route.window = true`)
    //     immediately bypasses that route backoff.
    let low_yield_route = group(4);
    let low_yield_relay = ModelRelay::new(RELAY, caps(500, false))
        .reading_before_reply(2_048)
        .build();
    let low_yield_account = super::tests::account();
    let low_yield_floor = t0 - 300;
    low_yield_account.goal(&low_yield_route, low_yield_floor);
    let mut low_yield_runner_route = required(&low_yield_route, &[RELAY]);
    low_yield_runner_route.group_id = Some(vec![4u8; 16]);
    let low_yield_host = TestHost::new(
        &low_yield_account,
        &clock,
        vec![low_yield_runner_route.clone()],
        &[&low_yield_relay],
    );
    low_yield_host.tails.stand(&low_yield_route, RELAY, t0);
    let mut low_yield_policy = policy;
    low_yield_policy.quantum = Duration::from_secs(10);
    low_yield_policy.request_timeout = Duration::from_secs(5);
    low_yield_policy.sweep.initial_delta = 30;
    low_yield_policy.sweep.max_delta = 30;
    low_yield_policy.slow_route_low_yield_bytes = 1_024;
    low_yield_policy.slow_route_low_yield_max_new_seconds = 60;
    low_yield_policy.unit.slow_route_backoff_streak = 4;
    // Leave only 30s uncovered per run so each quantum covers 30s (< 60s) while
    // reading >= 1_024 bytes -> low-yield `Slow`.
    let (mut ly_runner, _ly_h) = runner(&low_yield_host, low_yield_policy);
    for expected_streak in 1..=4 {
        low_yield_account.live_boundary(&low_yield_route, RELAY, low_yield_floor, t0 - 31);
        low_yield_account
            .app
            .uncover_recovery_coverage(
                std::slice::from_ref(&low_yield_route),
                t0 - 30,
                storage_sqlite::CopyFloorReason::Loss,
            )
            .unwrap();
        let ran_ly = ran(ly_runner.step().await);
        assert_eq!(ran_ly.key.route, low_yield_route);
        let sched = low_yield_account
            .app
            .recovery_route_schedule(&low_yield_route, &low_yield_policy.unit, clock.now())
            .unwrap();
        assert_eq!(sched.pacing.slow_streak, expected_streak);
        if expected_streak < 4 {
            assert_eq!(sched.pacing.backoff_step, 0);
        } else {
            assert_eq!(sched.pacing.backoff_step, 1);
            assert_eq!(
                sched.pacing.next_attempt_at_seconds,
                clock.now() + low_yield_policy.unit.slow_route_backoff_base_seconds
            );
        }
    }
    // Reopen debt while backed off: background runner idles until backoff expires.
    low_yield_account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&low_yield_route),
            t0 - 30,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let next_due = idle(ly_runner.step().await).expect("low-yield route backoff schedules wake");
    assert_eq!(
        next_due,
        clock.now() + low_yield_policy.unit.slow_route_backoff_base_seconds
    );

    // Opening the conversation window (`window = true`) immediately bypasses
    // the route backoff so the active chat never stalls.
    let mut open_window_route = low_yield_runner_route.clone();
    open_window_route.window = true;
    *low_yield_host.routes.lock().unwrap() = vec![open_window_route];
    let window_ran = ran(ly_runner.step().await);
    assert_eq!(window_ran.key.route, low_yield_route);
    assert_eq!(window_ran.outcome, Outcome::Advanced);
    assert!(
        low_yield_account
            .debt(&low_yield_route, RELAY, t0 - 1)
            .is_empty()
    );

    // 5. `Inbox` is exempt from slow-route demotion and backoff even after 4
    //    `DeadlineReached` quanta.
    let inbox = Route::Inbox;
    let inbox_relay = ModelRelay::new(RELAY, caps(500, true))
        .with_latency(Duration::from_millis(400))
        .build();
    let inbox_account = super::tests::account();
    let inbox_host = TestHost::new(
        &inbox_account,
        &clock,
        vec![required(&inbox, &[RELAY])],
        &[&inbox_relay],
    );
    inbox_account
        .app
        .record_recovery_relay_caps(RELAY, Some(recovery_caps(caps(500, true))), t0)
        .unwrap();
    // Create 12 disjoint owed ranges separated by 1s covered gaps so each 1s
    // quantum certifies two 400ms ranges and hits `DeadlineReached` on the 3rd.
    let inbox_floor = t0 - 200;
    inbox_account.goal(&inbox, inbox_floor);
    for i in 0..12u64 {
        let gap = inbox_floor + i * 10 + 5;
        inbox_account.live_boundary(&inbox, RELAY, gap, gap);
    }
    inbox_host.tails.stand(&inbox, RELAY, t0);
    let (mut inbox_runner, _h) = runner(&inbox_host, policy);
    for _ in 0..4 {
        let ran_unit = ran(inbox_runner.step().await);
        assert_eq!(ran_unit.key.route, inbox);
        assert_eq!(ran_unit.outcome, Outcome::Advanced);
    }
    assert_eq!(
        inbox_account
            .app
            .recovery_route_schedule(&inbox, &policy.unit, clock.now())
            .unwrap(),
        storage_sqlite::RecoveryRouteSchedule::default(),
        "Inbox must remain completely exempt from slow-route demotion and backoff"
    );
}

/// A noisy group that exhausts its per-route hourly attempt or byte cap pauses
/// only itself without tripping the account breaker, while healthy sibling
/// groups continue advancing cleanly.
#[tokio::test(start_paused = true)]
async fn route_hourly_cap_pauses_only_noisy_group_never_account_breaker() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let noisy_attempts = group(1);
    let healthy_a = group(2);
    let noisy_bytes = group(3);
    let healthy_b = group(4);

    let relay_a = ModelRelay::new(RELAY, caps(500, false))
        .with_latency(Duration::from_millis(400))
        .build();
    let relay_b = ModelRelay::new(OTHER_RELAY, caps(500, false))
        .reading_before_reply(2_048)
        .build();

    let mut policy = test_policy();
    policy.quantum = Duration::from_secs(1);
    policy.request_timeout = Duration::from_millis(800);
    policy.sweep.initial_delta = 60;
    policy.sweep.max_delta = 60;
    policy.unit.max_attempts_per_hour = 1_000;
    policy.unit.max_event_bytes_per_hour = 100 * 1024 * 1024;
    policy.unit.max_route_attempts_per_hour = 2;
    policy.unit.max_route_event_bytes_per_hour = 2_048;
    // Keep slow-route backoff streak high so this test isolates hourly caps.
    policy.unit.slow_route_backoff_streak = 100;

    // Part A: `noisy_attempts` hits `max_route_attempts_per_hour = 2` while
    // `healthy_a` finishes its debt cleanly.
    account.goal(&noisy_attempts, t0 - HOUR);
    account.goal(&healthy_a, t0 - 30);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&noisy_attempts, &[RELAY])],
        &[&relay_a, &relay_b],
    );
    host.tails.stand(&noisy_attempts, RELAY, t0);
    host.tails.stand(&healthy_a, RELAY, t0);

    let (mut owner, _handle) = runner(&host, policy);
    assert_eq!(ran(owner.step().await).key.route, noisy_attempts);
    assert_eq!(ran(owner.step().await).key.route, noisy_attempts);

    let sched = account
        .app
        .recovery_route_schedule(&noisy_attempts, &policy.unit, clock.now())
        .unwrap();
    assert!(
        sched
            .paused_until_seconds
            .is_some_and(|until| until > clock.now()),
        "noisy route must be paused at its per-route hourly attempts cap"
    );
    assert_eq!(
        account
            .app
            .recovery_account_paused_until(&policy.unit, clock.now())
            .unwrap(),
        None,
        "per-route attempt cap must never trip the account-wide breaker"
    );
    assert!(
        !account.debt(&noisy_attempts, RELAY, t0 - 1).is_empty(),
        "noisy route still has remaining debt when paused"
    );

    // Expose `healthy_a`: runner skips paused `noisy_attempts` and drains `healthy_a`.
    host.routes
        .lock()
        .unwrap()
        .push(required(&healthy_a, &[RELAY]));
    let ran_healthy = ran(owner.step().await);
    assert_eq!(ran_healthy.key.route, healthy_a);
    assert_eq!(ran_healthy.outcome, Outcome::Advanced);
    assert!(account.debt(&healthy_a, RELAY, t0 - 1).is_empty());

    // Part B: `noisy_bytes` hits `max_route_event_bytes_per_hour = 2_048` in
    // one slice while `healthy_b` still advances on `OTHER_RELAY`.
    account.goal(&noisy_bytes, t0 - 120);
    account.goal(&healthy_b, t0 - 30);
    host.tails.stand(&noisy_bytes, OTHER_RELAY, t0);
    host.tails.stand(&healthy_b, RELAY, t0);
    *host.routes.lock().unwrap() = vec![required(&noisy_bytes, &[OTHER_RELAY])];

    let mut byte_policy = policy;
    byte_policy.quantum = Duration::from_secs(10);
    byte_policy.request_timeout = Duration::from_secs(5);
    byte_policy.unit.max_route_attempts_per_hour = 100;
    let (mut byte_runner, _h) = runner(&host, byte_policy);
    assert_eq!(ran(byte_runner.step().await).key.route, noisy_bytes);
    let byte_sched = account
        .app
        .recovery_route_schedule(&noisy_bytes, &byte_policy.unit, clock.now())
        .unwrap();
    assert!(
        byte_sched
            .paused_until_seconds
            .is_some_and(|until| until > clock.now()),
        "noisy_bytes must pause at its per-route hourly byte cap"
    );
    assert_eq!(
        account
            .app
            .recovery_account_paused_until(&byte_policy.unit, clock.now())
            .unwrap(),
        None,
        "per-route byte cap must never trip the account-wide breaker"
    );

    // Reopen debt on `noisy_bytes` and add `healthy_b`: `noisy_bytes` stays
    // paused while `healthy_b` completes cleanly.
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&noisy_bytes),
            t0 - 120,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    *host.routes.lock().unwrap() = vec![
        required(&noisy_bytes, &[OTHER_RELAY]),
        required(&healthy_b, &[RELAY]),
    ];
    let ran_b = ran(byte_runner.step().await);
    assert_eq!(ran_b.key.route, healthy_b);
    assert_eq!(ran_b.outcome, Outcome::Advanced);
    assert!(account.debt(&healthy_b, RELAY, t0 - 1).is_empty());
    let paused_due = idle(byte_runner.step().await).expect("paused noisy_bytes schedules rolloff");
    assert_eq!(paused_due, byte_sched.paused_until_seconds.unwrap());

    // Opening `noisy_bytes`'s conversation window (`window = true`) bypasses
    // its per-route hourly byte pause immediately so the user's open chat drains.
    let mut open_noisy = required(&noisy_bytes, &[OTHER_RELAY]);
    open_noisy.window = true;
    *host.routes.lock().unwrap() = vec![open_noisy];
    let ran_window = ran(byte_runner.step().await);
    assert_eq!(ran_window.key.route, noisy_bytes);
    assert_eq!(ran_window.outcome, Outcome::Advanced);
    assert!(account.debt(&noisy_bytes, OTHER_RELAY, t0 - 1).is_empty());
}

/// Both proven and saturated (`FallbackToPrimary`) multi-`#h` quiet-sweep
/// batches must split fetched wire bytes across routes proportionally to their
/// demultiplexed events (preserving the exact single account total), so healthy
/// primary route A neither spends its route byte quota nor gets classified
/// low-yield for noisy peer B's events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batched_quiet_sweep_attributes_bytes_and_pacing_per_route() {
    let make_peer_event = |id_byte: u8, at: u64| {
        Event::new(
            EventId::from_byte_array([id_byte; 32]),
            *PUBKEY,
            Timestamp::from_secs(at),
            Kind::from(GROUP_MESSAGE_KIND),
            [Tag::parse(["h", hex::encode([2u8; 32]).as_str()]).unwrap()],
            "x".repeat(2_048),
            Signature::from_byte_array([1; 64]),
        )
    };

    // Phase 1: Proven multi-`#h` batch containing only peer B's large event.
    {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        // 30s window (< 60s low-yield threshold) so peer B's large event triggers
        // both its per-route byte cap and low-yield slow classification while
        // primary A (0 events) remains untouched.
        let floor = t0 - 30;
        let healthy_primary = group(1);
        let noisy_peer = group(2);

        let peer_event = make_peer_event(0x42, floor + 10);
        let peer_event_bytes = peer_event.as_json().len() as u64;

        let relay = ModelRelay::new(RELAY, caps(500, false))
            .with_events(vec![peer_event])
            .with_group_batching()
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            vec![
                required(&healthy_primary, &[RELAY]),
                required(&noisy_peer, &[RELAY]),
            ],
            &[&relay],
        );
        for route in [&healthy_primary, &noisy_peer] {
            account.goal(route, floor);
            host.tails.stand(route, RELAY, t0);
        }

        let mut policy = test_policy();
        policy.unit.max_route_event_bytes_per_hour = peer_event_bytes;
        policy.unit.max_event_bytes_per_hour = peer_event_bytes * 100;
        policy.slow_route_low_yield_bytes = peer_event_bytes;
        policy.slow_route_low_yield_max_new_seconds = 60;

        let (mut runner, _handle) = runner(&host, policy);
        let summary = ran(runner.step().await);
        assert_eq!(summary.key.route, healthy_primary);
        assert_eq!(summary.quanta, 2);
        assert_eq!(relay.batch_queries().len(), 1);
        assert!(relay.queries().is_empty());

        // Account receives the exact single batch total (no double charging).
        let account_usage = account.app.recovery_account_usage(clock.now()).unwrap();
        assert_eq!(account_usage.event_bytes, peer_event_bytes);

        // Healthy primary A (0 matched events) spends 0 route bytes and is neither
        // paused nor marked slow.
        let primary_sched = account
            .app
            .recovery_route_schedule(&healthy_primary, &policy.unit, clock.now())
            .unwrap();
        assert_eq!(
            primary_sched.paused_until_seconds, None,
            "healthy primary A must not inherit noisy peer B's batched bytes"
        );
        assert_eq!(
            primary_sched.pacing.slow_streak, 0,
            "healthy primary A must not be classified low-yield for peer B's events"
        );

        // Noisy peer B receives all batched bytes -> pauses at its route byte cap
        // AND increments `slow_streak` for low-yield `< 60s` coverage.
        let peer_sched = account
            .app
            .recovery_route_schedule(&noisy_peer, &policy.unit, clock.now())
            .unwrap();
        assert!(
            peer_sched
                .paused_until_seconds
                .is_some_and(|until| until > clock.now()),
            "noisy peer B must be charged its demultiplexed batched bytes"
        );
        assert_eq!(
            peer_sched.pacing.slow_streak, 1,
            "noisy peer B must be classified low-yield from its own demultiplexed bytes"
        );
    }

    // Phase 2: Saturated (`FallbackToPrimary`) multi-`#h` batch where noisy
    // peer B fills the relay cap (`received == cap == 2`) and primary A falls
    // back to a single-route sweep returning 0 events. Peer B must receive the
    // saturated batch's route byte charge while primary A stays unpaused and
    // non-slow, and the account records the exact single batch byte total.
    {
        let account = account();
        let clock = Clock::new();
        let t0 = clock.now();
        let floor = t0 - 30;
        let healthy_primary = group(1);
        let noisy_peer = group(2);

        let peer_ev1 = make_peer_event(0x51, floor + 10);
        let peer_ev2 = make_peer_event(0x52, floor + 20);
        let total_peer_bytes = (peer_ev1.as_json().len() + peer_ev2.as_json().len()) as u64;

        let relay = ModelRelay::new(RELAY, caps(2, false))
            .with_events(vec![peer_ev1, peer_ev2])
            .with_group_batching()
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            vec![
                required(&healthy_primary, &[RELAY]),
                required(&noisy_peer, &[RELAY]),
            ],
            &[&relay],
        );
        for route in [&healthy_primary, &noisy_peer] {
            account.goal(route, floor);
            host.tails.stand(route, RELAY, t0);
        }

        let mut policy = test_policy();
        policy.unit.max_route_event_bytes_per_hour = total_peer_bytes;
        policy.unit.max_event_bytes_per_hour = total_peer_bytes * 100;
        policy.slow_route_low_yield_bytes = total_peer_bytes;
        policy.slow_route_low_yield_max_new_seconds = 60;

        let (mut runner, _handle) = runner(&host, policy);
        let summary = ran(runner.step().await);
        assert_eq!(summary.key.route, healthy_primary);
        assert_eq!(summary.outcome, Outcome::Advanced);
        assert_eq!(relay.batch_queries().len(), 1);
        assert_eq!(
            relay.queries().len(),
            1,
            "saturated batch must fall back to a single-route sweep on primary A"
        );
        assert!(account.debt(&healthy_primary, RELAY, t0 - 1).is_empty());

        let account_usage = account.app.recovery_account_usage(clock.now()).unwrap();
        assert_eq!(
            account_usage.event_bytes, total_peer_bytes,
            "saturated fallback batch must charge the exact single wire total to the account"
        );
        assert_eq!(
            account
                .app
                .recovery_account_paused_until(&policy.unit, clock.now())
                .unwrap(),
            None
        );

        let primary_sched = account
            .app
            .recovery_route_schedule(&healthy_primary, &policy.unit, clock.now())
            .unwrap();
        assert_eq!(
            primary_sched.paused_until_seconds, None,
            "healthy primary A must not absorb noisy peer B's saturated batch bytes on fallback"
        );
        assert_eq!(
            primary_sched.pacing.slow_streak, 0,
            "healthy primary A must not be marked slow for noisy peer B's saturated batch"
        );

        let peer_sched = account
            .app
            .recovery_route_schedule(&noisy_peer, &policy.unit, clock.now())
            .unwrap();
        assert!(
            peer_sched
                .paused_until_seconds
                .is_some_and(|until| until > clock.now()),
            "noisy peer B must be charged its saturated batch bytes and pause at its route cap"
        );
    }
}

/// Explicit repair must clear route-level pacing and budget accumulated during
/// its passes on EVERY post-rearm exit, including a transient storage failure
/// reading the post-pass `repaired` verdict (`RepairEnd::Failed`), while
/// keeping `account_recovery_budget` intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repair_clears_route_pacing_and_budget_even_on_verdict_failure() {
    let account = account();
    let clock = Clock::new();
    let t0 = clock.now();
    let route = group(1);
    let relay = ModelRelay::new(RELAY, caps(500, false))
        .reading_before_reply(2_048)
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&route, &[RELAY])],
        &[&relay],
    );
    host.tails.stand(&route, RELAY, t0);

    let mut policy = test_policy();
    policy.unit.max_route_event_bytes_per_hour = 2_048;
    policy.unit.max_event_bytes_per_hour = 2_048 * 100;

    // Debt turns during `repair`:
    // 0: `rearm`
    // 1: Step 1 `admit`
    // 2: Step 1 `survey` -> runs 1 quantum spending route attempts & bytes
    // 3: Step 2 `admit`
    // 4: Step 2 `survey` -> nothing owed left, ends `run_pass_within`
    // 5: verdict `repaired(turn, requested)` -> inject transient storage error
    host.fail_debt_preparations(5, 1);

    let (mut runner, _handle) = runner(&host, policy);
    let bound = PassBound {
        deadline: tokio::time::Instant::now() + Duration::from_secs(30),
        stop: CancellationToken::new(),
        repair_until: None,
    };
    let end = runner.repair(&bound).await;
    assert!(
        matches!(end, RepairEnd::Failed(_)),
        "expected repair to exit via RepairEnd::Failed on transient verdict-read failure"
    );
    let account_usage = account.app.recovery_account_usage(clock.now()).unwrap();
    assert!(
        account_usage.attempts >= 1 && account_usage.event_bytes >= 2_048,
        "repair pass must have run and retained its account-wide budget charge, got {account_usage:?}"
    );
    assert!(
        account
            .app
            .recovery_route_schedules(&policy.unit, clock.now())
            .unwrap()
            .is_empty(),
        "repair must clear per-route pacing and budget even when exiting via RepairEnd::Failed"
    );
}

/// Regression for #4092: tail-less background routes must not enter an infinite
/// rolling-window sweep loop when another unit enters retry/cooldown `Idle`,
/// when an unrelated relay reconnects, or when `PriorityHints` changes for
/// another group. Only the affected relay/route (or an explicit `bump` /
/// `connectivity_restored` / route-scoped loss) may renew a tail-less unit's
/// background window.
// A paused clock (current-thread only) advances only on explicit test ticks.
#[tokio::test(start_paused = true)]
async fn tail_less_group_does_not_repoll_rolling_windows_across_idle_timers_unrelated_wakes_or_hints()
 {
    let account = account();
    let clock = Clock::new();
    let start = clock.now();
    let route_a = group(1);
    let route_b = group(2);
    account.goal(&route_a, start - 100);
    account.goal(&route_b, start - 100);

    let relay_1 = ModelRelay::new(RELAY, caps(500, false)).build();
    let relay_2 = ModelRelay::new(OTHER_RELAY, caps(500, false)).build();
    let relay_3 = ModelRelay::new("wss://c.example", caps(500, false)).build();
    let dead = ModelRelay::new("wss://dead.example", caps(500, false))
        .unreachable()
        .build();
    let host = TestHost::new(
        &account,
        &clock,
        vec![
            shared(
                &route_a,
                &[RELAY, OTHER_RELAY, "wss://c.example", "wss://dead.example"],
            ),
            shared(&route_b, &[RELAY]),
        ],
        &[&relay_1, &relay_2, &relay_3, &dead],
    );
    let (wake_tx, _) = tokio::sync::watch::channel(0u64);
    let (mut runner, handle) = RecoveryRunner::waking_on(
        host.clone(),
        test_policy(),
        recovery_credits::private_recovery_credit_pool_for_test(),
        wake_tx.clone(),
    );

    // Initial drain: all 3 healthy relays of route_a + route_b prove through `start`,
    // while `dead` fails Unreachable and schedules `next_due = start + 30`.
    let mut initial_due = None;
    for _ in 0..10 {
        match runner.step().await {
            Step::Ran(_) => clock.advance(1),
            Step::Idle { next_due } => {
                initial_due = next_due;
                break;
            }
            Step::Raced => {}
            Step::Stopped => panic!("runner stopped unexpectedly"),
        }
    }
    let retry_at = initial_due.expect("dead relay must schedule retry next_due");
    assert_eq!(relay_1.queries().len(), 2, "route_a and route_b on relay_1");
    assert_eq!(relay_2.queries().len(), 1, "route_a on relay_2");
    assert_eq!(relay_3.queries().len(), 1, "route_a on relay_3");

    // 1. Advance to the dead relay's retry timer (`Idle { next_due: Some(..) }`):
    //    ONLY `dead` may retry; the already-proved healthy tail-less relays must
    //    not re-sweep a rolling `[start+1, now]` window.
    clock.advance(retry_at - clock.now());
    let mut after_timer_due = None;
    for _ in 0..10 {
        match runner.step().await {
            Step::Ran(ran) => {
                assert_eq!(
                    ran.key.relay, "wss://dead.example",
                    "healthy tail-less relays must not re-sweep on an Idle retry timer wake"
                );
                clock.advance(1);
            }
            Step::Idle { next_due } => {
                after_timer_due = next_due;
                break;
            }
            Step::Raced => {}
            Step::Stopped => panic!("runner stopped unexpectedly"),
        }
    }
    assert!(after_timer_due.is_some());
    assert_eq!(relay_1.queries().len(), 2);
    assert_eq!(relay_2.queries().len(), 1);
    assert_eq!(relay_3.queries().len(), 1);

    // 2. Routine non-window-renewing wake (as `AppTransportRouting::wake_recovery_runner`
    //    emits on live-EOSE fence tickets or route updates), reconnect of ONLY
    //    `wss://c.example`, and opening `route_b`'s conversation window via
    //    `PriorityHints`: ONLY `wss://c.example` (for route_a) and `route_b`
    //    (newly opened window on relay_1) may renew; `route_a` on `relay_1` and
    //    `relay_2` must NOT re-sweep.
    clock.advance(60);
    wake_tx.send_modify(|count| *count = count.wrapping_add(1));
    handle.relay_reconnected("wss://c.example");
    handle.set_hints(PriorityHints {
        held: BTreeSet::new(),
        window: BTreeSet::from([route_b.clone()]),
    });
    for _ in 0..10 {
        match runner.step().await {
            Step::Ran(ran) => {
                let allowed = (ran.key.route == route_b && ran.key.relay == RELAY)
                    || ran.key.relay == "wss://c.example"
                    || ran.key.relay == "wss://dead.example";
                assert!(
                    allowed,
                    "unrelated tail-less unit must not re-sweep on routine wake, sibling relay reconnect, or other group hint"
                );
                clock.advance(1);
            }
            Step::Idle { .. } => break,
            Step::Raced => {}
            Step::Stopped => panic!("runner stopped unexpectedly"),
        }
    }
    assert_eq!(
        relay_2.queries().len(),
        1,
        "route_a on relay_2 must still have only its initial query"
    );
    assert_eq!(
        relay_3.queries().len(),
        2,
        "reconnected wss://c.example must renew its own window"
    );

    // 3. Route-scoped loss on `route_b` renews ONLY `route_b` via
    //    `recovery_coverage_mark` without re-sweeping `route_a`.
    clock.advance(60);
    let loss_floor = clock.now() - 10;
    account
        .app
        .uncover_recovery_coverage(
            std::slice::from_ref(&route_b),
            loss_floor,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    wake_tx.send_modify(|count| *count = count.wrapping_add(1));
    let relay_1_before_loss = relay_1.queries().len();
    for _ in 0..10 {
        match runner.step().await {
            Step::Ran(ran) => {
                let allowed = ran.key.route == route_b || ran.key.relay == "wss://dead.example";
                assert!(
                    allowed,
                    "route-scoped loss on route_b must not re-sweep unrelated tail-less route_a"
                );
                clock.advance(1);
            }
            Step::Idle { .. } => break,
            Step::Raced => {}
            Step::Stopped => panic!("runner stopped unexpectedly"),
        }
    }
    assert!(
        relay_1.queries().len() > relay_1_before_loss,
        "route_b must recover its newly lost window"
    );
    assert_eq!(
        relay_2.queries().len(),
        1,
        "route_a on relay_2 must remain untouched by route_b loss"
    );

    // 4. Explicit `connectivity_restored` DOES renew all tail-less windows.
    clock.advance(60);
    handle.connectivity_restored();
    for _ in 0..10 {
        match runner.step().await {
            Step::Ran(_) => clock.advance(1),
            Step::Idle { .. } => break,
            Step::Raced => {}
            Step::Stopped => panic!("runner stopped unexpectedly"),
        }
    }
    assert_eq!(
        relay_2.queries().len(),
        2,
        "ConnectivityRestored must renew tail-less windows"
    );
}

mod tx_batching;
