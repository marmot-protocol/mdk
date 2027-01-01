# AGENTS.md - crates/marmot-app/src/client/history_recovery

History recovery coverage ledger, recovery runner (`admission`, `select`, `host`, `repair`, `post_join`), history floor,
and "history may be incomplete" notices. For crate-wide invariants, global safety rules, Tier 1 approval gates, and
verification reconciliation see [`../../../AGENTS.md`](../../../AGENTS.md) and [`../AGENTS.md`](../AGENTS.md).
Module paths below are relative to `crates/marmot-app/`.

## Rules

- Keep the coverage-ledger recorder in `src/client/history_recovery/recovery_coverage.rs` (mdk#2660). It records at owner seams only:
  account open (`record_open_coverage_goals`), the runner's routing-change settlement, loss imports
  (`synchronize_recovery_loss`; storage un-covers the ledger inside the import transaction, and inside each receipt
  release) and native synchronization (`synchronize_native_replay`). Conversion and new loss imports are
  authoritative and fallible: `synchronize_recovery_loss` builds current routes with validated standing floors, completes conversion,
  records its per-cause aggregate `conversion` trace before the first quantum, acknowledges that report and imports
  ongoing evidence through `import_recovery_loss_to_ledger`, without creating old loss jobs. A newly armed
  epoch-gap obligation and invalidation of its group's existing ledger goals commit together through
  `arm_epoch_gap_recovery`. Invalidate only on a new obligation revision, using the durable goal bounded by retention,
  never the Welcome hint; duplicate observations preserve replacement coverage. Failed writes remain buffered for
  the existing retry seam. Wake the runner after the transaction succeeds. The native source's
  original range is durably owed before its generation may authorize a cursor seal; the seal still checks placement,
  spill and held input under the existing locks. A failed ledger write never grants that permission. Every account open widens every current route's standing goal, cursor or not; a runner
  settles routing changes and widens current routes' goals before reading debt. Both widen the ledger directly. A live boundary proves only
  what its relay's count does, once per generation: from the
  second after the oldest event counted (never before the REQ's `since`) through the second before the count's
  `requested_at`. An empty count proves nothing, and no NIP-11 limit is read: the relay pool drops some frames
  uncounted, so a count cannot show a reply was not cut, and relays are assumed to cut newest first. The one
  exception is `ReplayLiveCount::sent_nothing`: the account pool's wire tap saw no EVENT frame for the REQ before its
  EOSE, so the empty count proves from the REQ's `since` (`live_boundary_since`). Never derive it from anything but
  the wire. A count whose relay said it held events back (`ReplayLiveCount::withheld`: NIP-67 `auth`, or `more` on
  an empty reply) proves nothing and keeps no live tail. It keeps a join from owing each quiet route a sliver
  (`a_burst_of_quiet_joins_costs_recovery_linear_in_the_joins`). It also proves a quiet group's whole history, so a
  runner fixture that owes history on a quiet group either owes it through a loss (`uncover_recovery_coverage`) after
  its live REQs went out or opts out with `MarmotApp::with_unvouched_relay_replies_for_test`; tests of the wire
  proof itself never opt out. Read the
  un-cover mark before each look at the adapter and write through `record_recovery_coverage_since`; a route that
  loss imported since the last look may have reached never proves again on a generation that carries it, and loss
  that names no routes reaches every route (`LiveCoverage`); the log is read again after the look so loss imported
  during it gives no tail; when slices are written, the adapter is looked at again after the write, and a
  generation it no longer reports streaming with the same count gives none either. Past the request an open,
  healthy REQ vouches only provisionally: `LiveTails`, held in memory and never written to the ledger, because nothing
  proves when an open REQ stopped delivering. A tail starts at the count's `live_from`, which for a REQ the relay pool
  sent again is its EOSE, never the request stamp, and stands only while the adapter reports the count streaming
  (`ReplayEndpointView::streaming`: the relay client still names the connection its serial started on); a count
  that is not streaming is recorded as ended. A tail can outlive its REQ by the time the adapter takes to process
  notifications already queued for that relay, an accepted limit: a forwarder that falls behind records loss, which
  breaks it, and a tail never reaches the ledger. Read tails at every debt read; they lapse without an event. A route whose group's live frames
  the adapter's fence holds gets no live boundary until they are released, while its tail stands. Debt that drives work reads the ledger only up to
  `LiveTails::owed_until`, refreshed by `AppClient::live_tails`; without it an idle connected account owes its own
  live frames. Storage keeps a released receipt's second out of every live boundary, and a tail starts past the
  newest one on its route; only a fetch proof covers it, on its own relay. Live-boundary tests live in
  `history_recovery/recovery_coverage/live_boundary_tests.rs`. The runner's debt turns age the ledger out of the retention window
  (`prune_runner_retention`), passing the current routes and their required relays, so what they still owe below the
  floor is parked as each route's remainder and goals rise to the floor. Standing goals
  (startup history, epoch gaps) start at `standing_floor`: a group copy's Welcome time less the allowance, never below
  the window. Read that hint from durable group metadata, not the hydration-gated live accessor: runtime opens defer
  MLS hydration, and an overly early goal cannot narrow later. Propagate metadata read errors instead of treating
  them as a missing hint; validate all standing floors before widening goals. That time is only a hint: never use it to retire,
  un-cover or drop debt by itself. Periodic NIP-77 re-checks (`recheck::survey`/`owed`/`begin`) also honor it as a
  non-retiring scheduling floor (`RunnerRoute::welcome_floor`, bypassed by explicit repair when `DebtTurn::repair_until`
  is set) without retiring anything below it so `EpochGap`, loss, and clock-skewed post-Welcome commits remain
  recoverable. The one exception is a rejoin (a replacement install, mdk#2660 row 11): it decides
  the retirement, and the copy's standing floor only bounds it (`settle_recovery_rejoins`). It logs aggregate counts only.
- Keep the recovery runner in `src/client/history_recovery/recovery_runner.rs` and its `admission`, `select`, `quantum`, `compare`,
  `recheck`, `epoch_gap`, `repair`, `catch_up`, `policy`, `tails` and `host` modules (mdk#2660 phase 4). It owns every history
  fetch for every account; there is no other owner and no switch back. `prepare_runner_ownership` converts and
  imports loss and enables live fences before any subscription activates. A
  counted live REQ is held until the runner answers it (`fence_live_frames`); test fixtures that need a caught-up
  account answer it the same way. The catching-up status stays empty until a runner surveys.
  `epoch_gap` gives unresolved durable epoch gaps bounded return visits, including non-NIP-77 relays. Visits
  reopen only that group's retention-bounded goals and use ordinary quanta, credits, staging and account caps.
  A visit persists the second it began, and the background window below reaches at least it. Live fences and
  finite targets keep their normal priority and other groups continue to read their current debt.
  Every background unit without a standing tail or a retained goal end (any route, the inbox too) owes only
  through the window the drain first observed it in (`select::BackgroundWindows`, mdk#3538): its own answers
  never extend it, so slow relays cannot keep a drain from ending. The windows persist across `Idle` (including
  retry/cooldown/probe/recheck timer wakes) and routine `wake_recovery_runner` bumps (live EOSE fence tickets,
  route updates, dismissals), and clear on explicit test-only `RecoveryRunnerHandle::bump`, `ConnectivityRestored`,
  account-wide loss, or an explicit `sync()`/`repair()`; newly prioritized `PriorityHints` routes, route-scoped
  loss or released receipts (via `recovery_coverage_mark`), newly staged history (per group), lost tails, and
  reconnected relays (per relay) renew only the affected units. Suspended and given-up routes do not pin a stale
  window. Never poll a tail-less route on a timer of its own: once its window is proved, newer history there waits
  for one of those or an explicit `sync()`. Explicit passes and repairs use no window; a
  pass still stops before a healthy tail, and a repair reads through its request time.
  A separate durable budget keyed by the missing epoch survives restart: partial sweep progress and same-epoch
  ticket revisions never reset it. Complete visits without actual epoch recovery back off using the existing
  unit policy and eventually park the EpochGap visibly. Explicit repair resets the budget; a higher stalled
  epoch starts a new one. Before each debt turn, actual local epoch advancement clears resolved gaps.
  A source that failed off the admission frontier cannot block a healthy source's next visit; its range
  stays uncovered and its own unit backoff/breaker still applies. A visit completes only after at least
  one required source covered its goal and its own group's releasable staging drained. An all-source outage
  leaves the current visit in progress; unrelated staging never postpones completion. Partial progress alone ends no visit.
  Suspended groups receive no visits. Healthy periodic rechecks remain NIP-77-only. `host` is its only seat:
  the account worker spawns it with the worker, serves one of its turns each pass of its loop (as comparison
  admission gets one) and waits for the next in one select arm, and stops it on the client at every exit that still
  holds one (`SpawnedRunner::stop`), so a preempted quantum settles there but nothing is ingested on the way out.
  Whoever lets go of a runner, by a stop, an abort or a dropped in-place pass, refunds the attempts it began and never
  settled as `Unanswered` (`OpenAttempts`), through storage that is still open, and a settle whose write failed stays
  open for that refund. `shutdown_and_close` refunds only if storage is still open as the runner stops; otherwise,
  and after a crash, the charge stays until it ages out of the hour. A
  directly owned client (`MarmotApp::sync_account`, or `MarmotApp::client()` under `test-support`) runs one pass in
  place from `sync()` and from `next_event()`'s loss branch; `sync()` then reads the live frames the pass released before returning, since no worker will. Debt-turn preparation is fallible: a route-goal/retirement write failure keeps the pending route
  changes and returns its storage error without running the debt read. The existing admission/survey local-failure
  backoff schedules its retry; never add an immediate self-wake or report a successful zero-debt survey on failure.
  On an unpaused `AllDebt` survey with zero debt candidates and multiple due NIP-77 rechecks (`CachedRecheckPlan`,
  mdk#5208), background replanning reuses the remaining recheck candidates in place for up to 60 seconds instead of
  re-surveying the full account after every clean zero-staging recheck lane; any comparison-staged event
  (`compare.rs`), cap re-arming (`recheck.rs`), ended relay cooldown or `recheck_revision` mismatch, wake, hint, pause,
  relay change, fence, explicit pass, or non-clean outcome invalidates the cache immediately (ordinary fetch staging in
  `quantum.rs` clears the cache when its fetch lane joins) so admission and debt are never delayed.
  The worker never awaits a pass, the network or a credit. The host routes a fetched event through the
  adapter's installed subscriptions, which trail the routes a debt turn reads: a valid event that routes nowhere yet
  stops its slice uncovered as a local failure (`SinkStop::Unrouted`), and only an invalid one is dropped. Wake it
  through `AppTransportRouting`'s sender at the chokepoint that changes debt or routes (loss import, goal widening,
  route replacement, a released receipt, a dismissal, a group lifecycle effect), never per call site; it re-reads
  the ledger on every wake. Its own routing-change settlement widens goals without a wake because the same turn
  immediately reads the debt. Every ledger and retry-state write happens in a worker turn; the
  NIP-11 caps read runs off the worker before acquiring a process-wide `RecoveryCreditPool` permit (so slow HTTP fetches never hold scarce recovery credits across accounts or relay lanes), while the credit wait and sweep/compare I/O run off the worker and the `begin` turn reads fresh ledger state (any rare stale-caps write against a concurrent reconnect self-heals on the next reconnect or TTL refresh). Background execution runs up to `RUNNER_MAX_CONCURRENT_RELAY_LANES` distinct relays concurrently as `tokio::task::JoinSet` tasks (strictly `<= 1` quantum per relay URL, keeping lanes progressing across bounded worker-turn channels while `plan_background_lanes` runs, aborting remaining tasks on drop, and draining lanes before foreground passes/repairs); multi-`#h` quiet-sweep batching groups up to `RUNNER_MAX_QUIET_SWEEP_BATCH_ROUTES` overlapping group routes that sweep with saturation cooldown suppression, strict `#h` demuxing, and per-route fallback when its first reply is capped/closed/uncovered; after a proven, small and quick reply it goes on to the routes' next owed window in the same quantum and attempt, naming only the routes that owe it, until about a page of events is held, and a later reply that proves nothing ends the batch without taking anything back; group routes that compare on a relay with a published `max_limit` share one NIP-77 comparison instead (`compare::run_batch`), each window naming only the groups that owe it, staged per route, with refusals, timeouts and withheld ids striking none of them (refunded sweep peers do not emit a `recovery_runner_fetched` audit row). Live
  tails are a query read fresh in each turn, never stored. A quantum's outcome comes from `quantum::classify` alone (the plan's outcome table): newly
  covered seconds settle `Advanced` before any relay verdict, a local write failure outranks both, and a deadline
  reached right after a `rate-limited:` reply settles `RateLimited`. Every event byte a required relay sends is
  charged to the account's rolling hour, cut and discarded replies included; best-effort relays and foreground
  single-group catch-up quanta (`catch_up_group`, which also preserve active shared relay cooldowns and use
  `scoped_debt_turn` without account-wide ledger pruning or unrelated housekeeping) are exempt so user-initiated
  catch-up cannot trip the shared account breaker or touch unrelated groups.
  A quantum cut by its deadline, shutdown or the pass deadline interrupts its request in flight rather than dropping
  it, so the reply it was reading is charged too (`SweepRelay::interrupt`); an interrupted request is no answer and
  never clears a rate limit. Runtime shutdown tears the relay plane down alongside the workers' runner stops, so a
  request that teardown dropped before the stop arrived settles as that shutdown's preemption (`SweepEnd::Cancelled`),
  never as the relay's `Unreachable` verdict (`preempted_by_transport_stop`).
  A comparison or re-check quantum settles through the same table: its end maps to a sweep end (`compare::verdict`).
  A re-check settles the relay and the account budget but never its unit's retry state, records pass progress only
  under the pass revision it began on (a request that makes the pass due mid-quantum wins), never un-covers, clamps to
  a rejoined route's copy floor (excluding `BeforeThisCopy` retired spans) and, outside explicit repair, to a
  Welcome-joined route's non-retiring `welcome_floor`, and coalesces contiguous covered and
  non-`BeforeThisCopy` retired spans into minimal comparison ranges while keeping late-finding attribution exact inside
  staging; it runs every 24 h after initial catch-up/baseline seeding or the last full pass, only when no debt unit is eligible, on required relays whose recorded caps show NIP-77 (fresh debt units and newly observed `LiveBoundary`-only units seed a one-shot baseline completion timestamp outside explicit repair, rejoin replacement copies keep `NULL` so the new copy gets a full pass, `repair::rearm` ensures missing required rows before `rearm_all_recovery_units`, and `select::begin_batch` ensures `NULL` for routes joining mid-repair so explicit repair always re-checks every required unit). Storage makes a relay's
  re-checks due from `cooldown_since - recheck_cooldown_skew_seconds` (15 min) in the same write that ends a cooldown longer than an hour while preserving `recheck_completed_at_seconds` so repeated scoped outage passes never postpone the 24 h full pass (promoting already-overdue units directly to a full pass, and preserving older in-progress positions and already-due full passes); do not split that into a second write. Each `debt_turn` and `begin_turn` reuses one `Admission` instance across epoch-gap checks, fence updates, staging reads, survey/planning, and trailing `live_fences`, invalidating only the affected caches when a turn actually mutates debt, fences, or staged rows.
  Each bounded admission batch checks due epoch-gap visits inside its existing planning turn when unasked work is
  allowed (`RecoveryRunnerPolicy::effective_wake_scope` == `WakeScope::AllDebt`: always in `CursorPersistence::Advance`, and in
  `CursorPersistence::Frozen` only during an explicit repair). Merely pending
  gap work adds no worker round trip; ready history continues draining within the caller's existing bound.
  Opening a visit yields to ordinary debt selection so unrelated staging cannot postpone its fetch. Updated
  frontiers still hold newer staging; nonempty or held staging alone never defers needed network work.
  Send that bounded admission batch in one worker command, stopping its attempted
  prefix on the first NoTrace/error, pending effects or self-removal; never charge every input a separate worker handoff.
  Admission releases a group's staged events oldest first below its admission frontier, never past an event the
  engine kept no trace of, except one it refused for its group's resources after a failed peel (`Admitted::Refused`;
  a quarantined group's gate refuses unopened, so its refusal stays `NoTrace` and holds): that row is let go of with
  its second still covered and its group goes on, since the engine then refused only what it could not open under any
  key the group holds, and a hold would pin the group's fetches, fence and the account cursor until a deferred
  backlog drained that a group at a fixed epoch never drains. Nothing is swept, compared or re-checked for a group admission cannot drain (held, or
  admission waiting after local failures), and a re-check gets no frontier exemption from backpressure. Only capture debt below a non-empty live count fences;
  fetched staging inside that capture keeps it fenced until admission, even after acquisition coverage completes.
  Staging outside a capture never turns empty-count or restart-gap debt into a fence. The fence is a query
  (`live_fences`) over each unit's durable capture ranges, holding through an account breaker pause and while no
  required relay serves the group and a unit still pursuing its debt owes it: through unreachable spells, cooldowns
  and deadline-cut answers, until the unit saturates (an answered quantum stopped on the first second it owes because
  its relay cannot prove it under the caps the relay published, or, with no document, because the relay refused
  the NEG-OPEN for that second before any NIP-77 reply, sent a NOTICE the SDK reads as "negentropy not supported"
  (`bad msg` with `unknown cmd`, `negentropy` or `NEG-`), or listed too many ids for it: such a relay can never
  prove the second, so holding buys nothing (mdk#3264); migration 0151 records that second, and a change in the relay's recorded caps
  clears it; a deadline cut or an inconclusive NIP-77 answer (a listed id the relay then withheld, a malformed
  exchange, or a cut one-id fetch) never saturates) or breaks (a live frame
  opened ahead of its sender's owed messages can put them past the ratchet's out-of-order window for good). A
  saturated unit leaves the frontier even after advancing, while that second is still the first it owes. A quantum
  whose proven slices an un-cover took back mid-fetch settles as unanswered: due again at once, holding its fence.
  Every debt turn first prunes the ledger to the retention floor (once per hour of floor movement per process), so a
  capture older than the window fences nothing. A wake-collection (`CursorPersistence::Frozen`) process's runner
  admits and answers fences, skips background epoch-gap visits, and fetches only for every route of a group that
  currently has a buffered live frame held behind a fence in the adapter (`ReplayAdmissionStatus::held_frames`,
  waking on `fence_held_generation` changes as well as `fence_ticket` changes; quiet groups sharing an armed batched
  live REQ fence wait for `Advance`), or for an explicit full-history repair (`WakeScope::HeldFramesOnly`, never falling back to `survey.fenced`). The runner reads live counts through its
  own `LiveCount`, never the coverage recorder's facts. `recovery_runner_live_state` (and `recovery_runner_live_counts`
  for standalone callers) maps the admitted counts into it with the adapter's replay generation, fence ticket, and held
  routes; the host skips rebuilding `live_fences_snapshot()` and re-pushing `fence_live_frames` on unscoped `debt_turn`
  and `begin_turn` calls when `Admission` did not invalidate fences or staging and `LastFenced::full_snapshot_holds`
  (unchanged `replay_generation`, fence ticket, routing version, connection serial, `PRAGMA data_version`,
  `SqliteAppStorage::recovery_fence_revision` / `recovery_non_uncover_fence_revision`, `recovery_coverage_mark`,
  live-count captures, and route/tail fingerprints, no backward clock jump, and no expired `clock_sensitive` entry),
  and caches account-level rejoin and epoch-gap housekeeping across unchanged `debt_turn`s via `LastHousekeepingState`
  keyed on connection serial, pre-rejoin routing version, `PRAGMA data_version`, routed-group committed-generation and notice write counters, and
  unhydrated/quarantined/pending-handoff counts (keeping non-terminal unrouted epoch-gap intents uncached; per-lane `begin_batch` and `recheck::begin` still use `begin_turn` to
  skip account-level housekeeping while pushing live fences whenever an input moved or `Admission` invalidated, so
  caps-change rearming and saturation clears never leave an unfenced window).
  Runner-owned startup completes fallible conversion and `enable_live_fences` before any native input or REQ.
  The adapter fetches no history of its own; ordinary ordered ingress and count facts stay. Worker startup/reconnect and direct seating
  repeat this guard. Failed preparation leaves the runner absent and the existing paced subscription-refresh retry
  armed; the worker seats it once a preparation succeeds, even if that refresh then fails (`recovery_runner_due`).
  Imported loss releases the plane cursor fence only at the exact
  generation/writer barrier; transactional evidence reclamation follows, restoring the guard on failure. This handoff never records recovery success or coverage. The inbox is a route like a group's, compared only and never
  swept (`compare::plan_inbox`); a relay that will not compare it refuses its unit, never that relay's group
  comparisons, and admission never fences it. Explicit repair (`repair`) is one request the runner
  takes at a step boundary (`RecoveryRunner::repair` under a `PassBound`): a re-arm turn, then passes whose turns the
  waiting caller serves, until a verdict turn or the bound's stop or deadline, which settles the quantum in flight.
  Explicit repair includes history through its request time inside a healthy live tail: a relay may restore stored
  events without redelivering them on the open live REQ. Its request-local `PassBound::repair_until` changes debt
  reads only for that repair, including admission and the verdict; cancellation/drop leaves normal tail authority
  unchanged. Ordinary passes still subtract healthy live tails. The
  worker uses its normal scheduler for the initial catch-up, so commands and durable sends get turns between drain
  slices. Outside catch-up a durable send takes turns with background work and runs behind the commands queued by the
  time the loop top reads its row. A send runs only once the loop top has tied the turn to its row. While the
  admission gate is held there is no row, and a send that ran without one would pass commands queued before it was
  saved. Neither the loop top's look nor the drain's read waits for another thread, where the worker would see no
  stop. When a busy store or a held gate leaves either one unsure, an owed turn keeps its row, commands queued after
  that row keep waiting, and the look repeats after a short retry. No send drains before a look has succeeded.
  During startup hydration the reads of the outbox still wait for the store.
  A `select!` arm below the high send arm that can stay ready runs one unit and clears `submission_yield_turns` (a
  replay change takes one turn), or a queued send waits for its whole backlog. An overdue secondary retry clears it
  too, although it yields to the queued send before it tries its relay, so it can hold back the arms below it until
  the outbox is empty. Below the low send arm, an arm that yields first does not run while a queued send can
  (mdk#4187). The recovery-runner and native-admission turns at the loop top run once per pass and take no part in
  this, so each can run in every pass between two sends, usually four or five. Do not let them clear
  `submission_yield_turns`, or a full outbox and a recovery backlog leave live input no turn.
  The worker seats its recovery runner before serving queued repairs, which wait for that initial drain.
  A later successful paced preparation retry seats the runner at a loop boundary.
  Only the caller's cancel trips the bound's stop, which only preempts: the caller decides `Cancelled` first, as
  today (`serve_repair`). Verdicts are today's, never `Ok`, leave a suspended group's routes out, and need something
  judged: no covered window without a non-suspended route, each with a required relay. A verdict waits for a re-check
  only where `recheck::owed`, the survey's own predicate, owes one. Each survey publishes the routes with a required unit still catching up
  (`RunnerHost::surveyed`) into `AppTransportRouting`'s catching-up watch: the only source of the account recovery
  status and the worker's `RecoveryStatusChanged` cue. It never says which of a route's relays owe, since hosts
  see only groups and the inbox (mdk#3538). A broken unit, probing or not, is never catching up. The
  coverage ledger raises no notice: neither a broken unit's park nor a route's remainder is evidence that messages
  are missing (decided with Jeff, 2026-11-13; mdk#3308). Keep `HistoryNoticeCause::UnprovenHistory` for
  compatibility, never emitted. A broken unit probes quietly instead: every debt turn first arms the probes whose
  time passed (`arm_due_recovery_probes(now, max_broken_probes)`, in each host's `debt_turn`), a failed probe (`NoProgress`,
  `Refused`, `Unreachable`, or `RateLimited`, while `Narrowed`/`Unanswered`/`LocalFailure` preserve the probe grant) re-parks under the same
  revision on a doubling interval (`RUNNER_PROBE_BASE_SECS` to `RUNNER_PROBE_CAP_SECS`) for at most `RUNNER_MAX_BROKEN_PROBES` (10)
  failed probes before going quiescent until fresh loss, explicit repair, or retention pruning clears its last
  `PARKED_SPAN`, and the survey's `probe_due` wakes an idle runner only for uncapped, non-quiesced probes.
  Durable per-route slow-group pacing and rolling-hour budgets (`account_recovery_route_pacing`, `account_recovery_route_budget`,
  migration 0236; `Inbox`, open conversation windows `route.window`, and explicit `repair_full_history` exempt, with repair clearing
  route pacing/budget on every post-rearm exit) isolate noisy or slow-crawling groups (pacing aggregates per route across its relays):
  progressing or `Narrowed` `DeadlineReached` debt quanta and progressing incomplete high-byte/deadline re-check quanta (`DemoteOnly`) increment
  `slow_streak` to demote background routes to class 4 behind healthy class 3, exclude them from quiet-sweep `batch_peers`, and cap
  each demoted group via `InFlightLanes` to at most 1 concurrent relay lane after `RUNNER_SLOW_ROUTE_DEMOTE_STREAK = 2` without
  imposing sleep backoff (a partial reply without progress says the connection is slow, not the group, and changes nothing);
  `NoProgress`, non-moving re-check, or low-yield (`>= 1 MiB && < 60 s`) debt quanta (`Slow`) additionally
  start exponential backoff (`30 s -> 30 m`) after `RUNNER_SLOW_ROUTE_BACKOFF_STREAK = 4`; proven and saturated (`FallbackToPrimary`)
  quiet-sweep batches charge their single account total and per-route demultiplexed shares once via `charge_recovery_batch_bytes`
  (preserving the single account total even across partial sibling storage faults, and attributing saturated batch bytes to busy
  contributors instead of primary A); and per-route hourly caps (`600` quanta / `128 MiB`) pause only the offending group route
  without tripping the account breaker. Parked (`exhausted = 1` / `parked_at_ms IS NOT NULL`) and
  user-dismissed (`retired = 1`) `EpochGap` groups whose `local_epoch <= stalled_epoch` are quiesced on `#h` routes
  outside explicit repair (`given_up_groups`: zero periodic/post-cooldown NIP-77 rechecks, zero background `#h` sweeps,
  excluded from `catching_up` and `live_fences` so `Inbox` replacement Welcomes and live `#h` Commits remain unfenced;
  explicit `repair_full_history` unparks `exhausted = 1`, and advancing `local_epoch > stalled_epoch` automatically
  resumes `#h` recovery). `ledger_route_tag` stays for the runner's audit rows.
  An Unrecoverable group's routes are suspended (`RunnerRoute.unrecoverable`, read from the engine's group record
  each debt turn): never scheduled, charged, broken or probed, left out of admission so what they staged is given
  back as an unlisted route's is. A
  retained route's ceiling (`retained_route_goal_until`) caps every debt and re-check read through
  `DebtTurn::owed_until`/`checked_until`; never store it. Route-gone retirement runs only in the runner's debt turn
  (`settle_recovery_route_changes`), from drops `replace_group_routes` records once a runner tracks them; a full
  `replace` records only inbox drops, and a group left with no route is forgotten, not retired. A relay the routes
  carry again reopens only its `RouteGone` spans; do not re-arm units on a route add. Reconnects come from the relay
  pool's connection generations (`NostrSdkRelayClient::relay_connections`), diffed at each step, and an unknown caps
  read (`None`) is never evidence. A relay that connected before a runner's first look counts as reconnected only if
  the first survey that meets it finds a cooldown an earlier session stored (`note_stored_cooldowns`, mdk#4908), so a
  restart probes it once and a cooldown that starts later in the session waits. A cooling relay that has served a
  live REQ since its last failed attempt (`NostrSdkRelayClient::relays_heard`) is tried again no
  sooner than `RUNNER_HEARD_RETRY_SECS` after that attempt, whatever its stored backoff (`note_heard_relays`); every such attempt restarts that wait whatever its
  outcome, live traffic never resets the backoff, and it does not cut a rate limit's cooldown short (after a restart only
  the stored streak tells the two apart, `RelaySurveyHealth::unreachable_at`). Window hints come from the live
  conversation captures (`open_conversation_groups`). The breaker's pauses and late findings are process counters
  (`ACCOUNT_PAUSES` and `LATE_FINDINGS`, read in tests via `recovery_runner_counts`) carried only by the v5 `recovery_runner_paused` row, written through the turn's audit
  sink (`WorkerTurn::audit`). The runner's other v5 rows (`recovery_runner/audit.rs`) go through the same hook
  (`WorkerTurn::audit`, `DebtTurn::audit`, which take the MLS group a row is about): one `recovery_runner_fetched` per
  quantum that began, one `recovery_runner_changed` per unit or route transition, raced begins coalesced per route
  (`audit::Races`), and held live frames once per transition (`audit::Holds`). Never write one per survey, idle step or
  catching-up flip, never await to write one, and keep audit-only storage reads infallible for the runner (a failed
  read loses the row, not the step). Logs carry aggregates only.
- The recovery runner owns every history fetch (mdk#2660 phase 4); the old owner's grant, comparison job and
  epoch-gap paging are deleted (5c2a846b4 is the last commit with them), and so are its startup comparison slot,
  retry pacing and loss acknowledgment (rows 9–10). Runtime catch-ups only drain the live
  queue. Every recovery seam and every startup or explicit `sync()` flushes recovery observations, debt or not,
  which imports new loss into the ledger and wakes the runner; a directly owned client then runs one runner pass
  in place. A discarded spill row records loss evidence and the client imports it, as overflow observation does. Nothing re-subscribes to recover history, and only startup, a frozen
  wake or an unactivated client installs live subscriptions. Explicit full-history repair is one request the
  account's runner serves (`history_recovery/recovery_runner/repair.rs`). It never reports complete: history below the retained
  window is unsearched (`BelowRetentionWindow` when the window is covered), so never certify explicit history from a
  window. Repair tests live in `src/client/history_recovery/recovery_runner/repair/tests.rs`. See the README for the
  automatic-recovery and send-fairness limits.
- A dismissed "history may be incomplete" notice is the one user-authorized ending for parked recovery debt
  besides qualified completion, and never counts as coverage or a recovery success. A parked epoch-gap obligation
  retires through `retire_parked_recovery_obligation`, its own outcome; a dismissal of a ledger notice id an earlier
  release showed returns `false` and retires nothing. Loss is ledger debt, so no dismissal releases the
  delivery-loss fence: the loss import does. Notice ids are opaque and must not be logged.
- Floor every history REQ at an anchor, less `HISTORY_FLOOR_CLOCK_SKEW_ALLOWANCE` (`history_floor`, ledger A14): the
  post-join maintenance REQ at the Welcome that installed the copy (`Group::local_copy_welcome_created_at`, never the
  local join time, which an offline member reaches long after the Welcome), and a retained route at the moment
  `refresh_from_group` saw it replaced (`AppPriorNostrRoute::replaced_at`). A retained route stored before switch times
  were kept is stamped by the first `load_state` that finds it, and the stamp is persisted at once
  (`stamp_unrecorded_prior_route_switches`) so later launches never move its floor forward. Keep each group's current
  route first in the routing table (`replace_group_routes` preserves the caller's order; a new lead is a change): the
  adapter reads the lead as the route that resumes from the cursor. A locally deleted group lists its current route
  first too, never its frontier copy.
- Keep the post-join history fetch's lifetime apart from the PostJoin obligation's phase (mdk#2626). The runner's
  post-join collection (`src/client/history_recovery/recovery_runner/post_join.rs`, advanced by
  `advance_post_join_maintenance_subscriptions`) keeps a copy's collection while its fetch is owed, whatever phase
  commits moved the obligation to. It ends the fetch as `Fetched` only once the coverage ledger covers the copy's
  whole requested range on its required relays, nothing of the route is staged and every source is placed; the
  deadline expires only a fetch whose range was never acquired. A collection for another copy never ends the current
  one. The fetch never moves the obligation, so self-update timing stays the obligation's own.

## Verification notes

- Edits to `src/client/history_recovery.rs`, `src/client/history_recovery/`, or `src/client/recovery.rs` automatically
  un-skip slow recovery/selective-history tests in fast-mode `just dependents-nextest`.
- Changes affecting recovery, convergence, or multi-client delivery also require `just simulator-smoke` (and checking
  `formal/` correspondence if lifecycle/rehydration/fairness claims are affected; see
  [`.agents/land-change.md`](../../../../../.agents/land-change.md)).
