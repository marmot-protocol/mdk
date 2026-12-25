----------------------- MODULE RecoveryLaneScheduling -----------------------
(* Bounded TLA+ model of MDK's Gen-3 concurrent per-relay recovery lane
   scheduler, ConnectivityRestored generation fencing, per-outage-spell
   reconnect probes, deferred in-flight reconnect signals, and foreground
   Pass preemption (`drain_lanes`).

   Production owners:
   - `crates/marmot-app/src/client/history_recovery/recovery_runner.rs`:
     `run`, `plan_background_lanes`, `take_reconnects_with_lanes`,
     `record_reconnected_relay`, `build_lane_request`, `apply_lane_outcome`,
     `finish_background_lane`, `drain_lanes`, `take_connectivity_restored`,
     `run_pass_within`, `step_within`.
   - `crates/marmot-app/src/client/history_recovery/recovery_runner/select.rs`:
     `Memory::reconnect_probes`, `Memory::connectivity_restored`,
     `Memory::relay_reconnected`, `Memory::probe_since`,
     `Memory::cooldown_due`, `Memory::spend_reconnect_probe`,
     `Memory::settle_reconnect_probe`, `RelaySurveyHealth::blocks_attempt`,
     `pick_many`.
   - `crates/storage-sqlite/src/app/recovery_units.rs`:
     `relay_cool_down_tx` (`COALESCE(cooldown_since_seconds, ?2)`),
     `relay_answered_tx`, `record_recovery_relay_reconnected`.

   Domain and bounds:
   - Two relays (`Relays = {1, 2}`), `MaxLanes = 2` (at most 1 lane per relay).
   - Durable relay cooldown spells (`spellSince[r] \in 0..MaxSpells`,
     `cooldownActive[r] \in BOOLEAN`), starting in active outage spell `1`.
     When `MaxSpells = 2`, relay 1 may suffer a fresh second outage spell
     (`spellSince = 2`) after spell 1 settles.
   - Connectivity restoration generation (`connGen`, `seenConnGen \in 0..MaxConnGen`).
   - Bounded external reconnect signals (`MaxReconnectSignals`, eventual input
     closure; default `3` to cover initial probe + duplicate flap + post-refresh
     probe or expired-cooldown flap).
   - At most `MaxPassPreemptions = 1` foreground `Pass` preemption (`drain_lanes`).
   - Volatile runner probe table (`probeSpell[r]`, `probeArmed[r]`),
     queued reconnect signals (`queuedReconnect[r]`), in-flight lane state
     (`laneCount[r]`, `laneProbeSince[r]`, `laneConnGen[r]`), and foreground
     pass state (`passState`).
   - Safety monitors (`probeSpentGen`, `probesInSpellGen`, `pendingReconnect`)
     are always active; pure reachability witness latches (`deferredWitness`,
     `midFlightSurvivedRelay`, `connRefreshedRelay`, `passDrainedRelay`) are
     gated by `TrackWitnesses` (exact bisimulation since they never enable
     actions or affect any safety or liveness property).
*)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS FairRun, RelaysEventuallyReachable, RelaysEventuallyAnswer,
          MaxSpells, MaxReconnectSignals, TrackWitnesses

Relays == {1, 2}
MaxLanes == 2
MaxConnGen == 1
MaxPassPreemptions == 1

VARIABLES spellSince, cooldownActive, reachable, secondSpellUsed,
          connGen, seenConnGen,
          probeSpell, probeArmed,
          queuedReconnect, reconnectSignals,
          laneCount, laneProbeSince, laneConnGen,
          passState, passPreemptions,
          \* Safety monitors (always active; never enable actions)
          probeSpentGen, probesInSpellGen, pendingReconnect,
          \* Witness latches (gated by TrackWitnesses; never enable actions)
          deferredWitness,
          midFlightSurvivedRelay,
          connRefreshedRelay,
          passDrainedRelay

vars == <<spellSince, cooldownActive, reachable, secondSpellUsed,
          connGen, seenConnGen,
          probeSpell, probeArmed,
          queuedReconnect, reconnectSignals,
          laneCount, laneProbeSince, laneConnGen,
          passState, passPreemptions,
          probeSpentGen, probesInSpellGen, pendingReconnect,
          deferredWitness,
          midFlightSurvivedRelay,
          connRefreshedRelay,
          passDrainedRelay>>

InFlight(r) == laneCount[r] > 0
TotalInFlight == laneCount[1] + laneCount[2]

(* Mirrors the armed-probe case of `Memory::probe_since` (`select.rs`):
   returns `spellSince[r]` iff relay `r` has an active durable cooldown AND
   `reconnect_probes[r]` holds an armed probe matching that exact spell.
   Production also returns the spell for a relay heard from again
   (`Memory::heard_retries`, mdk#4908). That retry never arms or spends a
   probe, so it starts like an ordinary lane after `CooldownExpires(r)`.
   README.md says how each end matches. *)
ProbeSince(r) ==
    IF cooldownActive[r] /\ probeArmed[r] /\ probeSpell[r] = spellSince[r]
    THEN spellSince[r]
    ELSE 0

(* Mirrors `Memory::cooldown_due` (`select.rs`):
   an active cooldown blocks selection unless bypassed by an armed probe. A
   heard relay's earlier due second is an early `CooldownExpires(r)`, which is
   untimed here. *)
CooldownBlocks(r) == cooldownActive[r] /\ ProbeSince(r) = 0

(* True when `plan_background_lanes` has no non-in-flight queued reconnect left
   to drain before `survey_for_pick` / `pick_many`. *)
NoIdleQueuedReconnects ==
    \A q \in Relays : (~queuedReconnect[q] \/ InFlight(q))

Init ==
    /\ spellSince = [r \in Relays |-> 1]
    /\ cooldownActive = [r \in Relays |-> TRUE]
    /\ reachable = [r \in Relays |-> FALSE]
    /\ secondSpellUsed = FALSE
    /\ connGen = 0
    /\ seenConnGen = 0
    /\ probeSpell = [r \in Relays |-> 0]
    /\ probeArmed = [r \in Relays |-> FALSE]
    /\ queuedReconnect = [r \in Relays |-> FALSE]
    /\ reconnectSignals = 0
    /\ laneCount = [r \in Relays |-> 0]
    /\ laneProbeSince = [r \in Relays |-> 0]
    /\ laneConnGen = [r \in Relays |-> 0]
    /\ passState = "None"
    /\ passPreemptions = 0
    /\ probeSpentGen = [r \in Relays |-> 0]
    /\ probesInSpellGen = [r \in Relays |-> 0]
    /\ pendingReconnect = [r \in Relays |-> FALSE]
    /\ deferredWitness = "None"
    /\ midFlightSurvivedRelay = 0
    /\ connRefreshedRelay = 0
    /\ passDrainedRelay = 0

(* ---- Environment & External Signal Actions ---- *)

(* Relay `r` becomes reachable (network/relay recovers from outage). *)
RelayBecomesReachable(r) ==
    /\ ~reachable[r]
    /\ reachable' = [reachable EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<spellSince, cooldownActive, secondSpellUsed,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   probeSpentGen, probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* When `MaxSpells >= 2`, after spell 1 settles on relay 1, relay 1 can suffer
   a fresh second outage spell (`spellSince = 2`), verifying that a new spell
   earns a fresh probe allowance without requiring `ConnectivityRestored`. *)
RelayBecomesUnreachable(r) ==
    /\ MaxSpells >= 2
    /\ r = 1
    /\ reachable[r]
    /\ spellSince[r] = 0
    /\ ~secondSpellUsed
    /\ ~InFlight(r)
    /\ reachable' = [reachable EXCEPT ![r] = FALSE]
    /\ secondSpellUsed' = TRUE
    /\ UNCHANGED <<spellSince, cooldownActive,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   probeSpentGen, probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Durable relay cooldown timer elapses (`cooldown_until <= now`), clearing
   `cooldownActive[r]` while preserving `spellSince[r]` until an attempt
   actually answers (`relay_answered_tx`). *)
CooldownExpires(r) ==
    /\ cooldownActive[r]
    /\ cooldownActive' = [cooldownActive EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<spellSince, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   probeSpentGen, probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* OS signals a genuine `ConnectivityRestored` edge
   (`Signals::connectivity_restored.fetch_add(1)` + `wake` bump). *)
SignalConnectivityRestored ==
    /\ connGen < MaxConnGen
    /\ \E r \in Relays : spellSince[r] > 0 \/ InFlight(r)
    /\ connGen' = connGen + 1
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   probeSpentGen, probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Relay pool reports a reconnect for `r` (`RecoveryRunnerHandle::relay_reconnected`
   or `Connections::moved` -> inserts `r` into `Signals::reconnected`). *)
RelayReconnectSignal(r) ==
    /\ reconnectSignals < MaxReconnectSignals
    /\ (spellSince[r] > 0 \/ InFlight(r))
    /\ ~queuedReconnect[r]
    /\ reconnectSignals' = reconnectSignals + 1
    /\ queuedReconnect' = [queuedReconnect EXCEPT ![r] = TRUE]
    /\ pendingReconnect' = [pendingReconnect EXCEPT ![r] = TRUE]
    /\ deferredWitness' =
        IF TrackWitnesses /\ deferredWitness = "None" /\ InFlight(r)
        THEN IF r = 1 THEN "Deferred1" ELSE "Deferred2"
        ELSE deferredWitness
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   probeSpentGen, probesInSpellGen,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* ---- Runner Loop: ConnectivityRestored & Reconnect Handling ---- *)

(* Mirrors `RecoveryRunner::take_connectivity_restored` (`recovery_runner.rs:2374-2381`)
   and `Memory::connectivity_restored` (`select.rs:216-220`).
   Runs at the start of `plan_background_lanes` (when `TotalInFlight < MaxLanes`)
   or `step_within` (when `passState = "Serving"`).
   Clears spent probes while preserving armed-but-unspent probe grants. *)
TakeConnectivityRestored ==
    /\ passState # "Draining"
    /\ (TotalInFlight < MaxLanes \/ passState = "Serving")
    /\ seenConnGen < connGen
    /\ seenConnGen' = connGen
    /\ probeSpell' = [r \in Relays |-> IF probeArmed[r] THEN probeSpell[r] ELSE 0]
    /\ probeArmed' = [r \in Relays |-> probeArmed[r]]
    /\ probeSpentGen' = [r \in Relays |-> IF probeArmed[r] THEN probeSpentGen[r] ELSE 0]
    /\ probesInSpellGen' = [r \in Relays |-> 0]
    /\ connRefreshedRelay' =
        IF TrackWitnesses /\ connRefreshedRelay = 0
        THEN IF probeSpell[1] # 0 /\ ~probeArmed[1] THEN 1
             ELSE IF probeSpell[2] # 0 /\ ~probeArmed[2] THEN 2
             ELSE 0
        ELSE connRefreshedRelay
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   pendingReconnect, deferredWitness,
                   midFlightSurvivedRelay,
                   passDrainedRelay>>

(* Mirrors `take_reconnects_with_lanes` (`recovery_runner.rs:2425-2481`) +
   `record_reconnected_relay` (`2484-2549`) + `Memory::relay_reconnected`
   (`select.rs:235-269`):
   - Partitions `Signals::reconnected` into idle (`ready`) and in-flight
     (`busy`, preserved in `queuedReconnect`).
   - Applies `Memory::relay_reconnected` for idle relay `r`:
     * Active cooldown (`Some((spell_since, true))`): arm `(spell_since, TRUE)`
       ONLY if no marker for `spell_since` already exists (spent stays spent;
       armed stays armed).
     * Expired cooldown with open spell (`Some((spell_since, false))`): keep
       any marker for `spell_since`, clear markers from older spells.
     * No spell (`None`): clear any old marker. *)
TakeReconnect(r) ==
    /\ passState # "Draining"
    /\ (TotalInFlight < MaxLanes \/ passState = "Serving")
    /\ seenConnGen = connGen
    /\ queuedReconnect[r]
    /\ ~InFlight(r)
    /\ queuedReconnect' = [queuedReconnect EXCEPT ![r] = FALSE]
    /\ pendingReconnect' = [pendingReconnect EXCEPT ![r] = FALSE]
    /\ deferredWitness' =
        IF TrackWitnesses
           /\ ((deferredWitness = "Deferred1" /\ r = 1)
               \/ (deferredWitness = "Deferred2" /\ r = 2))
           /\ spellSince[r] > 0 /\ cooldownActive[r] /\ probeSpell[r] # spellSince[r]
        THEN "Executed"
        ELSE deferredWitness
    /\ IF spellSince[r] > 0 /\ cooldownActive[r]
       THEN IF probeSpell[r] = spellSince[r]
            THEN UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>
            ELSE /\ probeSpell' = [probeSpell EXCEPT ![r] = spellSince[r]]
                 /\ probeArmed' = [probeArmed EXCEPT ![r] = TRUE]
                 /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]
       ELSE IF spellSince[r] > 0 /\ ~cooldownActive[r]
       THEN IF probeSpell[r] # 0 /\ probeSpell[r] # spellSince[r]
            THEN /\ probeSpell' = [probeSpell EXCEPT ![r] = 0]
                 /\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]
                 /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]
            ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>
       ELSE /\ probeSpell' = [probeSpell EXCEPT ![r] = 0]
            /\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]
            /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   probesInSpellGen,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* ---- Runner Loop: Background Per-Relay Lanes ---- *)

(* Mirrors `plan_background_lanes` + `select::pick_many` + `build_lane_request`
   + `lanes.spawn` + `begin_batch` (`recovery_runner.rs:1868-1886, 2235-2263`):
   snapshots `(ProbeSince(r), seenConnGen)` into the spawned lane, records `r`
   in `in_flight_relays`, and counts a cooldown-bypassing probe attempt. *)
SpawnBackgroundLane(r) ==
    /\ passState = "None"
    /\ seenConnGen = connGen
    /\ NoIdleQueuedReconnects
    /\ TotalInFlight < MaxLanes
    /\ ~InFlight(r)
    /\ ~CooldownBlocks(r)
    /\ (spellSince[r] > 0 \/ ~reachable[r])
    /\ LET ps == ProbeSince(r)
       IN /\ laneCount' = [laneCount EXCEPT ![r] = laneCount[r] + 1]
          /\ laneProbeSince' = [laneProbeSince EXCEPT ![r] = ps]
          /\ laneConnGen' = [laneConnGen EXCEPT ![r] = seenConnGen]
          /\ IF ps # 0
             THEN probesInSpellGen' =
                    [probesInSpellGen EXCEPT ![r] = IF @ < 2 THEN @ + 1 ELSE 2]
             ELSE UNCHANGED probesInSpellGen
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   passState, passPreemptions,
                   probeSpentGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Shared answered-lane settlement body (`quantum::settle(Advanced | NoProgress)`
   -> `relay_answered_tx` + `finish_background_lane` + `apply_lane_outcome`
   (`settle_reconnect_probe`)). Used both during normal background completion
   and when `drain_lanes` joins a lane that already answered before cancellation. *)
ApplyLaneAnswered(r) ==
    /\ spellSince' = [spellSince EXCEPT ![r] = 0]
    /\ cooldownActive' = [cooldownActive EXCEPT ![r] = FALSE]
    /\ laneCount' = [laneCount EXCEPT ![r] = laneCount[r] - 1]
    /\ laneProbeSince' = [laneProbeSince EXCEPT ![r] = 0]
    /\ laneConnGen' = [laneConnGen EXCEPT ![r] = 0]
    /\ probeSpell' = [probeSpell EXCEPT ![r] = 0]
    /\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]
    /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]
    /\ probesInSpellGen' = [probesInSpellGen EXCEPT ![r] = 0]

(* Normal background lane completion with an answered outcome. *)
FinishLaneAnswered(r) ==
    /\ passState = "None"
    /\ InFlight(r)
    /\ reachable[r]
    /\ ApplyLaneAnswered(r)
    /\ UNCHANGED <<reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   queuedReconnect, reconnectSignals,
                   passState, passPreemptions,
                   pendingReconnect, deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Shared settlement body for `Unreachable` and `RateLimited`
   (`quantum::settle(Unreachable | RateLimited)` -> `relay_cool_down_tx` +
   `finish_background_lane` + `apply_lane_outcome`):
   - Preserves existing `spellSince[r]` via `COALESCE`, or starts spell 2 on
     relay 1 when `spellSince[1] = 0` (`secondSpellUsed`).
   - Spends the reconnect probe ONLY when `laneConnGen[r] = seenConnGen`. *)
ApplyLaneCooldown(r) ==
    /\ (spellSince[r] > 0 \/ (r = 1 /\ secondSpellUsed))
    /\ spellSince' = [spellSince EXCEPT ![r] = IF spellSince[r] > 0 THEN spellSince[r] ELSE 2]
    /\ cooldownActive' = [cooldownActive EXCEPT ![r] = TRUE]
    /\ laneCount' = [laneCount EXCEPT ![r] = laneCount[r] - 1]
    /\ laneProbeSince' = [laneProbeSince EXCEPT ![r] = 0]
    /\ laneConnGen' = [laneConnGen EXCEPT ![r] = 0]
    /\ IF laneProbeSince[r] # 0 /\ laneConnGen[r] = seenConnGen
       THEN /\ probeSpell' = [probeSpell EXCEPT ![r] = laneProbeSince[r]]
            /\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]
            /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = laneConnGen[r]]
       ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>
    /\ midFlightSurvivedRelay' =
        IF TrackWitnesses /\ midFlightSurvivedRelay = 0
           /\ laneProbeSince[r] # 0 /\ laneConnGen[r] < seenConnGen /\ probeArmed[r]
        THEN r
        ELSE midFlightSurvivedRelay
    /\ UNCHANGED <<reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   queuedReconnect, reconnectSignals,
                   passState, passPreemptions,
                   probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Mirrors `quantum::settle(Unreachable)`: an unreachable relay, OR a stale
   pre-recovery lane (`laneConnGen[r] < connGen`) whose old socket timed out
   after OS connectivity returned. *)
FinishLaneUnreachable(r) ==
    /\ passState = "None"
    /\ InFlight(r)
    /\ (~reachable[r] \/ laneConnGen[r] < connGen)
    /\ ApplyLaneCooldown(r)

(* Mirrors `quantum::settle(RateLimited)`: a reachable relay on the current
   connectivity generation can still rate-limit requests, renewing cooldown
   without clearing the outage spell. *)
FinishLaneRateLimited(r) ==
    /\ passState = "None"
    /\ InFlight(r)
    /\ reachable[r]
    /\ laneConnGen[r] = connGen
    /\ ApplyLaneCooldown(r)

(* ---- Runner Loop: Foreground Pass Preemption (`drain_lanes` + `serve`) ---- *)

(* Mirrors `self.passes.recv()` / `self.passes.try_recv()` (`recovery_runner.rs:1998, 2059`):
   preempts active background lanes via `drain_lanes` before entering `serve`. *)
RequestPass ==
    /\ passState = "None"
    /\ passPreemptions < MaxPassPreemptions
    /\ TotalInFlight > 0
    /\ passPreemptions' = passPreemptions + 1
    /\ passState' = "Draining"
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   probeSpentGen, probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Mirrors `drain_lanes` (`recovery_runner.rs:1968-1984`) joining one cancelled
   background lane (`SweepEnd::Cancelled` -> `Outcome::Unanswered`,
   `probe_spent = TRUE`): durable spell/cooldown stay unchanged while the probe
   is spent iff `laneConnGen[r] = seenConnGen`. *)
DrainLaneCancelled(r) ==
    /\ passState = "Draining"
    /\ InFlight(r)
    /\ laneCount' = [laneCount EXCEPT ![r] = laneCount[r] - 1]
    /\ laneProbeSince' = [laneProbeSince EXCEPT ![r] = 0]
    /\ laneConnGen' = [laneConnGen EXCEPT ![r] = 0]
    /\ IF laneProbeSince[r] # 0 /\ laneConnGen[r] = seenConnGen
       THEN /\ probeSpell' = [probeSpell EXCEPT ![r] = laneProbeSince[r]]
            /\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]
            /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = laneConnGen[r]]
       ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen>>
    /\ passDrainedRelay' =
        IF TrackWitnesses /\ passDrainedRelay = 0 THEN r ELSE passDrainedRelay
    /\ midFlightSurvivedRelay' =
        IF TrackWitnesses /\ midFlightSurvivedRelay = 0
           /\ laneProbeSince[r] # 0 /\ laneConnGen[r] < seenConnGen /\ probeArmed[r]
        THEN r
        ELSE midFlightSurvivedRelay
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   queuedReconnect, reconnectSignals,
                   passState, passPreemptions,
                   probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   connRefreshedRelay>>

(* Mirrors `drain_lanes` (`recovery_runner.rs:1968-1984`) joining a background
   lane that had already answered before observing cancellation, applying its
   answered outcome through `finish_background_lane` while draining. *)
DrainLaneAnswered(r) ==
    /\ passState = "Draining"
    /\ InFlight(r)
    /\ reachable[r]
    /\ ApplyLaneAnswered(r)
    /\ passDrainedRelay' =
        IF TrackWitnesses /\ passDrainedRelay = 0 THEN r ELSE passDrainedRelay
    /\ UNCHANGED <<reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   queuedReconnect, reconnectSignals,
                   passState, passPreemptions,
                   pendingReconnect, deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay>>

(* Mirrors `drain_lanes` completing and entering `self.serve(request)`. *)
FinishDrainLanes ==
    /\ passState = "Draining"
    /\ TotalInFlight = 0
    /\ passState' = "Serving"
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passPreemptions,
                   probeSpentGen, probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Mirrors `step_within(Some(bound), false)` executing one synchronous step
   on an eligible relay `r` during a foreground `Pass` (`recovery_runner.rs:2334-2370`). *)
PassRunStepAnswered(r) ==
    /\ passState = "Serving"
    /\ seenConnGen = connGen
    /\ \A q \in Relays : ~queuedReconnect[q]
    /\ ~CooldownBlocks(r)
    /\ reachable[r]
    /\ spellSince[r] > 0
    /\ spellSince' = [spellSince EXCEPT ![r] = 0]
    /\ cooldownActive' = [cooldownActive EXCEPT ![r] = FALSE]
    /\ probeSpell' = [probeSpell EXCEPT ![r] = 0]
    /\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]
    /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = 0]
    /\ IF ProbeSince(r) # 0 /\ probesInSpellGen[r] >= 1
       THEN probesInSpellGen' = [probesInSpellGen EXCEPT ![r] = 2]
       ELSE probesInSpellGen' = [probesInSpellGen EXCEPT ![r] = 0]
    /\ UNCHANGED <<reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   pendingReconnect, deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Mirrors a foreground pass step ending in `Unreachable` or `RateLimited`,
   renewing cooldown (reachable relays can also rate-limit during a pass). *)
PassRunStepCooldown(r) ==
    /\ passState = "Serving"
    /\ seenConnGen = connGen
    /\ \A q \in Relays : ~queuedReconnect[q]
    /\ ~CooldownBlocks(r)
    /\ (spellSince[r] > 0 \/ (r = 1 /\ secondSpellUsed))
    /\ LET ps == ProbeSince(r)
       IN /\ IF ps # 0
             THEN /\ probesInSpellGen' =
                       [probesInSpellGen EXCEPT ![r] = IF @ < 2 THEN @ + 1 ELSE 2]
                  /\ probeSpell' = [probeSpell EXCEPT ![r] = ps]
                  /\ probeArmed' = [probeArmed EXCEPT ![r] = FALSE]
                  /\ probeSpentGen' = [probeSpentGen EXCEPT ![r] = seenConnGen]
             ELSE UNCHANGED <<probeSpell, probeArmed, probeSpentGen, probesInSpellGen>>
          /\ spellSince' = [spellSince EXCEPT ![r] = IF spellSince[r] > 0 THEN spellSince[r] ELSE 2]
          /\ cooldownActive' = [cooldownActive EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passState, passPreemptions,
                   pendingReconnect, deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

(* Mirrors `run_pass_within` finishing (idle or deadline reached) and returning
   to the background multi-lane loop. *)
EndPass ==
    /\ passState = "Serving"
    /\ passState' = "None"
    /\ UNCHANGED <<spellSince, cooldownActive, reachable, secondSpellUsed,
                   connGen, seenConnGen,
                   probeSpell, probeArmed,
                   queuedReconnect, reconnectSignals,
                   laneCount, laneProbeSince, laneConnGen,
                   passPreemptions,
                   probeSpentGen, probesInSpellGen, pendingReconnect,
                   deferredWitness,
                   midFlightSurvivedRelay,
                   connRefreshedRelay,
                   passDrainedRelay>>

Next ==
    \/ SignalConnectivityRestored
    \/ TakeConnectivityRestored
    \/ RequestPass
    \/ FinishDrainLanes
    \/ EndPass
    \/ \E r \in Relays :
        \/ RelayBecomesReachable(r)
        \/ RelayBecomesUnreachable(r)
        \/ CooldownExpires(r)
        \/ RelayReconnectSignal(r)
        \/ TakeReconnect(r)
        \/ SpawnBackgroundLane(r)
        \/ FinishLaneAnswered(r)
        \/ FinishLaneUnreachable(r)
        \/ FinishLaneRateLimited(r)
        \/ DrainLaneCancelled(r)
        \/ DrainLaneAnswered(r)
        \/ PassRunStepAnswered(r)
        \/ PassRunStepCooldown(r)

(* Local scheduling fairness: timers expire, runner processes ConnectivityRestored
   and queued reconnects, foreground passes finish draining and return, and
   enabled background lanes spawn and settle via some outcome. *)
Fairness ==
    /\ SF_vars(TakeConnectivityRestored)
    /\ WF_vars(FinishDrainLanes)
    /\ WF_vars(EndPass)
    /\ \A r \in Relays :
        /\ WF_vars(CooldownExpires(r))
        /\ SF_vars(TakeReconnect(r))
        /\ SF_vars(SpawnBackgroundLane(r))
        /\ WF_vars(FinishLaneAnswered(r) \/ FinishLaneUnreachable(r) \/ FinishLaneRateLimited(r))
        /\ WF_vars(DrainLaneCancelled(r) \/ DrainLaneAnswered(r))

(* Network reachability assumption: every relay eventually becomes reachable. *)
EventualReachability ==
    \A r \in Relays : WF_vars(RelayBecomesReachable(r))

(* Network answered-response assumption: a reachable relay that is repeatedly
   attempted does not persistently rate-limit forever; it eventually answers
   (`Advanced` / `NoProgress`) and settles its outage spell. *)
EventualAnswer ==
    \A r \in Relays : SF_vars(FinishLaneAnswered(r))

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ (FairRun => Fairness)
    /\ (RelaysEventuallyReachable => EventualReachability)
    /\ (RelaysEventuallyAnswer => EventualAnswer)

(* ---- Safety invariants ---- *)

TypeOK ==
    /\ spellSince \in [Relays -> 0..MaxSpells]
    /\ cooldownActive \in [Relays -> BOOLEAN]
    /\ reachable \in [Relays -> BOOLEAN]
    /\ secondSpellUsed \in BOOLEAN
    /\ connGen \in 0..MaxConnGen
    /\ seenConnGen \in 0..MaxConnGen
    /\ seenConnGen <= connGen
    /\ probeSpell \in [Relays -> 0..MaxSpells]
    /\ probeArmed \in [Relays -> BOOLEAN]
    /\ queuedReconnect \in [Relays -> BOOLEAN]
    /\ reconnectSignals \in 0..MaxReconnectSignals
    /\ laneCount \in [Relays -> 0..2]
    /\ laneProbeSince \in [Relays -> 0..MaxSpells]
    /\ laneConnGen \in [Relays -> 0..MaxConnGen]
    /\ passState \in {"None", "Draining", "Serving"}
    /\ passPreemptions \in 0..MaxPassPreemptions
    /\ probeSpentGen \in [Relays -> 0..MaxConnGen]
    /\ probesInSpellGen \in [Relays -> 0..2]
    /\ pendingReconnect \in [Relays -> BOOLEAN]
    /\ deferredWitness \in {"None", "Deferred1", "Deferred2", "Executed"}
    /\ midFlightSurvivedRelay \in Relays \cup {0}
    /\ connRefreshedRelay \in Relays \cup {0}
    /\ passDrainedRelay \in Relays \cup {0}
    /\ \A r \in Relays :
        /\ cooldownActive[r] => spellSince[r] > 0
        /\ probeArmed[r] => probeSpell[r] > 0
        /\ (laneCount[r] = 0) => (laneProbeSince[r] = 0 /\ laneConnGen[r] = 0)
        /\ laneConnGen[r] <= seenConnGen

(* Strictly at most one background lane per relay at any time, and zero
   background lanes while a foreground Pass is serving. *)
AtMostOneLanePerRelay ==
    /\ \A r \in Relays : laneCount[r] <= 1
    /\ (passState = "Serving" => \A r \in Relays : laneCount[r] = 0)

(* Within a single continuous outage spell (`spellSince`) and a single
   `ConnectivityRestored` generation (`seenConnGen`), at most one cooldown-
   bypassing reconnect probe quantum may ever execute on a relay. *)
AtMostOneProbePerSpellWithoutConnectivityRefresh ==
    \A r \in Relays : probesInSpellGen[r] <= 1

(* A stale lane launched before `ConnectivityRestored` (`laneConnGen < seenConnGen`)
   can never write a spent probe marker into the newer `seenConnGen`, nor can
   an old spent probe marker survive across `TakeConnectivityRestored`. *)
NoStaleConnectivityGenClobber ==
    \A r \in Relays :
        (probeSpell[r] # 0 /\ ~probeArmed[r]) => (probeSpentGen[r] = seenConnGen)

(* A reconnect signal that arrived (including while a relay was in flight) is
   never silently dropped: once the relay is idle, any unapplied reconnect
   remains queued in `Signals::reconnected`. *)
NoLostQueuedReconnectWhenIdle ==
    \A r \in Relays :
        (pendingReconnect[r] /\ ~InFlight(r)) => queuedReconnect[r]

(* ---- Temporal liveness properties ---- *)

(* Under local scheduling fairness + EventualAnswer (even without assuming
   unreachable relays recover): if a relay is in an outage spell and remains
   reachable, it eventually receives an answered response and settles its
   outage spell — even if a prior lane was in flight or cancelled by a
   foreground pass, or if earlier reachable attempts were rate-limited. *)
ReachableOutageEventuallySettles ==
    \A r \in Relays :
        []((spellSince[r] > 0) => (<>(~reachable[r]) \/ <>(spellSince[r] = 0)))

(* Under local scheduling fairness + EventualReachability + EventualAnswer:
   every durable outage spell eventually settles (`spellSince[r] = 0`). *)
OutageEventuallySettles ==
    \A r \in Relays : (spellSince[r] > 0) ~> (spellSince[r] = 0)

(* Every queued reconnect signal is eventually applied once its relay drains. *)
QueuedReconnectEventuallyApplies ==
    \A r \in Relays : pendingReconnect[r] ~> ~pendingReconnect[r]

(* Every spawned background lane eventually completes or drains cleanly. *)
InFlightLanesEventuallyDrain ==
    \A r \in Relays : InFlight(r) ~> ~InFlight(r)

(* Every foreground Pass preemption finishes draining and returns to normal
   background scheduling. *)
PassPreemptionEventuallyCompletes ==
    (passState # "None") ~> (passState = "None")

(* ---- Reachability witnesses (negated invariants; must be violated by TLC) ---- *)

NoMidFlightConnRefreshSurvivesOldLane ==
    \A r \in Relays :
        ~(midFlightSurvivedRelay = r /\ probeArmed[r] /\ InFlight(r)
          /\ laneProbeSince[r] > 0 /\ laneConnGen[r] = seenConnGen)

NoConnRestoredRefreshesSpentProbe ==
    \A r \in Relays :
        ~(connRefreshedRelay = r /\ InFlight(r) /\ laneProbeSince[r] > 0 /\ laneConnGen[r] = 1)

NoDeferredReconnectExecuted ==
    ~(deferredWitness = "Executed")

NoPassPreemptionDrain ==
    \A r \in Relays : ~(passDrainedRelay = r /\ passState = "None" /\ spellSince[r] = 0)

NoConcurrentTwoLanes ==
    ~(laneCount[1] = 1 /\ laneCount[2] = 1)

NoSecondSpellProbe ==
    ~(InFlight(1) /\ laneProbeSince[1] >= 2)

=============================================================================
