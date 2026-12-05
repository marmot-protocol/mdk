# Running Convergence Scenarios And Campaigns

This is the operator manual for the Marmot convergence reliability lab. Start here when you want to run an existing
vector, generate deterministic scenarios, reproduce a saved case, or move one scenario through more
production-shaped adapters.

The short rule is: use the cheapest subject that can answer the question, keep strict oracle checking enabled, save
the exact generated input, and promote only representative cases or failures to processes, containers, or VMs.

For campaign scaling and family development, continue with [`SCALING_CAMPAIGNS.md`](SCALING_CAMPAIGNS.md). For the
scenario language itself, see [`SCENARIO_IR.md`](SCENARIO_IR.md). The complete scenario registry is in
[`SCENARIOS.md`](SCENARIOS.md).

## What each execution layer proves

| Layer | Entrypoint | What it adds | What it does not prove |
| --- | --- | --- | --- |
| Fixed vectors | `cgka-conformance-simulator-report --vectors ...` | Stable, reviewable semantic regressions | Broad generated coverage |
| In-process report | `cgka-conformance-simulator-report --family ...` | Fast strict scenario execution and saved reports | OS process isolation or real sockets |
| Isolated case worker | `cgka-conformance-campaign` | One child per case, timeout/reaping, OS CPU/RSS/write measurements | Participant isolation for engine cases |
| App-runtime adapter | report replay with `--adapter app-runtime` | Public app/session/projection behavior, one process per participant and separate real relay | Separate hosts or CPU reservations |
| Process adapter | `cgka-conformance-process` | One account-device per child process, private SQLCipher roots, restart | Separate kernels or real network namespaces |
| Container runner | `cgka-distributed-campaign` / ignored container tests | One participant per container, real sockets, isolated OCI network, network faults | A distinct kernel, block device, or VM host |
| VM driver | distributed manifest with VM backend | External host lifecycle, kernel/filesystem/block-device isolation | More semantic coverage by itself |

Public app/process/container projections cannot establish exact MLS-private state, durable internal input dispositions,
or active decryptability when those surfaces are not exposed by the adapter. Pair wider public runs with an
engine-capable exact control when the claim requires those facts.

## Seeded runtime-fault discovery

Use `public-app-stateful-recovery/v1` for mixed membership/admin/traffic histories, live shared-relay
interruptions and concurrent profile commands. Use `public-app-recovery-schedules/v1` for multiple
restart points and different history-repair waves over competing branches. Unlike the fixed catalogs,
the seed changes operation sequence and fault placement. Six cases in the unified entry point are a
sample, not exhaustive coverage. Both families retain production timing and use a 900-second per-case
budget. Start with a small sample and inspect `stimulus_observations`, not just the exit status.

```sh
cargo build --release --locked -p cgka-conformance-simulator \
  --bin cgka-conformance-campaign --bin cgka-conformance-simulator-report --bin cgka-conformance-node
RUST_MIN_STACK=4194304 target/release/cgka-conformance-campaign \
  --family public-app-stateful-recovery/v1 --seed 7 --cases 1 \
  --storage file --case-timeout-secs 900 --out target/app-stateful-canary-1
cargo test --locked -p cgka-conformance-simulator --test app_runtime_journeys app_generated_variance::
# Separate process-kill validation, including the strict public oracle:
cargo test --release --locked -p cgka-conformance-simulator --test app_runtime_journeys \
  app_generated_variance::seeded_recovery_schedule_survives_real_process_kills -- --ignored --exact
```

A concurrent-call refusal or a relay interruption with no live socket is an unexercised stimulus;
retain and classify it before increasing run size. A successful barrier release proves concurrent
command submission, not that MLS commits necessarily forked at the same epoch. Exact public outcomes
and known cross-route branch construction provide separate checks. Do not reinterpret orderly app
reopens as abrupt process crashes. The process canary exercises real kills at scenario action
boundaries; it does not inject a kill halfway through a storage transaction.

Before cutting relay sockets, the app harness waits up to 15 seconds for an established upstream
connection. This lets consecutive interruptions wait for the production transport's reconnect retry;
the requested outage duration starts only after readiness. The harness does not shorten retry timers
or drive participant state to create readiness. If no connection appears, or it disappears before the
cut, the existing zero-cut refusal remains a failure. Cancellation during readiness leaves the relay
available, and cancellation during an outage restores availability.

For an app failure that needs stopped databases and relay history, explicitly run the ignored
`saved_app_recovery_diagnostic` test in `app_history_repair_diagnostic`. Set
`MDK_APP_DIAGNOSTIC_INPUT` to the exact saved input, `MDK_APP_JOURNEY_ARTIFACTS` to a fresh private
output path, and `MDK_APP_PROCESS_NODE` to a frozen matching node binary. The diagnostic preserves
the scenario and its expectations, then captures public state and a stopped private fixture.
Optionally set `MDK_APP_DIAGNOSTIC_RECOVERY_CLIENT` to probe a failing run with a 30-second wait,
another full-history repair, and reopen plus repair. These probes follow the original report and
never change its verdict. A successful diagnostic test means evidence capture succeeded; check
`result.json`'s `scenario_passed` and `report.json` for the actual scenario result. Retained fixtures
contain sensitive state and must remain owner-only and uncommitted.

```sh
cargo test --release --locked -p cgka-conformance-simulator \
  --test simulator app_history_repair_diagnostic::saved_app_recovery_diagnostic -- --ignored --exact
```

To recheck retained process evidence without executing its workload again, build
`cgka-conformance-process` and run:

```sh
target/release/cgka-conformance-process --validate-cross-route INPUT.json REPORT.json
```

This checks the cross-route public outcome contract and requires kill evidence for participants that
were running at each restart, and reopen evidence for every restart, including already stopped participants.

## Before the first run

The public journey families `public-app-send-leave/v1`, `public-app-membership-reentry/v1`,
`public-app-offline-recovery/v1` and `public-app-admin-handoff/v1` select the full app adapter directly.
Their bounded six-case catalogs and strict canary commands are documented in
[`APP_PATH_COVERAGE.md`](APP_PATH_COVERAGE.md). A registered or preflight-compatible case is not an executed pass.

Run commands from the repository root. The workspace pins its Rust toolchain; use `--locked` for CI-like runs. Cargo
launches supply the simulator's required stack size. When invoking a built binary directly, set
`RUST_MIN_STACK=4194304`.

Use a new output directory for every run. The isolated campaign runner intentionally refuses to overwrite earlier
evidence. Keep generated inputs and failure artifacts private: sensitive replay capsules can contain recipient
database/OpenMLS state and key material and must never be committed.

Generated inputs and reports do not currently embed the tested Git commit. For evidence that must outlive the local
session, require a clean worktree and preserve the exact `git rev-parse HEAD` value plus the command matrix beside the
artifacts. [`SCALING_CAMPAIGNS.md`](SCALING_CAMPAIGNS.md) provides a private-by-default shard recipe that does this.

For a quick installation and compile check:

```sh
just simulator-smoke
```

## The five-minute local workflow

### 1. Run a small strict generated batch

```sh
cargo run -p cgka-conformance-simulator --bin cgka-conformance-simulator-report --locked -- \
  --family chat-journey/v1 \
  --seed 42 \
  --cases 3 \
  --storage file \
  --out target/convergence-manual/chat-journey-seed-42
```

Strict oracle checking is the default. A zero exit means every scenario completed and its declared expectations were
observed. It does not mean the engine is universally correct. `--allow-weak-oracle` is for deliberately exploratory
legacy diagnostics only; never use it as green assurance evidence.

### 2. Inspect the evidence

The report directory contains, per case:

- `*-generated-input.json`: the exact versioned input envelope to replay;
- `*.json`: the scenario report, step log, oracle evidence, input dispositions, and campaign measurements;
- `*-fixture.v1.json`: a candidate fixed vector, not automatically approved truth;
- `*-failure-capsule.v1.json`: a shareable synthetic failure capsule when a failure occurs; and
- optionally `*-sensitive-replay-capsule.v1.json`: engine byte-replay material, only when explicitly requested.

Read `expectation_failures`, `oracle`, `step_log`, `pending_resolution_observations`,
`app_invalidation_observations`, and `campaign_measurements` before deciding what failed. A timeout, resource refusal,
unsupported adapter capability, infrastructure error, and semantic mismatch are different outcomes.

### 3. Replay exactly the saved logical input

Use a fresh output directory:

```sh
cargo run -p cgka-conformance-simulator --bin cgka-conformance-simulator-report --locked -- \
  --generated-input target/convergence-manual/chat-journey-seed-42/chat-journey-v1-seed-42-case-0-generated-input.json \
  --storage file \
  --out target/convergence-manual/chat-journey-seed-42-case-0-replay
```

The stable logical identity of a generated case is
`(family_name, generator_version, seed, case_index)`, plus an independently versioned workload profile when one is
defined. `family_name` and `generator_version` are separate: for example, `convergence-chaos/v1` currently uses
generator version `6`. The saved input is stronger than remembering that tuple because it pins the resolved scenario,
subject, expectations, provenance, and digest. Logical replay does not recreate randomized MLS bytes. A
checkpoint-bearing sensitive capsule is required for byte replay:

```sh
cargo run -p cgka-conformance-simulator --bin cgka-conformance-simulator-report --locked -- \
  --replay-capsule PATH_TO_SENSITIVE_CAPSULE
```

### 4. Isolate every case in its own worker process

```sh
cargo run -p cgka-conformance-simulator --bin cgka-conformance-campaign --locked -- \
  --family convergence-chaos/v1 \
  --seed 42 \
  --cases 12 \
  --case-timeout-secs 300 \
  --storage file \
  --out target/convergence-manual/chaos-seed-42-isolated
```

The parent saves each input before spawning its worker, kills and reaps deadline failures, verifies artifact
provenance, and writes `process-campaign.v1.json`. This is the preferred local discovery boundary: a panic or hang in
one case cannot erase the remaining cases, and the summary contains real child-process resource measurements.
The worker also saves the original report, fixture candidate, and failure capsule before optional semantic reduction.
The campaign summary records each case's minimization status and classifies a process deadline as scenario execution,
minimization, or later post-processing when enough durable evidence exists to tell them apart. After reaping a worker,
the parent removes any same-worker atomic-replacement temporaries; cleanup failures are retained as artifact-integrity
errors rather than leaving undeclared evidence behind.

Semantic reduction defaults to 30 seconds overall, 256 reproduction trials, and five seconds per trial. Override these
with `--minimization-wall-time-secs`, `--minimization-max-trials`, and
`--minimization-trial-timeout-secs`. A `budget_exhausted` status is a bounded post-processing result, not a scenario
timeout, and the original failure artifacts remain authoritative.

## Choosing a generated family

| Family | Use it for |
| --- | --- |
| `send-leave/v1` | Small membership/application lifecycle coverage |
| `convergence-e2e-delivery/v1` | Peeler-to-engine delivery under duplicate, delay, and reorder noise |
| `convergence-chaos/v1` | Broad adversarial forks, partitions, storms, restarts, and delayed messages |
| `admin-churn/v1` | Sequential/competing administration, joins, restarts, and churn |
| `adversarial-reliability/v1` | Named real-world and resource-pressure workload catalog |
| `bounded-convergence-pressure/v1` | Finite self-update/profile/admin pressure under a bounded quiescence contract |
| `large-group-pressure/v1` | Explicit 10–200 member, admin-population, committer-width, traffic, growth, and churn profiles |
| `offline-catchup-pressure/v1` | Founding member returns only after a retained 24–1,024-message backlog plus commit pressure |
| `membership-reentry/v1` | Single/repeated removal and fresh-Welcome re-entry with restart, self-update, self-leave, and stale-Welcome interactions |
| `cross-route-restart-permutations/v1` | Twelve public app-runtime restart boundaries in the four-party route scenario |
| `cross-route-exact-restart-permutations/v1` | Exact/private engine companion to the public restart catalog |
| `chat-journey/v1` | Legality-aware product journeys: membership, profile, app traffic, offline/catch-up, and restart |
| `public-app-send-leave/v1`, `public-app-membership-reentry/v1` | Public departure/re-entry, exact visible histories and reopen persistence |
| `public-app-offline-recovery/v1`, `public-app-admin-handoff/v1` | Public retained-history recovery and grant/edit/revoke authorization |
| `public-app-admin-churn/v1` | Public sequential profile/admin churn with traffic and a reopen midway through the workload |
| `public-app-large-group/v1` | Full app 10/20/50-member bulk and staged formation, offline cohorts and exact public histories |
| `public-app-late-join/v1` | Fresh admission after 4/12/36 profile commits, exact admission histories and reopen persistence |

`--cases` is a count, not a complexity dial. Case index selects a deterministic arm or generated history. More cases
increase coverage; they do not promise that later cases are larger. `--seed` changes the deterministic choices within
each indexed case. A family defines the available operations, weights/motifs, subject, and expectations.
For isolated cases, repeat `--case-index N` instead of using a `--cases` prefix; the runner executes only the selected
indices in ascending order and retains their original case indices in its summary.

For `large-group-pressure/v1`, six consecutive cases form one size block, ordered by execution cost: 10, 16, 20, 32,
50, 64, 100, 128, then 200 members. Cases `0..17` cover the 10/16/20-member blocks, `18..35` cover 32/50/64, and
`36..53` cover 100/128/200. Use `--cases 6` for the 10-member six-arm smoke run, `--cases 24` through the 32-member
anchor, `--cases 36` through the 64-member anchor, and `--cases 54` only as a deliberately budgeted complete catalog.
Run `cargo test -p cgka-conformance-simulator --test simulator large_group_family:: --locked` for the ordinary 10-member
application and retained-join canaries. Prefer the isolated file-backed campaign runner for broader execution;
generator tests already compile all 54 shapes without running the expensive large/xlarge blocks.
For example, select only the 100- and 200-member bulk arms with `--case-index 36 --case-index 48` and a fresh
`--out` directory. If using `--release`, build and run with `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true` because
these generated cases select the legacy harness protocol profile, which ordinary release builds reject.

The 64-member bulk case (`seed=8001`, `case_index=30`) is an explicit slow regression for extended NIP-44 wrapping:

```sh
cargo test -p cgka-conformance-simulator --locked --bin cgka-conformance-campaign -- \
  --ignored --exact tests::large_group_pressure_8001_30_passes_extended_nip44
```

For a direct campaign run, use a fresh `--out` directory. The worker must exit 0 with a strict report and fixture
candidate, with no failure capsule. This exercises the former 64-member Welcome wrapping boundary with the forked
NIP-44 codec.

### Manual large-group app probe against strfry

The ignored `app_runtime::strfry_process_scale::app_group_through_strfry_processes` test drives
one public app runtime process and one private SQLCipher root per member through a real local
strfry relay. It checks Welcome acceptance, exact roster and epoch agreement, founder and peer
message fanout, and three offline recipients reopening and catching up. Use a fresh output root
and relay database for each group-creation run. Build the matching release node first, set
`MDK_APP_PROCESS_NODE` to its absolute path, and provide:

```sh
MDK_APP_PROCESS_NODE=/absolute/path/to/cgka-conformance-node \
MDK_STRFRY_GROUP_MEMBERS=200 \
MDK_STRFRY_URL=ws://127.0.0.1:27777 \
MDK_STRFRY_APP_ARTIFACTS=/absolute/private/fresh-output-root \
cargo test --release --locked -p cgka-conformance-simulator --lib \
  app_runtime::strfry_process_scale::app_group_through_strfry_processes \
  -- --ignored --exact --nocapture
```

The shared local and CI relay config `dev/strfry.conf` accepts 1 MiB events with a 2 MiB
WebSocket payload limit. It is more permissive than inbox relays enforcing a 64 KiB event limit;
these probes do not enforce that production constraint. The relay must use this config, and
the loopback URL must match its published port. The separate ignored
`resumed_group_after_strfry_restart` test reopens the retained root after a relay restart and
checks saved state and a fresh message. It intentionally retains failures as evidence; a
successful initial journey does not establish that 200 simultaneous or staggered restarts are
healthy. The known worker timeouts are tracked in
[issue #2102](https://github.com/marmot-protocol/mdk/issues/2102). Both probes accept 25–200 members.
These local tests also do not establish acceptance by members' independently operated inbox relays.

For `offline-catchup-pressure/v1`, six consecutive cases form one volume block: 24, 96, 384, then 1,024 application
messages, interleaved with 4, 8, 12, then 16 commit rounds. Each block covers natural full history, reverse history,
reverse history with three copies, natural two-copy incremental followed by full repair, reverse two-copy restart after
sync but before processing, and reverse three-copy history containing competing commit waves. Cases `0..5` are the
smoke block, `0..11` run through 96 messages, `0..17` through 384, and `0..23` complete the 1,024-message catalog. Every
case uses the retained-relay subject and keeps Bob offline until the final catch-up phase. Use the isolated file-backed
runner for volume campaigns:

```sh
cargo run -p cgka-conformance-simulator --bin cgka-conformance-campaign --locked -- \
  --family offline-catchup-pressure/v1 --seed 42 --cases 18 \
  --case-timeout-secs 300 --storage file \
  --out target/convergence-manual/offline-catchup-seed-42
```

For `membership-reentry/v1`, ten consecutive cases cover the complete catalog: one clean cycle, two
cycles, three cycles with victim restarts, self-updates between cycles, a self-update/removal race, self-leave then
re-entry, self-leave racing administrative removal, and a stale original Welcome followed by the trusted removal
commit and a fresh re-invitation. The final two arms widen the group to eight members: case `8` lets all seven
incumbents stage competing commits for the same self-leave before any commit delivery, while case `9` lets only two
to four seeded early committers do so before
the winner reaches the remaining incumbents. All cases are ordinary strict regressions. Case `7` pins the
trusted-removal continuity rule: a delayed older Welcome may install a stale active local view, but a newer
re-invitation is explicitly refused without terminal deduplication. After the victim processes the removal from its
trusted branch, a byte-identical duplicate of the same Welcome restores convergence with no pending work. Cases `8`
and `9` require the all-committer and production-shaped partial-impact fork to
converge before re-entry.

## Running vectors and adapter comparisons

Run all portable vectors:

```sh
cargo run -p cgka-conformance-simulator --bin cgka-conformance-simulator-report --locked -- \
  --vectors crates/cgka-conformance-simulator/vectors \
  --storage file \
  --out target/convergence-manual/vector-reports
```

A saved generated input can be rerun on a compatible subject:

```sh
cargo run -p cgka-conformance-simulator --bin cgka-conformance-simulator-report --locked -- \
  --generated-input PATH_TO_GENERATED_INPUT \
  --adapter retained-relay \
  --storage file \
  --out target/convergence-manual/retained-relay-replay
```

Valid overrides are `engine`, `retained-relay`, and `app-runtime`. The full schedule is capability-preflighted before
step zero. Rejection means the selected adapter cannot honestly execute that scenario; do not delete operations or
assertions merely to force it through. Choose a capability-overlap scenario or add a deliberate, digest-recorded
lowering in the adapter.

## Running the separate-process adapter

First build both binaries:

```sh
cargo build -p cgka-conformance-simulator \
  --bin cgka-conformance-process \
  --bin cgka-conformance-node \
  --locked
```

Then run one saved canonical/generated input:

```sh
RUST_MIN_STACK=4194304 target/debug/cgka-conformance-process \
  PATH_TO_GENERATED_INPUT \
  target/debug/cgka-conformance-node \
  target/convergence-manual/process-report.json
```

The process adapter launches one node per account-device, gives each a separate private database/artifact root, and
writes a public process report plus participant-owned failure material. The scenario must fit the process adapter's
declared capabilities.

The bounded four-party restart catalog also has an explicit manual test:

```sh
cargo test -p cgka-conformance-simulator --test process_orchestrator --locked -- \
  --ignored four_party_cross_route_process_restart_permutations_match_unified_route
```

## Running the restart catalogs

The two stable recipes cover all twelve v1 boundaries at seed zero:

```sh
just cross-route-restart-campaign 0 12 target/convergence-manual/cross-route-public-seed-0
just cross-route-exact-restart-campaign 0 12 target/convergence-manual/cross-route-exact-seed-0
```

Use the exact/private campaign as the correctness control and the public app-runtime campaign as the
production-shaped projection check. A wider `--cases` value repeats the bounded v1 catalog under its documented seed
rotation; it does not create new restart boundaries.

## Running containers

Containers are the right next step for real sockets, OCI network isolation, participant image separation, and network
fault injection. They are expensive enough that broad seed discovery should stay in isolated local workers.

Build the current source image and run the real-container tests:

```sh
docker build -f Dockerfile.convergence-campaign -t marmot-conformance:local .
CGKA_CONVERGENCE_IMAGE=marmot-conformance:local \
  cargo test -p convergence-campaign-runner --test campaign --locked -- container_runtime:: --ignored
```

Retain the exact four-party checkpoint artifacts:

```sh
CGKA_CONVERGENCE_IMAGE=marmot-conformance:local \
CGKA_DISTRIBUTED_ARTIFACTS_DIR="$PWD/target/convergence-manual/distributed-container-evidence" \
  cargo test -p convergence-campaign-runner --test campaign --locked \
    container_runtime::four_party_cross_route_recovery_containers_match_unified_route -- --ignored --exact
```

The runner creates an isolated relay/network and one non-root participant container per member. Each participant owns
separate encrypted storage. All containers still share the host kernel.

For a checked-in or privately prepared distributed manifest, always validate and inspect before mutation:

```sh
cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign --locked -- \
  validate PATH_TO_MANIFEST
cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign --locked -- \
  plan PATH_TO_MANIFEST
cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign --locked -- \
  doctor PATH_TO_MANIFEST
cargo run -p convergence-campaign-runner --bin cgka-distributed-campaign --locked -- \
  run PATH_TO_MANIFEST
```

Review the normalized plan for image assignments, exact scenario digest, output root, fault capability, cleanup, and
timeouts. Never point campaign manifests at public relays or put credentials, real payloads, identifiers, or key
material in them.

## When a VM is justified

The distributed runner has a versioned external VM-driver contract, but MDK intentionally does not own one universal
provisioner. Use a VM only for a hypothesis that a container cannot represent: distinct kernels, filesystem or
block-device behavior, host reboot, stronger host isolation, or mixed host images. A VM run should consume the same
canonical input and oracle as its cheaper control and add only the layer-specific fault.

Do not move thousands of ordinary semantic cases into VMs. First discover and minimize locally, reproduce on the
app/process boundary, then promote the smallest representative scenario to containers or VMs.

## Core recipes versus budgeted workflows

These are useful local core-test recipes:

```sh
just simulator-smoke
just convergence-nightly-lane
just convergence-weekly-lane
just focused-convergence-regressions
just convergence-release-hardening-lane PATH_TO_MIXED_BUILD_MANIFEST
```

The bare Just recipes do **not** collect or enforce the checked-in wall-clock, CPU, RSS, disk, artifact, retry, and
flake budgets. `convergence-weekly-lane` and recipes it invokes also remove fixed output roots before rerunning, so use
them as local test entrypoints rather than retained campaign evidence.

The GitHub workflows wrap the core commands with `observe-step`, `collect-observation`, `check-budget`, and artifact
upload. Dispatch those workflows on the exact branch or tag to obtain a budget-evaluated, retained run:

```sh
gh workflow run simulator-nightly.yml --ref BRANCH_OR_TAG
gh workflow run convergence-hardening.yml --ref BRANCH_OR_TAG -f lane=weekly_manual
gh workflow run convergence-hardening.yml --ref BRANCH_OR_TAG \
  -f lane=release_hardening \
  -f baseline_revision=EXACT_40_CHARACTER_ANCESTOR_COMMIT
```

Use `gh run list --workflow WORKFLOW_FILE` to find the run, `gh run watch RUN_ID` to wait for it, and
`gh run download RUN_ID` to retain its artifacts. A green workflow is evidence for the exact `GITHUB_SHA` it checked
out and the declared lane contents. Release hardening additionally requires a reviewed baseline revision and is not
complete assurance until its digest-pinned evidence bundle and scoped claim have been downloaded and reviewed.

## Failure handling checklist

1. Preserve the exact generated input, report, campaign summary, and capsule. Do not rerun into the same directory.
2. Reproduce from `--generated-input`; use byte replay only when a sensitive capsule exists and can be handled safely.
3. Classify the outcome: product defect, protocol ambiguity, environment failure, or expected resource refusal.
4. Minimize semantically while keeping the same failure class and action/failure identity. A changed terminal digest
   can still be a useful diagnostic reduction, but it is not exact-fingerprint equivalence.
5. Move down the adapter ladder. If a container failure reproduces in the process or engine subject, debug the smaller
   boundary. If it only reproduces in the wider layer, retain the relevant receipts and environment facts.
6. After a fix, rerun the minimized case, its original case, the family canary, and the relevant wider adapter.
7. Promote a stable synthetic regression into `vectors/` only after human review. Never promote incident/private
   material.

## Interpreting confidence correctly

A large green matrix raises confidence over the exact operation distribution, constants, resource envelope, adapters,
and source revision it exercised. It does not prove universal correctness, optimal constants, full offline history, or
administrator progress under infinite valid self-updates. Campaign results may motivate a policy change, but must not
automatically tune production constants.

## Unified public app-stack catalog

Use `just app-stack-campaign target/app-stack-run-1 --mode canary` for the launch gate, or omit `--mode canary`
to run that gate followed by every public catalog arm and fixed journey. The default full matrix uses seeds
7, 42 and 17001 with two workers; `--seeds`, `--rounds` and `--jobs 1|2` control the bounded selection.
`--budget-secs` optionally bounds total build, inventory and task execution time. Each task receives
at most the remaining budget. An expired budget kills/reaps the active command group and writes a failed
receipt; queued tasks and a matrix blocked by a failing canary receive explicit `not_run_reason` receipts.
`summary.json.completed` counts executed tasks, `reported` also counts unstarted receipts, and unstarted
work never counts as passing. Build failures/timeouts retain `build-N/result.json` even before a plan exists.
Cleanup can outlast the execution deadline, so reserve external time for cleanup and artifact upload.
The weekly job uses 8,400 seconds (140 minutes) inside a 150-minute step and a 180-minute job; that budget
includes the build and caps the sum of tasks, rather than assuming every family can consume its maximum.

Use `--generated-only --seeds 7 --jobs 1` for the weekly catalog selection (generated canaries,
then all 72 cases; no fixed journeys or diagnostics). The separate app-catalog job in
`convergence-hardening.yml` uses that command and retains evidence even on failure.
See [APP_PATH_COVERAGE.md](APP_PATH_COVERAGE.md#unified-public-app-campaign) for production-policy builds,
ignored-test selection, WIP provenance, outcome interpretation and the fresh-stack versus sustained-runtime boundary.

The [public app inventory](APP_SCENARIO_INVENTORY.md) describes the default participant-process layout, matching node-helper build, and explicit shared-runtime stress control.

See [app recovery expansion](APP_RECOVERY_EXPANSION.md) for generated contracts and weekly/manual campaign selection.
