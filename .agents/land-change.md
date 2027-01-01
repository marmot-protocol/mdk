# Landing a change in mdk

This repository's rules for the `land-change` skill, under the skill's own step
numbers. Where the two differ, this file wins. `<base>` is `master`.

Your machine is the only place this change is built and tested before it
reaches `master` for most changes. Team PR CI (`Required CI`) runs static checks:
commit signatures, formatting, static contracts, `cargo-audit`, and commit
trailers (enforcing `Local-Checks:`, `Local-Review:`, `Release-Impact:`, and
`changelog.d/` consistency on every PR, plus `just dependents-nextest` on team
fast PRs). Binding inputs also trigger C header and reference generation.
There is no merge queue, and `master`
requires only `Required CI`, signed commits, and a branch that is up
to date with `master`. A ready PR that goes green can be merged a minute later
with nothing else between it and `master`. Post-merge `Canary` (bare-metal
Linux on `mdk-ci-1` plus hourly cross-platform `.github/workflows/canary.yml`)
builds and tests `master` afterwards, and the Bisect Agent reverts what breaks
it. That is a safety net, not your test run.

So verification (step 2) and review (step 3) are finished, on the exact commit
you push, **before** the PR is ready. Opening a ready PR means "this can
merge".

## Merge, or stop at a ready PR

If the user did not say, merge: bring the PR to ready and green, then
squash-merge it (step 7) without asking. Stop at the ready PR (step 6) when the
user asks for that, or when the change requires human approval on a Tier 1
product/API/spec decision (`docs/product-constitution.md`).

## 1. Build

Work on a new branch off `origin/canary` (the latest known-green Canary tip,
so a transient bad commit on `master` never poisons in-flight work; fall back
to `origin/master` only when `origin/canary` is unavailable or the change
explicitly builds on a commit newer than `canary`) in your own checkout
(ovnfs, or a git worktree from `wt` or `git worktree add` without it), never
on master itself, and run `just prune-checkouts` first to clean up the
checkouts of PRs that merged since (see the root `AGENTS.md`, Local disk
hygiene). Sign every commit as you make it: master rejects unsigned ones.

To start resumable verification and lifecycle metrics with minimal friction,
run `python3 scripts/verify_plan.py plan --start --intended-path <path>` once
you know the files you expect to touch (opt-in; auto-scopes private external
state to the current branch, records an idempotent `plan` start boundary, and
lists planned whole commands, test owners, and manual judgments).

The [design rules](../AGENTS.md#design-rules) decide when to remove code or
redesign. They win over the skill's "Keep it surgical and small" and over
section 3 of `karpathy-guidelines.md`: redesign working code when the new
requirement calls for it, match the existing style where it fits the new
design, and remove dead code in the code you touch. Report dead code elsewhere
without deleting it. Keep unrelated code and speculative features or
abstractions out of the change.

## 2. Verify locally

This step stands in for the CI that team PRs no longer run. Run it on the
commit you will push. When branching from `origin/canary`, verify on that
known-green base and check conflict-freedom against `origin/master` via
`git merge-tree --write-tree origin/master HEAD` before opening the PR.

**When to rebase.** Rebase onto `origin/master` only when there is a textual
conflict (`DIRTY`), when `origin/master` changed shared build inputs
(`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/`, `vendor/`), or
when the ruleset requires an up-to-date branch (`BEHIND` in step 5). Do not
rebase solely because `master` touched the same crate while `merge-tree` is
conflict-free: rebasing onto an unverified `master` tip re-introduces
rebase-retest loops and can pull transient `master` regressions into your
branch, while continuous Canary + Bisect Agent handle rare semantic collisions.
This replaces the skill's advice in step 3 to rebase before the final round.

Always run what the root `AGENTS.md` Verification section and the nearest
crate `AGENTS.md` ask for:

```sh
cargo fmt --all
cargo clippy -p <crate> --all-targets --locked -- -D warnings                  # each crate you changed, default features
cargo clippy -p <crate> --all-targets --all-features --locked -- -D warnings   # each crate you changed, all features
just dependents-nextest                                                        # fast mode: changed crates' nextest + cargo check on all reverse dependents
```

For common crate changes, `python3 scripts/verify_plan.py run --resume
--require-clean` runs these exact whole commands (`fmt-check`, both Clippy
profiles, `just dependents-nextest`, and both distinct e2e smokes when core
crates change) with private `0o600` logs, fail-closed resume across
interruptions, and automatic timing/resource capture. It never attests final
approval: still run `just flake-stress`, any out-of-scope gate it lists, and
every applicable row of the table below.

By default `just dependents-nextest` runs in **fast mode**: `nextest` suites on
every directly changed crate (with Canary's test features, skipping
`marmot-app`'s handful of >=20s serialized/`num-cpus` real-time retry tests
unless your diff touches their owning modules and omitting
`cgka-engine/test-crash-hooks` on fast `marmot-app`-only runs and matching
`just flake-stress marmot-app` so the CLI smoke reuses `cgka-engine` and
`marmot-session`) plus `cargo check --locked --lib
--bins --tests` with default features on shipped reverse-dependent crates
(skipping offline `marmot-fuzz` and `convergence-campaign-runner` harnesses
unless directly touched or on simulator-only edits; feature-gated
`test-policy-overrides` code in reverse dependents is checked under `--full`
and post-merge Canary). Continuous bare-metal Canary on `mdk-ci-1` runs the
full workspace suite after merge. Pass `--full` (`just dependents-nextest
--full`) whenever your change alters a cross-crate `pub` contract, core
engine/storage invariants, or shared build inputs (shared build inputs
automatically select the full workspace). Both `just
dependents-nextest` and `just simulator-smoke` build/check first and then run
the tests in one of a machine-wide pool of slots at
`${XDG_CACHE_HOME:-$HOME/.cache}/mdk-verify.lock*` (one per 5 CPUs;
`MDK_VERIFY_SLOTS=<n>` overrides it, `MDK_VERIFY_LOCK=0` opts out), because too
many concurrent full suites saturate the CPU and timing-sensitive tests fail.
Run every other check unlocked (see the Verification section of `AGENTS.md`) —
never wrap lighter checks in a manual `flock` or chain extra commands inside
the lock. Record `just dependents-nextest` (noting `--full` when used) in
`Local-Checks:`; `Required CI` rejects a team PR that changes a crate without
it.

Clippy runs twice because CI does: code used only by feature-gated tests is
dead in the default build (#3826 broke `master` that way).

Stress every test you add or change, alone and without retries: `just
flake-stress <crate> 'test(=<name>)' 5`. It adds the test features that `just
dependents-nextest` uses, so do not pass them yourself. A test that fails once
in five is a flake you are about to merge.

Then run the end-to-end smokes when your change touches the core runtime,
protocol, transport, or CLI stack (`cgka-traits`, `cgka-engine`,
`marmot-session`, `marmot-app`, `marmot-account`, `marmot-pairing`,
`transport-nostr*`, `wn-cli`, `storage-sqlite/src/protocol/`, or shared build
inputs):

```sh
# App runtime, account, engine, SQLite, Nostr adapter and relay plane against
# a separate local relay process, at production settlement (no test features).
cargo nextest run -p cgka-conformance-simulator --locked \
  --test app_runtime_journeys --test process_orchestrator \
  -E 'test(=public_app_03_late_join_and_messaging) | test(=engine_app_runtime_and_process_adapters_reach_equivalent_public_state)'

# The wn/wnd CLI and daemon over the same stack, against a mock relay.
cargo nextest run -p wn-cli --locked --test cli --features test-policy-overrides \
  -E 'test(=local_group_message_workflow_runs_through_the_dm_contract) | test(=daemon_start_status_execute_and_stop_are_user_facing_commands)'
```

Skip both end-to-end smokes locally for docs, CI/script changes, binding-only
edits covered by their own binding tests, or leaf/utility crates outside that
stack (`marmot-forensics`, `marmot-markdown`, `fs-private`, `media-store`,
`nostr-directory`, `marmot-observability`, and `storage-sqlite`'s
`shared`/`app`/`base` modules when no protocol storage or cross-crate `pub`
contract changed): their own test suites, reverse-dependent `cargo check`, and
post-merge bare-metal Canary (`simulator-smoke` + `workspace-nextest`) cover
them without paying a multi-minute simulator compile.

Keep them as two commands: one invocation would unify features and turn
`test-policy-overrides` on for the simulator. Both run offline. The four tests
take under a minute; the two builds take a few minutes on a warm cache, and the
first simulator build is the heaviest compile in the workspace.

Then run each row below that your change matches. These are the Canary jobs a
team PR skips; a row you skip is a failure you push to `master`.

| Your change touches | Run |
| --- | --- |
| A `pub` item other crates use (type, field, variant, trait, signature, feature) | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` and `just dependents-nextest --full` |
| WASM-targeted `cfg(...)` code, WASM crate features/dependencies, or a `pub` item in `cgka-traits`, `cgka-engine`, or `transport-nostr-peeler` | `just wasm-check` |
| `marmot-uniffi`, Android/target-specific `cfg(...)` code, FFI/platform dependencies, or a `pub` item used by `marmot-uniffi` (check with `cargo tree -p marmot-uniffi -i <crate>`) | `just android-check`, and `just binding-docs-gate` when the binding surface changed |
| Convergence, delivery, branch selection, or multi-client behavior | `just simulator-smoke` |
| `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/`, `Justfile`, `vendor/`, or `.github/workflows/` | `just fast-ci` (includes `cargo-audit-policy-gate`); `cargo --locked audit` for dependency changes |
| Engine selection, convergence, freeze/settle, recovery, or protocol policy | `just convergence-verification-ci` (reference-model, mutation-adequacy, decision-gate, route-assurance and bounded Rust mirror tests against production code, then TLC) |
| `formal/liveness/` (`.tla`, `.cfg`, counterexamples), or the bounded Rust mirror (`cgka-conformance-simulator`'s `lifecycle_model.rs`) | `just tla-liveness tla-liveness-counterexample` |
| `formal/tamarin/` or `formal/pairing/` (`.spthy`, `policy_cases.json`), or `cgka-policy-casegen` | `just tamarin` |
| Behavior a formal model makes claims about (lifecycle fairness, freeze/settle, restart rehydration, device linking, pairing, selector policy), even with no model file changed | Check the model still matches the code with `.agents/skills/formal-verification`; if you change the model, run its row above. Say in the review context which model you checked |
| Code compiled only for Apple targets (`target_os = "ios"` or `"macos"`, `target_vendor = "apple"`; `marmot-account`'s keychain, for one), or `marmot-uniffi`'s Swift bindings | On a Mac: step 2's clippy for each changed crate, plus the commands of the `iOS keychain and Swift cancellation` and `MarmotKit native host lifecycle` jobs (`ios-account-clippy`, `marmotkit-native-host`): `cargo clippy -p marmot-account -p marmot-session --target aarch64-apple-ios --locked -- -D warnings`, `bash crates/marmot-uniffi/subscription-cancellation-smoke.sh`, `bash crates/marmot-uniffi/native-host-smoke.sh`. Without a Mac, those jobs stand in (`ci:apple`, below) only for the targets they build: the `marmot-account` and `marmot-session` libraries for iOS, and for macOS `marmot-uniffi`'s library, `native-host-relay` example and the separate `marmot-uniffi-bindgen` package, plus the libraries they depend on. Apple-only code in any other target, tests included (`marmot-uniffi`'s `runtime_threads` test, `wn-cli`'s daemon), needs a Mac |
| Code compiled only for Windows (`cfg(windows)`, `target_os = "windows"`; `fs-private`'s lease, for one) | On Windows: the `cargo nextest run` commands of the `Windows filesystem contracts` job (`windows-filesystem` in `.github/workflows/ci.yml`). Without Windows, that job stands in (`ci:full`, below) only for the targets it builds: the libraries and tests of `fs-private`, `marmot-account` and `marmot-forensics`, the `marmot-session` and `marmot-app` libraries with their unit tests, and the libraries they depend on. Windows-only code in any other target (`wn-cli`, or `marmot-session`'s integration tests) needs a Windows machine |
| A gate the nearest `AGENTS.md` names for the files you touched | that gate |

Internal crate-private refactors or bug fixes that do not touch target-specific `cfg(...)` code, dependencies, or cross-crate `pub` interfaces skip local `just wasm-check` and `just android-check`; continuous bare-metal Canary runs both on every `master` move.

**A row you cannot run here.** Linux compiles neither Apple- nor Windows-only
code, and an unlabelled team PR compiles nothing at all, so a row you skip
locally is checked nowhere before merge. Before falling back to a hosted job
because a tool looks unset in your shell env, check whether the tool is
already installed on the machine (for example `ANDROID_NDK_HOME`,
`ANDROID_NDK_ROOT`, or `ANDROID_HOME/ndk` for `just android-check`). When a row
truly needs an OS or tool your machine lacks (a Mac, Windows, or an
uninstalled Android NDK / WASM `clang`), the matching hosted job stands in for
it, but only where that job builds the Cargo target (library, test, example)
and features you changed: label the PR `ci:apple` for the Apple row and
`ci:full` for any other, keep it a draft, and mark it ready only once that job
passed on the current head (steps 4 and 5). Do not attach `ci:full` when every
applicable step 2 row ran locally. When no hosted job builds the code, stop and
ask the user for a machine that can run the row. Name each stand-in row and
its job in the PR's Verification section and in the report. Saying you skipped a
row does not cover it.

An initial cohort-release PR follows the release exception in the root
`AGENTS.md` Verification section instead of this step: run only
`just release-pr-preflight <version>`.

Keep a list of every command you ran; it becomes the `Local-Checks:` trailer.

## 3. Review locally

Put the proposed `Release-Impact: none | patch | minor` trailer on the tip
commit (or in the review context) **before** the final round, so both seats
audit it alongside any `changelog.d/<slug>.md` fragments. When tracking
lifecycle metrics, bracket each round with `python3 scripts/verify_plan.py
record --phase review --round <n> --begin` and `--end` (keeping the
`review-local` script invocations bare); `verify_plan.py metrics` preserves
confirmed verification steps across the same-tree signed trailer amend below
and emits `local_checks` in `--json` to help populate `Local-Checks:`.

**Re-verifying after a clean rebase.** The skill's two cases for keeping the
verdicts apply. How much of step 2 to rerun depends on what the new `master`
commits touched: `git diff --stat <old-base> origin/master`.

- **No overlap**: they touch none of the crates you changed, none of their
  dependencies, and none of their dependents (`cargo tree -p <your-crate> -i
  <their-crate>` finds a dependency; `cargo tree -i <your-crate> --workspace`
  lists dependents). Rerun only `cargo fmt --all`, `cargo clippy` for
  your crates, and the targeted `cargo nextest` for your change.
- **Overlap**, or `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`,
  `.cargo/`, or `vendor/` changed: rerun all of step 2, including every
  applicable smoke and table row your change matches.

Keep the rerun short so another merge is less likely to land while it runs;
`Local-Checks:` names what you reran, and keeps the `just dependents-nextest`
you ran before the rebase (`Required CI` rejects a crate change without it).

**Trailers.** Once both seats say `VERDICT: merge` (or the Staff Arbiter
returns `ARBITER_VERDICT: override-merge`), amend the signed tip commit message
(`git commit --amend -S`, preserving `HEAD^{tree}`) to record `Local-Checks:`
and `Local-Review:` while keeping the reviewed `Release-Impact:` unchanged,
then verify with `just pr-trailers-check`. `Required CI` enforces these
trailers on every PR (with `just dependents-nextest` required on team fast PRs
and advisory on `ci:full` / external PRs).

```text
Local-Checks: <commands run locally>
Local-Review: <seat-a> + <seat-b> merge @ <reviewed-short-sha>
# or on Staff Arbiter override:
# Local-Review: <seat-a> + <seat-b> + arbiter(<arbiter-seat>) override-merge @ <reviewed-short-sha>
# (arbiter(<arbiter-a> + <arbiter-b>) when two Arbiter seats agreed)
Release-Impact: none | patch | minor
```

`Local-Review:` names the commit the seats read; keep it after a clean rebase.
Changing `Release-Impact:` during or after the amend invalidates the prior
review and requires a fresh `review-local` round. Ensure `Release-Impact:`
agrees with any `changelog.d/<slug>.md` fragments (`### Breaking changes`
requires `minor`; user-facing entries forbid `none`).

## 4. Open the PR

Push only when all of these hold on HEAD:

- HEAD is the reviewed head (step 3).
- Step 2 ran on HEAD, or on a commit with the same tree.
- Every step 2 row your change matches ran locally. A row a hosted job
  stands in for (step 2) keeps the PR a draft until that job passes on HEAD.
- HEAD merges cleanly against current `origin/master` (`git fetch origin
  master`; `git merge-tree --write-tree origin/master HEAD` succeeds with no
  conflicts) and `origin/master` has not changed shared build inputs
  since `$(git merge-base HEAD origin/master)`. If either fails, rebase (step 2,
  When to rebase) and apply the clean-rebase rule (step 3).
- `just pr-trailers-check` passes.

If you need to open the PR before that (to share a branch, to wait on a
human, or to let a stand-in job run), open it as a draft and mark it ready
(`gh pr ready <pr>`) only once the list above holds. Give a stand-in job's
label at creation (`gh pr create --draft --label ci:apple`); a label added
later applies only to the next push or to "Re-run all jobs".

The same list holds for every head a ready PR gets, including a fix or a
rebase from step 5. When its readiness rests on a stand-in job, mark it draft
again (`gh pr ready <pr> --undo`) before pushing the new head, and ready once
the job passed on it; if the PR previously carried `ci:full` only as a stand-in
and every applicable step 2 row now runs locally on the current head, remove
`ci:full` before pushing so the fast team `Required CI` gate runs instead.

## 5. Make it ready

A PR is ready only when every stand-in job from step 2 passed on its head too.
A green `Required CI` does not say which jobs ran: on an unlabelled team PR it
passes with no Rust compiled. Find each stand-in job by its display name (its
`name:` in `ci.yml`, as step 2 gives it) in `gh pr checks <pr>` and confirm it
shows `pass`; a job that is missing or `skipping` means the label was not
applied to this head.

On `BEHIND`, a clean rebase needs only the rerun sized in step 3, plus
`just pr-trailers-check`.

**Waiting.** The only required check, `Required CI`, does not exist until the
other CI jobs finish, so `gh pr checks <pr> --required` reports "no required
checks reported" straight away. Without a host that watches the PR, wait for the
head's `ci.yml` run (`gh run list --workflow ci.yml --event pull_request
--commit <sha>`, then `gh run watch <id>`) and read `gh pr checks <pr>
--required` after it. "No required checks reported" once that run has finished
means it ended without creating the check (for example the workflow failed to
start): treat it as a failed gate.

**When a check fails**, classify it by the job that failed, not by who opened
the PR: a team PR labelled `ci:apple` or `ci:full` builds and tests Rust like an
external one.

- **A static job** (`PR signatures`, `Classify CI changes`, `PR commit trailers`,
  `Rust format`, `Rust audit`: all an unlabelled team PR runs) compiles no Rust,
  so a failure is a signature, formatting, static-contract, trailer, or
  `cargo-audit` problem. Run the failing command locally (`cargo fmt --all
  --check`, the `just` gate the job names, `cargo --locked audit`), fix it, redo
  step 2 for what the fix touched and step 3 (a fix is a new tree), and push. An
  audit advisory that also fails on `origin/master` is master being broken.
- **Any other job** builds or tests Rust. Reproduce a failing test by name
  (`cargo nextest run -p <crate> -E 'test(=<name>)'`). A macOS or Windows job you
  cannot run here is judged from its log and the same job's latest result on
  `master` in `Canary`; its hosted rerun confirms the fix. Then use the skill's
  table.

The skill's table has one more row here:

| Case | How you know | What to do |
| --- | --- | --- |
| Master is frozen (`tree-state=red`) | `Required CI` reports Meltdown Mode (`tree-state=red`) | Only `tree-fix` or `revert` PRs should merge until Canary turns green. If your PR fixes or reverts the broken commit, apply the `tree-fix` or `revert` label and re-run all jobs (not just `Required CI`, because `changes` recomputes labels and `tree-state`); otherwise wait for recovery, then re-run all jobs |

Master is also broken when the same failure shows in Canary.

A flake already on the `just flake-report` leaderboard, or with an open
`Flaky:` issue, is already tracked: do only what the flake row asks (update
the open issue, or open one if there is none) and leave the fix to the
leaderboard's order.

## 6. Stop and report

Also name a step 2 row that a hosted job stood in for. Keep your checkout until
the PR merges, then remove it as `.agents/close-out.md` says.

## 7. Merge

Before the skill's `gh pr merge` command, right before merging:

1. Unless the PR carries the `tree-fix` or `revert` label, confirm `master`
   is not in Meltdown Mode (`Required CI` is a check-time
   gate and GitHub does not retroactively invalidate an older green check or
   block a concurrent freeze at merge time):

   ```sh
   git fetch --no-tags origin refs/heads/tree-state && git show FETCH_HEAD:state.json
   ```

   Proceed only when `"state"` is `"green"`.
2. Repeat step 4's check against `origin/master` (`git fetch origin master && git
   merge-tree --write-tree origin/master HEAD` and `git diff --stat "$(git
   merge-base HEAD origin/master)" origin/master`). On a conflict or changed
   shared build inputs after the current merge-base, rebase and apply step 3's
   clean-rebase rule (or redo steps 2 and 3 on conflict), push the rebased head,
   return to step 5 until `Required CI` is green on it, and start this list
   again.
3. **Advisory pre-merge drift screen** (local advisory only — not a required CI
   gate or automatic merge blocker; see #5355): after fetching `origin/master`
   in item 2, run:

   ```sh
   python3 scripts/pre_merge_advisory.py
   ```

   If `scripts/verify_plan.py` did not record a confirmed clean
   `dependents-nextest` step for this branch, pass `--verified-base <sha>` with
   the merge-base from your last confirmed `just dependents-nextest` run (never
   silently treat a later rebased tip or a `fmt-check`-only record as
   compilation proof).

   - `no_drift`, `no_rust_changes`, `no_hits`: cheap no-op; proceed.
   - `conflict` or `shared_inputs_changed` (new shared build inputs landed after
     the current merge-base): follow item 2's existing rebase and
     re-verification rules.
   - `shared_inputs_reverify` (or `shared_inputs_rebased` alongside an
     `advisory_hit`): the branch is already rebased onto those shared
     build-input changes since verification — do **not** rebase again; re-verify
     under step 3's clean-rebase rule if not already verified on the new base.
   - `incomplete` or `error`: provenance is unavailable/stale or an
     infrastructure check failed (never treated as verified). Pass
     `--verified-base <sha>` if known, or fall back to existing step 2/3
     re-verification rules.
   - `advisory_hit`: a narrow bidirectional text heuristic matched a touched
     Rust `fn` declaration in an overlapping file with an added same-crate
     caller on the other side. Inspect the reported crate, declaration, and
     caller sites first (common names like `new`, `default`, or `from` may be
     unrelated collisions across types; avoid unnecessary heavy rebuilds such as
     `marmot-app`). When plausibly related, run the printed isolated check
     (`python3 scripts/pre_merge_advisory.py --run-check --fetch ...`,
     optionally `--crate <pkg>`), which checks `cargo check --locked` on the
     exact prospective merge tree in an ephemeral private checkout and target on
     the same volume (`sccache` preserved, caller worktree and `target/`
     untouched) and rechecks `origin/master` and `HEAD` afterwards. Investigate
     real compiler failures (`check_failed`) before merging; rerun on `stale` if
     `origin/master` or `HEAD` moved while checking. After any longer Cargo
     check, re-confirm item 1's `tree-state` (`"green"`) right before running
     `gh pr merge`.

   Never run `--run-check` automatically on untrusted PRs or in privileged CI
   (`cargo check` executes `build.rs` and proc macros; the helper refuses CI
   environments). Limitations: this is a text heuristic without Rust type
   resolution and can miss cross-crate or disjoint-file breaks, trait/type
   changes, macros, untested feature combinations, generated binding contracts,
   and runtime regressions.
4. When you read the PR's state again, `mergeStateStatus` must be `CLEAN` or
   `HAS_HOOKS`. This is stricter than step 5: on `UNSTABLE`, stop and report the
   failed check even if you found it unrelated.

There is no merge queue to look for. Any wait between green and the merge is
time for another PR to land first.

Post-merge Canary and the Bisect Agent take it from there: you do not wait for
Canary. When tracking lifecycle metrics, record `merge` before removing your
checkout and `cleanup` + opt-in `--post-merge` PR backfill afterwards (see
[close-out.md](close-out.md) and [gh-create-pr.md](gh-create-pr.md)). With a
list of issues, move to the next one.
