---
name: land-change
description: >-
  Take an mdk change from an issue or a request to a ready PR and squash-merge
  it by default (land mode), or stop at a green PR in report mode when asked:
  confirm the issue is real and not a symptom of a deeper cause, branch from
  `origin/canary`, build test-first, verify locally, get two independent
  cross-model reviews (escalating stalled rounds to a Staff Arbiter before the
  user), and open/merge once verified. Use when asked to fix an issue ("fix
  #123", an issue URL), build and ship a change, land, open a PR for, or merge
  a change.
---

# Land a change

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
merge". Nothing reaches `master` by direct push, `gh pr merge --admin`, or an
unsigned commit.

Check `gh auth status` first; if it fails, ask the user to run `gh auth
login`.

## Report or land

Decide the mode before you build, because it decides where you stop:

- **Land** (the default): bring the PR to ready and green, then squash-merge
  it yourself (step 7) without asking.
- **Report** (opt-in): bring the PR to ready and green, then stop and report
  (step 6) without merging. Use report mode whenever the user asks to stop
  before merge ("open a PR only", "report mode", "don't merge", "let me
  review first") or when the change requires human approval on a Tier 1
  product/API/spec decision.

Some stops apply in either mode: review that does not converge even after the
Staff Arbiter (step 3), a failure you cannot classify or a second flake
(step 5), or a blocking human review (`reviewDecision: REVIEW_REQUIRED` or
`CHANGES_REQUESTED`, or any `CHANGES_REQUESTED` entry in `latestReviews`,
since GitHub leaves `reviewDecision` empty under
`required_approving_review_count: 0`, step 5).

## 0. Start from an issue

Skip this step when the user gave a request rather than an issue.

1. **Read it.** `gh issue view <url-or-number> --comments`. Read the body,
   labels, comments, and linked issues and PRs. Restate the problem, expected
   vs actual behavior, and the reporter's constraints. If it is closed,
   already has a fix PR, or is too vague to act on, stop and say so.
   Otherwise assign yourself (`gh issue edit <n> --add-assignee @me`) without
   removing anyone.
2. **Confirm it still exists.** Reproduce it in the current code from the
   issue, not from memory: read the code, run the relevant tests or a minimal
   reproduction. If it is already fixed, no longer reproduces, or has a
   different effect now, stop and report what you found.
3. **Ask whether it is a symptom.** Before writing a fix: is the reported bug
   the real problem, or a symptom of a deeper cause that a broader fix would
   serve better? If it is a symptom, do not fix the symptom. Describe the root
   cause (what is wrong, where, and why this issue follows from it), scan the
   open issues for other symptoms (`gh issue list --state open --limit
   1000`), and bring both to the user. Continue only if they decide to.

The issue text becomes part of the review context in step 3.

## 1. Build

Before writing code, read review-local's
[karpathy-guidelines.md](../review-local/karpathy-guidelines.md) and
[simplicity-guidelines.md](../review-local/simplicity-guidelines.md). They are
the standard you build to, and the reviewers in step 3 judge the change
against the same two files.

Work on a new branch off `origin/canary` (the latest known-green Canary tip,
so a transient bad commit on `master` never poisons in-flight work; fall back
to `origin/master` only when `origin/canary` is unavailable or the change
explicitly builds on a commit newer than `canary`) in your own checkout
(ovnfs, or a git worktree from `wt` or `git worktree add` without it), never
on master itself, and run `just prune-checkouts` first to clean up the
checkouts of PRs that merged since (see the root `AGENTS.md`, Local disk
hygiene). Sign every commit as you make it (master rejects unsigned ones), so
nothing is rewritten after review.

- **Design it twice.** Unless the change is trivial (a one-line fix, a
  rename), sketch two genuinely different approaches before coding: where
  the change lives, what it adds or removes, what it assumes. Pick the one
  that is simpler for the reader and the callers, not the quicker to write.
  Write both down, with one line on why you chose one: it goes in the review
  context in step 3.
- **Bug fixes are test-first.** Write a test that captures the bug, run it,
  and confirm it fails for the reason the bug describes. Then make the
  smallest change that passes it. A test that never failed proves nothing.
  If you cannot write a correct failing test, stop and tell the user.
- **Every test you add or change passes the `test-audit` gate**: name the
  contract and the regression, at the cheapest layer that runs real code.
- **Keep the change scoped.** Follow the [design rules](../../../AGENTS.md#design-rules)
  when removing code or redesigning. Keep unrelated code and speculative
  features or abstractions out of the change.

Commit when it works.

## 2. Verify locally

This step stands in for the CI that team PRs no longer run. Run it on the
commit you will push. When branching from `origin/canary`, verify on that
known-green base and check conflict-freedom against `origin/master` via
`git merge-tree --write-tree origin/master HEAD` before opening the PR; rebase
onto `origin/master` only when there is a textual conflict (`DIRTY`) or when
`origin/master` changed shared build inputs (`Cargo.toml`, `Cargo.lock`,
`rust-toolchain.toml`, `.cargo/`, `vendor/`). Do not rebase onto `origin/master`
solely because `master` touched the same crate while `merge-tree` is
conflict-free: rebasing onto an unverified `master` tip re-introduces
rebase-retest loops and can pull transient `master` regressions into your
branch, while continuous Canary + Bisect Agent handle rare semantic collisions.

Always run what the root `AGENTS.md` Verification section and the nearest
crate `AGENTS.md` ask for:

```sh
cargo fmt --all
cargo clippy -p <crate> --all-targets --locked -- -D warnings                  # each crate you changed, default features
cargo clippy -p <crate> --all-targets --all-features --locked -- -D warnings   # each crate you changed, all features
just dependents-nextest                                                        # fast mode: changed crates' nextest + cargo check on all reverse dependents
```

By default `just dependents-nextest` runs in **fast mode**: `nextest` suites on
every directly changed crate (with Canary's test features, skipping
`marmot-app`'s handful of >=20s serialized/`num-cpus` real-time retry tests
unless your diff touches their owning modules) plus `cargo check --locked --lib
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
flake-stress <crate> 'test(=<name>)' 5`, adding `--features
test-policy-overrides` when its module needs it. A test that fails once in
five is a flake you are about to merge.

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

A test that fails locally is yours until shown otherwise. Before calling it
unrelated, `git fetch origin master` and run it on the merge-base in a
temporary worktree (`git worktree add --detach <tmp> "$(git merge-base HEAD
origin/master)"`), never by checking it out in your own; remove the worktree
afterwards. If it fails there too, note that in the PR. If it passes there,
your change broke it. Tests with real sockets or timing can stretch on a
loaded machine: rerun a failure alone before judging it.

Keep a list of every command you ran; it becomes the `Local-Checks:` trailer.

## 3. Review locally

Get two independent reviews of the whole local diff from the model families
that are not yours, using `.agents/skills/review-local` (default seats:
`codex`, `claude`, and `antigravity` with Gemini 4 Neon, with `cursor` as an
alternative and `opencode` as fallback). Its context file holds the issue or
the user's request, and the two designs from step 1 with why you chose one. You
are the author: you do not review your own change, and you do not decide alone
that it is good enough.

- Reviewers are read-only. They report findings; you make every change.
- Check a finding's premise before acting on it. When you reject one, say why
  in the next round's notes so the reviewer can answer it.
- Fix what is real, redo step 2 for what the fix touched, commit, and review
  again.
- You are done when both reviewers say `VERDICT: merge` on the same head
  commit. Record that commit as the **reviewed head**.
- Put the proposed `Release-Impact: none | patch | minor` trailer on the tip
  commit (or in the review context) **before** the final `review-local` round so
  both seats audit it alongside any `changelog.d/<slug>.md` fragments.

**When the verdicts still hold.** A later HEAD keeps the verdicts in exactly
two cases; anything else needs a new round, with no exception for small
fixes:

1. **Same files.** `git rev-parse HEAD^{tree}` equals `git rev-parse
   <reviewed-head>^{tree}`: a reworded message, added trailers, an added
   signature.
2. **Clean rebase.** A rebase onto newer `master` that applied without
   conflicts and with no edits, where every one of your commits is unchanged.
   Before rebasing, note the old base and head (`old_base=$(git merge-base
   HEAD origin/master) old_head=$(git rev-parse HEAD)`). After it, run:

   ```sh
   git range-diff "$old_base..$old_head" origin/master..HEAD
   ```

   Every line must show `=`. A `!`, `<`, or `>` (a changed patch, including
   changed context lines, or a dropped or added commit) needs a new round.
   A clean rebase still needs step 2 again on the rebased head, sized to what
   `master` brought in (below): that rerun is what catches your change
   breaking against the new `master` code.

**Re-verifying after a clean rebase.** Look at what the new `master` commits
touched: `git diff --stat "$old_base" origin/master`.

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

When a case holds, the new HEAD becomes the reviewed head. To need a rebase
less often, rebase onto `origin/master` before the final round.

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
Release-Impact: none | patch | minor
```

`Local-Review:` names the commit the seats read; keep it after a clean rebase.
Changing `Release-Impact:` during or after the amend invalidates the prior
review and requires a fresh `review-local` round. Ensure `Release-Impact:`
agrees with any `changelog.d/<slug>.md` fragments (`### Breaking changes`
requires `minor`; user-facing entries forbid `none`).

Count the rounds; the report says how many it took.

### When review does not converge

As soon as a round's verdicts are in, before fixing anything, apply
review-local's "When review does not converge": when to stop, what stopping
means, what to report, and how far the user's answer lets you go.

## 4. Open the PR

Push only when all of these hold on HEAD:

- HEAD is the reviewed head (step 3).
- Step 2 ran on HEAD, or on a commit with the same tree.
- Every step 2 row your change matches ran locally. A row a hosted job
  stands in for (step 2) keeps the PR a draft until that job passes on HEAD.
- HEAD merges cleanly against current `origin/master` (`git fetch origin
  master`; `git merge-tree --write-tree origin/master HEAD` succeeds with no
  conflicts) and `origin/master` has not changed shared build inputs
  (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/`, `vendor/`)
  since `$(git merge-base HEAD origin/master)`. Rebase onto `origin/master` and
  apply step 3's clean-rebase rule only if `merge-tree` reports a conflict, if
  shared build inputs changed on `origin/master`, or if the repository ruleset
  currently requires branches to be up to date (`BEHIND` in step 5). Do not
  rebase solely because `origin/master` touched the same crate when
  `merge-tree` is conflict-free.
- `just pr-trailers-check` passes.

Then push the branch and open a ready (not draft) PR with a description from
`.agents/skills/gh-create-pr`, including its Verification section (with the
`<!-- mdk-metrics: {...} -->` timing comment using measured wall seconds or
`null` when unmeasured), the end-to-end smoke, and every step 2 row you ran or
left to a hosted job. Put `Fixes #<n>` below Problem and Fix when there is an
issue.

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

The PR is ready when its head is the reviewed head (step 3), its required
checks pass, every stand-in job from step 2 passed on that head, it has no
conflicts, and it satisfies `master`'s branch ruleset (`CLEAN` or `HAS_HOOKS`).
Read its state:

```sh
gh pr view <pr> --json headRefOid,isDraft,mergeable,mergeStateStatus,reviewDecision,latestReviews
gh pr checks <pr>
```

`headRefOid` must be the reviewed head. A green `Required CI` does not say
which jobs ran: on an unlabelled team PR it passes with no Rust compiled. Find
each stand-in job by its display name (its `name:` in `ci.yml`, as step 2
gives it) in `gh pr checks <pr>` and confirm it shows `pass`;
a job that is missing or `skipping` means the label was not applied to this
head.

A draft is never ready, whatever `mergeStateStatus` says: GitHub reports
some drafts as `DRAFT` and others as their underlying state, `CLEAN`
included. While `isDraft` is `true`, work through the table below, then run
`gh pr ready <pr>` once everything above holds, and read the state again. Go
to step 6 or 7 only with `isDraft: false`. Then act on `mergeStateStatus`:

| State | Meaning | What to do |
| --- | --- | --- |
| `CLEAN`, `HAS_HOOKS` | Checks pass, nothing blocks | Ready: step 6 or 7 |
| `UNSTABLE` | A non-required check failed | Classify it with the table below; ready once it is not yours |
| `BEHIND` | Master moved and the branch ruleset requires an up-to-date branch | Rebase on `origin/master`. Clean rebase (step 3): rerun step 2 as sized in step 3's clean-rebase rule (no overlap: `cargo fmt --all --check`, `cargo clippy` for your crates, targeted `nextest`, and `just pr-trailers-check`; overlap or shared inputs: full step 2), then push. Otherwise redo steps 2 and 3, push. Check again. After the third `BEHIND` in a row, stop and report instead of rebasing again |
| `DIRTY` | Conflicts | Rebase and resolve, redo steps 2 and 3 (resolving a conflict is never a clean rebase), push, check again |
| `BLOCKED` | Required checks pending or failing, or a human review or branch/repository rule blocks merge (`reviewDecision: REVIEW_REQUIRED` or `CHANGES_REQUESTED`, or any `CHANGES_REQUESTED` entry in `latestReviews`). Under `required_approving_review_count: 0`, GitHub leaves `reviewDecision` empty on `CHANGES_REQUESTED` as well as for auto-requested `CODEOWNERS` reviewers | Wait for checks (below). Stop for human review (step 6, in either mode) when `reviewDecision` is `REVIEW_REQUIRED` or `CHANGES_REQUESTED`, or when `latestReviews` contains any `state == "CHANGES_REQUESTED"`. If required checks are green and no blocking review exists while `mergeStateStatus` remains `BLOCKED`, inspect unresolved review threads, unsigned commits, base-branch rules, or pending non-required/rule checks (`gh pr view <pr> --json statusCheckRollup`, `gh pr checks <pr>`, and `gh api graphql -f query='query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name){pullRequest(number:$number){reviewThreads(first:50){nodes{isResolved}}}}}' -f owner=<owner> -f name=<repo> -F number=<pr>`) and stop and report the exact blocker rather than retrying or bypassing |
| `UNKNOWN` | GitHub is still computing | Check again shortly |
| `DRAFT` | A draft whose underlying state GitHub hides | Wait for checks (below), then handle it as a draft (above) |

To wait for checks, use your host's PR watching if it has it, instead of a
polling loop. The only required check, `Required CI`, does not exist until the
other CI jobs finish, so `gh pr checks <pr> --required` reports "no required
checks reported" straight away, even with `--watch`. Wait for the head's
`ci.yml` run instead (`gh run list --workflow ci.yml --event pull_request
--commit <sha>`, then `gh run watch <id>`) and read `gh pr checks <pr>
--required` after it. "No required checks reported" once that run has finished
means it ended without creating the check (for example the workflow failed to
start): treat it as a failed gate.

When a check fails, read `gh run view <id> --log-failed`. The failed job is
the cause; jobs shown as cancelled were stopped by it.

Classify a failure by the job that failed, not by who opened the PR: a team
PR labelled `ci:apple` or `ci:full` builds and tests Rust like an external
one.

**A static job** (`PR signatures`, `Classify CI changes`, `PR commit trailers`,
`Rust format`, `Rust audit`: all an unlabelled team PR runs) compiles no Rust, so a failure
is a signature, formatting, static-contract, trailer, or `cargo-audit`
problem. Run the failing command locally (`cargo fmt --all --check`, the
`just` gate the job names, `cargo --locked audit`), fix it, redo step 2 for
what the fix touched and step 3 (a fix is a new tree), and push. An audit
advisory that also fails on `origin/master` is master being broken (table
below).

**Any other job** builds or tests Rust. Reproduce a failing test by name
(`cargo nextest run -p <crate> -E 'test(=<name>)'`) after `git fetch origin
master`, so every comparison uses current master. A macOS or Windows job you
cannot run here is judged from its log and the same job's latest result on
`master` in `Canary`; its hosted rerun confirms the fix. Then decide which
case it is:

| Case | How you know | What to do |
| --- | --- | --- |
| Your bug | Fails on your branch, passes on `origin/master` | Fix it, redo steps 2 and 3, push |
| Conflict with a change that landed ahead of you | Passes on your branch alone, fails once rebased onto `origin/master` | Rebase, fix the interaction, redo steps 2–3, push |
| Flake | Intermittent, also fails on `origin/master`, or in code your change cannot reach | Leave the test alone. Open or update an issue for it (search the test name first), then rerun the job once |
| Master is frozen (`tree-state=red`) | `Required CI` reports Meltdown Mode (`tree-state=red`) | Only `tree-fix` or `revert` PRs should merge until Canary turns green. If your PR fixes or reverts the broken commit, apply the `tree-fix` or `revert` label and re-run all jobs (not just `Required CI`, because `changes` recomputes labels and `tree-state`); otherwise wait for recovery, then re-run all jobs |
| Master is broken | The same failure in master's own CI or Canary | Find the open PR fixing it and rebase once it lands. Do not fix it again in your PR |

A flake already on the `just flake-report` leaderboard, or with an open
`Flaky:` issue, is already tracked: do only what the flake row asks (update
the open issue, or open one if there is none) and leave the fix to the
leaderboard's order.

Bring in the user, with the run link and what you found, after a second flake
or for any failure you cannot classify. Never skip, weaken, ignore or
retry-loop a test to get a change through.

Human review comments that arrive on the PR are handled with the
`gh-address-comments` skill.

## 6. Report mode: stop and report

Stop here and tell the user, in a few lines:

```text
<PR URL> is ready for you to review and merge.
- Review: <seat> and <seat> both said merge at <short sha>, after <n> round(s).
  (Or on Staff Arbiter override: `<seat> and <seat> reviewed at <short sha>; Staff Arbiter (<arbiter-seat>) approved override-merge.`)
- CI: required checks green, conflict-free against master (`mergeStateStatus: CLEAN`).
- <Only if it needs their attention: a finding you rejected and why, a flake
  you filed, a step 2 row a hosted job stood in for, a stated limitation, or
  a human approval still required.>
```

Nothing else: no finding lists, no round-by-round history, no diff tour.

Keep your checkout until the PR merges; `just prune-checkouts` removes it
afterwards. If the user later tells you to merge it, go to step 7.

## 7. Land mode: merge

Merge only in land mode, and only the head that was verified and reviewed.

1. Wait until `Required CI` is green on the head and every stand-in job from
   step 2 passed on it (step 5). If `gh pr view` reports `reviewDecision` as
   `REVIEW_REQUIRED` or `CHANGES_REQUESTED`, or `latestReviews` contains any
   `state == "CHANGES_REQUESTED"`, stop and report as in step 6 (see the `BLOCKED` row above).
2. Unless the PR carries the `tree-fix` or `revert` label, confirm `master`
   is not in Meltdown Mode right before merging (`Required CI` is a check-time
   gate and GitHub does not retroactively invalidate an older green check or
   block a concurrent freeze at merge time):

   ```sh
   git fetch --no-tags origin refs/heads/tree-state && git show FETCH_HEAD:state.json
   ```

   Proceed only when `"state"` is `"green"`.
3. Fetch `origin/master` and repeat the conflict and shared-build-input check
   right before merging (`git fetch origin master && git merge-tree --write-tree
   origin/master HEAD` and `git diff --stat "$(git merge-base HEAD
   origin/master)" origin/master`). If `merge-tree` reports a conflict, or if
   `origin/master` changed shared build inputs (`Cargo.toml`, `Cargo.lock`,
   `rust-toolchain.toml`, `.cargo/`, `vendor/`), rebase onto `origin/master`
   and apply step 3's clean-rebase rule (or redo steps 2 and 3 on conflict),
   then push the rebased head, return to step 5 until `Required CI` is green on
   it, and start this list again. Do not rebase solely because `origin/master`
   touched the same crate when `merge-tree` is conflict-free.
4. Re-read `gh pr view <pr> --json headRefOid,isDraft,mergeStateStatus,reviewDecision,latestReviews`.
   `headRefOid` must be the reviewed head, `isDraft` must be `false`, neither
   `reviewDecision` (`REVIEW_REQUIRED` / `CHANGES_REQUESTED`) nor `latestReviews`
   (`state == "CHANGES_REQUESTED"`) may indicate a blocking review, and
   `mergeStateStatus` must be
   `CLEAN` or `HAS_HOOKS`. `BEHIND` means another PR landed first: handle it
   with the step 5 table, then start this list again. If `mergeStateStatus` is
   `BLOCKED` after required checks are green and no `CHANGES_REQUESTED` review
   exists, follow the `BLOCKED` fallback in step 5 (inspect unresolved review
   threads, unsigned commits, or branch/repository rules and stop to report).
5. Squash-merge right away, pinned to that head; any wait between green and
   the merge is time for another PR to land first:

   ```sh
   gh pr merge <pr> --squash --match-head-commit <sha>
   ```

   If the merge is refused because the branch is no longer up to date, treat
   it as `BEHIND`.

Do not use `--auto`: auto-merge stays on when someone with write access
pushes, and `--match-head-commit` is checked only when it is turned on, so a
later, unreviewed commit could merge. Do not use `--admin`, and do not push
to `master`.

After the merge, confirm the squash commit on master (`gh pr view <pr> --json
mergeCommit`), delete the branch, remove your checkout from outside it
(`ovnfs rm --force <name>`, `wt remove -D <branch>`, or `git worktree remove
<path>` and `git branch -D <branch>`), and report the merged
commit in one line. Post-merge Canary and the Bisect Agent take it from
there: you do not wait for Canary. With a list of issues, move to the next
one.
