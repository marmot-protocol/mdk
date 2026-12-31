# Describing an mdk pull request

This repository's rules for the `gh-create-pr` skill.

The Verification section also names the end-to-end smoke and every step 2 row of
[land-change.md](land-change.md) that you ran or left to a hosted job. After a
Staff Arbiter's override, its review line is `<seat> and <seat> reviewed at
<short sha>; Staff Arbiter (<arbiter-seat>) approved override-merge`.

End that section with this comment, on one line, when `land-change` was used. The
daily telemetry adds up local check and review times from it, and it does not
show in the PR:

```markdown
<!-- mdk-metrics: {"tier":"0a","build_secs":null,"test_secs":null,"review_rounds":1,"review_secs":null,"total_secs":null} -->
```

- `tier`: `"0a"` (autonomous bug/perf/cleanup), `"0b"` (approved architectural
  refactor), or `"1"` (human-gated feature/API/spec work).
- `build_secs`, `test_secs`, `review_secs`, `total_secs`: measured integer wall
  seconds from the commands you actually timed, or `null` when not measured
  (never enter guessed or placeholder `0` values).
- `review_rounds`: integer number of `review-local` rounds run.

When `scripts/verify_plan.py` tracks your task, derive and maintain this
comment automatically without inventing task IDs or `--state-dir` paths:

- By default, `scripts/verify_plan.py` derives a branch-scoped task identity
  and stores private (`0o700`/`0o600`) evidence externally under
  `${XDG_STATE_HOME:-$HOME/.local/state}/mdk-verify-plan/<repo>/<task>` so
  concurrent worktrees stay isolated and deleting `target/` or the worktree
  never destroys evidence. Pass `--task` or `--state-dir` only when you want an
  override, and `--branch <branch>` when querying from another checkout after
  worktree removal.
- Start planning and record an idempotent `plan` boundary in one step with
  `python3 scripts/verify_plan.py plan --start --intended-path <path>` (pass
  `--start --reset` when deliberately reusing a previously merged branch name), run
  resumable verification with `python3 scripts/verify_plan.py run --resume
  --require-clean`, and time `review-local` rounds with `record --phase review
  --round <n> --begin` / `--end` (`--cancel` if aborted; optional `--key` for
  parallel seats or explicit idempotency). Bare `plan`/`edit` and
  `merge`/`cleanup` boundary calls are idempotent on retry; non-boundary phases
  (`review`, `verify`, `ci`, `queue`) require a complete interval or
  `--begin`/`--end`.
- At PR creation (including after `.agents/land-change.md` §3's same-tree
  signed trailer amend), `python3 scripts/verify_plan.py metrics` (or
  `--body-file <path>` to insert/update the comment in a PR body file while
  preserving prose, code fences, and CRLF/LF) populates `local_elapsed_secs`
  and all measured verification/review/resource fields while keeping
  `total_secs: null` until `merge`/`cleanup` are recorded.
- Before removing the worktree, record `python3 scripts/verify_plan.py record
  --phase merge --measure-target`. After worktree removal, from the main
  checkout run `python3 scripts/verify_plan.py record --branch <branch> --phase
  cleanup --target-mib 0`, then explicitly backfill your own merged PR with
  `python3 scripts/verify_plan.py metrics --branch <branch> --post-merge --pr
  <n> --apply` (omitting `--apply` runs a dry-run; `--pr` verifies
  `viewerDidAuthor`, matching branch/state/tree, skips `gh pr edit` on
  idempotent retries, and preserves all existing PR text). `--post-merge`
  validates against the saved clean `plan.json` snapshot and private log
  checksums (always complete `verify_plan.py run` on the final commit before
  merging).
- Remaining manual decisions never automated by `scripts/verify_plan.py`:
  autonomy tier / Tier 1 approvals, cross-crate `pub` API `--full` promotion,
  platform targets (`wasm-check`, `android-check`, `ci:apple`, `ci:full`),
  formal model correspondence, `just flake-stress` on added/edited tests, and
  explicit authorization before publishing or updating a PR.
- Published metrics preserve the six legacy fields with `null` for unmeasured
  values, append optional v2 scalars (`schema`, `workload`, `cache_state`,
  `concurrency`, `active_secs`, `local_elapsed_secs`, `queue_secs`,
  `spent_wall_secs`, `cpu_secs`, `spent_cpu_secs`, `peak_mem_mib`,
  `mem_metric`, `target_growth_mib`, `target_gib_hours`, `retries`,
  `interrupted`, etc.) only when complete/measured, and enforce a strict
  privacy allowlist so private logs, paths, environment values, and identifiers
  never enter published PR metrics.
