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

When `scripts/verify_plan.py` ran your local verification, derive this comment
automatically with `python3 scripts/verify_plan.py metrics --task <id>`:

- Pass a consistent external `--state-dir` (e.g., `${XDG_STATE_HOME:-$HOME/.local/state}/mdk-verify-plan/<id>`)
  to `plan`, `run`, `record`, and `metrics` when measuring through post-merge worktree/`target/` cleanup so
  deleting `target/` does not remove the task's evidence.
- Record explicit lifecycle boundaries with `verify_plan.py record --phase <plan|edit|review|ci|merge|cleanup> ...`:
  - `plan` / `edit` accept a complete interval, `--started-at`, or a bare call (records a start-only marker at `now` with no invented `0s` duration); bare `--finished-at` without duration is rejected.
  - `merge` / `cleanup` accept a complete interval, `--finished-at`, or a bare call (records a finish-only marker at `now` with no invented `0s` duration); bare `--started-at` without duration is rejected.
  - Non-boundary phases (`review`, `verify`, `ci`, `queue`) require a complete interval (`--started-at` + `--finished-at`, or `--duration-secs`).
- At PR creation (including after `.agents/land-change.md` §3's same-tree signed trailer amend), `metrics`
  populates `local_elapsed_secs` (planning through the last local `plan`/`edit`/`verify`/`review` phase) and
  all measured verification/review/resource fields while keeping `total_secs: null` until `merge`/`cleanup`
  are recorded.
- After merge and cleanup (even from another checkout once the worktree is removed), run
  `python3 scripts/verify_plan.py metrics --task <id> --state-dir <dir> --post-merge` and update the PR body's
  `<!-- mdk-metrics: ... -->` comment (`gh pr edit <pr>`) to backfill end-to-end `total_secs` without losing
  confirmed verification metrics or altering `local_elapsed_secs`. `--post-merge` validates against the saved
  clean `plan.json` snapshot and private log checksums (it rejects dirty-tree plans and cannot re-verify
  against a deleted worktree, so always complete `verify_plan.py run` on the final commit before merging).
- Published metrics preserve the six legacy fields with `null` for unmeasured values, append optional
  v2 scalars (`schema`, `workload`, `cache_state`, `concurrency`, `active_secs`, `local_elapsed_secs`,
  `queue_secs`, `spent_wall_secs`, `cpu_secs`, `spent_cpu_secs`, `peak_mem_mib`, `mem_metric`,
  `target_growth_mib`, `target_gib_hours`, `retries`, `interrupted`, etc.) only when complete/measured,
  and enforce a strict privacy allowlist so private logs, paths, environment values, and identifiers
  never enter published PR metrics.
