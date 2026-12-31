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
automatically with `python3 scripts/verify_plan.py metrics --task <id>` (and
record planning/review/merge/cleanup boundaries via `verify_plan.py record`).
It preserves the six legacy fields above with `null` for unmeasured values,
appends optional v2 workflow/resource scalars (`schema`, `workload`,
`cache_state`, `concurrency`, `active_secs`, `queue_secs`, `spent_wall_secs`,
`cpu_secs`, `spent_cpu_secs`, `peak_mem_mib`, `mem_metric`, `target_growth_mib`,
`target_gib_hours`, `retries`, `interrupted`, etc.) when measured, and enforces
a strict privacy allowlist so private logs, paths, environment values, and
identifiers never enter published PR metrics.
