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
