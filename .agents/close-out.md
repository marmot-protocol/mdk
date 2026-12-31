# Closing out mdk work

This repository's rules for the `close-out` skill.

- `close_out.py` sees git worktrees, not ovnfs checkouts. Remove an ovnfs checkout
  of yours from outside it, with `ovnfs rm --force <name>`, once its pull request
  merged at the checkout's own head and it holds no other work.
- `just prune-checkouts` does the same for every checkout of a merged pull request
  on the machine. For a git worktree it deletes only `target/`, and prints the
  command that removes the rest.
- Do not wait for Canary: it and the Bisect Agent take over after the merge.
- When tracking lifecycle metrics with `scripts/verify_plan.py`, record
  `python3 scripts/verify_plan.py record --phase merge --measure-target` before
  removing the checkout; afterwards, from the main checkout, run
  `python3 scripts/verify_plan.py record --branch <branch> --phase cleanup --target-mib 0`
  and opt-in `python3 scripts/verify_plan.py metrics --branch <branch> --post-merge --pr <n> --apply`
  to backfill end-to-end `total_secs` and target lifetime on your own merged PR.
