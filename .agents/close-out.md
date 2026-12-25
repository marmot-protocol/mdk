# Closing out mdk work

This repository's rules for the `close-out` skill.

- `close_out.py` sees git worktrees, not ovnfs checkouts. Remove an ovnfs checkout
  of yours from outside it, with `ovnfs rm --force <name>`, once its pull request
  merged at the checkout's own head and it holds no other work.
- `just prune-checkouts` does the same for every checkout of a merged pull request
  on the machine. For a git worktree it deletes only `target/`, and prints the
  command that removes the rest.
- Do not wait for Canary: it and the Bisect Agent take over after the merge.
