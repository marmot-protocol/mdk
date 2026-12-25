# Pull request triage

This repository's rules for the [`pr-triage`](https://github.com/erskingardner/agent-tools/tree/master/skills/pr-triage)
skill. The [product constitution](../docs/product-constitution.md) comes first: its non-goals (section 3) are decided,
and its autonomy tiers (section 4) say what needs a human.

## Decided before

What we do not want, or want in one certain way, and why. A rule covers what it names and no more. If you know a reason
that the decision did not consider, say so on the pull request or on an issue.

- **No manual "re-sync member" for admins.** We find out why devices get stuck, and make the automatic rejoin reliable
  instead (#4107, #4133).
- **No retries in the callers of a group change that was refused with `GroupCatchingUp`.** The attempt was too fragile
  (#3868). First we want to know whether these refusals still happen in normal use. If they do, #2283 describes what to
  build instead: one bounded catch-up inside the recovery.
- **The title of an agent session does not go into an MLS commit.** It changes too often for that. Each member sends it
  in an internal application message, and MDK keeps the latest one of each member (#3912).
- **No query for the latest message of every member until its use is clear.** #4089 has the questions to answer first,
  and asks for a much smaller API than the one in #4134.
- **Not planned for now:** cleaning up tracking links (#3938), and several drafts in one group (#3616).

## Who merges, and how

- `Required CI` wants the trailers from `AGENTS.md` on pull requests from forks too, and `master` moves fast. If a good
  pull request from a contributor keeps failing on the trailers or on conflicts, offer to land it from a branch in this
  repository. Keep the contributor as the author, and say so on the original (#3598 and #3657, #3666 and #3846, #3903
  and #4323).
- Step 7 of [land-change.md](land-change.md) says what to check right before a merge, and what may merge while `master`
  is frozen.

## Automated pull requests

- `Revert "…"` from the bisect agent means that Canary is red. Until now, the change was always fixed instead (#3838,
  #3904, #4259), or the runner was at fault (#4250). Report the state of that fix. If nobody works on one, ask for a
  decision. Suggest closing the revert only when Canary is green again: as long as it is open, the agent does not
  bisect the same failure a second time.
