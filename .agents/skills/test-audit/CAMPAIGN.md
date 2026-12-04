# Test campaign

A campaign audits the whole test surface of one crate or subsystem. Every
rule in [SKILL.md](SKILL.md) applies; this adds the order of work. Finish
each step's "done" before the next.

1. **Baseline.** Pin an `origin/master` SHA. Run
   `.agents/skills/test-audit/scripts/baseline.sh <crate> <scratch> [<features>]`
   with the features from the crate's job in `.github/workflows/ci.yml` or
   the Justfile's `test-features`. If the job selects only certain tests,
   append `--` and its nextest selectors (such as `-E` or `--test`). Use
   separate scratch directories for different feature or test selections.
   Run feature-gated suites CI skips separately. Count test and production
   lines separately, unit and integration apart, and time one store open,
   fixture or process start alone. Nextest gives each test its own process,
   so every test pays for setup. When shared setup dominates, fix the
   harness in its own PR before judging individual tests. Treat baseline
   failures as product bugs until step 9 shows otherwise. Audit one crate
   at a time.
   *Done:* every test has a result, coverage is saved.
2. **Lanes.** A lane is one production owner (module or subsystem) plus the
   test files proving it, sized so its PR is a diff a reviewer reads whole.
   Draw lanes by owner, not file name; unit and integration tests of an
   owner share one; lanes share no files except routing (nextest config,
   workflows, `AGENTS.md` maps). Read the owner's tests in other crates to
   see layer replays, but leave them out of the lane. *Done:* every file in
   exactly one lane.
3. **Ledger.** A read-only subagent per lane reads every test in full, plus
   the owner, its callers, history and CI routing, and marks each test (a
   table or property is one entry): `R` retain (contract and regression),
   `F` fix, `C` consolidate (name the keeper first), `D` delete (name the
   remaining proof). For `C`/`D`, quote the keeper's assertions that cover
   the same behavior and edge cases. A keeper must carry the same risk: an
   in-memory keeper does not absorb a reopen or second-connection test, and
   selected columns do not absorb whole-row comparisons. When unsure, `R`.
   *Done:* every test marked with evidence.
4. **Layer plan.** A second read-only pass finds whole files or binaries
   replaying a contract another suite owns and names each contract's keeper,
   preferring the cheapest layer running real code over a fake network to a
   mocked collaborator, and keeping one higher-layer journey per
   user-visible flow. Equal covered lines of the owner (from per-suite
   coverage runs) make a candidate; step 7's mutation is the proof. Plan
   binary merges, sleeps to replace, moves and the seams each unlocks.
   *Done:* per lane, retired tests, keepers, carried assertions, merges,
   seams.
5. **Gaps.** Group the owner's uncovered lines by function and mark each:
   `T` reachable contract with no proof (add a test at the owner, shown to
   fail under a matching mutation); `X` dead (no caller in the workspace;
   exported UniFFI/C/CLI/host surface is dead only when its owner confirms
   no supported consumer uses it; delete in its own change); `U` untested on
   purpose (impossible arms, a plain `Debug`; a redacting `Debug` is a
   privacy contract, so `T`). Lines that run while nothing asserts them (a
   persisted value no test pins) come from the ledger reads. Add the costliest
   `T` groups with the lane; list the rest on the tracking issue.
6. **Cutover.** Shared harness changes first, on their own. Then each lane on
   its own branch: re-check each ledger row against the code (keep the test
   when unsure), add its step 5 tests, delete the seams it unlocks, update
   routing and `AGENTS.md` file maps, and record durable test-ownership rules
   learned from real mistakes in the nearest `AGENTS.md`.
7. **Preservation review.** An independent read-only reviewer compares
   deleted tests with keepers for contracts that lost their only proof and
   new assertions that cannot fail. Check each finding with the crate's CI
   features (`cargo check -p <crate> --all-targets`, the named test, the
   named mutation) and reject only with that evidence. Mutate the owner once
   per consolidated contract, confirm the keeper fails, restore until
   `git diff` shows nothing; explain every production line that lost
   coverage.
8. **Land.** One lane per PR through land-change, shared-harness PR first;
   rebase a lane when one touching the same routing merges first.
9. **Product defects.** A baseline failure that survives into a keeper is a
   bug: fix it at its owner in its own PR, with a control (revert the fix,
   the keeper fails). File unrelated problems as issues.
10. **Report** on the tracking issue: the SKILL.md report plus baseline and
    final lines, tests, binaries and wall time (slowest tests too), owner
    coverage before and after with lost lines explained, lanes and retired
    layers with keepers, preservation gaps and their mutations, coverage gaps
    added or recorded, and product defects with control and fix.
