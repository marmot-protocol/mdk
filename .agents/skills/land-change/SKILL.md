---
name: land-change
description: >-
  Take a change from an issue or a request to a merged PR, or to one that is
  ready to merge: confirm the issue is real and not a symptom of a deeper
  cause, build it test-first, verify locally, get two independent cross-model
  reviews of the local diff, open the PR, and bring it to green CI with no
  conflicts. Merges when the user asks to land, ship or merge, or when the
  repository's rules say to; otherwise stops and reports. Use when asked to
  fix an issue ("fix #123", an issue URL), build and ship a change, land, open
  a PR for, enqueue, or merge a change, or answer the review comments on it.
user-invocable: true
---

Source: https://github.com/erskingardner/agent-tools/tree/master/skills/land-change

If the repository has `.agents/land-change.md`, read it before you start: it holds the repository's own rules for this skill, and it wins where the two differ. If the repository has its own `land-change` skill in `.agents/skills/` or `.claude/skills/` without the Source line above, stop and follow that one instead.

# Land a change

Verification and review happen on your machine. The PR carries the change to
CI. Nothing reaches the default branch any other way: no direct pushes, no
admin merges, no ruleset bypass.

You own the change until it is merged, or until it is a ready PR if this is
where you stop: CI green, both reviewers say merge, no conflicts.

Below, `<base>` is the default branch (`gh repo view --json
defaultBranchRef -q .defaultBranchRef.name`), unless the repository rules name
another. The commands use `gh`; if your host has its own pull request tools,
use those for the same steps. Check `gh auth status` first; if it fails, ask
the user to run `gh auth login`.

## Merge, or stop at a ready PR

Decide before you build, because it decides where you end:

1. Go by what the user said. "Land", "ship" and "merge" mean merge it
   (step 7). "Open a PR", "don't merge" and "let me review it first" mean
   stop once the PR is ready (step 6).
2. If they did not say, go by the repository rules.
3. If those do not say either, stop once the PR is ready.

Some things stop you either way: a review that does not converge (step 3), a
failure you cannot classify or a second flake, and a human review that blocks
the merge (step 5).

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

Work on a new branch off `origin/<base>`, in your own checkout, never on
`<base>` itself. If the repo requires signed commits (the base branch's rules,
or its `AGENTS.md`), sign every commit as you make it, so nothing is rewritten
after review.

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
- **Keep it surgical and small.** Touch only what the change needs: reuse
  what exists, no speculative features or abstractions, no drive-by
  refactors, and a deleted line is as good as an added one.

Commit when it works.

## 2. Verify locally

Run what the repository rules list. Without a list there, find what the
repository asks for before a change lands, in this order:

1. The Verification (or Testing, or Before you commit) section of the root
   `AGENTS.md` or `CLAUDE.md`, and of the nearest one for each changed file.
2. A documented smoke or end-to-end check there or in `CONTRIBUTING.md`.
3. Otherwise the repo's own commands for what CI runs (`Justfile`,
   `Makefile`, `package.json` scripts, `.github/workflows/`): format, lint
   with warnings as errors, and the tests that cover the change.

Run them for what you changed. Run any documented end-to-end smoke too,
unless the change touches only docs or CI metadata. If the repo documents a
different path for a special kind of change (a release PR, a docs-only
change), follow that instead.

A test that fails locally is yours until shown otherwise. Before calling it
unrelated, `git fetch origin <base>` and run it on the merge-base in a
temporary worktree (`git worktree add --detach <tmp> "$(git merge-base HEAD
origin/<base>)"`), never by checking it out in your own; remove the worktree
afterwards. If it fails there too, note that in the PR. If it passes there,
your change broke it. Tests with real sockets or timing can stretch on a
loaded machine: rerun a failure alone before judging it.

Keep a list of the commands you ran; the PR names them.

## 3. Review locally

Get two independent reviews of the whole local diff from the model families
that are not yours, using the `review-local` skill, which names the seats. Its
context file holds the issue or the user's request, and the two designs from
step 1 with why you chose one. Give every round `--base origin/<base>`, so that
it reviews what the PR will merge. You are the author: you do not review your
own change, and you do not decide alone that it is good enough.

- Reviewers are read-only. They report findings; you make every change.
- Check a finding's premise before acting on it. When you reject one, say why
  in the next round's notes so the reviewer can answer it.
- Fix what is real, redo step 2 for what the fix touched, commit, and review
  again.
- You are done when both reviewers say `VERDICT: merge` on the same head
  commit. Record that commit as the **reviewed head**.

Count the rounds; your report says how many it took.

**When the verdicts still hold.** A later HEAD keeps them in exactly two
cases, and then becomes the reviewed head. Anything else needs a new round,
with no exception for small fixes.

1. **Same files.** `git rev-parse HEAD^{tree}` equals `git rev-parse
   <reviewed-head>^{tree}`: a reworded message, an added trailer or signature.
2. **Clean rebase.** A rebase onto a newer `<base>` that applied without
   conflicts or edits and left every commit's patch unchanged. Note the old
   base and head before you rebase (`git merge-base HEAD origin/<base>`,
   `git rev-parse HEAD`), and afterwards run:

   ```sh
   git range-diff <old-base>..<old-head> origin/<base>..HEAD
   ```

   Every line must show `=`. A `!`, `<` or `>` needs a new round. Redo step 2
   on the rebased head either way: that catches your change breaking against
   the new base.

To need a rebase less often, rebase onto `origin/<base>` before the final
round.

**When review does not converge.** As soon as a round's verdicts are in,
before fixing anything, apply review-local's "When review does not converge".
It says when to stop patching, who decides, and what to report.

## 4. Open the PR

Push the branch and open a ready (not draft) PR into `<base>` (`gh pr create
--base <base>`), with a description from the `gh-create-pr` skill, including
its Verification section. When there is an issue, put `Fixes #<n>` below
Problem and Fix, or `Part of #<n>` if more has to land before it is solved.

## 5. Make it ready

The PR is ready when its head is the reviewed head (step 3), its required
checks pass, and it can merge without conflicts. Read its state:

```sh
gh pr view <pr> --json baseRefName,headRefOid,isDraft,mergeable,mergeStateStatus,reviewDecision,latestReviews
```

`headRefOid` must be the reviewed head and `baseRefName` the `<base>` it was
reviewed against. `isDraft` must be `false`: a draft is never ready, even when
`mergeStateStatus` says `CLEAN`.

**A human review that asks for changes blocks the merge**, whatever
`mergeStateStatus` says. Look for `CHANGES_REQUESTED` in `reviewDecision` and
in every entry of `latestReviews`: where no approval is required, GitHub
leaves `reviewDecision` empty. Stop and report (step 6), unless the user or
the repository rules call that reviewer advisory.

Then act on `mergeStateStatus`:

| State | Meaning | What to do |
| --- | --- | --- |
| `CLEAN`, `HAS_HOOKS` | Checks pass, nothing blocks | Ready: step 6 or 7 |
| `UNSTABLE` | A non-required check failed | Classify it with the table below; ready once it is not yours |
| `BEHIND` | The base moved and the branch must be up to date | Rebase on `origin/<base>`, redo step 2, and step 3 unless the rebase was clean; push, check again. After the third `BEHIND` in a row, stop and report |
| `DIRTY` | Conflicts | Rebase and resolve, redo steps 2 and 3, push, check again |
| `BLOCKED` | Required checks pending or failing, a required human review, or another branch rule | Wait for the checks (below). If only a human approval is missing (`reviewDecision: REVIEW_REQUIRED`), it is ready: step 6. If checks are green and no review blocks, look for unresolved review threads, unsigned commits and pending rule checks, and report the exact blocker |
| `DRAFT` | A draft | Finish the steps above, `gh pr ready <pr>`, check again |
| `UNKNOWN` | GitHub is still computing | Check again shortly |

### Wait so that something wakes you

Do not end a turn on a wait that nothing will wake you from: the PR then sits
there until the user asks about it. Take the first of these that you have:

1. **A host that watches pull requests.** Turn the watch on, say in one line
   what you are waiting for, and end your turn. In T3 Code that is
   `watch_pull_request`, with `until: "merged"` if you will merge and
   `until: "checks"` if you stop at a ready PR. It wakes you on failed or
   passed checks, reviews, comments and conflicts. Each time, read the state
   again, act on it, and end the turn; the watch stays on. Turn it off before
   you hand the PR back.
2. **A host that wakes you when a background command exits.** Run `gh pr
   checks <pr> --required --watch` as one, and end your turn.
3. **Neither.** Run that command in the foreground and stay in your turn until
   it exits.

Never end a turn on a `sleep` loop or a timer of your own: it ends with the
turn that started it.

`--required` says "no required checks reported" when the repo requires none, and
also when it gates on one check that appears only after the others finish.
Either way, wait for the workflow runs the head has (`gh run list --commit
<sha>`, then `gh run watch <id>`), and read `gh pr checks <pr>` after them.

### When a check fails

Read `gh run view <id> --log-failed`. The failed job is the cause; jobs shown
as cancelled were stopped by it. Reproduce the failing test by name after `git
fetch origin <base>`, so every comparison uses the current base, then decide
which case it is:

| Case | How you know | What to do |
| --- | --- | --- |
| Your bug | Fails on your branch, passes on `origin/<base>` | Fix it, redo steps 2 and 3, push |
| Conflict with a change that landed ahead of you | Passes on your branch alone, fails once rebased onto `origin/<base>` | Rebase, fix the interaction, redo steps 2–3, push |
| Flake | Intermittent, also fails on `origin/<base>`, or in code your change cannot reach | Leave the test alone. Open or update an issue for it (search the test name first), then rerun the job once |
| Base is broken | The same failure in the base branch's own CI | Find the open PR fixing it and rebase once it lands. Do not fix it again in your PR |

Bring in the user, with the run link and what you found, after a second flake
or for any failure you cannot classify. Never skip, weaken, ignore or
retry-loop a test to get a change through.

### When somebody comments

Treat a comment like a reviewer's finding: check its premise, fix what is right,
redo steps 2 and 3 for the fix, and push it. Then answer each person's thread,
with the commit that fixed it or with why you did not follow it. A comment that
asks for more than the change is for goes to the user.

`gh pr view <pr> --comments` leaves out the threads on lines of the diff. List
the open ones, and answer with the `databaseId` of a thread's first comment:

```sh
gh api graphql --paginate -F owner='{owner}' -F repo='{repo}' -F n=<pr> -f query='
query($owner: String!, $repo: String!, $n: Int!, $endCursor: String) {
  repository(owner: $owner, name: $repo) { pullRequest(number: $n) {
    reviewThreads(first: 100, after: $endCursor) { pageInfo { hasNextPage endCursor } nodes {
      isResolved path line comments(first: 50) { nodes { databaseId author { login } body } } } } } }
}' -q '.data.repository.pullRequest.reviewThreads.nodes[] | select(.isResolved | not)'
gh api 'repos/{owner}/{repo}/pulls/<pr>/comments/<databaseId>/replies' -f body="<answer>"
```

## 6. Stop and report

When you stop at a ready PR, tell the user, in a few lines:

```text
<PR URL> is ready for you to review and merge.
- Review: <seat> and <seat> both said merge at <short sha>, after <n> round(s).
- CI: required checks green. Branch up to date with <base>, no conflicts.
- <Only if it needs their attention: a finding you rejected and why, a flake
  you filed, a stated limitation, or a human approval still required.>
```

Nothing else: no finding lists, no round-by-round history, no diff tour. If
the user then asks you to merge, go to step 7.

## 7. Merge

Merge only the head that was verified and reviewed. Right before you merge,
read the PR's state again as in step 5: the head and base are still the reviewed
ones, and nothing new blocks it.

If the base branch has a merge queue, follow
[merge-queue.md](merge-queue.md) instead of the command below. To check:

```sh
gh api graphql -F owner='{owner}' -F repo='{repo}' -F branch="<base>" -f query='
query($owner: String!, $repo: String!, $branch: String!) {
  repository(owner: $owner, name: $repo) { mergeQueue(branch: $branch) { id } }
}' -q '.data.repository.mergeQueue.id'
```

Merge with the method the repo allows (squash unless the repo says
otherwise), pinned to that head:

```sh
gh pr merge <pr> --squash --match-head-commit <sha>
```

If it is refused because the branch is out of date, treat it as `BEHIND`.
Never use `--admin`. Do not use `--auto` either: it stays armed when someone
pushes, and the head is checked only when you turn it on, so a later,
unreviewed commit could merge.

After the merge, confirm the merge commit (`gh pr view <pr> --json
mergeCommit`), remove the branch and your worktree as the `close-out` skill
says, and report the merged commit in one line.
