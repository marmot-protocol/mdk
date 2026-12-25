---
name: close-out
description: >-
  Finish a piece of work after it landed: say whether anything is left to do,
  prove the pull requests merged, remove the worktrees and branches that hold
  nothing unmerged, do the same for sub-sessions, and archive the thread. Use
  when asked to clean up, wrap up or close out, to delete a worktree or
  branch, whether a session is ready to archive, or from land-change after a
  merge.
user-invocable: true
---

Source: https://github.com/erskingardner/agent-tools/tree/master/skills/close-out

If the repository has `.agents/close-out.md`, read it before you start: it holds the repository's own rules for this skill, and it wins where the two differ. If the repository has its own `close-out` skill in `.agents/skills/` or `.claude/skills/` without the Source line above, stop and follow that one instead.

# Close out finished work

The user wants to stop thinking about this work. Answer the question behind
the request first: is it really finished? Then leave nothing behind, and lose
nothing.

## 1. Is anything left?

Go back through the thread, not only its last few messages:

- every pull request it opened or took over, and whether each one merged;
- what the user asked for that you have not done, or did differently;
- what you said you would do later: an issue to file, a follow-up, a check
  after the merge;
- work that is still running: checks, builds, reviews, sub-sessions.

Do what is small and clearly part of the work, such as filing an issue you
promised. If something bigger is left, or a pull request has not merged, say
so in one or two lines and stop. Clean up the finished parts only if the user
still wants that.

## 2. Find what this work left behind

Yours are the worktrees and branches that this thread and its sub-sessions
made. Everything else belongs to somebody, often an agent that is working in it
right now, however old or finished it looks. Leave it alone unless the user
asked you to clean up more than this thread's work.

If they did, list every local branch, and leave out those of threads that are
still active.

Stop what you started and left running there: development servers, watchers,
simulators, background commands. Remove your review rounds with review-local's
`cleanup-round.sh`.

## 3. Close out the sub-sessions

If this thread started others, do steps 1 and 2 for each of them. Read what a
sub-session reported last; do not take its pull request's state as proof that
it was done. One that is still working, or has something left, stays open.

## 4. Remove the worktrees and branches

Do this last. Once the worktree this thread runs in is gone, your host may not
be able to run another command here.

If the repository rules name a command for this, use it. Otherwise use
`scripts/close_out.py` next to this file, from the repository's main checkout
(`git worktree list` shows it first), not from a worktree:

```sh
python3 /abs/path/close-out/scripts/close_out.py <branch>...
python3 /abs/path/close-out/scripts/close_out.py --remove <branch>...
```

The first command changes nothing. It says which branches can go and which it
keeps, and why. A branch can go when its last commit is on the default branch
or in a merged pull request and its worktree has no uncommitted files. Before
you run the second command, read the ignored files it lists: build output can
go, but a local `.env`, a database or notes may be the only copy.

When it keeps something, do not force it with `git worktree remove --force`
or `git branch -D`. Look at what is there and tell the user: which files, which
commits, and what you suggest.

## 5. Report, and archive

Say in a few lines what landed (with links), what you removed, and what you
kept and why. If nothing is left, say that the thread can be archived.

If the user asked you to archive it, and nothing in it still needs them, use
your host's tool, sub-sessions first. In T3 Code that is `t3_thread_organize`:
`archive` for a sub-session, and `settle` for this thread, which waits until
your turn ends. `archive` on the thread you are running in can stop it before
the user gets your report.
