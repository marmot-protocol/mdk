#!/usr/bin/env bash
# Prepare one review round: a throwaway detached checkout of HEAD for each
# seat, a read-only input directory holding the diff, the context, the
# guidelines and the prompt, and an output directory no reviewer is given.
#
# usage: prepare-round.sh <seat-a> [<seat-b>] --round n [--user-approved | --arbiter-approved]
#                         [--arbiter] [--context file] [--notes file] [--base ref]
#   seat       codex | claude | antigravity | cursor | opencode; one seat only to replace a
#              seat that could not run, or for a single-seat Staff Arbiter (see SKILL.md)
#   --round    this round's number (SKILL.md says how to count). Rounds after
#              the first need --notes. Rounds past the limit need
#              --arbiter-approved (allows round 4 only) or --user-approved:
#              the Staff Arbiter or user read the stop report and chose to go on
#   --arbiter  prepare a read-only Staff Arbiter escalation round (requires --notes
#              with grouped findings from prior rounds; marks the round so
#              launch-review.sh uses high/max reasoning and check-seat.sh
#              validates ARBITER_VERDICT lines)
#   --context  what the change is for: the issue text or the user's request
#   --notes    later rounds only: previous findings and the author's answers
#   --base     defaults to the remote's default branch (origin/HEAD)
#
# Run from inside the repository. Prints shell assignments for REVIEW_DIR,
# OUT_DIR, BASE, HEAD_SHA and ROUND.
set -euo pipefail

# Rounds without two merge verdicts before the author must stop and report.
round_limit=3

usage() {
  echo "usage: prepare-round.sh <seat-a> [<seat-b>] --round n [--user-approved | --arbiter-approved] [--arbiter] [--context file] [--notes file] [--base ref]" >&2
  exit 2
}

seats=()
while [[ $# -gt 0 && $1 != --* ]]; do
  seats+=("$1")
  shift
done
[[ ${#seats[@]} -eq 1 || ${#seats[@]} -eq 2 ]] || usage
context_file=""
notes_file=""
base_ref=""
round=""
user_approved=0
arbiter_approved=0
arbiter_mode=0
while [[ $# -gt 0 ]]; do
  if [[ $1 == --user-approved ]]; then
    user_approved=1
    shift
    continue
  fi
  if [[ $1 == --arbiter-approved ]]; then
    arbiter_approved=1
    shift
    continue
  fi
  if [[ $1 == --arbiter ]]; then
    arbiter_mode=1
    shift
    continue
  fi
  [[ $# -ge 2 ]] || usage
  case "$1" in
    --round) round=$2 ;;
    --context) context_file=$2 ;;
    --notes) notes_file=$2 ;;
    --base) base_ref=$2 ;;
    *) usage ;;
  esac
  shift 2
done

if [[ ! $round =~ ^[1-9][0-9]*$ ]]; then
  echo "--round <n> is required: 1 for a change's first round (see SKILL.md)" >&2
  exit 2
fi
if [[ $arbiter_mode -eq 1 && -z $notes_file ]]; then
  echo "--arbiter needs --notes: the grouped findings and author responses from prior rounds" >&2
  exit 2
fi
if [[ $arbiter_mode -eq 0 && $round -gt 1 && -z $notes_file ]]; then
  echo "round $round needs --notes: the previous findings and your answer to each" >&2
  exit 2
fi
if [[ $arbiter_mode -eq 0 && $round -gt $round_limit && $user_approved -eq 0 ]]; then
  if [[ $arbiter_approved -eq 1 && $round -eq $((round_limit + 1)) ]]; then
    :
  else
    echo "round $round is past the limit of $round_limit. Stop: invoke the Staff Arbiter" >&2
    echo "or write the report in SKILL.md's 'When review does not converge' and wait for" >&2
    echo "the user. Pass --arbiter-approved for round $((round_limit + 1)) only, or --user-approved." >&2
    exit 3
  fi
fi

for seat in "${seats[@]}"; do
  if [[ $arbiter_mode -eq 1 ]]; then
    case "$seat" in
      codex | claude | antigravity) ;;
      *) echo "unsupported --arbiter seat: $seat (want high-reasoning seat: codex, claude or antigravity)" >&2; exit 2 ;;
    esac
  else
    case "$seat" in
      codex | claude | antigravity | cursor | opencode) ;;
      *) echo "unknown seat: $seat (want codex, claude, antigravity, cursor or opencode)" >&2; exit 2 ;;
    esac
  fi
done
if [[ ${#seats[@]} -eq 2 && "${seats[0]}" == "${seats[1]}" ]]; then
  echo "the two seats must differ" >&2
  exit 2
fi
for file in "$context_file" "$notes_file"; do
  if [[ -n "$file" && ! -f "$file" ]]; then
    echo "file not found: $file" >&2
    exit 2
  fi
done

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
guidelines=(
  "$script_dir/../review-checks.md"
  "$script_dir/../karpathy-guidelines.md"
  "$script_dir/../simplicity-guidelines.md"
)
repo_root="$(git rev-parse --show-toplevel)"
# Name the repository from its remote: worktree directories have arbitrary names.
repo_url="$(git remote get-url origin 2>/dev/null || echo "$repo_root")"
repo_name="$(basename "${repo_url%/}" .git)"

if [[ -n "$(git status --porcelain)" ]]; then
  echo "uncommitted or untracked files; commit (or remove) them first:" >&2
  git status --short >&2
  exit 1
fi
shallow="$(git rev-parse --is-shallow-repository)"
if [[ "$shallow" == true ]]; then
  echo "shallow checkout: run 'git fetch --unshallow origin' against a complete origin, then retry" >&2
  exit 1
fi
if [[ -z "$context_file" ]]; then
  echo "warning: no --context; reviewers cannot judge whether the change is needed" >&2
fi

git fetch --quiet origin
if [[ -z "$base_ref" ]]; then
  base_ref="$(git symbolic-ref --quiet --short refs/remotes/origin/HEAD 2>/dev/null || true)"
  if [[ -z "$base_ref" ]]; then
    for candidate in origin/main origin/master; do
      if git rev-parse --verify --quiet "$candidate" >/dev/null; then
        base_ref=$candidate
        break
      fi
    done
  fi
fi
if [[ -z "$base_ref" ]]; then
  echo "cannot find the base branch; pass --base" >&2
  exit 1
fi

base="$(git merge-base HEAD "$base_ref")"
head_sha="$(git rev-parse HEAD)"
if [[ "$base" == "$head_sha" ]]; then
  echo "HEAD has no commits beyond $base_ref; nothing to review" >&2
  exit 1
fi

commit_diff=(--no-patch)
if [[ "$(git rev-list --count "$base..$head_sha")" -gt 1 ]]; then
  commit_diff=(-p --diff-merges=first-parent -M -C)
fi

tmp_root="${TMPDIR:-/tmp}"
tmp_root="${tmp_root%/}"
# Resolve symlinks (macOS: /var -> /private/var) so every path in the prompt
# matches what the reviewers resolve, including OpenCode's allow rule.
review_dir="$(cd "$(mktemp -d "$tmp_root/review-local.XXXXXX")" && pwd -P)"
out_dir="$(cd "$(mktemp -d "$tmp_root/review-out.XXXXXX")" && pwd -P)"
# A failure past this point would leave worktrees registered in the repository
# under a path nobody was told; remove the partial round.
trap 'bash "$script_dir/cleanup-round.sh" "$review_dir" >&2; rmdir "$out_dir"' ERR

if [[ $arbiter_mode -eq 1 ]]; then
  printf 'arbiter\n' > "$review_dir/.mode"
else
  printf 'review\n' > "$review_dir/.mode"
fi
chmod a-w "$review_dir/.mode"

for seat in "${seats[@]}"; do
  git worktree add --quiet --detach "$review_dir/$seat" "$head_sha"
  input="$review_dir/$seat-input"
  mkdir "$input"
  git diff --no-ext-diff --no-textconv -M -C "$base" "$head_sha" > "$input/change.diff"
  git log --reverse --format=fuller --no-ext-diff --no-textconv \
    "${commit_diff[@]}" "$base..$head_sha" > "$input/commits.txt"
  cp "${guidelines[@]}" "$input/"
  if [[ -n "$context_file" ]]; then
    cp "$context_file" "$input/context.md"
  fi
  if [[ -n "$notes_file" ]]; then
    cp "$notes_file" "$input/notes.md"
  fi

  if [[ $arbiter_mode -eq 1 ]]; then
    {
      cat <<EOF
You are the read-only Staff Arbiter for a non-converging review of the
$repo_name repository. Your working directory is a checkout of the head commit.
The change is the diff in $input/change.diff (base $base, head $head_sha).
Read $input/commits.txt for the commit series, and read $input/notes.md for the
grouped review findings and author responses across prior rounds.
EOF
      if [[ -n "$context_file" ]]; then
        echo "What the change is for (the issue or request) is in $input/context.md."
      fi
      cat <<EOF

Read $input/review-checks.md, $input/karpathy-guidelines.md, and
$input/simplicity-guidelines.md. Do not edit files, build or run the reviewed
code, commit, push, or post anything.

Decide which single action is right for this branch:
- ARBITER_VERDICT: override-merge — remaining objections are non-blocking nits,
  speculative edge cases, a growing tail of low-probability findings on round 3+
  while another seat already recommends merge, or false positives, and this head
  is safe to ship without weakening any AGENTS.md invariant. Prefer this when
  the change meets its goal and is good enough to merge.
- ARBITER_VERDICT: one-more-round — a concrete defect or broken contract remains
  that is narrow and well-defined; give exact surgical instructions for one
  final round (capped at round 4).
- ARBITER_VERDICT: redesign — the approach has a structural flaw; state the
  root cause and the architectural direction to take instead.
- ARBITER_VERDICT: escalate-human — a genuine product, spec, or invariant
  trade-off belongs to a human.

Lead with your reasoning and concrete evidence, then end with exactly one line:
ARBITER_VERDICT: override-merge
ARBITER_VERDICT: one-more-round
ARBITER_VERDICT: redesign
ARBITER_VERDICT: escalate-human
EOF
    } > "$input/prompt.md"
  else
    {
      cat <<EOF
Review a change to the $repo_name repository before it is merged. Your
working directory is a checkout of the head commit. The change is the diff in
$input/change.diff (base $base, head $head_sha). Read $input/commits.txt for
the commit messages and, for a series, the patch for each commit.
EOF
      if [[ -n "$context_file" ]]; then
        echo "What the change is for (the issue or request) is in $input/context.md."
      fi
      cat <<EOF

Read $input/review-checks.md and apply every relevant check before giving a
verdict. Read $input/karpathy-guidelines.md and $input/simplicity-guidelines.md
when judging the design. Do not edit files, build or run the reviewed code,
commit, push, or post anything.

Skip pure style preferences and do not manufacture findings to justify your
review. Match scrutiny to blast radius: crypto, protocol state, persistence and
migrations, concurrency, FFI/ABI, and security or privacy boundaries warrant
strict rigor; internal tooling, scripts, and docs should not be blocked over
speculative or low-probability edge cases whose effect is cosmetic, recoverable,
or already surfaced by a warning (report those as minor with VERDICT: merge).

Lead with the verdict and put required findings before minor ones, most severe
first. Give each finding a severity, file:line, a concrete failure or cost, and
a suggested fix. If the approach is wrong, lead with why and skip nits on code
that should go. Severities:

- blocker: the change should not land as built. It is wrong, unsafe, breaks
  a documented invariant, or should not exist. If missing evidence prevents
  a decision on a material risk, name the gap as a blocker without claiming
  a defect.
- should-fix: a concrete defect that normal use or a normal caller will hit, or
  a rare one whose damage is severe or cannot be undone: data loss or
  corruption, a security or privacy hole, state that cannot recover. Do not use
  should-fix for speculative edge cases or incremental polish on non-critical
  tooling.
- minor: everything else worth saying, such as a small cleanup, a weak test
  name, defensive polish, or a low-probability edge case whose effect is
  recoverable (a retry, a reload, a restart, or an existing warning covers it).

The verdict follows from severity. Say VERDICT: merge when no blocker or
should-fix remains, even if you list minor findings; minor findings never
block a merge. Say VERDICT: changes-needed only for a blocker or a
should-fix. When the change meets its goal and is good enough to ship safely,
approve it rather than hunting for another round.
EOF
      if [[ "$round" -ge 2 ]]; then
        cat <<EOF

Round $round re-review scope lock: verify that prior findings were addressed
and check for defects or regressions introduced by the new fix commits. Flag
only genuine blockers (security/privacy hole, data loss/corruption, broken
documented invariant, or crash in normal use) on code unchanged from earlier
rounds. Do NOT open new should-fix findings on previously untouched edge cases;
record those as minor if worth noting and return VERDICT: merge when no blocker
or unaddressed should-fix remains.
EOF
      fi
      if [[ -n "$notes_file" ]]; then
        printf '\nUse the previous head and findings in %s to recheck the change.\n' \
          "$input/notes.md"
      fi
      printf '\nEnd with exactly one line: VERDICT: merge or VERDICT: changes-needed\n'
    } > "$input/prompt.md"
  fi

  chmod -R a-w "$input"
done

printf 'REVIEW_DIR=%q\nOUT_DIR=%q\nBASE=%q\nHEAD_SHA=%q\nROUND=%s\n' \
  "$review_dir" "$out_dir" "$base" "$head_sha" "$round"
