#!/usr/bin/env bash
# Run one read-only reviewer seat against a round made by prepare-round.sh.
# The review goes to <out-dir>/<seat>.md, its first line stamped with the seat,
# model and role, and the CLI's noise to <out-dir>/<seat>.log. Exits with the
# reviewer's exit code. A seat that hangs is killed (exit 137).
#
# usage: launch-review.sh <seat> <review-dir> <out-dir>
#
# Redirects and model lookups stay inside this script so the caller's command
# is a bare script path with literal arguments: no pipe, substitution or
# redirect for a permission rule to trip on.
#
# Keep every restriction flag. Without them (checked 2026-10-17/18):
# - Claude without --restricted --tools could write into the checkout, and
#   without --strict-mcp-config still had the user's MCP servers and claude.ai
#   connectors (Drive, Docs, Gmail), which edit or share outside it.
# - Cursor without --sandbox enabled could write into the checkout. Ask mode
#   refuses MCP tools that write.
# - Codex without --ignore-user-config loaded MCP servers from
#   ~/.codex/config.toml, which run outside its read-only sandbox.
# - Antigravity (checked 2026-11-26): without --settings, agy defaults to auto
#   mode (approving workspace edits and sandboxed commands) and uses the user's
#   allow rules and MCP servers. A round-local --settings file sets default mode
#   with request-review, disables non-workspace access, and denies write_file,
#   command, unsandboxed, mcp, read_url and execute_url (deny overrides any user
#   allow rule). --add-dir exposes only the read-only input dir, --sandbox turns
#   on OS containment, and --disable-slash-commands keeps prompt text raw.
# - OpenCode (checked 2026-11-17, under numes): ~/.config/opencode holds
#   the user's MCP servers, custom tools and plugins, so OPENCODE_CONFIG_DIR
#   replaces it with a round-local one whose only agent denies every tool but
#   read, grep and glob. --standalone keeps the run off the background
#   service, which loads the user's config instead.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: launch-review.sh <seat> <review-dir> <out-dir>" >&2
  exit 2
fi

# A seat that hangs would never wake whoever waits for its exit, so the whole
# run gets 30 minutes. timeout (Linux, current macOS, coreutils) also ends what
# the CLI started, and KILL leaves none of it a choice.
if [[ -z "${REVIEW_SEAT_LIMITED:-}" ]]; then
  export REVIEW_SEAT_LIMITED=1
  exec timeout -s KILL "${REVIEW_SEAT_LIMIT:-1800}" bash "$0" "$@" < /dev/null
fi

seat=$1
review_dir=$2
out_dir=$3
checkout="$review_dir/$seat"
input="$review_dir/$seat-input"

for path in "$checkout" "$input/prompt.md" "$out_dir"; do
  if [[ ! -e "$path" ]]; then
    echo "missing $path; run prepare-round.sh first" >&2
    exit 2
  fi
done

# A Staff Arbiter round (prepare-round.sh --arbiter) runs at higher effort.
effort=medium
if [[ "$(cat "$review_dir/.mode" 2>/dev/null || true)" == arbiter ]]; then
  effort=high
  [[ "$seat" != claude ]] || effort=max
fi

rc=0
case "$seat" in
  codex)
    model=gpt-6.3-astra
    # --ignore-user-config also drops model_reasoning_effort, leaving effort none.
    codex exec --ignore-user-config -c model_reasoning_effort="\"$effort\"" -s read-only -m "$model" \
      -C "$checkout" -o "$out_dir/codex.md" - \
      < "$input/prompt.md" > "$out_dir/codex.log" 2>&1 || rc=$?
    ;;

  claude)
    # Pin the exact id: the `opus` alias tracks the newest Opus.
    # Use -p (print and exit), never --bg, which leaves a session running.
    model=claude-opus-5-6
    (cd "$checkout" && claude -p --restricted --tools Read Grep Glob --strict-mcp-config \
      --add-dir "$input" --model "$model" --effort "$effort" \
      < "$input/prompt.md") > "$out_dir/claude.md" 2> "$out_dir/claude.log" || rc=$?
    ;;

  antigravity)
    model=gemini-4-neon
    settings_file="$review_dir/antigravity-settings.json"
    cat > "$settings_file" <<'EOF'
{
  "agentMode": "",
  "toolPermission": "request-review",
  "allowNonWorkspaceAccess": false,
  "enableTerminalSandbox": true,
  "permissions": {
    "deny": [
      "write_file(*)",
      "command(*)",
      "unsandboxed(*)",
      "mcp(*)",
      "read_url(*)",
      "execute_url(*)"
    ]
  }
}
EOF
    (cd "$checkout" && agy -p "$(cat "$input/prompt.md")" --model "$model" --effort "$effort" \
      --disable-slash-commands --sandbox --settings "$settings_file" --add-dir "$input" \
      --output-format text) < /dev/null > "$out_dir/antigravity.md" 2> "$out_dir/antigravity.log" || rc=$?
    ;;

  cursor)
    # Cursor names the reasoning level in the model id, not a flag. Newest
    # grok-*-medium-fast (older builds: cursor-grok-*-medium-fast).
    model="$(agent --list-models | awk '
      $1 ~ /^(cursor-)?grok-[0-9.]+-medium-fast$/ {
        ver = $1
        sub(/^(cursor-)?grok-/, "", ver)
        sub(/-medium-fast$/, "", ver)
        print ver "\t" $1
      }
    ' | sort -V | tail -1 | cut -f2)"
    if [[ -z "$model" ]]; then
      echo "no grok-*-medium-fast model from agent --list-models" >&2
      exit 1
    fi
    agent -p --mode ask --sandbox enabled --trust --workspace "$checkout" \
      --add-dir "$input" --model "$model" --output-format text \
      "$(cat "$input/prompt.md")" > "$out_dir/cursor.md" 2> "$out_dir/cursor.log" || rc=$?
    ;;

  opencode)
    # The free Numes models, whichever there are now: they come and go. Each
    # later one runs only when the one before it exits nonzero or ends without
    # a VERDICT line (usage limits).
    config_dir="$review_dir/opencode-config"
    mkdir -p "$config_dir"
    cat > "$config_dir/opencode.json" <<EOF
{
  "agents": {
    "review": {
      "description": "Read-only reviewer",
      "mode": "primary",
      "permissions": [
        {"action": "*", "resource": "*", "effect": "deny"},
        {"action": "read", "resource": "*", "effect": "allow"},
        {"action": "grep", "resource": "*", "effect": "allow"},
        {"action": "glob", "resource": "*", "effect": "allow"},
        {"action": "external_directory", "resource": "$input/*", "effect": "allow"}
      ]
    }
  }
}
EOF
    export OPENCODE_CONFIG_DIR="$config_dir" OPENCODE_DISABLE_PROJECT_CONFIG=1 OPENCODE_DISABLE_CLAUDE_CODE=1
    models="$(numes run opencode models 2> "$out_dir/opencode.log" | sed -n 's|^numes/\(.*:free\)$|\1|p')"
    if [[ -z "$models" ]]; then
      echo "no numes/*:free model from numes run opencode models" >&2
      exit 1
    fi
    while IFS= read -r candidate; do
      # The reasoning level is the #variant (checked 2026-11-20): GLM 5.3 Flash
      # has only low and high, and DeepSeek V4.1 Flash hung on medium while high
      # answered.
      model="$candidate#high"
      echo "=== $model" >> "$out_dir/opencode.log"
      rc=0
      (cd "$checkout" && numes run opencode run --standalone --agent review \
        -m "numes/$model" "$(cat "$input/prompt.md")") \
        < /dev/null > "$out_dir/opencode.md" 2>> "$out_dir/opencode.log" || rc=$?
      if [[ $rc -eq 0 ]] && grep -v '^[[:space:]]*$' "$out_dir/opencode.md" | tail -1 |
        grep -qE '^[[:space:]]*VERDICT: (merge|changes-needed)[[:space:]]*$'; then
        break
      fi
      echo "=== $model failed (exit $rc or no VERDICT line)" >> "$out_dir/opencode.log"
    done <<< "$models"
    ;;

  *)
    echo "unknown seat: $seat (want codex, claude, antigravity, cursor or opencode)" >&2
    exit 2
    ;;
esac

# Stamp the seat, model and role on the review. The verdict stays the last line.
review="$out_dir/$seat.md"
if [[ -f "$review" ]]; then
  stamped="$(mktemp "$out_dir/.$seat.XXXXXX")"
  # shellcheck disable=SC2016  # the backticks are literal Markdown
  { printf 'Reviewer: %s seat, model `%s`, %s\n\n' "$seat" "$model" "$(cat "$input/role")"; cat "$review"; } > "$stamped"
  mv "$stamped" "$review"
fi
exit "$rc"
