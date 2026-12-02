#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -gt 0 ]; then
    exec "$@"
fi

: "${MARMOT_HOME:=/data/marmot-agent}"
: "${HERMES_HOME:=/data/hermes-home}"
: "${MARMOT_AGENT_SOCKET:=/run/marmot-agent/wn-agent.sock}"
: "${MARMOT_AGENT_AUTH_TOKEN_FILE:=$MARMOT_HOME/control.token}"
: "${MARMOT_AGENT_SOCKET_DIR_MODE:=0770}"
: "${MARMOT_AGENT_SOCKET_MODE:=0660}"
: "${MARMOT_OUTBOUND_MEDIA_DIR:=$MARMOT_HOME/dev/outbound-media}"
no_default_relays=0
case "${MARMOT_NO_DEFAULT_RELAYS:-0}" in
    1|true|TRUE|yes|YES)
        no_default_relays=1
        ;;
esac
if [ "$no_default_relays" = "1" ]; then
    : "${MARMOT_RELAYS:=${MARMOT_RELAY:-}}"
else
    : "${MARMOT_RELAYS:=${MARMOT_RELAY:-wss://relay.eu.whitenoise.chat,wss://relay.us.whitenoise.chat}}"
fi
if [ -z "${MARMOT_ALLOWED_USERS:-}" ]; then
    unset MARMOT_ALLOWED_USERS
fi
if [ -z "${MARMOT_ALLOW_ALL_USERS:-}" ]; then
    unset MARMOT_ALLOW_ALL_USERS
fi
: "${HERMES_MARMOT_AUTO_BOOTSTRAP:=1}"
: "${HERMES_MARMOT_START_GATEWAY:=1}"
: "${HERMES_MARMOT_TOOL_PROGRESS:=off}"
: "${HERMES_MARMOT_INTERIM_MESSAGES:=0}"
: "${HERMES_MARMOT_LONG_RUNNING_NOTIFICATIONS:=0}"
: "${HERMES_MARMOT_BUSY_ACK_DETAIL:=0}"
: "${MARMOT_PROFILE_NAME_ONBOARDING:=1}"

export MARMOT_HOME
export HERMES_HOME
export MARMOT_AGENT_SOCKET
export MARMOT_AGENT_AUTH_TOKEN_FILE
export MARMOT_AGENT_SOCKET_DIR_MODE
export MARMOT_AGENT_SOCKET_MODE
export MARMOT_OUTBOUND_MEDIA_DIR
export MARMOT_RELAYS
export MARMOT_PROFILE_NAME_ONBOARDING
export PATH="/opt/hermes-agent/.venv/bin:$PATH"

mkdir -p "$MARMOT_HOME" "$HERMES_HOME/plugins" "$(dirname "$MARMOT_AGENT_SOCKET")"
mkdir -p "$MARMOT_OUTBOUND_MEDIA_DIR"
chmod 0700 "$MARMOT_HOME" "$HERMES_HOME" || true
chmod 0700 "$MARMOT_OUTBOUND_MEDIA_DIR" || true

if [ ! -f "$MARMOT_AGENT_AUTH_TOKEN_FILE" ]; then
    token_parent="$(dirname "$MARMOT_AGENT_AUTH_TOKEN_FILE")"
    mkdir -p "$token_parent"
    umask 077
    python3 - <<'PY' >"$MARMOT_AGENT_AUTH_TOKEN_FILE"
import secrets
print(secrets.token_hex(32))
PY
fi
chmod 0600 "$MARMOT_AGENT_AUTH_TOKEN_FILE"

ln -sfn /work/mdk/integrations/hermes/marmot "$HERMES_HOME/plugins/marmot"

wn_agent_args=(
    --home "$MARMOT_HOME"
    --socket "$MARMOT_AGENT_SOCKET"
    --auth-token-file "$MARMOT_AGENT_AUTH_TOKEN_FILE"
    --socket-dir-mode "$MARMOT_AGENT_SOCKET_DIR_MODE"
    --socket-mode "$MARMOT_AGENT_SOCKET_MODE"
    --media-allowed-root "$MARMOT_OUTBOUND_MEDIA_DIR"
)

if [ "$no_default_relays" = "1" ]; then
    wn_agent_args+=(--no-default-relays)
fi

if [ -n "$MARMOT_RELAYS" ]; then
    IFS=',' read -r -a configured_relays <<<"$MARMOT_RELAYS"
    for relay in "${configured_relays[@]}"; do
        relay="${relay#"${relay%%[![:space:]]*}"}"
        relay="${relay%"${relay##*[![:space:]]}"}"
        [ -z "$relay" ] || wn_agent_args+=(--relay "$relay")
    done
fi

case "${MARMOT_AGENT_DEV_ALLOW_ANY_INVITES:-0}" in
    1|true|TRUE|yes|YES)
        wn_agent_args+=(--dev-allow-any-invites)
        ;;
esac

case "${MARMOT_AGENT_DEBUG_CONTROLS:-0}" in
    1|true|TRUE|yes|YES)
        wn_agent_args+=(--debug-controls)
        ;;
esac

wn-agent "${wn_agent_args[@]}" &
wn_agent_pid="$!"

cleanup() {
    kill "$wn_agent_pid" 2>/dev/null || true
    if [ -n "${hermes_pid:-}" ]; then
        kill "$hermes_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

if [ "$HERMES_MARMOT_AUTO_BOOTSTRAP" != "0" ]; then
    bootstrap_args=(
        bootstrap
        --json
        --home "$MARMOT_HOME"
        --socket "$MARMOT_AGENT_SOCKET"
        --auth-token-file "$MARMOT_AGENT_AUTH_TOKEN_FILE"
    )
    welcomer_count=0
    if [ -n "${MARMOT_WELCOMER_ALLOWLIST:-}" ]; then
        IFS=',' read -r -a configured_welcomers <<<"$MARMOT_WELCOMER_ALLOWLIST"
        for welcomer in "${configured_welcomers[@]}"; do
            welcomer="${welcomer#"${welcomer%%[![:space:]]*}"}"
            welcomer="${welcomer%"${welcomer##*[![:space:]]}"}"
            if [ -n "$welcomer" ]; then
                bootstrap_args+=(--allow-welcomer "$welcomer")
                welcomer_count=$((welcomer_count + 1))
            fi
        done
    fi
    invite_policy="${MARMOT_INVITE_POLICY:-}"
    invite_policy="${invite_policy#"${invite_policy%%[![:space:]]*}"}"
    invite_policy="${invite_policy%"${invite_policy##*[![:space:]]}"}"
    if [ -n "$invite_policy" ]; then
        bootstrap_args+=(--invite-policy "$invite_policy")
    elif [ "$welcomer_count" -eq 0 ]; then
        echo "marmot: no MARMOT_WELCOMER_ALLOWLIST configured; invites are denied by default until MARMOT_WELCOMER_ALLOWLIST is set or seeded via wn-agent bootstrap --allow-welcomer" >&2
    fi
    bootstrap_json="$(wn-agent "${bootstrap_args[@]}")"
    printf '%s\n' "$bootstrap_json" >"$MARMOT_HOME/bootstrap.json"
    MARMOT_ACCOUNT_ID_HEX="$(
        printf '%s\n' "$bootstrap_json" |
            python3 -c 'import json, sys; print(json.load(sys.stdin)["account_id_hex"])'
    )"
    export MARMOT_ACCOUNT_ID_HEX
    echo "Marmot agent account: $MARMOT_ACCOUNT_ID_HEX"
    echo "Bootstrap details: $MARMOT_HOME/bootstrap.json"
fi

if command -v hermes >/dev/null 2>&1; then
    hermes plugins enable marmot || true
else
    echo "error: hermes launcher not found on PATH" >&2
    exit 1
fi

configure_args=(
    --home "$HERMES_HOME"
    --agent-home "$MARMOT_HOME"
    --socket-path "$MARMOT_AGENT_SOCKET"
    --account-id-hex "${MARMOT_ACCOUNT_ID_HEX:-}"
    --profile-name-onboarding "$MARMOT_PROFILE_NAME_ONBOARDING"
    --tool-progress "$HERMES_MARMOT_TOOL_PROGRESS"
    --interim-messages "$HERMES_MARMOT_INTERIM_MESSAGES"
    --long-running-notifications "$HERMES_MARMOT_LONG_RUNNING_NOTIFICATIONS"
    --busy-ack-detail "$HERMES_MARMOT_BUSY_ACK_DETAIL"
)
marmot-configure-hermes-gateway "${configure_args[@]}"

if [ "$HERMES_MARMOT_START_GATEWAY" = "0" ]; then
    echo "Hermes gateway disabled; wn-agent is running."
    wait "$wn_agent_pid"
fi

hermes gateway run &
hermes_pid="$!"

wait -n "$wn_agent_pid" "$hermes_pid"
