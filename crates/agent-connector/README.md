# WN Agent Connector

This crate ships the `wn-agent` binary: the local White Noise agent connector.

`wn-agent` is the headless Marmot process that lets an agent runtime appear as a normal Marmot member. It owns the
Marmot account home, MLS state, Nostr relay IO, invite allowlists, and durable encrypted sends. Agent runtimes stay
thin: they run models and tools, then talk to `wn-agent` through the local
agent-control socket.

Supported integrations, all speaking the same [`agent-control`](../agent-control) protocol to this connector:

- Hermes (first supported adapter) at [`integrations/hermes/marmot`](../../integrations/hermes/marmot);
- OpenClaw, a TypeScript channel plugin at [`integrations/openclaw/marmot`](../../integrations/openclaw/marmot);
- `wn-claude`, `wn-codex`, `wn-opencode`, `wn-pi`, and `wn-goose`, pure Rust harnesses for Claude Code, Codex,
  OpenCode, Pi, and Goose at
  [`integrations/claude/marmot`](../../integrations/claude/marmot),
  [`integrations/codex/marmot`](../../integrations/codex/marmot),
  [`integrations/opencode/marmot`](../../integrations/opencode/marmot),
  [`integrations/pi/marmot`](../../integrations/pi/marmot), and
  [`integrations/goose/marmot`](../../integrations/goose/marmot). All five use the shared hardened runtime in
  [`integrations/terminal-harness`](../../integrations/terminal-harness).

## Contents

- [Names and versions](#names-and-versions)
- [What this crate owns](#what-this-crate-owns)
- [First installation from a White Noise prompt](#first-installation-from-a-white-noise-prompt)
- [Run locally](#run-locally)
- [Check the setup](#check-the-setup)
- [Invite policy](#invite-policy)
- [Outbound media paths](#outbound-media-paths)
- [Group profile updates](#group-profile-updates)
- [Control plane security](#control-plane-security)
- [Usage and diagnostics](#usage-and-diagnostics)
- [Portable admin profile command](#portable-admin-profile-command)
- [Release installs](#release-installs)

## Names and versions

- `agent-connector` is the Rust crate.
- `wn-agent` is the installed binary.
- "WN Agent" is the release track used for binary and adapter-install releases.

The WN Agent release tag has its own prefix (`wn-agent-v<version>`), but the numeric version is the root workspace
version from `Cargo.toml`. That keeps the agent binary, agent-control protocol, app runtime, and generated bindings in
one compatibility cohort while still letting maintainers publish only the WN Agent artifacts when that is all that
changed. See [`release.md`](../../release.md#wn-agent-release) for versioning and for cutting a release
(`just release-wn-agent <version>`, or `just release-all <version>` for the whole cohort).

## What this crate owns

This crate is process glue. It owns:

- `AgentConnector` and `serve_socket`;
- the `wn-agent` Unix-socket daemon;
- `wn-agent bootstrap`, `wn-agent import-identity`, and `wn-agent usage-diagnostics`;
- local socket binding, peer checks, file modes, and optional bearer-token auth;
- allowlist-backed welcome confirmation for local agent accounts;
- final Marmot sends through the app runtime.

Agent-facing wire types live in [`agent-control`](../agent-control).

## First installation from a White Noise prompt

The [recommended chat setup](../../integrations/README.md#recommended-chat-setup)
covers the trusted-agent admin default, task titles, progress reactions,
missing preference questions and a complete phone acceptance checklist.

For Claude Code, paste the copied installation prompt into Claude Code in a
terminal on the computer where the harness will run. The Claude phone app
uses a separate cloud session. Install and authenticate Claude Code first using
the
[official setup guide](https://code.claude.com/docs/en/setup); verify it is
available on the service user's `PATH` or select its executable explicitly.

White Noise's copied installation prompt links to this README. Installation
also requires the selected runtime's guide: the
[quickstart](../../integrations/README.md#get-started-white-noise--agents) links
Hermes, OpenClaw, Claude Code, Codex, OpenCode, Pi and Goose. Installing `wn-agent`
alone does not connect the model runtime or start its gateway/harness.
The detailed preflight is [Hermes profile selection](../../integrations/hermes/marmot/README.md#first-install-and-profile-selection),
[OpenClaw instance selection](../../integrations/openclaw/marmot/README.md#first-install-checklist),
or the [terminal-harness installation guide](../../integrations/terminal-harness/README.md#first-installation-and-verification)
with each backend's checklist. Compare the [connector capabilities](../../integrations/README.md#connector-capabilities)
to select the runtime that supports the required chat and file workflow.

The setup plan identifies the connector's local account/socket/service, the
runtime configuration being changed, the supplied **public** phone `npub`
authorization and the verification steps. The installation prompt includes an
approval step for that plan. The phone's npub is an inviter/sender identity,
not the agent's identity and never a secret key to import.

1. **Identify the runtime and its real state home.** Confirm its version,
   authentication and executable on PATH under the user that will run the
   service. A chat's working directory, profile display name or remembered
   default is not evidence of the active configuration directory. For Hermes,
   follow [First install and profile selection](../../integrations/hermes/marmot/README.md#first-install-and-profile-selection)
   before running the installer; pin `HERMES_HOME` for installation, plugin
   commands and gateway startup.
2. **Choose the topology.** For one gateway, reuse one connector home and one
   service owning its socket. For independent profile agents, choose a distinct
   `MARMOT_HOME`, socket, bootstrap label and same-user service name per profile.
   Changing only the Hermes home does not change the default `wn-agent-hermes`
   service. See [isolated and shared deployments](../../integrations/README.md#sharing-options).
   Each existing home/socket has one daemon owner; a second daemon cannot repair
   routing.
3. **Install a matching release cohort.** Download the chosen runtime's
   versioned release installer and checksum, verify the checksum, then run the
   local file with explicit home, relay and public-key allowlist options. Use
   the verified helper in the [quickstart](../../integrations/README.md#get-started-white-noise--agents).
   A checkout's installer/help may be newer than the published asset: use that
   asset's `--help` and the matching release, rather than mixing a new plugin
   with an older `wn-agent`. Source-only plugin installation does not install
   or start the connector.
4. **Verify the local wiring before the phone test.** The daemon, adapter and
   bootstrap must agree on home, socket and selected agent account. Use public
   relays shared with the phone; relay WebSocket URLs and Blossom HTTP upload
   URLs are different settings. Have the phone owner check that White Noise's
   relay list contains `wss://relay.eu.whitenoise.chat` and
   `wss://relay.us.whitenoise.chat` for the default setup. This check requires
   access to the phone's settings. Verify both the invite allowlist and the host
   runtime's allowed-message-sender list. An accepted invite does not grant
   permission to invoke the model. Restart only the intended gateway after
   plugin/configuration changes, using the deployment's supported procedure.
   If no service manager is available, the installer's bootstrap process is
   temporary; arrange a supervised connector and gateway/harness before leaving.
5. **Complete the round trip.** Return the bootstrapped **agent** npub/nprofile.
   The phone owner invites that identity and sends a test from the allowed
   phone account. Confirm an actual model reply reaches the same White Noise
   conversation. A socket, successful bootstrap, healthy doctor report or
   relay acknowledgement alone is not end-to-end delivery. If the phone test
   cannot be performed, report local checks separately and leave phone
   verification pending until that round trip is observed.

### Sending a generated file

For Hermes, `MEDIA:<absolute-path>` only sends a regular file under the active
adapter's approved source roots; **stage the file there first**. Its default
source root is `$MARMOT_HOME/dev/inbound-media`. The adapter then copies it into
its separate outbound staging directory, which `wn-agent` must allow with
`--media-allowed-root`. See the [copy-and-send example](../../integrations/hermes/marmot/README.md#sending-a-generated-file).
The source and staging roots remain narrow; `/` or the whole home defeats
that boundary.

This convention is runtime-specific. OpenClaw uses its normal message tool's
media/attachment fields; terminal harnesses use only their documented artifact
export support. `MEDIA:` is not a universal `wn-agent` command. In a split-user
or container deployment, both processes must see the staged path with the
required permissions/mounts; a path in the model's workspace is not necessarily
a path the connector can read.

## Run locally

To run a released `wn-agent` for your own client without building from source, follow
[Build your own client](../../integrations/custom-client.md).

Start the connector (`--home` is required):

```sh
install -d -m 0700 ~/.marmot-agent/dev/outbound-media
cargo run -p agent-connector --bin wn-agent -- \
  --home ~/.marmot-agent \
  --media-allowed-root ~/.marmot-agent/dev/outbound-media
```

The daemon and `bootstrap` choose relays the same way: `--relay` values (repeated or comma-separated), then
`MARMOT_RELAYS` (comma-separated), then the relays the phone app uses, `wss://relay.eu.whitenoise.chat` and
`wss://relay.us.whitenoise.chat`. Each relay must be a `wss://` URL. For offline and test runs,
`--no-default-relays` drops the last fallback; an account with no relay lists then cannot start.

On the first start of an account with no cached relay lists, such as an identity brought in with `import-identity`,
the daemon reads the account's published relay lists (kinds 10002 and 10050) from its relays and adopts them. It
publishes its own relays as a list only when every relay answered and none holds that list. If a relay does not
answer, it publishes nothing and stops. If the identity's lists are only on other relays, name one of them with
`--relay` for that first start; otherwise the daemon publishes new lists that name its own relays.

By default the control socket is `<home>/dev/wn-agent.sock`, here:

```text
~/.marmot-agent/dev/wn-agent.sock
```

If startup reports `socket_path_too_long`, use a shorter `--home` or a shorter
`--socket` path inside a private directory. The private bind needs more room than
the final socket address alone. A custom `--socket` does not move the local
usage-diagnostics socket: use a shorter home if those controls are unavailable.
Regular control continues when the optional diagnostics socket cannot bind.
Keep the existing directory and socket permissions.

### Startup failures

A failed start prints one line, `wn-agent: startup failed code=<code> detail=<message>`, sometimes followed by
`io_kind=` or `reason=`. The line never contains paths, account ids or relay URLs.

| Code and detail | Cause | Fix |
| --- | --- | --- |
| `missing_relay_lists` | The account has no usable relay lists and the daemon cannot publish them: it has no relays (`--no-default-relays` with no `--relay` or `MARMOT_RELAYS`), or the account published an empty list or a kind 10002 with no write relay, which the daemon will not replace. | Pass `--relay` or set `MARMOT_RELAYS`, or publish complete lists from another client. |
| `relay_list_inconclusive` | An account with no cached relay lists started, and a relay did not answer the read, so the daemon could not tell whether the lists exist. Nothing was published. | Start again when the relays are reachable, or remove the relay that does not answer. |
| `invalid_relay_url reason=<reason>` | A `--relay` or `MARMOT_RELAYS` value is not usable, for example `reason=unsupported_scheme` for a `ws://` URL. | Fix the value. Loopback `ws://` relays need `--allow-loopback-relays` (development only). |
| `io_error detail=the control socket directory must not be world-accessible…` `io_kind=PermissionDenied` | `--socket` puts the socket in a directory other users can enter, such as a `0755` home. The daemon creates and restricts only `<home>/dev`, and keeps the mode of any other directory. | Omit `--socket` to use `<home>/dev/wn-agent.sock`, or `chmod 0700` the socket's directory. |
| `io_error detail=the control socket directory is group-writable…` | The socket's directory is group-writable and `--socket-dir-mode` is not. | `chmod 0700` or `0750` the directory, or pass `--socket-dir-mode 0770` with `--auth-token-file`. |
| `io_error detail=the control socket directory must be owned by the service user or root` | Another user owns the socket's directory. | Run the daemon as that directory's owner, or choose another `--socket`. |
| `io_error detail=the control socket path exists and is not a Unix socket…` | A file or directory is where the socket belongs. The daemon leaves it in place. | Move it, or choose another `--socket`. |
| `io_error detail=the control socket is already in use…` | Another `wn-agent` is serving that socket. | Stop that daemon, or choose another `--home` or `--socket`. |
| `unsafe_control_plane_config reason=non-default socket modes require an auth token` | `--socket-dir-mode` or `--socket-mode` differs from the defaults without a bearer token. | Pass `--auth-token-file`, or keep the default modes. |
| `unsafe_control_plane_config reason=dev and debug controls require loopback relays or --no-default-relays` | `--dev-allow-any-invites` or `--debug-controls` was started with non-loopback/default relays, or opened an existing home with persisted/discovered non-loopback account or group/retained routes. | Remove the dev/debug flags for public relays, pass `--no-default-relays` / loopback relays with `--allow-loopback-relays`, or use an isolated dev home. |
| `unsafe_control_plane_config reason=dev and debug controls with relays require --allow-loopback-relays` | `--dev-allow-any-invites` or `--debug-controls` was started with (or opened an existing home with cached/persisted) loopback relays without `--allow-loopback-relays`. | Pass `--allow-loopback-relays`, pass `--no-default-relays` with no `--relay` / `MARMOT_RELAYS`, or omit the dev/debug flags. |
| `socket_path_too_long` | The socket path, with the room the private bind needs, exceeds the platform limit. | Shorten `--home` or `--socket` (see above). |

A daemon that starts and answers on its socket is running locally. That alone does not show that encrypted messages
reach the phone.

[`wn-agent doctor`](#check-the-setup) checks this setup without starting or changing anything, and names a next step for
each problem it finds.

In another terminal, create or reuse the local agent account and print the phone invite details:

```sh
cargo run -p agent-connector --bin wn-agent -- bootstrap \
  --home ~/.marmot-agent \
  --qr
```

`bootstrap` prints the agent account id, `npub`, `nprofile`, relay hints, and optional terminal QR. Invite that
account from the phone app. When flags are omitted, `bootstrap` reads `MARMOT_HOME` (default `~/.marmot-agent`),
`MARMOT_AGENT_SOCKET`, `MARMOT_AGENT_AUTH_TOKEN` / `MARMOT_AGENT_AUTH_TOKEN_FILE` (default `<home>/control.token` when
present), and `MARMOT_RELAYS`. `bootstrap` still accepts and ignores the retired `--no-quic` flag so installers
released before live previews were removed keep working.

To keep an existing Nostr identity instead of generating one, import it before bootstrapping with
`wn-agent import-identity --identity-file <path>` (an owner-only regular file) or `--prompt` (masked `/dev/tty`
entry), optionally pinned with `--expected-identity <npub-or-hex>`.

Other daemon flags: `--socket`, `--socket-dir-mode` (default `0700`), `--socket-mode` (default `0600`),
`--auth-token-file`, `--max-connections` (default 64), and `--no-default-relays`. The development-only flag
`--allow-loopback-relays` (loopback relays only; private, link-local, and CGNAT stay rejected) must not be used in
production.

Check the installed or locally built version with:

```sh
wn-agent --version
```

## Check the setup

`wn-agent doctor` checks a connector setup without changing anything:

```sh
wn-agent doctor --home ~/.marmot-agent
```

It prints one line per check, each with a status (`ok`, `warn`, `fail` or `unknown`) and a next step, and exits
nonzero when any check fails. Local checks cover the home directory, the socket directory and socket path, the token
file, how many relays `wn-agent` would use and where they come from, the local-signing accounts and the account file
modes. When the daemon answers, it also reports the protocol version, this device's KeyPackage, relay health and
inbound catch-up from `diagnostic_status`.

`--home`, `--socket`, `--auth-token-file` and the `MARMOT_*` variables resolve as they do for `bootstrap`. Pass the same
`--relay`, `--no-default-relays` and `--socket-dir-mode` values you give the daemon. `--json` prints the same checks for
scripts; each check has a stable `id`.

The output contains no paths, account ids, public keys, relay URLs, group ids or tokens, so you can paste it into a
support chat. A passing doctor shows the connector is set up and reachable, not that messages are delivered: send a test
message from the phone app to confirm that.

## Invite policy

Invite policy is account-scoped and defaults to `allowlist`: a pending group invite is accepted only when its
authenticated welcomer is on the account's configured `--allow-welcomer` list. An empty allowlist rejects every invite.

Set a production invite policy while bootstrapping or reusing an account:

```sh
wn-agent bootstrap \
  --home ~/.marmot-agent \
  --invite-policy any-authenticated-direct
```

The available policies are:

- `deny` — decline every invite while retaining any stored allowlist entries;
- `allowlist` — accept only authenticated welcomers on the account allowlist;
- `any-authenticated-direct` — accept any authenticated welcomer only when the resulting MLS group has exactly two
  members (the agent and one peer); the member count is checked once, when the invite is confirmed, and does not
  prevent later membership changes;
- `any-authenticated` — accept any authenticated welcomer, including invites to multi-party groups.

Every policy fails closed when the Welcome has no authenticated welcomer. Invite policy controls group admission only;
the Hermes, OpenClaw, or terminal-harness integration independently controls which admitted senders may invoke the
agent and whether multi-party messages require activation.

Local development may use `--dev-allow-any-invites` together with `--debug-controls`. Both `--dev-allow-any-invites`
and `--debug-controls` enforce loopback-only relay policy (`--allow-loopback-relays` with literal loopback URLs, or
offline with `--no-default-relays` and no `--relay` / `MARMOT_RELAYS`): they fail closed on non-loopback configured
relays, persisted account relays, persisted group/retained routes, or discovered public relay lists, and refuse adding
non-loopback relays or passing non-loopback relays when creating a group. When `--dev-allow-any-invites` is
active, the connector warns and accepts any authenticated welcomer, while still rejecting a welcome whose authenticated
author is missing. Do not enable either development option in production.

## Outbound media paths

Historical inbound attachments use the additive `attachment_get`,
`download_attachment` and `release_attachment` socket operations. They resolve one
current message/source slot, reuse native acquisition and retained bytes, and lend
a private plaintext file under an explicit lease. Downloads return native status
while work is pending; no media locators or keys are exported. See the
[protocol contract](../agent-control/README.md#historical-attachment-recovery) for
slot numbering, digest verification, polling, failure states and release requirements.

Path-based media sends are denied unless `wn-agent` starts with one or more `--media-allowed-root PATH` options. The
connector opens each root at startup, then accepts only regular files reached beneath that directory handle without
following symlinks. Hermes and OpenClaw validate their original media source, stage a short-lived copy under
`$MARMOT_OUTBOUND_MEDIA_DIR`, send that staged path, and remove it after the connector responds.

Use a dedicated staging directory, never `/`, a home directory, or a broad application data tree. For split Unix
users, make the gateway the directory owner and give the connector's shared group read/traverse access; staged files
are created `0640`. In split-container deployments, mount the same directory read-write in the gateway and read-only
in the connector. Omitting `--media-allowed-root` deliberately leaves media sends disabled.

## Group profile updates

The `group_profile_update` control request accepts an account id, group id, and at least one of `name` or
`description`. Omitted fields retain their current authenticated value; an empty string clears a field. MDK enforces the
256-byte name and 4096-byte description limits and requires the selected account to be a current group admin when
constructing the MLS commit. A successful `group_profile_updated` response carries the published commit's message ids.
A timeout can leave the result uncertain: read current group metadata before retrying, because this mutation has no
idempotency key yet.

## Group membership and admins

The `group_admin` control request accepts an account id, group id and member id. With no flags it only reads the
member's status. `promote: true` grants admin to a current member. `add: true` invites a missing member, as an initial
admin when combined with `promote`. `remove: true` removes the member, dropping its admin rights in the same commit; it
takes precedence over the other flags. Every change goes through the runtime's admin checks. The `group_admin_status`
response carries a fresh `is_member`/`is_admin` readback. When the request sent a change, it also carries the change's
`accept_disposition` and published message ids. `published` means the commit reached the relays. `accepted_pending` and
`completion_unknown` mean the change is retained and may not show in the readback yet; do not send it again. A request
that needs no change sends nothing and has no `accept_disposition`. An error can still follow a published change, so
send a read-only request before retrying.

## Control plane security

The v2 control plane is local-only:

- Unix socket only;
- default parent directory mode `0700`;
- default socket mode `0600`;
- same effective UID required when no token is configured;
- no TCP listener.

When the gateway and `wn-agent` run as different local service users, use a bearer token file plus group-readable socket
modes:

```sh
sudo install -d -m 0750 -o root -g marmot-agent /etc/marmot-agent
sudo sh -c 'umask 0137; openssl rand -hex 32 > /etc/marmot-agent/control.token'
sudo chown root:marmot-agent /etc/marmot-agent/control.token

cargo run -p agent-connector --bin wn-agent -- \
  --home ~/.marmot-agent \
  --auth-token-file /etc/marmot-agent/control.token \
  --socket-dir-mode 0770 \
  --socket-mode 0660 \
  --relay wss://relay.eu.whitenoise.chat \
  --relay wss://relay.us.whitenoise.chat

export MARMOT_AGENT_AUTH_TOKEN_FILE=/etc/marmot-agent/control.token
```

The control token is intentionally all-or-nothing. When configured, it replaces the peer-UID decision: every request
must present the token, and any process that can read it can subscribe to plaintext for every hosted account, send or
delete messages as those accounts, create accounts, change allowlists, publish account material, transfer media, and
use any enabled debug controls. There are no read-only, command, or per-account scopes.

Same-UID authorization is also full-control; the token changes who may cross the boundary, not what an authorized
client may do.

Treat one connector and token as one trust boundary. Give the token only to one trusted gateway identity, keep the file
owner-only (`0600`) where possible, and use group-read (`0640`) only for the specific split-user gateway deployment.
Processes sharing that gateway UID inherit the same authority. If Hermes, OpenClaw, another plugin, or another tenant
must not share full access, run a separate `wn-agent` with its own home, socket, token, and agent account instead of
sharing this socket. Rotate the token after suspected disclosure, and never place it in logs, command arguments, source
control, or a world-readable environment/config file.

World-readable or world-writable socket modes are rejected. Split-host gateways need a later authenticated remote control
plane; do not expose the Unix socket over TCP.

## Usage and diagnostics

`wn-agent usage-diagnostics show|enable|disable --home PATH [--json]` manages local combined OTLP/product consent. An
active daemon handles updates on a separate owner-only local socket; the agent-control protocol cannot grant consent.
The agent root has its own permission, independent from White Noise. See the
[host and operator contract](../../docs/marmot-architecture/usage-diagnostics.md).

## Portable admin profile command

`wn-agent group-profile` accepts one bounded JSON object on stdin with `name`,
`description`, or both and prints a JSON result. It requires an explicit
`MARMOT_AGENT_SOCKET`, `MARMOT_ACCOUNT_ID_HEX` and `MARMOT_GROUP_ID_HEX`; token
or token-file authentication uses the common connector environment.
`MARMOT_GROUP_PROFILE_TIMEOUT_SECS` defaults to 30 and accepts 1 through 300.
The four terminal harnesses supply this route per turn. The command does not
auto-select accounts or start another daemon. It preserves the protocol
operation's omission/clear semantics, UTF-8 limits and current-admin check.
Only a matching response with nonempty valid commit ids is success. An
unconfirmed transport or protocol outcome is unknown, never an automatic retry.

## Release installs

The canonical [White Noise + Agents quickstart](../../integrations/README.md#get-started-white-noise--agents) owns the
current release URLs, runtime chooser, phone onboarding, and repeatable agent/CI example for Hermes, OpenClaw,
Claude Code, Codex, OpenCode, Pi, and Goose, plus the connector-only install for your own client. Connector-specific
configuration, manual setup, security notes, and development workflows live in each integration README under
[`integrations/`](../../integrations/README.md).
