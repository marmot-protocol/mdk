# AGENTS.md - cli

Command-line app (`wn`) and background daemon (`wnd`) for the White Noise/Marmot stack. Cargo package `wn-cli`. The
user manual (commands, flags, JSON fields) is [`README.md`](README.md); keep it current rather than restating it here.

## Scope

- Keep `wn` product-facing. Do not add smoke-test-only commands here.
- Keep `wn` and `wnd` on the real account/session/transport path through `marmot-account` and
  `marmot-app`.
- Use relay-backed test support for local coverage. Prefer `nostr_sdk::local_relay::MockRelay` in crate tests and Docker
  local relays for true CLI/daemon end-to-end checks.
- Keep Nostr public keys as the CLI identity layer. Do not introduce user-label account selection in product
  commands.
- Do not add a CLI address-book or user-directory browsing namespace unless the product direction changes. Pubkeys are
  passed directly to group, member, and key commands; directory warming lives under `marmot-app` and daemon behavior.
- Prefer the Whitenoise-shaped product surface: `create-identity`, `login`, `logout`, `whoami`, `accounts`, `keys`,
  `chats`, `groups`, `messages`, `follows`, `profile`, `relays`, `settings`, `users`, top-level
  `--account <npub-or-hex>`, and positional basics for common group and message flows. Keep the older singular
  `account`, `group`, and `message` commands working (hidden from `--help`) during the transition. If the
  Whitenoise-shaped command has no real backing behavior yet, return an explicit `unsupported_command` JSON error
  instead of faking success.
- Keep command output useful for humans by default and stable JSON when `--json` is passed.
- Treat JSON response shapes as daemon and script inputs. Change them deliberately.
- Keep the README user-facing and current, and verify documented commands and flags against `src/args.rs` (or
  `wn <command> --help`). Prefer installed `wn` examples; use `cargo run -p wn-cli --bin wn` only when documenting
  source-checkout work.
- Record user-facing CLI, daemon, JSON, install, or packaging changes as a fragment in `changelog.d/` (see the root
  `AGENTS.md` Documentation rules); a release folds it into `CHANGELOG.md`.
- Keep local development installable with `cargo install --path crates/cli --locked --bins`.
- Treat the namespaced Homebrew tap `marmot-protocol/tap` as the preferred public packaging path unless product
  direction changes. The formula should install both `wn` and `wnd`; crates.io install needs a separate publish plan
  because the workspace currently has `publish = false`.
- Do not print or log nsecs, secret key hex, plaintext database keys, or other key material. Read nsecs from stdin
  (`src/secret.rs`), never argv. Render untrusted text for humans through `src/terminal.rs`; keep `--json` lossless.
- Keep loopback relay and blob endpoints behind `WN_ALLOW_LOOPBACK_RELAYS` / `WN_ALLOW_LOOPBACK_BLOB_ENDPOINTS`.
  `WN_DEV_SETTLEMENT_QUIESCENCE_MS` and `WN_DEV_DAEMON_START_TIMEOUT_MS` are honoured only in `test-policy-overrides`
  builds and are an error otherwise.

## Command Surface

Each top-level command maps to a `*Command` enum in `src/args.rs` and a handler module in `src/commands/`. Per-command
behavior and JSON fields are documented in the README; the rules below are the ones to preserve when editing.

- A command that works with an app runtime has one handler, `foo_command(ctx, command)`, and one arm in
  `commands::run_command`. `wnd` calls that table with the runtime it hosts and the app behind it, and `wn` without a
  daemon with a pair of its own. A handler looks at `ctx.host` only where the two have to differ. Both programs ask
  `runs_on_runtime` which commands the table answers; every new command goes there on one side or the other.
- Whoever opens an app runtime calls `runtime.shutdown()` before `wn` exits, whatever the command's result. For the
  table `run_one_shot` does it; account setup and remote-signer login open their own. The runtime hosts every
  local account's worker. Exiting without shutdown cuts a recovery request in flight, and that cut persists as the
  relay's unreachable verdict, holding the account's live group input for the retry delay in its next process.
  `a_one_shot_send_leaves_no_worker_connected_after_it_returns` owns this.

- Accounts (`create-identity`, `login`, `logout`, `whoami`, `accounts`, hidden `account`, `reset`): `export-nsec` exists
  but must keep returning `private_key_export_disabled`.
- `keys`: `rotate` keeps its `force-publish` alias; routine replacement must not publish kind-5 deletions.
- `groups` / hidden `group`: keep irreversible or copy-discarding actions (`disband`, `confirm-rejoin`, `delete-local`)
  behind `--confirm`. Keep group-image JSON redacted (mdk#1253): never print the image key, upload secret, nonce, or
  key-bearing `data_hex`. `--admin` on invite grants admin inside the same commit.
- `messages` / hidden `message`: keep reserved app-event kinds rejected on `send-event` so the CLI cannot forge
  protocol-owned events. `retry` stays group-scoped (the event id is echoed context only) and never re-encrypts fresh
  plaintext. Keep the `reply_to_after_message_text` guard for hyphen-tolerant text.
- `media`: resolve caller-relative file paths before daemon forwarding (see Daemon Guidance).
- `relay-stats` and `daemon status`: aggregate-only; per-relay rows use opaque device-local indices, never relay URLs,
  account ids, group ids, subscription ids, or message ids.
- `sync` is a diagnostic/repair path, not part of normal flows. Under `wnd` it is the running worker's full-history
  repair: a session opened beside the worker would leave the daemon's subscribers without what it finds.
- Reaction, delete, retry, encrypted media, and admin/member management JSON shapes: keep them aligned with the
  unreleased changelog fragments when changing them.
- Other namespaces: `chats`, `follows`, `profile`, `relays`, `settings`, `users`, `notifications`, `debug`,
  `usage-diagnostics`.
- `devices` (list, status, and link start/status/confirm-match/approve/cancel) uses the existing daemon-owned runtime and refuses
  local execution. Device groups are on unless `WN_DEVICE_GROUPS=0` reaches `wnd`. Do not add a CLI pairing store. Other account commands
  retain one-shot worker behavior; the documented dev-testing limit requires a persistent matching daemon and explicit
  `--socket`/`WN_SOCKET` selection to prevent fallback. A one-shot worker can answer a pending request and lose its
  unconfirmed session on exit. Both user confirmations remain separate. Core owns authentication, roster state and
  validation; commands only render it. Existing-device Not now is not exposed; cancel is requester-only.
  The real daemon/CLI owner in `tests/cli.rs` (`devices_link_across_daemon_commands_at_production_timing`) runs in a
  separate CI step without policy overrides;
  local two-process coverage is not D66 VM/device acceptance. That owner covers default/opt-out settings and
  actual plain list/comparison output. The private formatter unit in `commands/devices.rs` owns untrusted
  AddedElsewhere labels and actionable CannotLink details without a three-device fixture.

## Daemon Guidance

- Keep `wn daemon start|stop|status`, the `wnd` binary, socket-backed execution, pid/log files, runtime subscription
  workers, and diagnostic catch-up covered when touched.
- `wn daemon start` should spawn `wnd` with the selected home, socket, secret store, keychain service, and
  daemon-configured relay defaults. Keep `wn daemon start` and direct `wnd` setup flags aligned, including
  `--data-dir`, `--logs-dir`, `--discovery-relays`, and `--default-account-relays`.
- Every command finds the daemon of its home with `find_daemon`: by `--socket`/`WN_SOCKET`, by the socket that the
  daemon recorded in the home, or at the default path. A killed daemon leaves its record behind, and that socket can be
  another home's by now. So a recorded daemon first has to name this home, and then only that process gets a request.
- `wnd` claims its socket and then its home (`claim_daemon_socket`, `claim_daemon_home`), and keeps both claims until it
  exits. The home's claim keeps out a second daemon on another socket. Never unlink either lock file.
- A command runs without the daemon, and `daemon start` starts one, only when `DaemonClientError::daemon_is_gone`. One
  that is busy, silent, out of reach or just replaced by another process can still be using the home's files.
- Normal commands may forward to `wnd` when a daemon serves the selected home. Daemon control commands handle daemon
  access directly. Resolve caller-relative file inputs and output destinations in the client
  (`resolve_relative_paths`) before forwarding: the daemon's working directory is unrelated to the caller's.
- `logout` removes the account through the runtime that hosts it, never with `AccountHome::remove_account`: that leaves
  KeyPackage files behind and a running daemon's databases open, and the account cannot log in again.
- Runtime subscriptions should keep local signing accounts current; explicit catch-up remains a diagnostic/repair path.
- Keep daemon status JSON useful for scripts: running state, pid, socket, log path, last runtime activity summary,
  and relay health.
- A daemon feed writes out the app runtime's own subscription and nothing else: that subscription already applies the
  account, group, kind and block-list rules, so a second source in `wnd` would have to repeat them.
- Keep daemon streaming output newline-delimited and typed. The current user-facing subscription feeds are
  `messages subscribe` and `chats subscribe`. `messages timeline subscribe`, `chats subscribe-archived`,
  `groups subscribe-state`, and `notifications subscribe` are deprecated (they served the removed TUI): keep them
  working, add nothing to them, and remove them in a later change rather than piecemeal.

## Key files

- `src/lib.rs`: crate entrypoint and wiring. Owns `run_from`/`run_cli_local`, the `execute`/`execute_inner` command
  dispatch (which calls `commands::<namespace>::<handler>`), the daemon-socket routing/fallback glue, `CliOutput` /
  `CommandOutput` / `CliRuntimeInfo` types, and the broadly-shared `pub(crate)` helpers (`resolve_account`,
  `npub_for_account_id`, `ensure_signing_capable`, `ensure_signing_ready`, `normalize_group_id_hex`, `relay_endpoints`,
  `validate_relay_url`, `group_json`/`group_show_output`, `unsupported_command`, home/secret-store resolution, etc.).
- `src/commands/`: per-namespace command handlers, each module mirroring a `*Command` enum in `args.rs`, plus the
  output/format helpers used only by that namespace. `mod.rs` holds the table of the commands that work with an app
  runtime (`run_command`), the context they get (`CommandContext`) and the one-shot runner (`run_one_shot`). Modules:
  `account` (create-identity/login/whoami/account(s) + account-setup output), `nip46` (NIP-46 `bunker://` /
  `nostrconnect://` login, pairing, re-registration, status, and removal), `key_package` (keys), `chats`, `media`,
  `groups` (group + groups), `messages` (incl. the `timeline` subgroup), `follows`, `profile`, `relays`, `settings`,
  `users`, `notifications`, `debug`, `sync`, and `relay_stats`. Handlers and helpers reached from the lib dispatch, from
  the `daemon` module, or across namespaces are `pub(crate)`.
- `src/main.rs` / `src/bin/wnd.rs`: thin `wn` and `wnd` binary entrypoints.
- `src/secret.rs`: zeroizing stdin nsec and NIP-46 bunker URI import with redacted diagnostics.
- `src/terminal.rs`: terminal-safe rendering of untrusted human-facing text (non-JSON output).
- `src/args.rs`: clap argument/command enums (`Cli`, `Command`, and the per-namespace `*Command` types).
- `src/error.rs`: `WnError` and the `--json` error rendering.
- `src/daemon/`: `wnd` runtime, socket-backed execution, subscription workers; answers commands through
  `commands::run_command` and shared `commands::account` helpers.
  `mod.rs` keeps the accept loop / request dispatch (`run_server`, `handle_connection`) and re-exports the
  submodules: `protocol` (request/response wire types, framing, `DaemonClient`), `responses` (stream-response
  construction), `subscriptions` (the streaming `handle_*_subscription` handlers), `runtime_host` (app-runtime
  reconciliation, runtime activity, hosted command dispatch), and `lifecycle` (start/stop/status, pid/log/socket
  files). `tests.rs` holds the daemon unit tests.
- `tests/cli.rs`: end-to-end CLI/daemon integration tests asserting real `wn`/`wnd` behavior and JSON shapes.

## Verification

For docs-only changes, run the help commands that cover the documented surface:

```sh
cargo run -p wn-cli --bin wn -- --help
cargo run -p wn-cli --bin wnd -- --help
```

For behavior changes, start with the focused crate tests. CLI integration tests need `test-policy-overrides`;
without it one-shot syncs never merge peer commits:

```sh
cargo test -p wn-cli --features test-policy-overrides
cargo test -p marmot-app -p marmot-app-tests
# Real local relays (needs `just relay-up`):
just e2e-test
```

For cross-crate changes, widen as the root `AGENTS.md` Verification section describes; GitHub CI runs the
dependents' tests.

- Read-marker journeys must use ids returned by real sends and establish observed canonical source-epoch order;
  process order or elapsed time does not guarantee accepted-history order.
- To assert a semantic account-worker error, keep the runtime alive and fence startup on that same worker:
  `wait_for_daemon_worker_startup` over the daemon socket in `tests/cli.rs`, or
  `marmot_app::worker_fences` in-process. Never fence on a read of your own choosing: a read answered from the
  published read state (mdk#3273) answers at once and fences nothing, and the helpers are where a moved read is
  replaced. Cold startup may correctly return `AccountWorkerBusy`.
- New daemon fixture phases must wait for and reap both the owned daemon and its stop client within the existing
  shutdown grace before guard fallback. Preserve subsequent fresh-process reads and existing failure cleanup.
