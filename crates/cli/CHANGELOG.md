# Changelog

All notable user-facing changes in the MDK compatibility cohort are tracked
here, including `wn-cli` (previously `darkmatter-cli`), WN Agent, and generated
MarmotKit bindings.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This crate uses semantic
versioning through the workspace version in the root `Cargo.toml`.

Unreleased entries wait as fragment files in `changelog.d/` until a release folds them in here.

## [0.25.0] - 2026-12-27

### Breaking changes

- `wn --json` no longer reports `command_failed` (#4936). `error.code` now names what went wrong, for example `user_blocked` or `external_signer_rejected`, and a refused device-group request has its reason as the code, such as `device_group_busy`. The messages and all other codes are unchanged. **A script that checks for `command_failed` has to check for the codes it means instead.**

### Added

- `wn relay-stats` now displays per-relay history recovery failure counters (`failures`, `cooldown_escalations`,
  `unit_breaks`) under opaque device-local `relay#<index>` rows, and `wn relay-stats --json` includes them in
  `recovery` (omitted when empty) (mdk#2257).
- Extended `wn relays health` (`--json` and plain output) with per-row NIP-11 `capabilities` (concise human capability pills for size limit, PoW, restrictions, negentropy, and `terminal_safe_text`-sanitized `name`/`software`/`version`) and the three NIP-11 warning kinds (`relay_event_limit_too_small`, `inbox_relay_restricts_senders`, `relay_requires_high_pow`) (`#4637`).
- Added `wn relays repair` (alias `wn relay repair`) with `--scope all|inbox|nip65` (default `all`), preview-only
  default diff output displaying `proposal_id`, `--apply --proposal-id <id>` for consent-bound revalidation,
  signing, and publication, `--json` structured output, and `stale_relay_repair_proposal` error mapping (`#4637`).
- NIP-46 JSON errors distinguish `nip46_account_bound` and `nip46_client_key_in_use` from a full request queue (`nip46_busy`).
- `wn relays health` (alias `wn relay health`) inspects an account's relay health (`inbox_list`,
  `falls_back_to_defaults`, `highest_severity`, per-relay `rows`, and prioritized `warnings`) from held lists, dial
  policy, and live `wnd` state without dialing. Pass `--check` to actively probe allowed inbox relays (returning
  `relay_check_running` when a daemon check is already in flight) and `--json` for structured output.
- `wn messages send --client-token <token>` sends a message at most once: repeating the command with the same token and
  text, also after a crash or a restart, sends nothing new and answers for the same message. `wn messages send-status
  <group-hex> <token>` reports what became of such a send.
- `wn messages send --text-stdin` reads the message text from stdin, so a program can send text without putting it in
  the command's arguments, where other users of the machine can read it.

### Changed

- `wn media upload` without `--server` now preserves group endpoint order for primary uploads and performs a bounded best-effort mirror of the ciphertext to a receiver-fetchable deployment media server (preferring one also in group endpoints, skipped when the primary is already in the deployment's receiver-fetchable `.bin` endpoint set), updating the `--server` help text and endpoint documentation to match (`#4626`).
- `wn settings` and `wn reset` run before the app is built, so an unreadable saved network policy no longer blocks them. `wn reset --confirm` removes the network policy key before wiping local data, keeps the home directory and its runtime lock file, and refuses while `wnd` or another client is using the home. If the shared store is unreadable, the command still wipes the data and warns that a keyring entry may remain.
- `wnd` refuses to start if it cannot install the saved network policy. It does not publish a socket or PID file in that case.
- `wn daemon status` reports the resolved installation directory even when `wnd` was started with a relative `--home`.
- `wn messages send` refuses text that holds a separate `--client-token` or `--client-token=<token>` argument, as it
  does for `--reply-to`: a flag placed after the text would otherwise be sent as text.

### Removed

- `wn daemon status --json` and `wn relay-stats --json` no longer list the four `account_delivery_recovery_*` counters
  under relay health. They always read zero.

### Fixed

- One account that cannot be opened no longer stops `wnd` from serving the others. Every command used to fail with "relay URL is required", for healthy accounts too. Now only commands for that account fail, and they say why.
- `wn` finds the daemon of its home when `wnd` uses a socket of its own. Without `--socket`, `wn` used to look only at the default path, so every command ran beside that daemon on the same files, and `wn daemon stop` could not reach it.
- A `wn` command no longer runs beside a daemon that it cannot reach, for example because the socket may not be opened, and `wn daemon start` starts none beside it. Both fail with `daemon_unavailable`. Without a daemon, commands run on their own, as before.
- `wn groups management` no longer says that you can invite, manage members or disband while your invitation is unaccepted, your leave is pending or the group is unrecoverable. It now uses the same rules as the apps (#4936).
- An account can log in again after `wn logout`. Logout left files behind that made every later login for that account fail, and a running `wnd` kept using the deleted database. The daemon now removes the account itself, so `wn logout --socket` works too. For an account that is already stuck, run `wn logout` once more and then log in.
- `wn messages subscribe` no longer shows messages from people the account blocked, and shows no more history than
  `--limit` asks for. `wnd` also sent up to 256 recent messages from its own memory, which skipped both rules.
- `wn profile update` no longer undoes a newer profile change from another device or app that this device has seen when the relay still answers with an older profile. Its output shows the profile as it was published.
- `wnd` subscriptions (`messages subscribe`, `message timeline subscribe`, `chats subscribe`, `groups subscribe-state`)
  and `users search` no longer fail with "unknown account" in a home whose account is stored under a label instead of
  its account id, as homes made by another host are.

### Security

- Plain CLI and daemon text rendering (`terminal_safe_text` / `terminal_safe_json_display`) now also strips the
  unconditionally invisible Unicode `Default_Ignorable_Code_Point` nonspacing marks (`U+034F`, `U+17B4`–`U+17B5`)
  as well as standalone or misplaced Mongolian free variation selectors (`U+180B`–`U+180D`, `U+180F`), while
  preserving Mongolian selectors attached to a Mongolian letter, visible combining marks, and emoji/text variation
  selectors (`#4475`).

## [0.24.0] - 2026-12-17

### Added

- JSON error code `external_signer_unanswered`, with the account id: the account's registered signer did not answer a Blossom upload or delete authorization in time (its three-minute limit passed, or its NIP-46 request timed out), so check the signer and retry the command instead of registering it again. Uploads that waited forever on such a signer now end with it (`#4141`).
- `wn devices status` shows the device group's id, ciphersuite and required components, the SHA-256 of the account quantum-safe key each device's leaf carries, this device's own key, and each KeyPackage slot, so testers can compare devices after linking (`marmot#562`).

### Changed

- Distinguished `reinitialized` from `disbanded` in group disband status output and treated `AppGroupLifecycleState::Reinitialized` as terminal in group management capabilities (`Part of #3976`).
- `wn keys maintenance-status` also lists every configured KeyPackage slot, the `0x0020` secondary included, in a new `key_package_slots` JSON field and one plain line per slot; `key_package_maintenance` still holds the primary slot's lifecycle (`marmot#562`).

### Fixed

- Concurrent Unix daemon starts no longer remove each other's live sockets when recovering from a stale socket (`#2426`).
- Overlapping `wn relays add` and `wn relays remove` commands sent to the same daemon no longer discard each other's edits to an account's relay list.

### Security

- On Unix, `wn` makes existing media and group-image download destinations private before writing and refuses destination file symlinks (#2444).

## [0.20.0] - 2026-12-01

### Added

- Add NIP-46 remote-signing support to `wn` and `wnd`:
  - `wn login --bunker-stdin` / `wn accounts nip46 login --bunker-stdin` read `bunker://` URIs from stdin (rejecting NIP-46 URIs on argv), review and confirm permissions (interactively or via `--approve-permissions`), connect, and log in via `MarmotAppRuntime::nip46_login` with optional `--default-relays` and `--bootstrap-relays` (publishing missing relay lists to the default relays).
  - `wn login --nostrconnect` / `wn accounts nip46 login --nostrconnect` support client-initiated `nostrconnect://` pairing (printing the pairing offer URI before awaiting `connect` and login, both locally and streamed through `wnd`).
  - `wn accounts nip46 register`, `status`, and `remove` manage existing NIP-46 external-signing sessions.
  - `wn accounts list`, `wn accounts status`, and `wn whoami` report `external_signing` and `signing_mode` (`local`, `external`, or `public`).
  - `wnd` startup restores persisted NIP-46 accounts independently via `MarmotAppRuntime::start()` without blocking local accounts, and one-shot `wn` commands resume sessions on demand via `nip46_resume`.
  - All signing-capable `wn` and `wnd` operations (`messages`, `groups`, `chats`, `keys`, `profile`, `relays`, `sync`, `follows`, `media`, `devices`, and streaming subscriptions) now accept `external_signing` accounts while keeping `export-nsec` disabled.

### Changed

- `wn messages send-event` accepts kinds 1201 (agent item) and 1202 (answer or control) in the marmot-agents shape,
  and refuses them in any other.
- Timeline JSON gains `agent_item_first_event_missing`, true for an agent item shown from its edits because its
  first event is not on this device.
- WN Agent refuses `send_agent_activity` and `send_agent_operation_event` with `retired_agent_event` and publishes
  nothing: MDK no longer builds the old shape of kinds 1201 and 1202.
- `wn messages timeline list` carries a kind-1201 row's parsed `agent_item` in `--json`, and shows an item MDK cannot
  read, such as the old shape, as `[unreadable agent item]` instead of its payload.
- `wn messages delete` by an admin of their own chat message sends an author kind 5 (empty content), not kind 4891,
  so it syncs as deleted by its author.

### Deprecated

- `wn messages timeline subscribe`, `wn chats subscribe-archived`, `wn groups subscribe-state` and
  `wn notifications subscribe` served the terminal UI. They still work unchanged and will be removed in a future
  release.

### Removed

- The terminal UI is gone: `wn tui` no longer exists. This is a breaking change for anyone who used it; every chat,
  group and message action it offered is a `wn` command. A home the TUI ran in may keep a `tui-media-cache/`
  directory; after an unclean exit it can hold decrypted attachments. Delete it by hand.
- `wn settings theme` is removed. It was meant for the TUI, which never read it. `wn settings show` no longer prints a
  `theme` field, and a `theme` value in an existing `settings.json` is ignored.

## [0.19.0] - 2026-11-22

### Removed

- The retired agent text streams over QUIC (live agent text previews) are gone from `wn`, `wnd` and `wn tui`. This is
  a breaking change: `wn stream` and all its subcommands (`start`, `watch`, `send`, `receive`, `finish`, `verify` and
  `compose-open|append|finish|cancel`) no longer exist, and the TUI drops the `/stream` commands and the streaming
  composer. `wnd` no longer watches stream starts on its own, so it no longer connects to QUIC hosts named in a
  received message. `messages subscribe` no longer emits `agent_stream_start`, `agent_stream_final`,
  `agent_stream_delta` or `stream_preview` updates; message, group and timeline JSON drop the `agent_text_stream`
  field; `wn daemon status` JSON drops `stream_watches`; and the QUIC, broker and stream-compose JSON error codes are
  gone.

## [0.18.0] - 2026-11-20

### Changed

- Device-link status shows remaining chats on each device and includes per-link counts in the JSON `chat_progress` field (#3532).

- Every `wn`/`wnd` build includes multi-device (mdk#2628), on by default; `--features dev-device-groups` is gone.
  `wn devices` linking, the device roster and admin step-down on Leave work in the CLI and TUI without setup, so
  `groups management` reports `requires_self_demote_before_leave` false for a nonlast admin. Export
  `WN_DEVICE_GROUPS=0` for both `wn` and `wnd` to turn device groups off. `wn daemon status` JSON adds
  `device_groups`, so clients such as the TUI follow the daemon's setting.
- WN Agent runs its accounts with device groups on, through the runtime's default; it has no switch for them.

### Added

- A group send none of whose relays MDK may send to, such as relays at private-network addresses, reports JSON
  `no_usable_relay` instead of `publish_failed`. Nothing was sent, and a retry fails the same way (#3305).
- `wn groups pending-commit <group-hex>` shows the group's own commit that has not confirmed yet, `sending` or
  `stuck`, with its relays (mdk#2332). Group changes fail with the JSON error code `group_commit_pending` while it is
  pending, ahead of `group_catching_up` and `group_commit_undelivered`.
- `wn groups changes-not-delivered <group-hex>` lists your group changes given up after their call returned, and
  `wn groups acknowledge-change-not-delivered <group-hex> <commit-hex>` clears one (mdk#2332).

### Fixed

- The OpenClaw plugin declares its `marmot_history` and `marmot_group_profile` tools and ships an empty Doctor
  contract, so it installs, and updates with a pending Doctor-inspection record, on OpenClaw 2026.10.10 and later
  (#3518).

## [0.17.0] - 2026-11-15

### Changed

- `groups commit-delivery` reports the group relays that refused a change of yours for good: JSON `commit_delivery`
  gains `refused_relays` (each `relay_url` and `cause`), and text output adds `refused_relays=` (mdk#2333). A refusal
  fails group changes with `group_commit_undelivered` at once, until accepted; `--accept-undelivered` also dismisses
  the group's refusals for good.

- Group creation and invites keep eligible members when another requested member has no usable fresh KeyPackage or inbox route.
  JSON includes `member_outcomes` with each canonical account's status and selected device count. A selected member is not proof of delivery.
  Creation returns `group_id: null` when no requested member is eligible. Invites return `summary: null` and nullable publication fields when no mutation occurs.
  Text output reports resolution outcomes rather than claiming all requested members were invited.


### Fixed

- One-shot commands (`messages`, `chats`, `keys`, `media`, `profile`, `relays`, `follows`, `stream` and account
  setup) shut their runtime down before exiting, as `groups` already did (#3381). An exit that cut another
  account's recovery sweep no longer leaves that account's next messages waiting 30 seconds.

## [0.16.0] - 2026-11-12

### Added

- `wn-agent` adds `group_admin` (#3032). It takes `account_id_hex`, `group_id_hex`, `member_id_hex` and optional
  `promote`, `add` and `remove` flags. With no flag set it only reads the member's status. `promote` makes a current
  member an admin. `add` invites a missing member, as an initial admin together with `promote`. `remove` takes
  precedence and removes the member, admin rights included, in one commit. Every change goes through the runtime's
  admin checks (`not_group_admin`). A member id that is not 32 bytes of hex fails as `invalid_hex`. The reply
  `group_admin_status` carries a fresh `is_member`/`is_admin` readback and `message_ids_hex`. When the request sent
  a change it also carries `accept_disposition` (`published`, `accepted_pending` or `completion_unknown`). Do not
  resend an `accepted_pending` or `completion_unknown` change. After an error, read status before retrying. Rust
  `agent-control` matches must handle `AgentControlRequest::GroupAdmin`, `AgentControlResponse::GroupAdminStatus`
  and the new `AgentControlSendAcceptDisposition`.

### Changed

- `wn`, `wnd` and `wn-agent` send no group event, Welcome or account-signed event over a relay's known limit
  (mdk#2334): 2 MiB on White Noise's two relays, and for events over 64 KiB the WebSocket message size a relay's NIP-11
  document advertises. An event that fits none of its relays is sent nowhere. `group create`, `groups create`,
  `group invite` and `groups add-members` report JSON `event_too_large` with `artifact` `welcome` when an invitee's
  Welcome fits none of their inbox relays, before anything is created or sent; a create used to succeed and leave the
  Welcome owed. Profile, follow and relay-list commands report `event_too_large` with `artifact` `other` when the event
  fits none of the account's relays.
- `groups quarantined` can report reason `RewindRestoreFailed` (mdk#3272): a read of past group state could not restore
  the live group. `groups retry-hydrate` reports `recovered=false` for it, and the next account open tries to restore
  the live state.
- `keys publish`, `keys rotate`, `create-identity` and `login` report JSON `event_too_large`, with `artifact` and
  `size_class`, when every relay refused the KeyPackage for size, by its own answer or over a known limit (#2334).
  They reported `command_failed`.

## [0.15.0] - 2026-11-09

Update generated Swift/Kotlin bindings, native libraries and C headers together. Account storage advances from
migration 116 through migration 201 on first open, and the directory cache stays at migration 2; back up before
upgrade because downgrade is unsupported. Building `wn`, `wnd` or `wn-agent` from source now needs the Odin compiler
(mdk#3214). Upgrade `wn-agent` and its Hermes, OpenClaw and terminal-harness plugins together. The control protocol
stays `marmot.agent-control.v2` and only gains requests, but an older `wn-agent` closes the control socket without an
error on any request it cannot parse, including `group_create_capabilities`. See the
[release notes](../../docs/release/0.15.0.md) and the
[client upgrade guide](../../docs/integration/0.15.0.md).

### Added

- `messages timeline search` gains `--sender` (npub or hex), half-open `--since`/`--until` (Unix seconds) and
  `--attachment-type any|image|video|audio|file|attachment` filters (mdk#3245). Filters apply across retained local
  history before the page limit. Search uses wall-clock order even within one group and pages with
  `--before`/`--before-message-id` or `--after`/`--after-message-id`; an account-wide search also passes the cursor
  row's `--cursor-group-id`.
- Timeline JSON rows (`messages timeline list`, `messages timeline search`, and daemon timeline snapshots and upserts)
  carry `recipient_confirmed` and `invalidation_status` (mdk#1291). `recipient_confirmed` is `true` for an own send
  that no relay accepted but another member reacted to; such a row has no `source_message_id` and reads as delivered.
  `invalidation_status` names why a row was withdrawn or failed, and a row with it set is not delivered even when it
  keeps its `source_message_id`.
- `wn groups management` JSON gains `leave_blocked`, true while this account's leave cannot finish because it is
  the chat's last active admin (mdk#3014).
- `leave_not_blocked` is the JSON error code for a Cancel of a leave that is not blocked. `wn` has no Cancel command;
  hosts cancel through `cancel_leave` (mdk#3014).
- `self_membership` in `groups show`, `chats list` and their feeds can read `device_removed` (mdk#2628 item 3.6b):
  this device's leaf was removed while the account stays in the group through another of its devices. It is not a
  removal of the account from the group.
- `wn-agent doctor` checks a standalone connector setup without changing anything (mdk#2570). It takes `--home`,
  `--socket`, `--auth-token-file`, `--relay`, `--no-default-relays` and `--socket-dir-mode`. It prints one line per
  check with `ok`, `warn`, `fail` or `unknown` and a next step: the home, socket directory and path, token file, how
  many relays `wn-agent` would use and where they come from, local-signing accounts and account file modes, and, when
  the daemon answers, its protocol, accounts, this device's KeyPackage, relay health and catch-up from
  `diagnostic_status`. `--json` prints the same checks with stable ids. The output names no paths, account ids, public
  keys, relay URLs or tokens, and the command exits nonzero when a check fails. A passing doctor does not show that
  messages are delivered.
- `wn-agent` adds `group_create_capabilities`, answered with `initial_admins`, and `group_create_with_admins`, which
  takes `group_create`'s fields plus `admins`, invited members who receive admin rights in the founding state. An admin
  who is not a member is refused with `invalid_group_create` before anything is created. `group_create` keeps its
  creator-only admin policy. Rust `agent-control` matches must handle the new variants (#2587).
- `wn-agent` adds `attachment_get`, `download_attachment` and `release_attachment` for the attachments of past inbound
  messages (mdk#2168, #2614). Both reads reply `attachment` with the slot's authenticated identity, native transfer
  `state`, and, once downloaded, a `handoff` lease to a private, byte-verified local copy; `null` means the slot is
  unavailable. Release every lease; `attachment_release_failed` is retryable with the same lease. Other new codes are
  `attachment_epoch_unavailable` and `attachment_rejected`. Timeline reads stay network-free.
- `AgentControlMediaRef` gains optional `source_epoch_identity`, the local upload branch. Received references omit it;
  Rust struct literals must set it (#2891).
- `scripts/install-wn-agent.sh` installs and supervises `wn-agent` alone, for your own control-socket client, with home
  `~/.marmot-agents/standalone` and service `wn-agent-standalone` / `org.marmot.wn-agent.standalone`. `--bootstrap`
  creates or reuses an agent account; `--import-identity [--expected-identity npub…]` imports one. See
  `integrations/custom-client.md` (mdk#2571, #2580).
- A retained outbound Welcome now keeps the `KeyPackageRef` of the KeyPackage it answers, staged, owed and after
  withdrawal (mdk#2628 item 3.3b). `Engine::sent_welcomes_for_key_package`, forwarded as the runtime's
  `welcomes_for_key_package`, finds a group's Welcomes by it, so a device link that failed can withdraw its Welcome
  even when a crash lost the Welcome's id. `StoredMessagePayload::OutboundWelcome` becomes a struct variant carrying
  `key_package_ref`, as `StagedInviteWelcome` now also does; two new stored-payload variants hold it, a Welcome
  stored without one keeps its original bytes, and legacy JSON rows still decode.
- The conformance simulator models `marmot.group.account-devices.v1` (0x800d) support per client (mdk#2628). Scenario
  IR v3 gains `set_account_devices_support`, `require_account_devices` and `expect_require_account_devices_error`, and
  vectors gain an `account_devices_state` expectation that checks the component's state rules on a client's exact
  state. Four vectors cover activation, activation refused while a member lacks support, and activation racing an
  invite of a member without support, with each side winning once.
- `SendIntent::EnableAccountDevices` turns on `marmot.group.account-devices.v1` (0x800d) in an existing group, in one
  admin Commit that adds it to the required list and removes any GroupContext entry left under its id (mdk#2628). The
  engine never sends it by itself. It is refused before anything is staged with
  `EngineError::AccountDevicesActivationRefused` and an aggregate `AccountDevicesActivationRefusal` when the group
  already requires the component, is on the legacy profile, has a leaf that does not advertise it or carries data
  under its id, or has an account over the leaf limit; a non-admin gets `NotGroupAdmin`.
  `Engine::account_devices_activation_refusal` gives the same answer to a host deciding whether to offer it. A send
  that has to wait for convergence is checked before it is queued; if the settled state then refuses it, the drain
  retires it instead of failing every later drain. The
  conformance simulator's `require_account_devices` now sends this intent, so the activation vectors that expect a
  refusal name `account_devices_activation_refused` instead of `other`.
- The engine gains two send intents for a device's own account in a group that requires
  `marmot.group.account-devices.v1` (0x800d) (mdk#2628). `SendIntent::AddOwnAccountDevices` adds devices of the
  sender's account from KeyPackages the caller supplies and sends one Welcome rumor per KeyPackage, as an invite does.
  `SendIntent::RemoveOwnAccountDevices` removes other devices of the account, named by leaf signature key. Each sends
  a same-account Commit with nothing else in it and leaves pending proposals alone. Anything else is refused before
  anything is published or changed, including every request in a group that does not require 0x800d. A queued one
  gets the preparation attempt after a convergence pass that admin intents get; self-updates and Leave still don't.
  marmot-app does not expose them, so hosts cannot send them yet. The simulator's `remove_own_account_devices` now
  sends the Remove intent.

Experimental device groups (`dev-device-groups` or policy-test builds only; ordinary builds keep all of this off and
release readers can skip it):

- Add dev-only `devices list` and `devices link` start/status/confirm-match/approve/cancel commands over the persistent
  daemon, enabled by the separate default-off `dev-device-groups` Cargo feature. Production timing stays unchanged;
  ordinary releases keep it off.
- Add dev-only `devices link reset --confirm`, forwarding the shared user-controlled local device-group reset. Ordinary
  chat data/credentials remain; fresh pairing may be refused by existing admission rules.
- `devices link` JSON gains `device_group_stalled`, and plain output says when this device can no longer catch up
  with its device group and should be reset and linked again (experimental device-group builds).
- Experimental `devices link start` can move an already linked device; status adds move progress and old-sibling hints,
  and device status includes `moved`. Ordinary chat membership remains in place.
- Errors for an account whose device group unlinked this device carry `code=account_unlinked` and its `account_ref`
  (mdk#2628 item 3.6b). Such an account stays signed out; wiping it skips leaving its chats and deleting its slot.
- A new `marmot-pairing` crate implements device pairing's code exchange (mdk#2628): Matrix's `m.sas.v1`
  verification in Marmot encodings, with seven emoji to compare, a commitment to the new device's key, and
  confirmations that cover the new device's exact `KeyPackageRef`, the device group's id, and the MLS signature key of
  the existing device's leaf in it, the only sender whose Welcome the new device accepts. It ends in a verified link
  and does no I/O. `transport-nostr-adapter` gift-wraps its messages to the account's own key behind
  the `unreleased-device-pairing` feature. Explicit `dev-device-groups` builds enable that capability; ordinary
  builds keep it off.
- The engine implements `marmot.account.device-roster.v1` (0x800e), the roster of an account's device group
  (mdk#2628 item 3.1). A group that requires it is a device group. It holds the roster from creation and keeps
  requiring it, and only one account's devices may be members. The roster holds the key that seals the account's
  device tags, which no update changes. A roster update is a list of operations that each set or remove one entry: a
  device keyed by its KeyPackage slot, with the key it signs its device tags with, or a rejected slot (a removed
  device's keeps that key). Every member applies the operations to the parent's roster. A roster may
  hold at most 20 devices, no two with one tag signature key. The device that creates a device group draws its tag key
  at random. The adopted component is advertisable in `dev-device-groups` or policy-test builds. Ordinary builds
  cannot create or join a device group and treat roster bytes in other groups as unknown data.
- The engine reads device tags (`marmot.member.device-tag.v1`, 0x800f; mdk#2628 item 3.1d), which say which of an
  account's devices holds a leaf. A tag names the device's roster slot, is signed with that device's tag signature key
  and is sealed under the roster's tag key, so only the account's devices can read it. Read against the roster, a leaf
  belongs to a device, to a removed slot, or to no one. A tag that doesn't decode, open or verify reads as no tag and
  never makes anything invalid. `AccountDeviceRuntime::member_device_tag_claim` reads a member's leaf in the group's
  current epoch. No group may require 0x800f: a Commit, standalone proposal or Welcome that would is rejected. A
  GroupContext entry under it is unknown data, which MDK accepts but never writes.
- The engine puts device tags in this device's KeyPackages and leaves (mdk#2628 item 3.1d). The host names the device
  group it trusts with `AccountDeviceRuntime::set_device_tag_group`, which hydrates it. A group that isn't live tags
  nothing; it stays named, and the call returns an error while that holds. A device signs its tags with its MLS
  signature key (`own_signature_key`), which it sets as its roster entry's tag signature key in an ordinary roster
  update; that Commit's own leaf already carries a tag. From then on every KeyPackage it builds carries a fresh tag, a
  KeyPackage whose tag doesn't read as its own is due for replacement, and every own Commit or self-update that replaces
  a leaf without such a tag adds one. A founder whose entry in a new device group's roster carries its key tags its
  founding leaf. A tagged leaf advertises 0x800f, which the host still can't list. The App runtime requires explicit
  device-group capability and runtime intent; ordinary CLI builds tag nothing.
- `marmot-app` keeps an account's device group (mdk#2628 item 3.1). A confirmed device link creates it under the
  group id the link chose, and the founding Add takes this account's own device only through the exact confirmed
  KeyPackage. The device that created the group trusts it, and so does a device that joined through the Welcome a
  confirmed link waits for. The new device records what that link expects (the group id, the signature key of the
  existing device's leaf, and the end of a 10-minute wait) before it confirms, and the engine joins a device group
  only through a Welcome that matches it, consuming the expectation in the join. Every other device-group Welcome,
  and any Welcome into a waiting link's group id, is refused before the join with the new
  `EngineError::UnexpectedDeviceGroupWelcome`, so a group someone else founded under the id can't take it.
  Storage providers implement the new `DeviceGroupWelcomeStorage` trait for these expectations.
  No device group is ever a chat: it stays out of the chat list, invites, timelines and host events, while its
  relay route stays live. The app path requires explicit device-group capability and
  `MarmotAppConfig::dev_device_groups` runtime intent; policy-test builds retain the hidden fixture hooks.
- Hosts can list the account's own devices from its device group's roster (mdk#2628 item 3.1): `linked_devices` in
  `marmot-app`, UniFFI and C, with this device first, and a `LinkedDevicesChanged` event to re-read it, since the device
  group's own events never reach hosts. The list is empty without explicit device-group capability and runtime intent.
- Hosts can tell the user when the device group has held this device's KeyPackage refresh back for a week (mdk#2628
  item 3.4): `key_package_refresh_overdue` in `marmot-app`, UniFFI and C, and a `KeyPackageRefreshOverdueChanged`
  event to re-read it. It is false without explicit device-group capability and runtime intent.
- A device notices new sign-ins on its account (mdk#2628 item 3.2). It reads every KeyPackage slot of the account at
  open, every six hours, and soon after one of the account's KeyPackages arrives live or a Welcome names one this device
  did not publish, and keeps what an inviter would add: each slot's newest publication, not deleted, valid and fresh,
  with no cap on how many. A slot that is neither this device's nor in its device group's roster is an unrecognized
  sign-in. Slots this device's first check returned, fresh or not, are devices that were there before it; other slots
  are new sign-ins, whatever their publication times say. Malformed input and client tags never raise one. Rejecting a
  sign-in records its slot as rejected in the device group's roster in one commit, or keeps it on the device until it
  has a device group; a device that later creates one founds the roster with it. Each device keeps its rejections until
  the roster holds the slot as a device, a link the user confirmed, and commits one again whenever the roster has no
  entry for the slot; it never replaces an entry. The runtime writes them (`AccountDeviceRuntime::reject_device_slots`)
  behind the gate its other roster updates wait behind. A rejection names the slot alone, never its KeyPackage, which
  may be a copy of a real device's. A sign-in another device answered keeps its prompt, saying so, until dismissed, and
  is listed again if the roster loses that answer; one whose slot a complete check finds empty stays listed as no longer
  signed in. A publication that is only stale never signs a slot out, and a check of fallback relays, when the account
  lists none, is never complete. Hosts list sign-ins with `unrecognized_sign_ins`, answer one with `answer_sign_in`, and
  check now with `check_sign_ins`, in `marmot-app`, UniFFI and C, and re-read on the `UnrecognizedSignInsChanged` event.
  The app path requires explicit device-group capability and runtime intent.
- Hosts can warn the user that someone holding the account's signing key published where the account's devices did not
  (mdk#2628 items 3.7a and 3.7b). `compromise_warning`, in `marmot-app`, UniFFI and C, lists each rejected sign-in, from
  this device or its device group's roster, and each KeyPackage this device found in its own slot that it did not make,
  that the user has not seen on this device, with a `CompromiseWarningChanged` event to re-read it. A device made a
  KeyPackage when its LeafNode carries the device's signature key, so only a foreign key warns, and only on the device
  that found it, before it replaces the publication. Existing development device groups must be recreated: the roster
  dropped its rejected KeyPackages (mdk#2628 D74), which changed its encoding. `dismiss_compromise_warning` marks them
  seen on this device only; a rejection branch selection drops and restores stays seen, and rejections already in a
  device's first roster count as seen. `start_fresh` lets the user start a device without the devices its first check
  found, answering each Not now without rejecting it, and `started_fresh` says whether it did. The app path requires
  explicit device-group capability and runtime intent.
- Hosts can link a new device of the account through pairing (mdk#2628 item 3.3b): `start_device_link`,
  `confirm_device_link_match` and `cancel_device_link` on the new device, `link_device` and `decline_device_link` on a
  device already signed in, and `device_link_snapshot`, in `marmot-app`, UniFFI and C, with a `DeviceLinkChanged` event
  to re-read it. A link shows as made only once the new device's first change in the device group arrives; one with none
  within an hour is removed again. Every call is refused without the experimental device-group entry point and its build
  capability.
- `SendIntent::LinkDevice` adds a newly linked device to the account's device group and writes its roster entry in
  one admin Commit (mdk#2628 item 3.3b). That Commit is the link's approval. It takes the one KeyPackage device
  pairing confirmed, which must be the account's own and advertise everything the device group requires, and a roster
  update that sets exactly one device entry. Any Commit a device makes in its device group that adds a member now adds
  exactly one, by value, and sets that device's roster entry for a new slot, announcing it. So an Invite, a
  same-account Add or an Add proposal from the store never adds a device there. A link is never queued: while the
  device group is settling, it is refused with the new `EngineError::LinkDeviceUnsettled`, and the caller retries
  while the new device still waits for its Welcome. The device gets its Welcome as an invited device does. Like the
  roster, it requires explicit device-group build capability (`dev-device-groups` or policy tests).
- New `SendIntent::ReplaceDeviceEntry` replaces one entry of a device group's roster while the roster still holds
  the entry it was computed from (mdk#2628). The engine compares the entry each time it prepares the commit: on the
  send after it settles convergence input, when a queued copy drains, and when it re-issues the edit after a lost
  fork. Otherwise the new `EngineError::DeviceEntryChanged` refuses it and nothing is staged; a drained copy is
  retired with `QueuedIntentRefused`. A lost edit is re-issued when the winner left that entry alone, even if it
  changed others. The device roster's write path uses it, so an entry read before a sibling's change never
  overwrites it.
- New `SendIntent::ReplaceAccountEntry` replaces the account entry of a device group's roster (its backup writer and
  recovery key) while the roster still holds the entry it was computed from (mdk#2628 item 4.4a), compared as
  `ReplaceDeviceEntry` compares a device entry; otherwise the new `EngineError::AccountEntryChanged` refuses it. It is
  never queued: while the device group settles, the new `EngineError::AccountEntryUnsettled` refuses it.
  `Engine::recovery_public_key`, `seal_to_recovery_key` and `open_with_recovery_key` derive the X25519 recovery key
  pair from the 128 bits of entropy 12 recovery words carry and seal to it under the label "Marmot Backup". Like the
  roster, reachable only behind `dev_device_groups` until the backup spec is adopted.
  `Engine::owes_superseded_own_commit_reissue` says whether an own commit a fork dropped is still owed a re-issue that
  maintenance has not re-derived, as after a lost announcement; the device group's commit gate waits for it.
- `SendIntent::UnlinkDevice` removes a device whose link failed, with its roster entry, in one admin Commit
  (mdk#2628 item 3.3b): the new device made no commit in the device group by the link's deadline. It takes the
  device's leaf signature key and a roster update that removes exactly one listed slot, adds no member and makes no
  Welcome. It removes the leaf only if the group's tree still has it, and the roster entry either way. Like a link,
  it is never queued: while the device group is settling it is refused with `EngineError::LinkDeviceUnsettled`, and
  the caller retries. It requires explicit device-group build capability (`dev-device-groups` or policy tests).
- The engine can create a group under a group id the host chose before the group exists
  (`create_group_with_chosen_id_and_audit_context`), as a device link needs (mdk#2628). The id has 1 to 255 bytes.
  An id that names any group this device holds, a removed or forgotten copy included, is refused before anything is
  written.
- A device link's Welcome now carries a delivery deadline, the end of the new device's wait for it, and is never
  published from then on (mdk#2628 item 3.3b, D40). `SendIntent::LinkDevice` takes `deliver_until`, and
  `create_group_with_chosen_id_and_audit_context` takes `welcome_deliver_until` for the founding Welcome, in the engine,
  the session and the runtime (`prepare_create_group_with_chosen_id_and_audit_context`). The stored Welcome keeps it
  through promotion, in two new stored-payload variants; every other Welcome keeps its bytes.
  `Engine::sent_welcome_deliver_until` reads it, and `Engine::outbound_welcome_status` now takes the current time and
  reports an expired Welcome as settled. The runtime's publish check refuses an expired Welcome on every path, and a
  batch checks the deadline again before each relay attempt. With that, a failed link whose Welcome may still be
  deliverable is recorded only after its Welcome is withdrawn, and opening a client no longer withdraws link Welcomes
  first. A chosen-id create is refused on the legacy profile, which keeps no delivery deadline. Reachable with explicit
  device-group build capability (`dev-device-groups` or policy tests).
- A device group is now founded with only its creator in the roster, plus its sign-in rejections, and the founding
  Add sets the linked device's entry as every later link's Commit does (mdk#2628 item 3.3b, D41).
  `create_group_with_chosen_id_and_audit_context` takes that roster update, in the engine, the session and the runtime.
  A device group founded with a member adds exactly one KeyPackage, the update sets that device's entry for a slot the
  founding roster does not list, announcing the KeyPackage, and the founding Add meets the same sender rule as a link.
  Any other device-group founding with a member, and a roster update on any other create, is refused and leaves no
  group state behind. Reachable with explicit device-group build capability (`dev-device-groups` or policy tests).
- A new device now joins its device group only through a Welcome that adds it by the KeyPackage the link confirmed
  (mdk#2628 item 3.3b, D41). `DeviceGroupWelcomeExpectation` gains `key_package_ref`, which `marmot-app` fills from the
  confirmed link; an expectation stored without it matches no Welcome. While an expectation is unexpired, the engine
  also refuses, with `EngineError::UnexpectedDeviceGroupWelcome`, a Welcome into any other group, a chat included, that
  adds this device by that KeyPackage, so no other invite uses it up. Storage providers implement the new
  `DeviceGroupWelcomeStorage::device_group_welcome_expectations`. Reachable with explicit device-group build capability
  (`dev-device-groups` or policy tests).

### Changed

- Building `wn`, `wnd` or `wn-agent` from source now needs the Odin compiler (`dev-2026-10`): `marmot-markdown` parses
  message Markdown in Odin, and Rust keeps only the AST and the bridge (mdk#3214). `scripts/install-odin.sh` installs
  the pinned version, or set `ODIN` to an installed compiler.
- The OpenClaw plugin requires OpenClaw 2026.10.10 or newer (was 2026.7.1) and Node 24.22.1+ (24.x) or 26.12.1+ (was
  22.19) (#2924). The installer checks Node even with `--no-configure-openclaw`. `--yes` runs `openclaw plugins install
  --force --accept-capabilities` for the verified archive, and `--force` no longer retries without the flag. Its
  vulnerable npm dependencies (`hono`, `@hono/node-server`, `undici`, `vite` and others) move to patched releases
  (#2920).
- Media send scripts must preserve the complete upload `media` JSON object, including local `source_epoch_identity`
  (mdk#2840, #2891). A list or plaintext-hash lookup cannot reconstruct upload provenance, so those references must be
  uploaded again before sending; downloads remain supported. Sends refuse missing provenance and changed upload
  branches, even at the same epoch number, before publication.
- Conclusive all-target size refusals report JSON `event_too_large` with coarse `artifact` and `size_class` (#2993,
  #2999). A legacy Welcome's first observed attempt can also report this reason without proving no earlier delivery.
  Ambiguous and mixed relay failures keep their existing generic error; pending Welcome retries are unchanged.
- Group-management Leave hints come from the shared core capability selector. `can_leave` is false for unaccepted
  invitations and unrecoverable groups. Existing JSON fields and command spellings are unchanged (#2964).
- JSON error codes now depend on what an error is, not on which MDK layers wrapped it (mdk#2602). Two codes change.
  A storage failure from the account session or the engine now always reports `engine_error`. Before, some paths
  reported `command_failed`. An external-signer rejection now reports `command_failed`, with
  the external-signer rejection message, on every path. Before, a rejection while signing an identity proof reported
  `engine_error`.
- `wn-agent` (serve) without `--relay` now reads `MARMOT_RELAYS` and then falls back to the White Noise relays, the
  same order `wn-agent bootstrap` uses (mdk#2550). Before, it ran with no relays, so an account imported with
  `import-identity` could not start. `--no-default-relays` keeps the old behavior for offline and test runs. A
  relay that is not a `wss://` URL now stops startup with `code=invalid_relay_url` and a `reason=`.
- `wn-agent bootstrap --relay` also accepts comma-separated URLs, as `serve` does (mdk#2550).
- `agent-connector` library: `resolve_bootstrap_relays` is replaced by `resolve_relays(cli_relays, use_defaults)`, which
  returns `ResolvedRelays { relays, source }` (mdk#2550).
- `messages send-event` refuses the device-group kinds 457, 458, 459, 460, 461, 473, 475 and 476 with
  `reserved_app_event_kind`, and one received in a chat makes no timeline row or message (mdk#2628). They are read only
  in the account's device group.
- Creating a group now refuses an initial entry for `marmot.group.account-devices.v1` (0x800d), or any other protocol
  component that carries no data, with `EngineError::NoDataAppComponent` before anything is created or published
  (mdk#2628). Hosts could pass one among the optional initial components and create a GroupContext entry the spec
  forbids; the engine alone decides whether a group requires the component. Optional state for other components is
  unchanged.
- A new group now requires `marmot.group.account-devices.v1` (0x800d) when the creating device and every device added
  at creation advertise it, so each member's devices can add and remove their own account's devices from the start
  (mdk#2628). The host doesn't ask for it. A group whose founding devices don't all advertise it is created as before.
  A group that requires 0x800d does so for good: a client that doesn't advertise 0x800d can't be invited into it, and
  no account may hold more than 20 devices in it, so creating one with more is refused before anything is published.
  Creating a group still refuses the creator's own account, so it never adds the creator's other devices. The
  simulator's account-devices vectors follow: the activation vectors give one founder support only after creation, the
  removal race runs in a group that requires 0x800d from its founding, and `account-devices-founding/v1` covers
  creation.
- Inviting now refuses the inviter's own account, under any alias, with `GroupInviteIncludesInviter` before anything
  is staged or published, as creating a group already did (mdk#2628). An admin never adds its own account's other
  devices from published KeyPackages. Receivers still accept such an Add from another client.
- Creating a group or inviting adds every device of each recipient account (mdk#2628, mdk#1696): every valid,
  compatible KeyPackage published in the last 30 days, at most 20, or the single best one when none is that recent.
  `key-package` lookup returns the best of the same selection and no longer prefers a package by its `client` tag.
- `groups members`, `groups show` and `groups management` list each member account once, even when it has several
  devices in the group, and each `members` entry gains `device_count` (mdk#2628). Member counts, admin counts and the
  last-admin check count accounts, and a chat between two accounts stays direct whatever devices either person uses.
- MDK now advertises `marmot.group.account-devices.v1` (0x800d) (mdk#2628). New KeyPackages list it, a device replaces
  a published KeyPackage that does not, and its leaf in each existing group gains it through the randomized refresh of
  stale leaves, each group at its own time within five days. So a group founded only by upgraded devices now requires
  it, and a device on an older build can't be invited into that group. An existing group keeps its requirements, and a
  device that doesn't advertise 0x800d can still be invited into any group that doesn't require it. The engine builder
  now accepts 0x800d, and the test-only `allow_account_devices_advertising_for_tests` builder flags are gone.
- MDK now enforces `marmot.group.account-devices.v1` (0x800d) in groups that require it (mdk#2628). In such a group
  nothing carries data for it (GroupContext, leaves, added KeyPackages) and no AppDataUpdate targets it, every leaf
  supports it, no account holds more than 20 leaves, and the group never stops requiring it. A Commit or standalone
  proposal that breaks a rule is rejected. Groups that don't require it behave as before, and data under 0x800d there
  is still unknown data. The engine builder now refuses to advertise a protocol component id the engine does not
  implement, such as SafeAAD (0x0002).
- In a group that requires `marmot.group.account-devices.v1` (0x800d), a device now joins through a Welcome from
  another device of its own account, as it does through an admin's (mdk#2628). The joiner applies the component's
  state rules to the group it joins, as members do to every Commit, and rejects a Welcome whose GroupInfo carries data
  under 0x800d. In any other group only an admin's Welcome joins, as before. Nothing in marmot-app sends such a Welcome
  yet.
- In a group that requires `marmot.group.account-devices.v1` (0x800d), a device may now commit adds and removes of its
  own account's devices without being an admin (mdk#2628). The Commit must carry them by value and nothing else, and a
  Commit that also touches another account, carries a proposal by reference or changes group state still needs an
  admin. Such a Commit has ordinary branch priority whoever commits it, so an admin's Remove beats an admin's add of
  their own device. One classifier now decides authorization and priority at replay, on every send path and in the
  publish stamp. Groups that don't require 0x800d behave exactly as before.
  Scenario IR v3 gains `remove_own_account_devices`, and a vector races two devices of one account: an admin's
  Remove of another member beats the other device's same-account Remove on every client.

Experimental device groups (`dev-device-groups` or policy-test builds only; ordinary builds keep all of this off and
release readers can skip it):

- Leave (`wn groups leave`, `wn groups decline`, TUI `L`) steps an admin that is not the chat's last active admin down
  automatically before it leaves. Ordinary builds still refuse an admin's Leave or Decline until it self-demotes, as in
  0.14 (mdk#3014).

### Fixed

- `wnd` no longer grows by about 3 MB per request (`whoami`, `settings show`, `debug health`, ...) until the host kills
  it (#3249). The relay plane each request builds now releases its transport, caches and relay connections when dropped.
- `account.json` and `key-security.json` in an account home are now written owner-only, like its other files (mdk#2569,
  #2575). Before, they were written at the process umask, typically 0644. Reading a record an earlier build left group-
  or world-readable tightens it through one no-follow handle, and the read fails when that is not possible.
- On macOS, report a daemon request by the daemon's answer even when the daemon closes the connection right after
  answering. `wn daemon stop` could report `daemon_unavailable` (`Socket is not connected (os error 57)`) for a stop
  the daemon had accepted, and other one-shot requests could report a lost answer or unknown command state (#3221).
- Account startup now gives up after 45 seconds without progress instead of 45 seconds in total, so a slow first open
  that is still applying migrations no longer fails `wn login` or daemon startup (#3224). `wn daemon start` still stops
  a daemon that is not ready after 60 seconds; the migrations it applied are kept and the next start resumes them.
- Daemon startup no longer waits forever when an existing local peer accepts a readiness probe but never completes
  its reply. The existing 60-second startup budget bounds the probe, and the start then fails with
  `daemon_unavailable`; an unresponsive socket is preserved and no competing daemon is started (mdk#2957).
- `wnd` answers `wn daemon status`, `wn daemon stop` and pings while it is still opening its accounts (part of
  mdk#2696). It used to bind its socket and accept nothing until then, so those commands connected and waited with no
  reply. `wn daemon status` and the TUI status line now say `daemon starting` in that window, and `--json` carries a new
  `starting` field. Other commands wait for the accounts as before. A stop during startup cancels the start and shuts
  down what it had opened.
- `wn daemon start` no longer reports a failed start while the daemon it launched keeps starting (mdk#2696). It gave
  up after five seconds with `daemon_start_failed`, but the first launch of a newly built `wnd` on a loaded macOS
  machine can wait longer than that before it runs, and the daemon then came up behind the error. The command now
  watches the `wnd` it launched: it reports `daemon started` once that daemon reports its accounts open, fails at
  once with `daemon_start_failed` and the log's last lines if it exits, and stops it and fails with
  `daemon_start_timeout` if it is not ready after 60 seconds, which covers the runtime's own wait for accounts to
  open. Ctrl-C stops it as well and fails with `daemon_start_interrupted`; the daemon runs in its own
  process group, so it used to keep starting behind the interrupted command. When another start wins the socket, it
  stops its own `wnd` and reports `daemon already running`.
- `wn daemon stop` no longer reports `daemon stopped` while the daemon is still running (mdk#2696). It reported
  success as soon as the daemon accepted the request, before the daemon shut down its runtime and exited, so a slow
  or stuck shutdown left a daemon behind a successful stop. It now waits for the process to exit, and fails with
  `daemon_stop_timeout` if it is still running after 30 seconds.
- `wn-agent` no longer replaces an imported identity's published relay lists on its first start (mdk#2550). With no
  cached copy of the account's kind 10002 or 10050 list, it published a new list naming only its own relays. It now
  reads the published lists from its relays and adopts them. It publishes a list only when every relay answered and
  none holds one, and stops with `code=relay_list_inconclusive` when a relay does not answer.
- `wn-agent` startup failures name their cause (mdk#2550). An account with no relay lists on a daemon with no relays
  reports `code=missing_relay_lists` instead of `app_error`. Every failure line now carries a fixed `detail=`
  message, and the socket refusals (a world-accessible or group-writable socket directory, a file in the socket's
  place, a socket already in use), which printed only an `io_kind=`, say what to change. The line still carries no
  paths, account ids or relay URLs.
- `groups management` and the TUI group detail screen offer no member actions on a device that was removed while another
  device of its account stays in the group (mdk#2628). Both used to read that account's roster entry as this device, so
  the TUI could mark it "(you)" and refuse to leave as the group's only admin.
- SQLite `delete_group` now joins a caller's transaction instead of failing inside one. A current-profile group
  creation that failed after writing its MLS state used to leave that state behind, because its cleanup ran
  `delete_group` inside a transaction and only logged the failure; the group id stayed taken.
- The TUI keeps `/login` secret input hidden while a quoted argument is still being edited, including leading
  whitespace inside quotes or an unfinished extra argument (mdk#2955). Submitting an unfinished quote still reports
  a parse error. Whitespace-padded secrets use stdin for TUI login, and the CLI rejects them as identity arguments.
- Delayed TUI results and live chat projections stay with the account and chat that own the displayed data
  (mdk#2956), including when accounts share a group or an account switch fails to refresh.
- Keep the newest overlapping TUI timeline refresh for the same chat, including page errors; stale
  completions cannot consume the newer request or apply its subscriptions and followups.
- Preserve TUI command acknowledgements, prompts and load errors using explicit feedback permissions. Older
  command completions and background notices cannot overwrite newer feedback; ordinary successful loads
  still permit live notices, and background refreshes continue updating the pane. Scrolling and cancelled
  navigation preserve pending feedback; repeated searches admit only their newest request, and invite notices
  wait until the status line is available. Returning from member search refreshes the roster without hiding an
  add or follow result; ordinary view refresh failures remain visible. Startup failures wait for idle feedback,
  and removing a chat cancels its pending page and settles its loading feedback (#3139, #3154).
- Keep TUI timeline loads and live stream previews bound to their account, including empty-list switches and
  retained panes under a different account's list. Start the adopted account's live feed even when its page
  fails; same-account navigation and feed reconnects preserve the feed and observed previews (#2441).
- Recover TUI chat and notification feeds for the selected account when a background chat-list retry succeeds
  after a failed account switch, while preserving the open conversation and matching live subscriptions (#2968).

Experimental device groups (`dev-device-groups` or policy-test builds only; ordinary builds keep all of this off and
release readers can skip it):

- A device whose link failed can link again into the same device group (mdk#2628 item 3.3b). It forgets its removed
  copy, and the engine refused the next link's Welcome into a forgotten group unless the existing device's clock dated
  it after the forget. A Welcome a device link waits for is now held to that link alone: the existing device's leaf key
  and the confirmed `KeyPackageRef`. A new device no longer starts a link by a KeyPackage it already joined by; it
  waits for the replacement's publication. The app path requires explicit device-group capability and runtime intent.

## [0.14.0] - 2026-10-23

Update generated Swift/Kotlin bindings, native libraries and C headers together. Account storage advances through
migration 116 and the directory cache through migration 2. On first open, every encrypted account database is rekeyed
to a raw SQLCipher key, which 0.13.0 and older binaries cannot open; back up before upgrade because downgrade is
unsupported. Upgrade `wn-agent` and its Hermes, OpenClaw and terminal-harness plugins together: an older `wn-agent`
closes the control socket without an error on a request it cannot parse, such as `edit_message` (mdk#2242). See the
[release notes](../../docs/release/0.14.0.md) and the
[client upgrade guide](../../docs/integration/0.14.0.md).

### Added

- `wn groups commit-delivery <group-hex>` shows the oldest group change still owed to a group relay: the relays owing
  it, `relay_count` and `since` (when the first relay accepted it, in Unix seconds). `delivered` is `true` when
  nothing is owed (mdk#2255). `wn groups` (and the hidden `wn group`) take `--accept-stale` and `--accept-undelivered`
  to make a group change past the `group_catching_up` and `group_commit_undelivered` refusals below.

- Agent control adds `edit_message` (`account_id_hex`, `group_id_hex`, `target_message_id_hex`, `text`), so an agent
  can update one status message in place. It answers `final_sent` with the edit event's ids; keep passing the original
  message id to later edits. Only an available chat message the calling account sent can be edited: anything else is
  refused with `invalid_edit_target` and nothing is published. OpenClaw's `message` tool adds `action: "edit"`, and
  the Hermes control client adds `edit_message`. Rust `agent-control` matches must handle the new variant. (#2300)

### Changed

- **Breaking (JSON):** group changes (membership, admins, profile, image, retention, disbanding) on a group that may
  have moved past this device fail with `group_catching_up` (carrying `group_id`) instead of committing from the
  stale epoch and forking the group (mdk#2258). Retry once the group has synced, or pass `--accept-stale` to make the
  change anyway. Scheduled self-updates wait up to a day; messages and leave are not affected. MarmotKit reports it as
  `GroupCatchingUp`.

- **Breaking (JSON):** once a group's last change has been owed to a group relay for two minutes, group changes fail
  with `group_commit_undelivered` (carrying `group_id`) instead of building on a change that members on that relay
  cannot see (mdk#2255). MDK keeps retrying the owed relays. Retry once they accept it, or pass
  `--accept-undelivered` to make the change anyway; `wn groups commit-delivery` shows what is owed. Scheduled
  self-updates wait up to an hour; messages and leave are not affected. MarmotKit reports it as
  `GroupCommitUndelivered`.

- **Breaking (JSON):** invites and key-package lookups whose relay lookup ran out of time or relay coverage fail with
  `directory_lookup_incomplete` and the affected `account_id` instead of `relay_directory_failed` (mdk#2302). Retry;
  nothing is known to be missing.

- **Breaking (JSON):** inviting an account that has published only obsolete KeyPackages fails with
  `missing_key_package` and `reason: "obsolete_only"` instead of `invalid_key_package_event` (mdk#1975), and
  `repair.remote` asks the recipient to update their app. Other missing packages report `reason: "not_found"`.

- **Breaking (downgrade):** every encrypted account database, including the directory cache and external-signer
  databases, is rekeyed on first open from the HKDF hex passphrase to a raw SQLCipher key, which skips SQLCipher's
  256,000-iteration PBKDF2 on every later open. The rekey is crash-safe. 0.13.0 and older binaries cannot open a
  rekeyed database: to downgrade, follow the
  [offline downgrade](../../docs/marmot-architecture/storage-format-v2.md#offline-downgrade) procedure, and keep the
  secret-store credential and `.salt` sidecars. (#2549)

- QUIC brokers are verified against the bundled Mozilla roots (`webpki-roots`) that relays and HTTP already use, on
  every platform, instead of the OS certificate verifier (mdk#2324). This fixes an abort when watching an agent stream
  on Android with a CA-signed broker: the OS verifier panics there because MarmotKit never sets up its JNI state. A
  broker behind a private or enterprise CA that only the OS trust store accepted must now be pinned by passing that
  CA's root certificate as `--server-cert-der-hex` to `wn stream` or as `server_cert_der` to MarmotKit. `wn-agent` has
  no pin option: with such a broker in `MARMOT_QUIC_CANDIDATES` it loses live previews, though durable final replies
  still send.

- `wn` and `wn-agent` take White Noise's services, including the keychain service name, from an explicit White Noise
  deployment, so nothing changes for them now that the library default is neutral. The build-time
  `MARMOT_ENCRYPTED_MEDIA_BLOB_ENDPOINTS` override is gone: a `wn` or `wn-agent` built with it now gives new groups
  White Noise's media servers. Change an existing group's servers with `wn media set-endpoints`. (#2493)

- MarmotKit (Swift and Kotlin) runs MDK on its own multi-thread Tokio runtime: 2–4 worker threads named
  `marmotkit-rt`. Before, every account worker, relay task and timer shared UniFFI's single
  `async-compat/tokio-1` fallback thread, and part of each async call ran on the Swift or Kotlin thread awaiting it,
  which could be the main thread. Generated bindings are unchanged. `SecretStore` and external-signer callbacks,
  already required to be thread-safe, can now run concurrently on more threads. See the
  [threading model](../marmot-uniffi/README.md#threading-model).

### Removed

- **Breaking (JSON):** `wn messages sweep-expired` no longer reports the `deferred_scan_exhausted` group status
  (mdk#2425). The sweep no longer pages history, so it has no page cap to hit.

### Fixed

- The disappearing-message sweep, including `wn messages sweep-expired`, no longer prunes a message the unread
  projection still counts unread (mdk#2425). Before, a received message that shared the read marker's second, or
  arrived later while its sender's clock ran behind the marker, could be deleted unread.

- `wn follows add` / `remove` and the MarmotKit `follow_user` / `unfollow_user` keep petnames, relay hints, other tags
  and the content of the account's kind-3 contact list, changing only the followed account's `p` tag (mdk#2268).
  A list with 2,048 follows or more, the most MDK reads from one list, is refused with `follow_list_too_large`
  instead of being republished cut to 2,048 follows.

- An invite built from a KeyPackage the invitee had just replaced is no longer silently ignored (mdk#2344). After a
  Welcome consumes a KeyPackage, its private key now stays usable for 24 hours after the replacement is published
  (or until the KeyPackage expires, if sooner), so a Welcome an inviter built from the old publication can still be
  joined. Before, the key was deleted as soon as the replacement was published, and the invitee never joined.

- `wn messages edit` refuses, publishing nothing, unless the target is an available chat message this account sent,
  and reports `invalid_edit_target` in JSON output. Before, it published an edit of another account's message, a
  reaction or a deleted message that every recipient ignored.

- Applying a group change no longer slows down with the number of messages delivered since the
  last few changes (mdk#2330). In a group with 50,000 such messages, ingesting a commit and
  converging it took about 2.6 s and now takes about 9 ms. Account storage migration 111 adds two
  indexed columns to message rows; rows written earlier are filled in by background maintenance.

- `wn-claude`, `wn-codex`, `wn-goose`, `wn-opencode` and `wn-pi` now bound
  each backend turn's output: 4 MiB per stdout record, 64 MiB of stdout, 1 MiB
  of assistant text and 256 reply chunks. A backend that exceeds a limit is
  stopped with its process group, and nothing more from that turn is sent.
  Before, one newline-free record or an endless stream of replies could exhaust
  connector memory or flood the chat. See the
  [terminal harness output limits](../../integrations/terminal-harness/README.md#output-limits).

- OpenClaw's `delete` action, like `edit`, acts only in the host-authorized conversation: the explicit `to`, the
  current target or the bound turn's channel. A message the agent sent to another conversation is refused. Before,
  the send-time cache won, so a turn bound to one group could delete the agent's own message in another. (#2306)

- Hermes accepts the `final_sent` answer `wn-agent` gives `delete_message`. Before, every agent delete of its own
  message raised `unexpected_response` and Hermes reported it as failed. (#2301)

- The Hermes adapter's `disconnect()` no longer hangs on Python 3.11 when a cancellation lands just as an
  inbound-spool wakeup or control frame arrives; its bounded waits use `asyncio.timeout`. (#2383)

## [0.13.0] - 2026-10-12

Update generated Swift/Kotlin bindings, native libraries and C headers together. Account storage advances through
migration 107; back up before upgrade because downgrade is unsupported. See the
[release notes](../../docs/release/0.13.0.md) and the
[client upgrade guide](../../docs/integration/0.13.0.md).

### Added

- `wn-agent group-profile` reads `{name?, description?}` JSON on stdin and updates
  the current group's profile through `group_profile_update`
  (`MARMOT_GROUP_PROFILE_TIMEOUT_SECS`, default 30). Claude Code, Codex, OpenCode
  and Pi turns get the route automatically, and OpenClaw adds a
  `marmot_group_profile` tool. Unconfirmed outcomes are reported as unknown and
  never retried.

- Agent control adds `account_relay_lists`, `account_relay_list_add` and
  `account_relay_list_remove` (optional `direction`: read, write or both) and a
  `relay_lists` response. Edits read, merge and republish kinds 10002/10050 and
  refuse unconfirmed reads with `relay_list_inconclusive`. Rust `agent-control`
  matches must handle the new variants.

- `wn` and `wn-agent` follow the opt-in `WN_SOCKS5_*` proxy settings described in
  the marmot-app [SOCKS5 routing](../marmot-app/README.md#socks5-routing)
  section. Invalid settings refuse connections instead of dialing directly, and
  live QUIC previews are unavailable while SOCKS5 is on.

- `wn relay-stats` reports relay refusals of live subscriptions under
  `sync.refusals`: counts by opaque relay index, route kind (`inbox`, `group`,
  `maintenance`), reason category and whether the relay client kept or dropped
  the REQ. No relay URLs or reason text. (#2247)

- WN Agent releases now include the `wn-goose` terminal-harness connector and
  `install-goose-marmot.sh` for [Goose](https://github.com/aaif-goose/goose)
  1.53.0 or newer. It runs one `goose run` per prompt under a connector-generated
  session name and supports the `inherit` and `unrestricted` execution
  profiles. It refuses `autonomous`, because no Goose mode skips approval
  prompts while still enforcing configured tool denies.

### Changed

- Terminal-harness installers show the full agent npub to verify, dry runs say no
  identity was created, and setup ends with a phone round-trip check instead of
  "Install complete".

- `relay.damus.io` is no longer a retired relay host. The relay is still
  operating, so relay lists, invites and `wn` commands accept it again.
  `relay.nostr.band` remains retired.

### Fixed

- `wn-agent` reports `socket_path_too_long` before binding an oversized control
  socket path, and control keeps running if the optional usage-diagnostics
  socket cannot bind.

- All binaries use `libcrux-kem` 0.0.10, fixing malformed hybrid-key and
  short-seed panics (RUSTSEC-2026-0330 and RUSTSEC-2026-0331).

- A sent message the engine queued while the group was converging is no longer
  marked failed when an unrelated publish in the same batch fails, and a sent
  row already marked failed revives once a relay accepts its fanout. Before,
  other members received the message while the sender's row stayed failed
  forever, and a sender's poll showed no projection.

## [0.12.0] - 2026-10-02

Update generated Swift/Kotlin bindings, native libraries and C headers together. Account storage advances through
migration 101; back up before upgrade because downgrade is unsupported. See the
[release notes](../../docs/release/0.12.0.md) and the
[client upgrade guide](../../docs/integration/0.12.0.md).

### Added

- WN Agent's control protocol adds `group_profile_update`, letting an agent
  whose account is a current group admin rename a group or change its
  description. Omitted fields are kept, an empty string clears, and a lost
  admin role returns `not_group_admin`. Hermes registers it as the
  `marmot_group_profile` tool. (#2096)
- `account_publish_profile` accepts optional `about`, `picture`, `nip05` and
  `lud16`. (#1969)

### Changed

- `account_publish_profile` now merges the request into the account's
  currently published kind:0 profile instead of replacing it, so fields the
  request does not name (avatar, about text, banner, unknown keys) survive.
  A relay read error fails the publish rather than writing a partial profile.
  (#1969)
- A muted chat stays quiet for ordinary messages, but a direct mention of the
  receiving account remains eligible for notification; blocked senders stay
  suppressed. (#2143)

### Fixed

- Files sent to an agent no longer fail local validation on the first try:
  `wn-agent` flushes the decrypted file before returning its path. (#2106)
- Files sent by an agent no longer stay downloading forever on recipients'
  devices. (#2106)
- `wn-opencode` passes attachments to OpenCode with `--file`, and `wn-pi`
  passes images and UTF-8 text with `@<path>` (Pi 0.79.6 or later); both
  reject a turn whose attachment the harness cannot read. Large `send_artifacts`
  uploads no longer time out waiting for the `send_media` reply. (#1925,
  #1926, #2104)
## [0.11.0] - 2026-09-29

Update generated Swift/Kotlin bindings, native libraries and C headers together. Account storage advances through
migration 98; back up before upgrade because downgrade is unsupported. Hosts should surface and let users dismiss the
new "history may be incomplete" notices. OpenClaw operators must configure a sender policy. See the
[release notes](../../docs/release/0.11.0.md) and the
[client upgrade guide](../../docs/integration/0.11.0.md).

### Added

- OpenClaw Marmot now enforces an account-global inbound sender ACL before
  queueing, onboarding, or agent-turn admission. Configure
  `channels.marmot.senderPolicy` or the Hermes-compatible
  `MARMOT_ALLOWED_USERS` / `MARMOT_ALLOW_ALL_USERS` environment fallback.
  `dm.allowFrom` remains welcomer/invite admission only. Missing or invalid
  sender policy is fail-closed and is not reported as a healthy channel.
  A transient inbound setup failure no longer leaves the shared sender
  authorizer stopped across the gateway retry, a replaced generation no
  longer overwrites a healthy replacement's published authorizer status, and
  host-supplied status snapshots cannot report connected while that policy is
  unenforceable. Authenticated mutation events
  (edits, deletions, and reactions) are authorized before they are buffered
  as ambient context; unauthorized and self-authored mutations are denied
  without buffering.

### Changed

- `wn groups recovery-status --json` now includes `history_may_be_incomplete` and
  `history_notice_ids`, reporting recovery parked on that group's own history ("history may be
  incomplete"). Existing fields are unchanged. (#2068)
- MarmotKit standard release builds now use thin LTO and one codegen unit, kept in lockstep between the
  workspace profile and the builder-owned MarmotKit environment. Host and Apple archives still keep
  symbols; Android JNI libraries still strip per invocation. Apple provenance records `lto` as JSON
  `false` or `"thin"`.

### Fixed

- MarmotKit release-profile measurements now fail closed when `create_group` benchmarks error or
  omit fresh Criterion estimates, including when stale results are already on disk. The Apple
  archive helper classifies little-endian Mach-O magic correctly so embedded `__LLVM` / `__bitcode`
  members are rejected without otool, and the non-publishing profile workflow uploads logs, raw
  Criterion data, and toolchain versions even when a later step fails.
- MarmotKit Apple archives no longer ship leftover LLVM bitcode. Apple Cargo invocations pass
  `-C embed-bitcode=no`, and the packagers sanitize `__LLVM` / `__bitcode` segments and
  MH_OBJECT section-level leftovers from every archive member (including toolchain
  `compiler_builtins` objects) without skipping names or weakening the native-archive
  validator. Rust's `llvm-objcopy` preserves native symbols and relocations;
  Apple's `libtool` rebuilds the archive index. Archive flags are scoped away
  from the host binding generator so they do not conflict with executable LTO.
  This is not a symbol strip.

## [0.10.4] - 2026-09-20

Update generated Swift/Kotlin bindings, native libraries and C headers together. Account storage advances through
migration 89; back up before upgrade because downgrade is unsupported. See the
[release notes](../../docs/release/0.10.4.md) and the
[client upgrade guide](../../docs/integration/0.10.4.md).

### Added

- Token-aware text, reply, draft and media-send entry points provide durable local acceptance and exact caller-token
  correlation across restart. Existing send methods retain their relay-completion semantics.
- Optional host-managed automatic attachment acquisition adds generation-fenced network/media permission, idempotent
  demand, bounded durable retry budgets and terminal acquisition-history states. Native automatic acquisition remains
  the default.
- Chat-list message previews expose the selected message's pinned retention duration and expiry.
- WN Agent control protocol v2 can create groups with optional founding relay routes. Hermes can opt into reaction-
  based approval decisions; this remains disabled by default.

### Fixed

- Deferred transport wrappers parked before MLS peel remain redeliverable instead of being retired as processed.
- Epoch-backfill overflow failures use execution-based exponential retry backoff instead of repeatedly returning to
  the base delay. This is a pacing mitigation, not resumable recovery.
- Revisioned draft saves avoid unused attachment-plaintext hydration, and conversation windows can return to a
  coherent locally accepted pending-message checkpoint before relay publication completes.
- Automatic attachment acquisition preserves verified publication across permission changes and prevents repeated
  downloads after terminal retention or retry outcomes.

### Packaging

- MarmotKit release builds now compile Android ABIs and Apple slices in parallel, verify cross-platform provenance
  agreement, and support non-publishing build-only rehearsals. Published bundle names and layouts are unchanged.

## [0.10.3] - 2026-09-19

Update generated bindings, native libraries, and C headers together for the changed prepared-row layout. Storage remains at migration 86. See [release notes](../../docs/release/0.10.3.md) and the [client upgrade guide](../../docs/integration/0.10.3.md).

### Added

- Prepared chat rows now select draft/message/invitation/empty previews, include bounded draft text and attachment summaries, and expose advisory list actions. Both live list APIs refresh after draft changes without changing activity order or unread state. Rust, Swift/Kotlin and C share the contract; regenerate bindings and ship matching native libraries/headers.

- Hermes Marmot installation doctor: `install-hermes-marmot.sh --doctor [--json]` reports provenance-labelled
  installation, service, connector, and plugin observations without installing, repairing, or probing delivery.
  `wn-agent` adds an identifier-free `diagnostic_status` readback, and the plugin exposes ACK/lifecycle state on
  a private diagnostics socket.

### Fixed

- C client teardown on ordinary host threads drains runtime workers before returning,
  preventing a SQLCipher process-exit race after publisher shutdown.

- Public profile searches continue when relays request optional authentication.
- Android identity salt publication uses a locked, no-replace path compatible with API 26; concurrent creators retain one canonical salt.

- Hermes doctor distinguishes failed, stopped, and automatically restarting systemd units, keeps socket-check ownership stable,
  and removes the always-ready media check and inline-token command-line option. Diagnostic replay and
  KeyPackage states are typed, and replay no longer exposes overlapping failure/error counters.

- Hermes doctor fails closed on ambiguous dotenv bindings, sanitizes startup failures and version evidence, bounds diagnostic queue admission, and preserves loaded sender values in restart fingerprints, supports `--doctor --no-service`, and reports privacy-safe directory modes. ([#1880](https://github.com/marmot-protocol/mdk/pull/1880))

- Hermes Marmot doctor now exits 0 on a healthy report, reads the configured home channel instead of the inbound filter, uses the same effective socket/account/auth and config fingerprint as the running plugin, treats an absent systemd unit as unknown, and keeps ACK-only diagnostic readiness from changing reconnect backoff.
- Hermes Marmot doctor now resolves `MARMOT_HOME_CHANNEL` and installed Hermes dotenv connector fields with the plugin's precedence, keeps inline auth tokens above token files, and fingerprints every supported welcomer alias including explicit empty lists.
- Hermes Marmot doctor now applies the same Hermes enablement-seed and user-dotenv override order as the running plugin, so a process or installed `.env` home/socket/account/token wins over conflicting YAML values.
- Hermes Marmot doctor now preserves explicit empty dotenv assignments, expands supported dotenv variable references, and inspects the adapter's configured media directories instead of installer defaults. Unsupported dotenv interpolations are reported unknown and do not send inherited or YAML credentials.
- Hermes Marmot doctor dotenv interpolation now matches python-dotenv 1.2.2: bare `$VAR` stays literal, `${VAR}` expands in every quoting form, and references resolve from preceding file assignments then the process environment. Live welcomer resolution keeps the pre-doctor raw environment precedence so a whitespace-only primary allowlist does not fall back to the legacy alias or change gateway reconciliation.

## [0.10.2] - 2026-09-19

Update generated bindings, native libraries, and C headers together. Account storage advances through migration 86; back up before upgrade because downgrade is unsupported. See [0.10.2 release notes](../../docs/release/0.10.2.md).

### Fixed

- Optimized macOS C binding builds disable debug stripping to avoid the
  misaligned Mach-O shared libraries rejected by Xcode 27. Linux packaging and
  the C ABI are unchanged.

- Size-rotated v4 audit logs repeat the latest source context (app version, platform, hardware model, and device
  identifier) so standalone segments retain metadata. Engine/account/session identities and existing event bytes
  are preserved. Requires rebuilt native libraries and client releases; historical logs are not rewritten.

### Added

- Attachment acquisition now defaults on for accepted conversations, with durable
  per-account policy and native cancel, retry, remove, and download-again controls.
  Bounded Swift/Kotlin and C snapshots/subscriptions report progress and verification
  phases. Disabling automatic work preserves explicit downloads and retained files;
  cancellation survives restart. Admission remains bounded by quota, disk reserve,
  and one transfer across accounts. Regenerate bindings before client adoption.

- Native attachment availability and bounded local reads let hosts reuse verified
  MDK-retained media without network requests or engine readiness. Source/account
  checks apply to each read; no partial ciphertext is exposed. Swift/Kotlin and C
  APIs are additive; the controls below share the same durable acquisition store.

- Attachment acquisition resumes interrupted downloads from protected ciphertext
  checkpoints when a server supplies a strong ETag and valid HTTP Range responses.
  Account/source/attempt fences and combined storage budgets protect checkpoint reuse;
  incompatible responses restart safely and full authentication precedes publication.

- Rust attachment acquisition for accepted conversations, including retained
  history, without opening a chat screen. Durable discovery and retry state survive
  restart; verified bytes remain in SQLCipher until source deletion/expiry or explicit
  removal. Defaults: 2 GiB per account, 256 MiB free disk reserve plus write overhead,
  one transfer across accounts and a 64 MiB automatic transfer cap. Rust configuration
  tunes acquisition; native hosts can override policy per account. Explicit downloads
  keep their existing limit.

- Attachment retention storage foundation (migration 83): durable leased download
  jobs, restart-safe retries, protected local bytes and explicit-removal suppression
  that survives timeline repair. Capacity refusal preserves existing attachments.
  Native progress and controls use this same store.

- Bounded local attachment-history pages across Rust, Swift/Kotlin and C, with media
  categories, opaque cursors and change versions for authoritative removal/refresh.
  Migration 81 indexes canonical attachment slots; browsing no longer requires a
  full-history scan or live engine. This does not enable background downloads.
  Regenerate native bindings and C headers with the matching library.

- Local-first KeyPackage inventory across Rust, Swift/Kotlin and C, including
  `localAccountKeyPackages`, `refreshAccountKeyPackages` and typed ownership via
  `AccountKeyPackageLocalStateFfi`. Hosts can display a consistent local snapshot
  immediately and add relay observations after refresh; retain the local result
  if refresh fails. Regenerate bindings and headers with the matching library.
  Android settings adoption remains a separate consumer change.

- Message presentation records expose typed deletion provenance (`author`, `admin`, or `unknown`),
  including conversation windows, chat-list and reply previews, moderation reads, and timeline JSON.
  Provenance comes from the selected accepted deletion, independently of the original message kind.
- Conversation-window bindings preserve custom-event tags for client-defined renderers.

Update generated Swift/Kotlin bindings, native libraries, and C headers together. Storage migration 82
adds provenance columns defaulting to unknown and preserves existing tombstones and deletion IDs.
No historical backfill is scheduled; older tombstones can remain unknown indefinitely.
See the [binding contract](../marmot-uniffi/README.md#deletion-provenance-and-custom-events).

## [0.10.1] - 2026-09-16

Update generated bindings, native libraries, and C headers together. Apple consumers must also stage the matching privacy resource in their Swift wrapper. Account storage advances through migration 80; back up before upgrade because downgrade is unsupported. See [0.10.1 release notes](../../docs/release/0.10.1.md).

### Fixed

- OpenClaw Marmot channel readiness now includes configured welcomer-allowlist reconciliation: a failed
  managed sync reports `marmot_allowlist_sync_failed` and retries in-process, while an empty policy stays a
  no-op. The degraded status is diagnostic and does not fail-closed invitations or inbound dispatch. Failed
  inbound setup attempts dispose their abort listeners and reservations before retry, so a replaced
  generation cannot be stopped by a late account lookup from the previous attempt.

### Added

- Durable, account-scoped avatar assets and validated local asset access across native chat lists and conversation windows in Rust, Swift/Kotlin and C.
- Authenticated group-system previews with prepared actor and subject identities.

- Encrypted group reports (1984), shared dismissal labels (1985), and admin removal (4891),
  with paginated report and dismissal-label records, a deletion-masked reported-message lookup,
  and `has_reports` on timeline rows in Rust, Swift/Kotlin and C. Migration 79 adds the indexed
  projections; regenerate bindings and headers with the matching library.

- MDK-owned accepted message edits: timeline, reply and selected chat-list previews share effective text and
  compact edit metadata, with a separate paged accepted-edit history API in Rust, Swift/Kotlin and C. Edits do
  not create transcript rows, move conversations or generate unread/mention activity; raw events remain available.
  Migration 76 repairs existing edited targets/previews. Regenerate native sources/headers with matching libraries.

### Changed

- `messages delete` / `delete_message` use kind 5 for author deletion and kind 4891 for
  an eligible admin removing any chat, including their own. A non-author non-admin now receives an error.
  Admins can also remove a peer's messages in unnamed two-member conversations.
  Cross-author admin removal is limited to whole kind-9 messages; agent-stream starts, activity,
  operations, system events, and custom-kind rows are no longer admin-removal targets.
  Older peers may retain 4891-removed content; upgraded peers reject newly received cross-author
  admin kind-5 requests. Previously honored legacy tombstones remain. Upgrade all participants
  for consistent moderation.

## [0.10.0] - 2026-09-16

This minor release establishes a new compatibility cohort. Update generated Swift/Kotlin source and native libraries together; review changed records, enums, and CLI JSON before upgrading. Account storage advances through migration 75. Back up before upgrade; downgrade is unsupported (re-upgrade or restore a pre-upgrade backup). See [0.10.0 release notes](../../docs/release/0.10.0.md).

### Changed

- The QUIC preview broker now bounds each subscriber backlog or live record write to the 120-second application
  quiet-gap deadline. A stalled write resets and unsubscribes that subscriber so its stream permit can be reused;
  transport keepalives do not extend the deadline, quiet waits for the next record stay unbounded, and the
  connection permit of a still-open multiplexed connection is unchanged.
- Forensic audit-log uploads now resolve, validate, and pin a fresh client for each attempt, with redirects and
  system proxies disabled. Private, retired, or redirected collector endpoints fail closed instead of following
  `Location` or dialing an unchecked address. Local loopback testing and the existing 60-second upload deadline remain.

### Added

- Opt-in forensic audit `source_context` rows now include an optional `local_member_ref` so a producing
  engine can be joined to membership-change subjects. Absence remains unknown or unavailable, including older
  rows. Account and member hashes stay on separate domains; this is a diagnostic join, not a membership verdict.
- WN Agent `group_info` now returns the current Marmot chat-list group name as `subject`
  when that name is nonempty, and Hermes uses it for `get_chat_info` and activated inbound
  display. Missing, blank, or unusable names still fall back to
  `Marmot <first 12 hex characters>`. Display names are read fresh each lookup and never
  become routing ids, authorization facts, or cache keys.
- OpenClaw inbound turns now pass that same `group_info.subject` through as the native
  conversation label and persist it on the host session, using one bounded shared
  group-info cache for both effective-DM activation and display. Settled eviction follows
  access order rather than wall-clock ties. Rename and subscription reconnect refresh the
  cache on the next turn; full group-id routing and existing activation policy stay
  unchanged.

- Additive bounded live chat-list windows (Chats, Unread, Archived, Left), paging/anchor
  commands and independent live account-attention summaries across Swift/Kotlin and C.
  Existing list/read APIs and C record layouts remain; new typed window errors append
  status codes 73–77. Regenerate bindings and use matching libraries.

- `wn messages edit <group-hex> <message-id> <text>` publishes a kind-1009 edit through the runtime's
  `edit_message`. The target must be a locally projected message authored by the selected account; a foreign target
  fails with `not_message_author` and an unknown id with `unknown_message` before anything is published. The JSON
  response is a send result plus `target_message_id` and `kind`. Kind 1009 stays reserved on `messages send-event`.
- `wn groups retention <group-hex> [--set <duration>]` shows or sets the disappearing-message policy through
  `update_message_retention` (`0`/`off` disables explicitly; bare seconds or `s`/`m`/`h`/`d`/`w` suffixes), and
  `wn groups create --retention <duration>` makes the policy part of the founding commit via
  `create_group_with_options`. `messages list` rows carry an additive `retention` object and timeline rows carry
  `retention_seconds` / `retention_expires_at` so the delivering epoch's policy stays visible per message.
- `wn messages sweep-expired` runs the engine-owned retention sweep for the selected account on the current wall
  clock and reports `now_ms`, totals, and a per-group `groups` array with a snake_case `status`.
- Disband lifecycle: `wn groups enable-disbanding`, `wn groups disband --confirm`, `wn groups disband-status`,
  and `wn groups acknowledge-disband-failure`. `disband-status` reports a one-word `state` (`not_enabled`,
  `enabled`, `pending`, `converging`, `failed`, `disbanded`, or `unknown` when the MLS state could not be read and
  nothing positive was observed) alongside `lifecycle_state`, `disbanding`,
  `disbanded`, `disband_request`, `disbanding_blockers`, `unrecoverable`, and `self_membership`. A returned disband
  request is durable local intent; the terminal commit is prepared by the runtime convergence pass (a running `wnd`
  or `messages retry <group-hex>`). `wn groups management <group-hex>` mirrors the MarmotKit management state.
- Recovery: `wn groups recovery-status`, `wn groups confirm-rejoin <welcome-id> --local-state-token <hex>
  --confirm`, `wn groups decline-rejoin`, `wn groups quarantined`, and `wn groups retry-hydrate`. Rejoin consent
  is bound to the exact reviewed offer id and token; ordinary invite acceptance never stands in for it.
- `wn groups delete-local <group-hex> --confirm` deletes only this device's local group data through
  `delete_group_local`, distinct from leaving, disbanding, and archiving.
- Encrypted group images: `wn groups set-image`, `wn groups clear-image`, `wn groups download-image`, and
  `wn groups create --image <path> [--image-media-type <mime>]`. Their JSON reports a redacted `image` summary
  (`present`, `image_hash_hex`, `media_type`) and never the image key, upload secret, or key-bearing `data_hex`.
- `wn groups add-members ... --admin <member>` (and legacy `wn group invite --admin`) grants admin to an invitee in
  the same invite commit via `invite_members_with_initial_admins`; a non-invitee admin fails with
  `initial_admin_not_invited`. Invite results carry an additive `initial_admins` list.
- `wn groups pending-welcomes` lists undelivered Welcomes from `pending_welcome_deliveries` and
  `wn groups redeliver-welcome <message-id>` re-publishes one without re-committing.
- `wn media upload` accepts several files and `--send` publishes them as one ordered kind-9 message.
  `wn media send <group-hex> <attachment> [...]` sends already-uploaded references (the `media` JSON object from
  upload/list output, or the plaintext SHA-256 of a projected attachment) through `send_media_attachments`,
  preserving order. A reference from an earlier epoch is refused with `media_reference_stale_epoch`
  (`source_epoch`, `current_epoch`) instead of publishing ciphertext recipients could not decrypt. A plaintext hash
  resolves to the newest projected reference carrying it (`media send` and `media download`), so after the same file
  is uploaded and sent again under the new epoch, the hash form sends that copy instead of re-binding the stale one.
  The pre-check is the early answer; the binding one is an epoch pin the runtime puts on the send, which the engine
  enforces at encryption time (see Changed).
  `wn media set-endpoints <group-hex> <url> [...]` replaces the group's encrypted-media default blob endpoints
  through `replace_encrypted_media_blob_endpoints`.
- `wn media download --output` and `wn groups download-image --output` accept an existing directory as well as a
  file path. Relative file arguments to `media upload`, `media download --output`, `groups set-image`,
  `groups create --image`, and `groups download-image --output` resolve against the caller's working directory
  before execution, so commands forwarded to a running `wnd` read and write the caller's files rather than the
  daemon's. A bare output file name (empty parent directory) now writes correctly instead of failing on Unix.
- `wn groups update <group-hex> [--name] [--description]` is the canonical plural spelling of the legacy
  `wn group update`; both now require at least one field at parse time. `wn tui` `/chat describe` and
  `/chat rename` use it.
- Typed JSON error codes for the new surface: `group_disbanding`, `disbanding_not_enabled`,
  `disbanding_unsupported_members`, `leave_already_requested`, `group_invite_not_pending`,
  `invalid_encrypted_media`, `invalid_app_message_payload`, `invalid_retention_duration`, `unknown_message`,
  `not_message_author`, `empty_group_image`, `group_image_absent`, `invalid_rejoin_token`, `invalid_welcome_id`,
  and `initial_admin_not_invited`.
- `account_key_package_relay_events` / Swift and Kotlin `accountKeyPackageRelayEvents` /
  `marmot_account_key_package_relay_events` return observed kind-30443 relay history for
  one account, including superseded same-slot events, so hosts can delete a specific
  event without targeting the current winner.
- Runtime `forget_group_local` and Swift/Kotlin `forgetGroupLocal` for recovery from an
  unusable local group copy: erase chat history and MLS state, cancel group work, and
  wait for a fresh authenticated Welcome. Invitations must be created strictly after
  the reset's Unix-second cutoff; equal-second invitations are rejected. Hosts retain
  responsibility for their own media caches and active group views.
- Shared profile-pseudonym helpers are now exported through UniFFI and C
  (`default_profile_pseudonym` / `random_profile_pseudonym` and matching
  `marmot_*` functions) so hosts can reuse MDK's cosmetic display names.
- WN Agent adds the `wn-claude` terminal harness for Claude Code 2.1.0 or newer.
  Each Marmot group uses an explicit UUID-backed Claude session, resumes only
  that stored UUID, sends prompts over stdin, and returns completed
  main-conversation assistant text without reasoning, tool events, or duplicate
  terminal result text. The shared harness provides workdir selection, `/new`,
  ordered lanes, durable recovery, permission profiles, and an isolated release
  installer.

### Changed

- On Unix, `wn-claude`, `wn-codex`, `wn-opencode`, and `wn-pi` terminate remaining
  processes in the backend's process group when a turn ends, including successful
  turns, as well as on timeout or cancellation. Background dev servers started by
  the backend in that group no longer survive the turn; run long-lived services
  under a separate supervisor. Output draining after backend exit is limited to
  two seconds so inherited pipe handles cannot stall a completed turn.
- MarmotKit `accountUnreadSummary()` and live account-attention totals include one
  `attentionOnlyConversations` item per active unarchived pending invitation. Use
  `unreadCount + attentionOnlyConversations` for the application badge; do not add
  invitations separately. Invite messages/mentions remain suppressed until acceptance.
  Archived and departed/departing chats contribute nothing. Muted active chats and
  accepted manual-only reminders still count. Unread-list membership and binding
  layouts are unchanged.

- The runtime's `send_media_attachments` (MarmotKit and `wn media send`) refuses a media reference whose
  `source_epoch` differs from the group's current epoch with the new typed `AppError::MediaReferenceStaleEpoch`
  (`source_epoch`, `current_epoch`), which MarmotKit surfaces as `InvalidMediaReference` and `wn` as
  `media_reference_stale_epoch` with both epochs, whether the CLI pre-check or the account worker caught it. The
  `imeta` tag carries no epoch, so recipients derive the media key from the delivering message's epoch; a stale
  reference would have published fine and then failed to decrypt everywhere. Upload the file again after a commit
  advances the group.
- Media sends are pinned to the reference's epoch all the way into the engine: `SendIntent::AppMessage` gained an
  optional `expected_epoch`, which the engine checks against the loaded MLS state immediately before encryption —
  after any retained peer commits the send folded first — and which keeps the message out of the durable retention
  queue while the group's epoch is unsettled (a staged local publish awaiting its outcome, or convergence input not
  yet applied). Previously the epoch comparison ran once at the runtime boundary, and the engine could then
  legitimately advance the epoch or park the message and encrypt the unchanged `imeta` payload at a later epoch,
  publishing an attachment no recipient could decrypt. A fold reports `media_reference_stale_epoch` with both epochs;
  an unsettled epoch reports the new `media_reference_epoch_unsettled` (`source_epoch`; sync and retry, or upload
  again if the epoch advanced). Both surface as `InvalidMediaReference` in MarmotKit. The pin also covers
  `wn media upload --send`, whose upload and send straddle an HTTP round-trip. Unpinned messages keep today's
  retention and drain-time re-encryption. Persisted intents without the field deserialize as unpinned.
- `wn messages delete` help now describes what the handler does: it publishes an authenticated kind-5 delete
  tombstone to the group, which is a group-visible deletion request rather than a local-view change or secure
  erasure.
- `wn messages retry <group-hex> [event-id]` documents its real contract: it retries durable pending work for the
  whole group through `retry_group_convergence` and never re-encrypts fresh plaintext. The event id is now optional
  and only echoed as `target_event_id` (`null` when omitted); `retry_scope` stays `group_convergence`.
- Group JSON (`groups show`, `groups list`, `chats` rows, and the `groups subscribe-state` feed) gains additive
  `message_retention`, `disbanding`, `disbanded`, `disband_request`, `unrecoverable`, `self_membership`
  (`member`/`left`/`removed`), and `leave_requested_at_ms` keys. The `mls` object gains additive `protocol_profile`,
  `lifecycle_state`, `unrecoverable`, `disbanding_enabled`, `disbanding`, `disbanding_blockers`, and
  `disband_request` keys. Other existing keys are unchanged.
- **Breaking (JSON):** the `image` object in group JSON (`groups show`/`list`, `group(s) create`, `chats` rows, and
  the daemon `group_state` feed) is now the redacted summary `{component_id, component, present, image_hash_hex,
  media_type}`. It no longer carries `image_key_hex`, `image_nonce_hex`, `image_upload_key_hex`, or the key-bearing
  `data_hex`, because `wn` can now populate those capability keys through `groups set-image` and
  `groups create --image` (mdk#1253). No `wn`, `wn tui`, or `wnd` consumer read them; use `groups download-image`
  for the decrypted image.
- The README documents canonical MLS group ids versus 32-byte Nostr routing ids, and relay publication versus
  durable completion, for the group and message surfaces.
- Account KeyPackage listing now exposes one current relay event per addressable
  slot. `wn keys list` follows that current-slot inventory; `wn keys delete-all
  --confirm` still publishes deletions for every observed relay event, including
  superseded same-slot members. Sign-out and wipe use the same all-event cleanup.
- Account storage advances through migrations 70–74 (local group reset boundaries,
  chat navigation, revisioned drafts and invitation attention). Back up before upgrading;
  downgrade is unsupported. Restore a pre-upgrade backup or re-upgrade instead.
  Keep native libraries and generated bindings on matching versions.
- Account-reference decoding accepts `nprofile` and `nostr:nprofile` in
  addition to hex, `npub`, and existing URI forms. nprofile relay hints are
  discarded. Duplicate type-0 TLV entries keep the first key. After one
  lowercase `nostr:` prefix, the nprofile fallback rejects encoded tokens
  longer than 1023 UTF-8 bytes; a valid 1023-byte token still decodes when
  wrapped. FFI wrapper normalization is unchanged.

- MarmotKit timeline rows and reply previews expose `media` as an ordered list of
  `MediaAttachmentOutcome` values, `Accepted { attachment_index, reference }` or
  `Rejected { attachment_index, rejection }`, instead of a list of accepted references only.
  A malformed or unsupported `imeta` attachment keeps its position and carries a stable
  `MediaAttachmentRejectionKind` (`InvalidStructure`, `UnsupportedFormat`, `MissingField`,
  `DuplicateField`, `MalformedField`) plus privacy-safe detail text, so hosts can render an
  unsupported/invalid attachment placeholder instead of an empty attachment list (#1787).
  Swift/Kotlin consumers of `TimelineMessageRecord.media` and `TimelineReplyPreview.media`
  switch on the outcome; the message text and valid sibling attachments are unaffected.
- `list_media` numbers `attachment_index` by position among the message's `imeta` tags,
  rejected siblings included, so it matches the timeline outcome index. Only accepted
  attachments are returned; rejections are visible on the timeline row.
- `parse_media_imeta_tag`, `build_media_imeta_tag`, `send_media_attachments`,
  `send_media_reference`, `upload_media`, and `download_media` report a structurally invalid
  reference as `MarmotKitError.MediaAttachmentRejected { kind, details }` with the same kind
  and text the timeline projection reports for that tag. `InvalidMediaReference` now covers
  group-profile and locator-policy mismatches and unusable upload requests.
- `download_media` distinguishes `MediaUnfetchable` (valid reference, but no locator may be
  fetched under the group's `allowed_locator_kinds` or this client's host-safety policy;
  nothing was dialed) from `MediaDownloadFailed` (transport, timeout, hash mismatch, or
  decryption failure after a locator was selected). Both previously surfaced as
  `InvalidMediaReference` or the untyped `Runtime` error.
- Download classification does not depend on locator order: a candidate the destination
  policy refuses before dialing (a private-IP literal, or a hostname whose DNS answer is a
  non-public address) is unfetchable, and once any permitted server was contacted the
  attachment reports `MediaDownloadFailed` even if later locators were unusable, including
  when a permitted server redirects to a target the policy then refuses. Blossom
  dial-safety refusals now carry the `UnsafeMediaFetch` class internally, so an upload or
  group-image fetch to an unsafe endpoint surfaces as `InvalidMediaReference` rather than the
  untyped `Runtime` error.
- A stored timeline media container that no longer decodes (on-disk corruption) is preserved
  as one `InvalidStructure` rejection on the row and its reply previews instead of failing the
  page or reply query; a present non-object `media` value projects the same way.
- The shared `imeta` parser judges the version field before other fields, so a tag with an
  absent or unknown `v`, including the legacy MIP-era `url`/`x`/`n` shape Amethyst once
  emitted, is always classified `UnsupportedFormat` regardless of field order. Strictness,
  duplicate-field, and cryptographic checks are unchanged.
- The chat-list latest-message attachment preview counts a rejected `imeta` attachment as a
  generic `File` (and toward the attachment count) instead of ignoring it, so a message whose
  only attachment was rejected no longer previews as text-only while its timeline row shows a
  placeholder. Its declared media type is not trusted for classification.
- The shared encrypted-media fixtures (`fixtures/encrypted-media/`) carry a `rejection_kind`
  for every rejection case plus new legacy-shape, field-without-value, and missing-locator
  cases; marmot-app, MarmotKit, and `wn` assert against them.

### Fixed

- Hermes Marmot install/reconfigure now pins `display.platforms.marmot.cleanup_progress: false` so a
  pre-existing global Hermes cleanup policy cannot delete durable kind-1202 tool-operation history after
  a successful turn. Automatic progress cleanup is unsupported; explicit `delete_marmot_message` is
  unchanged. Covered by helper/CLI configuration tests and a pinned-Hermes turn-boundary probe that
  fails closed if installed cleanup is re-enabled, if injected delivery failures are skipped, or if
  scheduled post-delivery cleanup work is not drained, including on candidate hosts that bind the
  cleanup scheduler before the delivery callback. The pinned-Hermes lifecycle probe keeps the
  already-registered plugin home, constructs turn/restart adapters through the platform factory
  with an explicit short-path scenario control socket, waits for acknowledged progress instead of
  fixed sleeps, and fails closed if delete or factory registration is missing. The probe's fake
  control endpoint runs on a private thread so pinned Hermes 0.19.0 can acknowledge progress
  without deadlocking the host event loop. The supported-floor install exports the plugin tree
  at the exact MDK revision instead of cloning the host checkout over ``file://``. The probe
  now requires acknowledgement of the expected final answer, closes the control-server event
  loop if bind fails, and dispatches a turn through the reconstructed restart adapter so prior
  durable operation ids cannot be deleted after reload. The reconstructed restart turn persists
  its live scenario socket and keeps the helper-written config patched for the whole turn so a
  candidate host that reloads gateway config cannot reconnect to the previous closed socket.
  The real-plugin fixture also ignores leftover host files during teardown so a successful
  media-api-candidate run cannot fail after the probe has already passed.
- Hermes chat metadata now rejects non-string `group_info` account and group identities before
  accepting a subject, so a JSON integer whose decimal spelling matches an all-digit hex id
  falls back to `Marmot <first 12 hex characters>` instead of using the supplied name.
- `wn media download` and `wn groups download-image` no longer change the permissions of an existing destination
  directory. Resolving a bare or omitted `--output` against the caller's working directory meant every download ran
  the wn-home directory helper against that directory and chmod-ed it to `0700`, removing other users' access to a
  shared `0755` directory (or failing outright in a directory owned by someone else, such as `/tmp`). Downloads now
  leave existing directories exactly as found, create only missing directories privately, and still write the
  plaintext file `0600`. Covered by a unit test on the writer and the CLI end-to-end default, bare, and directory
  output downloads, which assert the parent's mode is unchanged.
- Foreground recovery services commands between group passes without starving due
  convergence under a busy command queue; unchanged group subscriptions stay in place.
- Unchanged push registrations retain their gossip progress.
- Accepted disbands remain scheduled across restart and project completion after MLS
  state deletion, including completion through inbound convergence.

## [0.9.21] - 2026-09-10

### Release notes

- Host-driven agent stream publishing is available through the runtime,
  Swift/Kotlin, and C bindings.
- Audit uploads use the v4 schema and hardware model metadata. Hosts must
  adopt the v4 tracker config and regenerate bindings; startup removes
  recognized legacy v1-v3 forensic files while preserving v4 and key-reveal logs.
- Account storage advances through migrations 68–69 for bounded media-retention
  and chat-readiness queries. Back up before upgrading; downgrade is unsupported.
  Re-upgrade or restore a pre-upgrade database/export. See the
  [storage-format contract](../../docs/marmot-architecture/storage-format-v2.md).
  Upgrades from before 0.9.15 also cross migration 47: keep at least 3.25 times
  the account database size free for its history-table rebuild.
- Epoch-gap backfill intents are discarded for groups this device has left or
  been removed from. Chat-list and media-retention database work is bounded.
- Update generated source and native libraries together. C consumers must
  rebuild against the matching header because record layouts changed.

### Added

- App-message Markdown now emits a structured `Details` block for structural
  `<details>` / `<summary>` lines, including UniFFI and C display trees. Hosts
  must regenerate bindings to render the new variant.

### Fixed

- Failed `<details>` candidates now keep a completed `<summary>` in the display
  tree, restore ordinary block structure and source gaps on fallback, preserve
  hard breaks and cross-line code spans in multiline summaries, and keep
  summary recognition linear for many short continuation lines. An open
  summary code span now also keeps interior `</summary>` / `</details>` lines
  literal until the matching backticks close.

### Changed

- Group creation, invites, and composition prewarming fetch current KeyPackages from relays, including for local
  sibling accounts; unavailable relay material no longer falls back to cached packages. MarmotKit's prewarm
  `reusedMembers` remains present but always returns zero. Prewarm caches only discovery routes.
- Create and Invite reject packages advertising RFC 9420 default capabilities. Recipients with older affected
  packages automatically regenerate on account activation after upgrading. A durable per-account-device generator
  revision advances only after a relay acknowledges the replacement, with retries across restarts. Older pending
  publications are superseded in the same slot with a newer timestamp while preserving their private bundles.
  Previous unused private bundles remain available until expiry; historical Welcome processing is unchanged.
  **Compatibility:** inviting a peer still advertising an affected package fails with `InvalidKeyPackageCapabilities`
  until that peer generates and publishes a conforming package. An upgraded sender cannot repair a recipient that
  has not upgraded; automatic regeneration requires the recipient to upgrade, activate, and obtain a relay ACK.
  This is a deliberate stricter admission policy to keep nonconforming signed leaves out of new membership state.
  The engine reports `InvalidKeyPackageCapabilities` with the affected member for typed callers, while diagnostic
  text omits identities and classifies the error as a deliberate protocol refusal.

- User search includes cached public identities from every connected account and delivers Vertex matches without
  waiting for graph traversal. Swift/Kotlin and C expose a cache-only search and explicit selected-account follow
  labels. Streaming consumers must apply `updated_results` as keyed replacements; CLI search merges them into one
  result per person. Radius windows filter known distances only; consumers must deduplicate off-graph identities
  across pages. Search-discovered public profiles are searchable across accounts but remain outside live directory
  subscriptions. Local cache materialization is capped at 10,000 distinct identities per account cache, and cache result
  batches at 10,000 people.
- `wn stream send` (direct and `--broker`) now applies the shared public-address gate to explicit `--connect`
  destinations. Unflagged loopback, private, link-local, CGNAT, and other non-public targets return
  `unsafe_quic_endpoint`. `--insecure-local` still opens loopback only; a pinned certificate is TLS trust, not address
  authorization.

### Fixed

- Direct QUIC stream clients bind the unspecified address of the destination family so IPv6 and normally routed
  off-host receivers are reachable. The wildcard source bind does not authorize the remote destination.

## [0.9.20] - 2026-09-08

### Added

- Durable chat names and avatars, background presentation maintenance, and
  complete presented chat-list reads and subscriptions across the runtime,
  Swift/Kotlin, and C bindings.
- First-class Hermes plugin packaging and media dispatch.
- Added `usage-diagnostics show|enable|disable` with JSON output and live daemon
  routing. One explicit local consent controls OTLP and stock Aptabase exports;
  prior telemetry users reconfirm. Standalone commands and TUI children are silent
  collectors. Aptabase configuration and app keys do not grant consent.

### Changed

- Account databases advance through migrations 65–67 for durable chat
  presentation, background maintenance checkpoints, and invitation recovery.
  Shared storage advances through versions 2–3 for diagnostics consent and
  profile-change tracking. Back up before upgrading; downgrade is unsupported.
  Re-upgrade or restore a pre-upgrade database/export instead of removing
  migration rows. See the
  [storage-format contract](../../docs/marmot-architecture/storage-format-v2.md).
  Upgrades from before `0.9.15` also cross migration 47: keep at least 3.25
  times the account database size free for its history-table rebuild and
  gradual post-readiness promotion. The 2,048-row release check measured a
  4.01-times peak footprint (3.01 times additional space), a 6,159 ms migration,
  4,916 ms promotion, and 146 ms slowest 32-row batch.
- Interactive onboarding cancellation now ends approved, interrupted, or ready
  sign-in attempts, keeps the account signed out, and retains uncertain
  publication evidence for a later explicit restart. Late publication or signer
  responses cannot revive a cancelled attempt, and a fresh explicit begin no
  longer waits for the retired operation. Existing pre-generation checkpoints
  keep working after upgrade, cancelled ready-state cleanup no longer deletes
  retained setup journals, and a dropped cancellation waiter still observes a
  finished worker reap. Cancellation evidence is now latest-only, including
  uncertain publications. Explicit recovery retains opaque historical bytes
  and starts a fresh approval epoch; Swift/Kotlin/C hosts use the epoch-aware
  approval APIs for recovered attempts.
- Simulator engine-subject group-action refusals now stay on the existing
  report, fixture, and portable capsule path instead of panicking. Failed
  create, invite, profile, remove, and self-update steps use fixed
  privacy-safe engine messages, release unused scenario-input reservations,
  and leave successful current and legacy create forms unchanged.

### Fixed

- Invitations superseded by convergence recover through durable reinvite and
  rejoin state, including after restart.
- Transport receipt synchronization uses one account-owned boundary, and
  message-latency measurements cover recovery gating.
- Audit uploads stop retrying files rejected with a bare HTTP 413 response.
- Directory caches bound retained unknown profile metadata.

## [0.9.19] - 2026-09-07

### Added

- Durable interactive account onboarding across the app runtime, CLI, Swift,
  Kotlin, and C bindings supports resumable setup and explicit cancellation.
- The core traits, engine, and Nostr peeler now compile for browser WASM.
  This is compile-only coverage; it does not provide browser app-runtime,
  SQLCipher, CLI, or binding support.

### Changed

- Account databases advance through migrations 60–64 for released transport
  receipts, durable reconciliation replay cursors, query indexes, and own-commit
  recovery intents. Shared account storage and the directory cache now have
  versioned schemas. Back up before upgrading; downgrade is unsupported.
  Re-upgrade or restore a pre-upgrade database/export instead of removing
  migration rows. See the
  [storage-format contract](../../docs/marmot-architecture/storage-format-v2.md).
  Upgrades from before `0.9.15` also cross migration 47: keep at least 3.25
  times the account database size free for its history-table rebuild and
  gradual post-readiness promotion. The 2,048-row release check measured a
  4.01-times peak footprint (3.01 times additional space), a 13,410 ms migration,
  7,371 ms promotion, and 255 ms slowest 32-row batch.
- Message sending, chat previews, and replay queries avoid full-history scans
  and unnecessary sorts. Timeline bindings reuse matching conversions.
- Automatic audit uploads batch sealed segments, back off failed passes,
  and recover failed segment rotation.

### Fixed

- Offline catch-up, background recovery, and group-change replay preserve
  durable progress and recovery intents across account restarts. Replayed
  proposals refresh their epoch anchor.
- Removed devices stop routing and re-seeding groups they no longer belong to.
- Login and invitation discovery preserve inbox/outbox metadata; default MLS
  capabilities remain implicit in KeyPackages.
- Relay telemetry connections pin validated collector addresses.
- Non-JSON CLI and daemon human output now sanitizes untrusted remote text
  with the existing TUI terminal-safety policy, so message bodies, group
  profile fields, display names, stream previews, and related error text
  cannot inject ANSI/OSC or Unicode format controls. Human-only `wn daemon
  start` and `wnd` startup errors use the same helper. `--json` and IPC
  serialization stay lossless.

## [0.9.18] - 2026-09-05

### Changed

- Account databases advance through migrations 57–59: OpenMLS values use
  MessagePack, successfully processed transport wrappers retain durable replay
  deduplication, and unread chat-list membership is maintained incrementally.
  Upgrades are transactional; downgrade is unsupported. Re-upgrade or restore
  a pre-upgrade database/export instead of removing migration rows. See the
  [storage-format contract](../../docs/marmot-architecture/storage-format-v2.md).
  Upgrades from before `0.9.15` also cross migration 47: back up first and keep
  at least 3.25 times the account database size free for its history-table
  rebuild and gradual post-readiness promotion. The 2,048-row release check
  measured a 4.01-times peak footprint (3.01 times additional space), an
  8,757 ms migration, 9,237 ms promotion, and 294 ms slowest 32-row batch.
- Loaded MLS groups, cached SQL statements, batched message writes, and typed
  subscription fingerprints reduce repeated storage and projection work.
- Media transfers reuse vetted Blossom clients, bound locator startup and
  download latency, and preserve the longer timeout for large upload retries.
- Audit uploads send each sealed segment once instead of repeatedly uploading
  the complete log.

### Fixed

- Membership reentry after self-removal and convergence replay retain the
  intermediate anchors needed to recover compatible history. Branch-selection
  withdrawals are announced once and reversed when a branch is re-adopted.
- Deferred message recovery accepts larger backlogs within explicit byte
  budgets, while retained-history simulation redelivers capacity-refused work.
- Invitations require usable inbox routes before changing membership. Relay
  directory updates reject stale events and preserve partial subscription state.
- Sender-provided QUIC stream candidates cannot use `--insecure-local` to dial
  private, link-local, CGNAT, ULA, or other non-public network ranges. The
  explicit development opt-in now permits loopback endpoints only.
- Engine failures now retain the same stable CLI JSON error code whether they
  reach the app boundary directly or through account/session wrappers.
- Sending to a group this device was removed from now fails with the stable
  JSON error code `group_removed` (carrying `group_id`) instead of the
  catch-all `command_failed`, and fails before any local message row is
  recorded. MarmotKit reports it as `GroupRemoved`
  (`MARMOT_STATUS_GROUP_REMOVED`).

## [0.9.17] - 2026-09-02

### Changed

- Group projection and deferred convergence recovery perform less repeated
  MLS and storage work. Component projections now share one batched group
  read, contested-state checks avoid materializing the full candidate graph,
  pass admission reuses one member walk, and idle deferred-peel sweeps avoid
  repeatedly recomputing unchanged fingerprints.
  ([#1617](https://github.com/marmot-protocol/mdk/pull/1617),
  [#1620](https://github.com/marmot-protocol/mdk/pull/1620),
  [#1621](https://github.com/marmot-protocol/mdk/pull/1621),
  [#1622](https://github.com/marmot-protocol/mdk/pull/1622))

## [0.9.16] - 2026-09-01

### Added

- The new `marmot-c` track exposes the app runtime through a generated,
  allocation-audited C ABI, including lifecycle, accounts, groups, messages,
  media, notifications, push, relays, telemetry, audit logs, timeline reads,
  Markdown parsing, subscriptions, host-owned secret storage, connectivity
  recovery, and relay-list reads for arbitrary account ids.
  ([#1545](https://github.com/marmot-protocol/mdk/pull/1545),
  [#1575](https://github.com/marmot-protocol/mdk/pull/1575),
  [#1603](https://github.com/marmot-protocol/mdk/pull/1603),
  [#1605](https://github.com/marmot-protocol/mdk/pull/1605))

- Apps can send custom chat events with any non-reserved kind and fetch them
  again by kind. `wn messages send-event <group> <kind> [content]` publishes
  one, while CLI and MarmotKit list/subscription APIs accept kind filters.
  Reserved protocol-owned kinds remain rejected.
  ([#1544](https://github.com/marmot-protocol/mdk/pull/1544))

- WN Agent terminal harnesses add shared chat-management commands, backend
  artifact delivery through the encrypted media path, and ordered inbound
  attachment batches for agent turns.
  ([#1573](https://github.com/marmot-protocol/mdk/pull/1573),
  [#1574](https://github.com/marmot-protocol/mdk/pull/1574),
  [#1587](https://github.com/marmot-protocol/mdk/pull/1587))

### Changed

- Account databases advance through schema migrations 52–56 for durable epoch
  backfill, account delivery recovery, transport reconciliation, stall
  evidence, and accepted chat-activity ordering. Upgrades are transactional;
  downgrade is unsupported, so re-upgrade or restore a pre-upgrade backup
  instead of removing migration rows. Devices upgrading from before `0.9.15`
  also cross migration 47 and should back up first with at least 3.25 times the
  account database size free. The 2,048-row release benchmark measured a
  4,676 ms migration, 4,584 ms gradual promotion, 92 ms maximum 32-row batch,
  and a 4.01-times peak footprint (3.01 times additional space). See the
  [storage-format contract](../../docs/marmot-architecture/storage-format-v2.md).

- Audit logging is now privacy-safe by construction: the sensitive-data mode
  and its runtime configuration were removed, leaving only the redacted audit
  schema and aggregate diagnostics.
  ([#1580](https://github.com/marmot-protocol/mdk/pull/1580))

- Group projection and convergence recovery do less repeated work: app
  components are read with one MLS group load, candidate-branch peel contexts
  are reused only across matching durable state, convergence candidates share
  one seen-id snapshot, and replay guards restore canonical group state without
  rewriting live message and outbound queues.
  ([#1563](https://github.com/marmot-protocol/mdk/pull/1563),
  [#1564](https://github.com/marmot-protocol/mdk/pull/1564),
  [#1615](https://github.com/marmot-protocol/mdk/pull/1615),
  [#1618](https://github.com/marmot-protocol/mdk/pull/1618))

- A disbanded group now emits its host-facing disband event once, with at most
  one compatibility replay for an older tombstone. Account open still heals
  terminal projections from the durable guard row without repeating events on
  every launch.
  ([#1604](https://github.com/marmot-protocol/mdk/pull/1604))

### Fixed

- Multi-relay full-history recovery now requires end-of-stored-events from
  every endpoint in the activation's frozen route snapshot. A fast, empty
  relay or repeated unavailability can no longer falsely complete replay and
  clear its durable recovery intent.
  Recovery also reconciles history below cursor floors and rejects stale EOSE
  signals from superseded subscription attempts.
  ([#1578](https://github.com/marmot-protocol/mdk/issues/1578),
  [#1581](https://github.com/marmot-protocol/mdk/pull/1581),
  [#1583](https://github.com/marmot-protocol/mdk/pull/1583),
  [#1584](https://github.com/marmot-protocol/mdk/pull/1584),
  [#1586](https://github.com/marmot-protocol/mdk/pull/1586),
  [#1607](https://github.com/marmot-protocol/mdk/pull/1607))

- Capacity-refused or unknown-group ingests remain fetchable instead of being
  marked seen below the relay cursor. Epoch recovery now persists and resumes
  bounded work, re-arms only affected groups after fruitless drains, paces
  failures, and distinguishes contested-fork evidence from ordinary lag.
  ([#1565](https://github.com/marmot-protocol/mdk/pull/1565),
  [#1566](https://github.com/marmot-protocol/mdk/pull/1566),
  [#1569](https://github.com/marmot-protocol/mdk/pull/1569),
  [#1590](https://github.com/marmot-protocol/mdk/pull/1590),
  [#1591](https://github.com/marmot-protocol/mdk/pull/1591),
  [#1593](https://github.com/marmot-protocol/mdk/pull/1593),
  [#1602](https://github.com/marmot-protocol/mdk/pull/1602))

- Durable outbound messages and invite commits retry their exact signed event
  and targets after connectivity returns, wake promptly from reconnect
  backoff, and finalize optimistic timeline rows without duplicate sends.
  Relay queue overflow, ambiguous publish timeouts, and stale relay sockets now
  retain enough state for safe recovery.
  ([#1567](https://github.com/marmot-protocol/mdk/pull/1567),
  [#1582](https://github.com/marmot-protocol/mdk/pull/1582),
  [#1588](https://github.com/marmot-protocol/mdk/pull/1588),
  [#1589](https://github.com/marmot-protocol/mdk/pull/1589),
  [#1603](https://github.com/marmot-protocol/mdk/pull/1603))

- Timeline invalidations now survive relay redelivery, backfill, and replay.
  Retrying an identical same-second local message after publication failure
  explicitly revives only that failed local projection, so successful retries
  render delivered without reviving convergence withdrawals or terminal-group
  tombstones.
  ([#1608](https://github.com/marmot-protocol/mdk/pull/1608))

- Invite acceptance now refuses stale invitations after the account has
  already observed terminal removal from that group.
  ([#1614](https://github.com/marmot-protocol/mdk/pull/1614))

- Preview mutations, terminal-harness result delivery, and Hermes inbound
  queue shedding are recoverable without duplicating completed work or
  permanently suppressing replayable messages.
  ([#1555](https://github.com/marmot-protocol/mdk/pull/1555),
  [#1568](https://github.com/marmot-protocol/mdk/pull/1568),
  [#1571](https://github.com/marmot-protocol/mdk/pull/1571))

- Incident replay detects and classifies rolled-back devices using their
  current timed epoch instead of understating divergence with a high-water
  mark.
  ([#1559](https://github.com/marmot-protocol/mdk/pull/1559))

## [0.9.15] - 2026-08-25

### Added

- Local notification projection and UniFFI `NotificationTrigger` now include
  `RemovedFromGroup`, `MadeAdmin`, and `RemovedAsAdmin` for authenticated
  self-affecting membership and admin-role changes. Kind 446 wake delivery
  stays context-free.
  ([#1240](https://github.com/marmot-protocol/mdk/issues/1240))

- Membership and administrator activity now advances group chat previews,
  ordering, unread state, and read markers without treating synthesized system
  actors as Nostr profile identities.
  ([#1551](https://github.com/marmot-protocol/mdk/pull/1551))

- WN Agent adds persistent account-scoped invite policies for denying all
  invites, allowing configured senders, allowing authenticated direct invites,
  or allowing any authenticated invite. The policy is available through agent
  control and `wn-agent bootstrap --invite-policy`.
  ([#1542](https://github.com/marmot-protocol/mdk/pull/1542))

- The conformance simulator adds a deterministic 54-case large-group pressure
  catalog spanning 10–200 members, with versioned workload metadata and strict
  convergence, pending-work, policy, profile, and decryptability oracles.
  ([#1511](https://github.com/marmot-protocol/mdk/pull/1511))

### Changed

- Daemon-hosted directory and KeyPackage reads now honor configured discovery
  relays independently from the operational relay set used for message
  delivery.
  ([#1537](https://github.com/marmot-protocol/mdk/pull/1537))

- WN Agent installation guidance now downloads installers and their adjacent
  SHA-256 files, verifies them before execution, and distinguishes the rolling
  convenience alias from immutable versioned releases. Connector onboarding
  also reports the bootstrapped agent identity and service status more clearly.
  ([#1512](https://github.com/marmot-protocol/mdk/pull/1512),
  [#1533](https://github.com/marmot-protocol/mdk/pull/1533))

- `shutdown_and_close` now closes runtime admission, SQLite connections, and
  the root lease before bounded graceful cleanup, and terminal closure remains
  runtime-owned if the awaiting host call is cancelled.
  ([#1541](https://github.com/marmot-protocol/mdk/pull/1541))

### Fixed

- Epoch-gap recovery now arms before every publish-failure gate, observes real
  epoch passages, and drains full-history backfill to relay end-of-stored-events
  with paced retries and an explicit quiescence fallback. Failed or incomplete
  drains no longer claim a successful replay.
  ([#1519](https://github.com/marmot-protocol/mdk/pull/1519),
  [#1524](https://github.com/marmot-protocol/mdk/pull/1524),
  [#1532](https://github.com/marmot-protocol/mdk/pull/1532),
  [#1548](https://github.com/marmot-protocol/mdk/pull/1548))

- Restart-time session-history replay now applies the same idempotent
  membership, push-token, unread, disband, and timeline-invalidation projection
  effects as live delivery.
  ([#1543](https://github.com/marmot-protocol/mdk/pull/1543))

- Group invites select the newest usable current-profile KeyPackage while
  skipping malformed publications, so an older incompatible record cannot mask
  a newer valid one.
  ([#1550](https://github.com/marmot-protocol/mdk/pull/1550))

- External-signer accounts can sign out or wipe without a local secret key;
  wiping also removes the in-memory signer registration while reversible
  sign-out preserves it.
  ([#1528](https://github.com/marmot-protocol/mdk/pull/1528))

- OpenClaw durable text retries now reuse deterministic connector idempotency
  keys, profile onboarding persists ambiguous send and publication intent, and
  outbound media uses the host-authorized reader with staged-file cleanup.
  Allowlist reconciliation revokes first and verifies the effective set.
  ([#1516](https://github.com/marmot-protocol/mdk/pull/1516),
  [#1534](https://github.com/marmot-protocol/mdk/pull/1534),
  [#1540](https://github.com/marmot-protocol/mdk/pull/1540))

- Valid empty administrator policies now report the typed last-admin refusal,
  orphaned administrators report `unknown_member`, and serialization failures
  are no longer mislabeled as administrator-policy refusals.
  ([#1523](https://github.com/marmot-protocol/mdk/pull/1523),
  [#1536](https://github.com/marmot-protocol/mdk/pull/1536))

- Incident replay rejects empty, non-object, or unrelated JSON documents
  instead of classifying them as healthy agent-state exports.
  ([#1530](https://github.com/marmot-protocol/mdk/pull/1530))

## [0.9.14] - 2026-08-19

### Added

- The TUI adds `/search [query]` for the newest 100 matching messages, with
  highlighted matches, keyboard navigation, jumps into loaded history, and
  guidance when older history must be loaded first. Group details also scroll
  far enough to reveal relay hints for the final selected member.
  ([#1478](https://github.com/marmot-protocol/mdk/pull/1478))

- MarmotKit adds coherent group-conversation snapshots, bounded member
  KeyPackage prewarming, and account-owned profile publication. Hosts can now
  load group details and management state from one worker snapshot, prewarm a
  deduplicated invitee set without reserving packages, and publish a profile
  using the account's validated publish/bootstrap relay projection without a
  separate relay-list round trip.
  ([#1494](https://github.com/marmot-protocol/mdk/pull/1494),
  [#1495](https://github.com/marmot-protocol/mdk/pull/1495),
  [#1496](https://github.com/marmot-protocol/mdk/pull/1496))

- Group creation accepts forward-compatible options for founding message
  retention and prepared group images. Retention is installed in epoch-zero
  metadata, while bounded PNG/JPEG/GIF/WebP preprocessing and resumable image
  upload can finish before the canonical MLS mutation. Detailed creation APIs
  return the exact durable chat-list row without an extra read.
  ([#1497](https://github.com/marmot-protocol/mdk/pull/1497),
  [#1498](https://github.com/marmot-protocol/mdk/pull/1498),
  [#1500](https://github.com/marmot-protocol/mdk/pull/1500))

- Account creation exposes `Initializing`, `LocalReady`, `Publishing`,
  `NetworkReady`, and `RecoveryRequired` readiness states. A generated account
  can return once its identity, SQLCipher store, default profile, and signed
  setup KeyPackage artifact are durable locally, while restart-resumable
  network publication continues in the background.
  ([#1499](https://github.com/marmot-protocol/mdk/pull/1499))

- WN Agent adds the `wn-codex` terminal harness with per-group Codex thread
  resumption and release installers for supported Linux and macOS targets.
  Terminal harnesses also add an exact `/reset-session` command and shared
  `inherit`, `autonomous`, and explicitly acknowledged `unrestricted`
  execution profiles without mutating global backend configuration.
  ([#1501](https://github.com/marmot-protocol/mdk/pull/1501),
  [#1506](https://github.com/marmot-protocol/mdk/pull/1506),
  [#1507](https://github.com/marmot-protocol/mdk/pull/1507))

### Changed

- Account setup prioritizes its exact journaled KeyPackage before initial sync,
  publishes independent bootstrap records concurrently under one deadline, and
  records privacy-safe stage timings. The local-ready account flow reuses that
  same durable artifact instead of generating a second identity or KeyPackage.
  ([#1493](https://github.com/marmot-protocol/mdk/pull/1493),
  [#1499](https://github.com/marmot-protocol/mdk/pull/1499))

- Group creation and invitation deduplicate member references, reuse warm
  KeyPackages, batch cold relay resolution, and remove the eager app
  pending-Welcome index write from the response tail. Prepared founding images
  keep slow media upload outside the canonical create path.
  ([#1494](https://github.com/marmot-protocol/mdk/pull/1494),
  [#1498](https://github.com/marmot-protocol/mdk/pull/1498),
  [#1500](https://github.com/marmot-protocol/mdk/pull/1500))

- Sync and catch-up telemetry now exports bounded `failure_stage` and
  `error_class` dimensions across transport, subscription, relay receive, CGKA,
  persistence, and account-worker boundaries without raw errors or
  high-cardinality identifiers.
  ([#1488](https://github.com/marmot-protocol/mdk/pull/1488))

- Pi, OpenCode, and Codex terminal connectors share one bounded JSONL
  subprocess runner for deadlines, backpressure, stderr capture, session/error
  handling, cancellation, and child cleanup. OpenCode prompts are sent over
  stdin rather than appearing in spawned process arguments.
  ([#1505](https://github.com/marmot-protocol/mdk/pull/1505),
  [#1506](https://github.com/marmot-protocol/mdk/pull/1506))

### Fixed

- MarmotKit Android release artifacts now strip target JNI libraries while
  preserving the host library metadata UniFFI needs, reject residual debug or
  static-symbol sections during packaging, and retain the established ordered
  manifest contract expected by White Noise Android.
  ([#1480](https://github.com/marmot-protocol/mdk/pull/1480))

- WN Agent publication no longer fails after publishing the immutable
  versioned release when the legacy `wn-agent-latest` installer release is
  itself immutable. In that configuration the workflow leaves the stale alias
  unchanged and directs consumers to the pinned versioned installer assets.

## [0.9.13] - 2026-08-18

### Added

- MarmotKit adds bounded, local-first APIs for common host reads: keyed
  `chatListRow`, badge-ready account unread summaries, administrator ids on
  membership pages, bulk cached identity projections, and peer-keyed existing
  direct-conversation lookup. These replace repeated full chat-list, roster,
  and profile scans while preserving typed missing, malformed, and not-ready
  outcomes.
  ([#1464](https://github.com/marmot-protocol/mdk/pull/1464),
  [#1466](https://github.com/marmot-protocol/mdk/pull/1466),
  [#1468](https://github.com/marmot-protocol/mdk/pull/1468),
  [#1469](https://github.com/marmot-protocol/mdk/pull/1469),
  [#1471](https://github.com/marmot-protocol/mdk/pull/1471))

- MarmotKit release and exact-SHA snapshot workflows now package native macOS
  artifacts and Android Kotlin/JNI bindings alongside the existing Apple
  outputs, with immutable source identities, checksums, and provenance
  manifests for downstream staging.
  ([#1402](https://github.com/marmot-protocol/mdk/pull/1402),
  [#1473](https://github.com/marmot-protocol/mdk/pull/1473))

- MarmotKit exposes `appPerformanceSnapshot()`, a read-only fetch of the
  process-wide app-performance snapshot — per-phase attempt/success/failure
  counters and fixed-bucket millisecond duration histograms — so host debug
  surfaces and on-demand support dumps can read per-device timings that were
  previously available only inside the runtime, with optional OTLP export.
  Accepting
  a group invite now records its own caller-visible `group_accept_invite`
  phase alongside the existing invite, create, and roster phases, and the
  OTLP export gains the matching unlabeled `app_group_accept_invite_*`
  points. The privacy posture is unchanged: aggregate values only, with no
  account, group, relay, or payload labels.
  ([#1453](https://github.com/marmot-protocol/mdk/pull/1453))

- Sending a message now reports whether it reached the relay or is waiting in
  the group's durable queue. MarmotKit's send summary carries an explicit
  `accept_disposition` of `published` or `accepted_pending`, so a host no longer
  has to read an empty message-id list as "something went wrong" when the
  message was in fact accepted and is waiting on the group's convergence.
  ([#1426](https://github.com/marmot-protocol/mdk/pull/1426))

- A group that needs a repair before it can send again now refuses new messages
  with the typed `GroupUnrecoverableRepairRequired` error instead of opaque
  engine error text. The group id comes with it, and like `GroupSendQueueFull`
  it is deliberately not retried automatically: the group stays blocked until
  another member re-admits this device, so a host should say so rather than
  spin. Messages already queued are not discarded — they publish after the
  repair.
  ([#1426](https://github.com/marmot-protocol/mdk/pull/1426))

- `wn tui` can now search messages in the open chat with `/search [query]`
  (`messages timeline search`), the one thing the CLI could do that the TUI could
  not reach at all. Matches list newest first with sender, time, and text; `Enter`
  jumps the messages pane to the highlighted match and focuses it. Matches are
  capped at 100; a full page is reported as `100+` and asks you to refine the
  query rather than presenting a truncated count as the total. Matches older
  than the loaded history say so instead of moving the view, because the pane
  holds one contiguous run of messages and cannot represent a gap — page back with
  `g` and search again to reach them.
  ([#1478](https://github.com/marmot-protocol/mdk/pull/1478))

### Changed

- Account databases upgrade through storage migrations 47–50. Migration 47
  normalizes message metadata and introduces versioned `MDKMP` message-payload
  and `MDKS` snapshot/checkpoint codecs; existing format-1 rows remain readable
  and promote in bounded background batches after account readiness. Later
  migrations persist deferred-peel generations and add targeted pending-invite
  and direct-conversation indexes. Downgrade across migration 47 is unsupported:
  older binaries refuse the database before reading account tables, so make a
  backup before upgrading and restore that backup if downgrade is required.
  Migration 47 can temporarily require substantial disk space; allow at least
  3.25 times the existing account database size as additional free space.
  ([#1421](https://github.com/marmot-protocol/mdk/pull/1421),
  [#1433](https://github.com/marmot-protocol/mdk/pull/1433),
  [#1440](https://github.com/marmot-protocol/mdk/pull/1440),
  [#1454](https://github.com/marmot-protocol/mdk/pull/1454),
  [#1471](https://github.com/marmot-protocol/mdk/pull/1471))

- Group creation and invitation return after the durable MLS mutation instead
  of waiting for Welcome fanout; bounded background delivery retains retryable
  recovery. Invite-with-admin now applies membership and initial administrator
  policy in one commit instead of a follow-up promotion per administrator.
  ([#1457](https://github.com/marmot-protocol/mdk/pull/1457))

- Account setup publishes its initial replaceable records as one recoverable
  batch, connects directory relays concurrently, avoids redundant relay-list
  and SQLCipher work, and preserves partially exposed accounts for idempotent
  retry. One unavailable relay no longer serializes or rolls back otherwise
  acknowledged setup.
  ([#1446](https://github.com/marmot-protocol/mdk/pull/1446))

- WN Agent reconciliation is event-driven with adaptive quiet-period safety
  nets instead of two fixed five-second full-state scans. Remaining passes use
  targeted changed-state reads, reducing idle CPU and SQLite read amplification
  while retaining prompt activity and retry wakeups.
  ([#1454](https://github.com/marmot-protocol/mdk/pull/1454))

### Fixed

- Outbound operations bound foreground deferred-peel work and durably queue
  application, proposal, and commit intents when convergence cannot yet finish.
  Queued messages re-arm their drain when a convergence pass closes, and an
  in-flight regenerated intent is not published twice. This prevents accepted
  messages from remaining stranded or later failing confirmation after a
  duplicate publication.
  ([#1440](https://github.com/marmot-protocol/mdk/pull/1440),
  [#1475](https://github.com/marmot-protocol/mdk/pull/1475))

- App runtime work that can block on SQLCipher, subscription recovery, wake
  catch-up, directory reads, notifications, or media HTTP no longer stalls the
  async runtime or exclusive account worker. Lagged subscriptions rebuild from
  authoritative state, buffered wake events survive catch-up timeouts, and
  projection updates from account mutations flush promptly.
  ([#1435](https://github.com/marmot-protocol/mdk/pull/1435),
  [#1447](https://github.com/marmot-protocol/mdk/pull/1447))

- Steady-state account opens skip a duplicate SQLCipher KDF migration probe
  without weakening marker, salt, key, or recovery checks.
  ([#1442](https://github.com/marmot-protocol/mdk/pull/1442))

- Welcome joins now become durable and publish `GroupJoined` before ordinary
  relay subscriptions rebuild, with failed rebuilds retried in the background.
  Invite acceptance runs during startup hydration and returns a typed
  `AccountWorkerBusy` response when catch-up definitely prevented it from
  starting; every app-facing worker response also has an operation-class deadline whose
  `AccountWorkerResponseTimedOut` result tells hosts to refresh state before
  retrying. MarmotKit and `wn --json` preserve both distinct outcomes.
  ([#1438](https://github.com/marmot-protocol/mdk/issues/1438))

- Messages left waiting when a group is disbanded, or when this device is
  removed from it, no longer report as pending forever. The group's queue is
  gone in both cases, so those messages are now marked failed and hosts can show
  a terminal state instead of a spinner that never resolves. This also holds
  when the disband is only reconciled on the next account open.
  ([#1426](https://github.com/marmot-protocol/mdk/pull/1426))

- A message moving from pending to delivered now reaches subscribers as a
  delivery-state change rather than as new content, so a host can update a
  delivery indicator without re-reading the conversation. The same flip caused
  by an explicit convergence retry was previously recorded but never broadcast
  at all, leaving timelines and chat lists showing pending until some unrelated
  event woke them.
  ([#1426](https://github.com/marmot-protocol/mdk/pull/1426))

- `wn tui` user search no longer leaves results under a query they do not answer.
  Editing the query after results landed used to keep the old rows, their count,
  and the highlight on screen, so `f`/`x` published a follow for whoever the
  previous query had found and `c`/`a` opened a chat with them. An edit now clears
  the results, and a page still in flight for the abandoned query is dropped
  instead of landing — and taking focus mid-word with it. Moving the cursor, and
  editing that changes nothing, still keep the results.
  ([#1478](https://github.com/marmot-protocol/mdk/pull/1478))

- `wn tui` group detail can now reach its relay hints. They sit below the member
  list, so a group with more members than the pane is tall left them permanently
  off-screen; moving the selection to the last member now scrolls to the end of
  the pane and brings them into view with it.
  ([#1478](https://github.com/marmot-protocol/mdk/pull/1478))

## [0.9.12] - 2026-08-13

### Added

- WN Agent's `marmot.agent-control.v2` protocol now supports adding and
  removing durable message reactions. Hermes exposes the operations through
  its Marmot tools, and OpenClaw exposes them through
  `message(action="react")`, including current-message targeting, bounded
  reaction content, exact or all-reaction removal, and idempotent missing
  removal handling.
  ([#1399](https://github.com/marmot-protocol/mdk/pull/1399),
  [#1401](https://github.com/marmot-protocol/mdk/pull/1401))

- MarmotKit releases now publish immutable SwiftPM-compatible XCFramework
  archives, generated Swift source, checksums, and complete provenance
  manifests. Exact-master snapshot releases use source-SHA identities so
  pre-release app builds can pin bindings without replacing a versioned
  artifact.
  ([#1378](https://github.com/marmot-protocol/mdk/pull/1378))

- `wn tui` group detail now has a lowercase `a` that searches for a member to
  add, for when you do not have the pubkey to hand (`A` remains the paste-a-pubkey
  path). The search it opens is aimed at that group: `a` on a result confirms
  against it directly instead of asking which chat, `Esc` returns to the group
  detail, and a completed add reopens and reloads it.

### Changed

- Agent stream-compose append, status, and progress acknowledgements no longer
  echo the accumulated transcript on every command. This removes quadratic
  copying for long streams; `compose-append` JSON no longer contains `text`,
  while finish responses still carry and validate the complete transcript and
  the TUI tracks flushed bytes locally.
  ([#1408](https://github.com/marmot-protocol/mdk/pull/1408))

- Hot paths now avoid history-sized repeated work: outbound send gates use
  indexed message-state probes, retained convergence anchors omit unused
  message-ledger copies, Welcome joins use point lookups and filtered replay,
  MarmotKit timeline windows reconvert only changed rows, and app clients keep
  an incremental seen-event index. Existing databases remain compatible.
  ([#1405](https://github.com/marmot-protocol/mdk/pull/1405),
  [#1406](https://github.com/marmot-protocol/mdk/pull/1406),
  [#1407](https://github.com/marmot-protocol/mdk/pull/1407),
  [#1416](https://github.com/marmot-protocol/mdk/pull/1416),
  [#1417](https://github.com/marmot-protocol/mdk/pull/1417))

- Same-epoch fork resolution now uses one rule for every member: the
  committer's pairwise fast-path is removed, and a committer adjudicates a
  rival commit through the same distributed-convergence pass as an observer,
  with its own commit materialized from the commit-addressed checkpoints
  introduced in #1285. When the in-horizon recovery material (the retained
  source-epoch anchor) is missing, the group fails closed loudly — durable
  `Unrecoverable` halt plus a `GroupUnrecoverable` event — instead of
  silently keeping a possibly losing branch. A committer's rival resolution
  now waits for the convergence pass's quiescence window (~1 s); sends queue
  during it. The `ForkRecovered` group event and its MarmotKit FFI variant
  are removed (the convergence-path `CommitRolledBack` +
  `GroupStateInvalidated` pair is the rollback signal); forensic audit logs
  keep parsing the historical `fork_resolution` and `snapshot_created` rows,
  which current engines no longer emit.
  ([#1293](https://github.com/marmot-protocol/mdk/pull/1293))

- Encrypted media and Hermes/WN Agent file delivery now accept blobs up to
  512 MiB (including the 16-byte authentication tag), enabling APKs and other
  artifacts above the previous 64 MiB ceiling. Encryption/decryption is
  performed in place, Blossom fallback retries share the same immutable upload
  body, and large blob transfers have a 15-minute request budget. Receivers must
  upgrade to this compatibility cohort before downloading blobs above 64 MiB;
  the active blob remains memory-resident and one media request is bounded to
  512 MiB total.

- One publish's relay fanout now runs its per-relay attempts concurrently
  instead of one awaited relay at a time, so a slow relay no longer serially
  delays every relay after it. Fanout duration can approach the slowest
  individual attempt's budget when the transport makes concurrent progress,
  instead of the sum of per-relay budgets.
  ([#1397](https://github.com/marmot-protocol/mdk/pull/1397))

- App-runtime encrypted-media secret caching now skips the MLS group load,
  exporter-secret derivation, and database write when the current epoch's
  secret is already cached, and the cache sweep's `required` pre-check uses
  the projected group record as a positive-only fast path, re-checking the
  signed component only when the projection reports media disabled. Message
  sends and group syncs no longer pay three MLS group loads per media group
  per sweep.
  ([#1396](https://github.com/marmot-protocol/mdk/pull/1396))

### Fixed

- Outbound application messages queued during an unsettled convergence pass
  now durably arm their drain and remain visible as runnable or scheduled work,
  preventing accepted sends from being stranded while the group appears idle.
  ([#1403](https://github.com/marmot-protocol/mdk/pull/1403))

- Removed members can rejoin through a fresh Welcome without evicted-era
  snapshots aborting the past-epoch peel probe, and deliveries dropped before
  a delayed Welcome are no longer remembered as seen so relay redelivery can
  catch the new member up.
  ([#1367](https://github.com/marmot-protocol/mdk/pull/1367),
  [#1379](https://github.com/marmot-protocol/mdk/pull/1379))

- Incident replay now recognizes manifest-less NDJSON stream remnants by their
  type discriminator and fails closed instead of accepting a truncated error
  stream as an empty healthy export.
  ([#1140](https://github.com/marmot-protocol/mdk/pull/1140))

- OpenClaw Marmot inbound turns now resolve agent-scoped session stores with the
  routed agent id, and beta message sends bypass the delete-only action adapter
  so they reach durable delivery.
- Runtime catch-up now emits live events and persists transport progress for
  deliveries that completed before a later delivery fails the same relay batch.
  Direct clients receive the applied prefix with the error, and `wn sync`
  includes that prefix in its human and JSON error output. Successful and
  partial JSON output now both report projection-update and epoch-stall
  escalation counts.
- Local-only group deletion now survives account restart and historical relay
  replay. A per-group deletion frontier suppresses projection reconciliation
  until a causally newer chat message arrives, while a durable engine-to-app
  delivery outbox makes that first crossing chat recoverable after a crash and
  does not affect other locally deleted groups.
- Nostr group-sync unsubscribe draining now keeps unresolved relay teardowns
  queued until teardown is confirmed, so cancelling a sync after routing
  state commits retries pending unsubscribes and converges removal metrics
  without double-counting.
- OpenCode harness idle-timeout regression test now keeps the mock child alive
  past the idle deadline so CI load cannot race normal exit with `BackendIdle`.
- Nostr group-subscription sync now registers new routes and telemetry before
  issuing relay REQs, so immediate stored-event replay cannot be dropped as
  unroutable; failed subscriptions roll the staged state back for clean retry.
- Engine fork-detection integration tests now exercise the pinned v1
  five-commit rewind horizon in normal builds instead of overriding
  `max_rewind_commits` to one.
- Group timelines now derive their durable order from authenticated MLS source
  epochs instead of local receive time. State-change rows lead the application
  messages they authorize, pagination/live windows and read markers share that
  order, and delayed catch-up converges to the same sequence on every device.
- Runtime catch-up, key-package maintenance, and every other incremental sync
  seam now execute an armed epoch-gap full-history replay immediately instead of
  waiting for unrelated later relay traffic. Explicit full-history repair also
  consumes a pending replay without issuing the same account-wide query twice.
- Epoch-gap backfill forensic audit rows now continue past `armed` with typed
  `started`, `completed`/`failed`, and optional `deferred` lifecycle evidence
  correlated by `operation_id`, including replay seam, delivery count, transport
  activation outcome, and per-group local epoch before/after observation. In-flight
  arms minted during a replay are queued instead of being overwritten when the
  current attempt fails, and identical deferred evidence is debounced until the
  observable group-epoch state changes.
- KeyPackage NIP-09 deletions now surface privacy-safe per-relay rejection
  categories (for example `blocked` or `auth-required`) instead of repeating a
  generic `relay rejected event` summary, while successful deletions still
  clear only matching local KeyPackage publication metadata after at least one
  relay acknowledgement.
- Hermes Marmot `marmot_history` and `delete_marmot_message` tools now accept
  Hermes ToolRegistry runtime keyword arguments (`task_id`, `session_id`, and
  future dispatch metadata) instead of failing with `TypeError` during gateway
  tool calls.
- Leave-proposal persistence now commits the signed proposal, durable leave
  request, and content-dedup marker atomically, so a storage failure cannot
  strand a same-epoch leave retry without a publishable proposal.
- The Nostr SDK failed-signature regression test now observes EOSE under one
  bounded CI-safe window, avoiding sharded CI flakes without weakening
  failed-event non-emission and non-caching assertions.
- `wn tui` now scrolls the highlighted row into view on the account picker, the
  profile, group-detail, and user-search panes, and the picker popup. Past
  roughly a screenful of rows the highlight fell outside the drawn area, which
  made the selection invisible rather than merely awkward — the marker and the
  highlight are drawn inside each row.

## [0.9.11] - 2026-08-09

### Added

- Hermes Marmot delivery now batches up to 10 ordered local images into one
  encrypted-media application message instead of sending one message per image.
  The adapter pins approved source files before bounded staging, while the
  connector independently enforces the attachment-count and byte limits. Album
  sends apply the caption once, report every durable message id and attachment
  outcome, wait up to 15 minutes for terminal upload completion, and return a
  retryable timeout while cleaning staged files if the connector never finishes.
  Transport retries reuse connector-persisted idempotency so they cannot
  duplicate the album.

- WN Agent releases now include the `wn-pi` terminal-harness connector and
  installer for Linux and macOS. Pi runs in isolated JSON-mode sessions with
  bounded working-directory access, persisted conversation state, streamed
  assistant output, and the same hardened shared connector runtime now used by
  `wn-opencode`.

- Account-open startup is now stage-attributed in app telemetry: engine
  session open, stored-group hydration, the shared startup profile load, and
  the group-read-snapshot capture each get fixed-bucket duration metrics.
  New `just bench-startup` scaling benchmarks separate
  chat-projection readiness from full account-command readiness across
  0/10/100/1000 stored groups.

- Engine session open now uses two-phase hydration: a cheap seed pass reads
  only durable group records (plus a new durable transport-route table) and
  full per-group hydration — MLS load, validation, pending-commit recovery —
  runs per group, on demand from send/ingest/convergence entry points or
  eagerly via the compatibility path. Per-group hydration itself got cheaper:
  one group-record read and one message scan replace the former three record
  reads and four full message-table scans per group. Groups awaiting
  hydration report a new retryable "not hydrated yet" state instead of
  partial data.

- Runtime account opens now defer full group hydration to a background
  pipeline that runs after local readiness in chat-list recency order, so
  cold-start readiness no longer scales with stored group count. Group reads
  issued before a group hydrates wait for exactly that group; mutations and
  catch-ups keep their existing startup deferral order — `start()` returning
  therefore does NOT mean a subsequent send is unblocked: sends issued
  before the initial catch-up completes are queued and replayed in arrival
  order after it, covering any remaining hydration plus catch-up latency.
  MarmotKit surfaces a new retryable `GroupHydrationPending` error, distinct
  from `UnknownGroup`, for the remaining direct-read window.

- After a receive-error transport reconnect, the managed account worker eagerly
  drains every deferred stored group (including more than one hydration batch)
  before resuming steady-state commands, so groups are not left gated until a
  later read or send promotes them individually.

- Repeated epoch-gap backfill stalls now emit a one-time typed escalation event
  and durable forensic record with aggregate attempt and epoch information.
  Successful progress resets the escalation state so a later independent stall
  can be diagnosed separately.

- `marmot-markdown` now recognizes bare `www.example.com/path` text as web
  autolinks. The AST preserves the displayed `www.` source while exposing an
  explicit `Www` autolink kind so renderers can synthesize `https://`
  destinations without a second client-side URL parser.
  
- MarmotKit and the agent connector now acquire a nonblocking, kernel-released
  exclusive lease on their root before opening shared state. MarmotKit exposes
  typed `RuntimeBusy` contention so foreground apps can retry and notification
  extensions can return bounded fallback content instead of creating a second
  stateful writer.

- MarmotKit exposes `groupRoster`, a single lightweight membership projection
  with enriched roster rows, MLS epoch, caller self-membership or eviction
  state, lifecycle state, and a monotonic revision covering MLS epoch plus
  caller membership for cheap membership-screen change detection. Existing
  `groupDetails`, `groupMlsState`, and `groupMembers` remain available for
  compatibility.

- MarmotKit exposes `groupMemberIdsPage`, a bounded identifier-only companion
  read for chat-list consumers. A host can fetch membership for up to 100
  groups in one account-worker command instead of issuing one `groupMembers`
  or `groupRoster` command per chat. The page preserves input order, performs
  no profile enrichment, and fails as a whole when any requested group is
  unknown or quarantined
  ([#1342](https://github.com/marmot-protocol/mdk/pull/1342)).
  
- MarmotKit exposes `downloadProfileImage` for dial-safe fetching of untrusted
  kind:0 profile `picture` URLs (HTTPS-only, proxy-disabled pinned public
  resolution, bounded redirects, and streaming limits) so Android and Swift
  hosts do not maintain a separate SSRF stack for public avatars
  ([#1288](https://github.com/marmot-protocol/mdk/pull/1288)).

- Outbound messages waiting in a group's durable queue are now bounded at 256
  per group. The bound covers every reason a message waits: a group resolving a
  stalled publication, convergence input that has not settled, and messages
  queued while the account is offline. Past the bound a send is refused instead
  of queued without limit — MarmotKit reports the typed `GroupSendQueueFull`
  error, which is deliberately not retried automatically, so a host should tell
  the user the message was not accepted and offer to resend once the group is
  sending again. Nothing already queued is discarded; a slot frees only once its
  message is accepted by a relay.

- Freshly created local identities now publish an explicit empty Nostr contact
  list, giving the first follow update a safe relay-visible baseline without
  weakening anti-clobber handling for imported identities with a missing list.

- The conformance suite now includes a permanent four-participant cross-route
  recovery vector covering simultaneous privileged commits, pairwise and
  observer-side resolution, branch-depth reversal, encrypted-SQLite restart,
  exact canonical agreement, durable input dispositions, and all twelve
  directed application-decryptability probes.

### Fixed

- Group creation now performs member KeyPackage lookup and founding Welcome
  publication with bounded concurrency, includes the initial description in the
  founding MLS state, and returns once the founder projection is locally usable.
  Repairable subscription refresh and broad catch-up continue in the background,
  while privacy-safe stage histograms expose the remaining latency budget. A
  completion-bookkeeping failure for one published Welcome no longer skips the
  remaining recipients: every exposed publish is durably reconciled before the
  first error surfaces, so a restart cannot republish an already-delivered
  Welcome. Inbound membership changes now persist their app-state projection
  (including a fresh join's pending invite) before any route-refresh network
  work, closing a torn-write window where a fast-exiting process could strand
  the durable engine join without its app-state row.

- Existing-group invite commands now return after the required relay
  acknowledgement and durable local refresh instead of waiting for an
  all-account read-side catch-up. Account workers serve group projection reads
  from a fresh local snapshot while detached catch-up runs, so overlapping
  invites keep their immediate reads responsive without suppressing another
  local account's incoming Welcome. Deferred account opens now finish
  live-state projection repair after group hydration, preventing a committed
  overlapping invite from failing worker readiness as not-yet-hydrated. The
  work remains visible in the existing invite-stage telemetry
  ([#1309](https://github.com/marmot-protocol/mdk/pull/1309)).

- Account imports now journal setup progress and resume the exact persisted
  KeyPackage publication after relay failure, cancellation, or restart instead
  of minting a new stable slot. Ambiguous pre-journal state returns the typed,
  consent-gated `AccountSetupRecoveryRequired` flow; setup interruptions also
  have stable JSON recovery codes and repair hints instead of falling through
  to the generic `command_failed` bucket.

- Published NIP-65 and inbox lists containing retired relays no longer prevent
  account activation or remote KeyPackage lookup. The original lists remain
  cached and visible for settings UI, while unsafe endpoints are filtered only
  from runtime routes and configured directory relays provide operational
  fallback without rewriting or republishing the account's list.

- MarmotKit root preparation now works in physical iOS App Group and Android
  application sandboxes while retaining descriptor-relative creation and
  symlink rejection for app-controlled paths. New iOS account secrets use the
  device-only after-first-unlock Keychain policy, and legacy entries migrate
  crash-safely after the next unlocked access so notification extensions and
  background refresh can operate while the device is locked.

- Hermes and OpenClaw now bound automatically attached timeline context to the
  newest eight records and 16 KiB, dropping oldest or individually oversized
  records first. The Hermes one-line installer no longer lets an interactive
  child consume the remainder of `curl | bash`, and its guided sender allowlist
  is collected in one explicit step.

- Account projection storage types now redact encrypted group-image decryption
  and Blossom upload keys from `Debug` output, including nested group
  formatting. The TUI group diagnostics panel no longer retains or renders raw
  group component `data_hex`, so blossom image key material cannot leak through
  diagnostics `Debug` or on-screen lines.
  
- OpenMLS persistence now zeroizes temporary SQLite serialization,
  deserialization, and rollback-snapshot buffers for MLS private keys, epoch and
  message secrets, PSKs, pending group state, application-export state, and
  stored key-package handoffs on success and error paths.
  
- `wn login --nsec-stdin` and `wn account create --nsec-stdin` now keep stdin
  nsecs in a dedicated zeroizing sidecar instead of materializing them into the
  generic `Cli` command tree. Daemon execute frames and `AccountSetupRequest`
  use redacted `Debug`, avoid secret `Clone`, and wipe nsec-bearing request
  framing buffers on the final owned request payload where the implementation
  controls the buffer (`Zeroizing` encode/read paths). Transient allocator or
  `BufReader` copies are not guaranteed wiped. When the daemon app runtime is
  disabled (no `--relay`), account setup skips hosted validation and falls back
  to local `wn` execution while keeping the stdin `nsec` sidecar owned. Uppercase
  `NSEC…` argv identities are rejected at the same early gate as lowercase
  `nsec…`.

- `wn-agent serve` now exits when its control-socket path is removed or
  replaced while the listener is still bound, instead of staying alive with an
  unreachable Unix listener after the final hard link disappears.

- The runtime-start local-readiness regression test now asserts startup-before-
  subscription ordering directly while retaining a bounded hang deadline,
  avoiding false failures when unrelated startup work is delayed under loaded
  `nextest` shards.

- Same-epoch commit races now converge every member onto the same branch. A
  member that had committed from the contested epoch resolved the race through
  pairwise fork recovery and invalidated the losing commit terminally, while
  everyone else resolved it through distributed convergence, where a deeper
  valid branch can win later — so honest members could keep different lineages
  forever and silently lose every application message sent on the other side.
  The pairwise loser is now parked reconsiderable (`ConvergenceDeferred`,
  keyed by its source epoch) so a later convergence pass adopts the same
  branch everywhere, and `fork_resolution` audit rows now record the kept
  incumbent's commit digest so cross-member convergence is provable from
  forensic logs. Because OpenMLS cannot process a device's own Commit from the
  network, confirmation now atomically retains an immutable, commit-addressed
  checkpoint of the canonical MLS/Marmot state. A later reorg can restore that
  exact branch after restart, verify its epoch authenticator, and replay its
  descendants even when an epoch-keyed rollback anchor has been replaced by a
  rival branch. Checkpoints are pruned with the retained rewind horizon.
  Displacing the losing branch is also a single durable transaction now, so an
  interrupted resolution can no longer drop it without a trace.
  ([#1285](https://github.com/marmot-protocol/mdk/pull/1285))

- Locally authored messages now retain authenticated send-time branch
  provenance through stored convergence and restart, preventing an accepted
  own message from being misclassified as undecryptable merely because OpenMLS
  cannot decrypt a sender's own private-message ciphertext during replay.

- Inbound MLS commits now apply the epoch, roster, and capability projections
  atomically with the OpenMLS merge. SQLite transaction boundaries retry
  transient contention without rerunning application closures, pruning scales
  without unbounded bind lists and preserves draft-owning groups, and secure
  deletion retains a durable WAL-truncation intent until physical erasure can
  complete.

- Opaque transport objects that remain unpeelable now have a restart-safe,
  bounded 30-day local residence. Expiry releases local resources without a
  terminal protocol verdict and preserves exact-ID redelivery eligibility if
  missing history later arrives.

- Stored convergence passes whose durable base no longer matches the live tip
  are discarded and reopened at the current epoch instead of halting the group
  as unrecoverable. Eligible non-selected branches and missing-parent inputs
  remain explicitly deferred for reconsideration rather than being
  terminally invalidated.

- The full-cohort release coordinator now fetches only immutable MDK,
  WN Agent, and MarmotKit version tags, so an older local copy of the
  intentionally moving `wn-agent-latest` installer alias no longer blocks a
  release preflight with a tag-clobber error.

- `MarmotApp` now permits only one live in-memory engine session per account
  across direct clients and managed workers. Concurrent opens return the typed
  `AccountSessionBusy` error, and worker reconnect drops the failed session
  before reopening, preventing two engines over one session database from
  staging conflicting epoch work. Failed account reconcile now shuts down every
  worker it spawned before returning, including workers still opening locally,
  so a contended startup does not leave unrelated account session guards held;
  worker lifecycle transactions are serialized so a concurrent reconcile or
  teardown cannot remove workers another successful caller relied on.

- Group state changes settle promptly again when messages are queued for
  sending: a queued ordinary message no longer delays the next convergence
  pass (only an admin group-state change may briefly hold that boundary, as
  the protocol requires), and busy groups are no longer demoted to retry
  backoff while convergence is legitimately still collecting.

- Runtime chat-list and group-state subscriptions now observe group state
  changes (for example a group rename) that a member's own outbound send
  applied by folding retained convergence commits. Previously those events were
  dropped on the send path, so storage showed the new state while live
  subscribers were never notified.

### Security

- NIP-49 encrypted private-key export now zeroizes its normalized passphrase,
  scrypt-derived key, cipher-owned key copy, and plaintext decrypt buffer on
  success and error paths.

### Changed

- Generated simulator failure fixtures now preserve the complete executed
  scenario instead of substituting a diagnostic semantic reduction that may
  reproduce only the failure class. Strict virtual-time coverage also accepts
  either fixed-point quiescence or an exact no-pending-work observation after
  an explicit time advance.

- UniFFI was upgraded from 0.28.3 to 0.29.4. Generated Swift keeps the existing
  Marmot-facing declarations while gaining the generator's current
  `Sendable`/`Error` conformances; the dependency refresh also removes the
  audited `bincode`, `paste`, and `proc-macro-error2` paths and incorporates the
  `nostr` fix for RUSTSEC-2026-0219.

- The bundled SQLCipher stack now uses rusqlite 0.40.1/libsqlite3-sys 0.38.1,
  providing SQLCipher 4.14.0 and SQLite 3.51.3 with SQLite's WAL-reset
  corruption fix. Rust 1.95.0 is the minimum release that supports this
  libsqlite3-sys build; the pinned toolchain moved on to 1.97.1 below.

- The pinned Rust toolchain is now 1.97.1, and the convergence-campaign
  builder image is digest-pinned to the matching `rust:1.97.1-bookworm`.
  Rust 1.97's new `unneeded_wildcard_pattern` clippy lint required removing
  two redundant field bindings in the campaign runner's fault validation.
  ([#1305](https://github.com/marmot-protocol/mdk/pull/1305))

## [0.9.10] - 2026-07-29

### Added

- MarmotKit now exposes streaming, bounded web-of-trust user search. Results
  include typed match attribution and social distance, can include accepted
  group co-members, resolve profiles through each author's NIP-65 write relays,
  and remain in an un-promoted cache so discovering a stranger never creates a
  live directory subscription. Empty personal graphs can optionally fall back
  to configured seed accounts, reported at the explicit off-graph radius 255.
- User discovery now supplements the personal graph with up to 20 ranked
  pubkeys from Vertex's Open Ranking HTTP endpoint, bounded by a five-second
  timeout. Existing graph members are deduplicated before the remaining
  candidates are hydrated through configured relay endpoints. Hosts can
  override or disable the provider at construction time, and discovery batches
  use a dedicated stream trigger rather than reopening completed graph radii.
- MarmotKit clients can retrieve the canonical retired-relay host list and
  batch-classify arbitrary relay endpoints as `allowed`, `retired`, `invalid`,
  or `unsafe`. Classification uses the relay plane's dial-safety policy,
  preserves input order, and returns a normalized endpoint when parsing
  succeeds, allowing NIP-65 and inbox relay screens to flag entries that users
  should remove without exposing transient connection state.
- MarmotKit Markdown documents now preserve a bounded count of authored blank
  lines before blocks across document, block-quote, and list-item containers,
  including through serialization and UniFFI, so clients can render source
  spacing without reparsing message plaintext.
- WN Agent now exposes exact-message and stable cursor-paginated materialized
  timeline reads. OpenClaw and Hermes attach bounded recent history with durable
  message ids to inbound turns and provide a `marmot_history` tool for older or
  exact transcript lookup; complete referenced-message sender and text context
  is preserved, including self-authored OpenClaw reply targets.

### Changed

- Relay bootstrap and policy defaults now use Vertex and no longer use the
  retired `relay.damus.io` or `relay.nostr.band` hosts. Both retired hosts are
  rejected by the same centralized policy applied before outbound relay dials.
- `wn users search` now runs against the live bounded graph, supports opt-in
  radius-2 follows-of-follows traversal, and reports timeout or candidate-cap
  truncation as partial results rather than presenting a short list as
  complete. Daemon-hosted searches include eligible group co-members.

### Fixed

- Pending sends are retained while account transport activation is still in
  progress instead of being discarded before the relay plane becomes ready.
- Relay notification forwarding is supervised and recovered after unexpected
  receiver termination, preventing inbound delivery from silently stopping.
- Importing an identity no longer leaves an orphaned Keychain secret when
  account-home creation fails.

## [0.9.9] - 2026-07-28

### Added

- MarmotKit now supports durable, device-local chat pinning. Chat-list rows
  expose normalized pin state and position, new commands pin, unpin, and
  transactionally replace the complete pinned order, and chat-list
  subscriptions publish atomic snapshots when pin order changes.
- MDK now implements lifecycle-v1 terminal group disbanding. Current-profile
  groups can durably request and converge on an authenticated disband Commit,
  transactionally erase live MLS state, retain a terminal tombstone and local
  history, block later group activity, recover safely after restart, and expose
  lifecycle, request, support, and management state through MarmotKit.
- WN Agent inbound delivery now carries structured actor, message, media, reply,
  edit, delete, and reaction context. Durable mutation events are normalized,
  deduplicated, privacy-filtered, and delivered through the native OpenClaw and
  Hermes context surfaces; OpenCode decodes the new schema while intentionally
  ignoring ambient mutations.

### Changed

- The `marmot.agent-control.v2` inbound schema replaces the former flat message
  shape. This is the final unversioned wire break: deploy the `0.9.9` WN Agent,
  Hermes plugin, OpenClaw plugin, and OpenCode harness as one cohort. Future
  breaking changes require a new protocol label or explicit negotiation.
- Chat-list consumers must handle the new snapshot and pin-order subscription
  cases and the required pin fields. Group consumers gain terminal lifecycle
  and disband-request fields, typed disband errors, and disband commands.
- The supported integration baselines are now Hermes Agent 0.19.0 and OpenClaw
  2026.7.1. Release installers validate an existing host but never install or
  upgrade Hermes or OpenClaw.

### Fixed

- WN Agent now preserves ambient edits, deletes, and reactions that arrive
  while an agent turn is already in flight, so the bounded context is attached
  to the next triggering message instead of being lost when the current turn
  finishes.

## [0.9.8] - 2026-07-27

### Added

- MarmotKit now exposes an engine-owned, per-account disappearing-message
  retention sweep with a caller-supplied Unix-millisecond clock. The sweep
  preserves the Android background policy's current-timer gating, five-second
  skew tolerance, bounded timeline pagination, and unread-received deferral;
  returns stable per-group prune, deferral, and privacy-safe failure outcomes;
  and includes pruned media ciphertext hashes for host cache eviction.
- MarmotKit timeline records now expose the authenticated `source_epoch` plus
  the exact pinned `retention_seconds` and `retention_expires_at` decision for
  each message. Legacy rows remain distinguishable from explicitly disabled
  retention, and overflow-safe unbounded retention is not recomputed by hosts.
- MarmotKit chat-list rows now expose durable semantic conversation/activity
  timestamps, a manual-unread reminder, effective timed/indefinite MDK mute
  state, current direct/group classification, bounded latest-message attachment
  kind/count, and exact latest-message delivery state. New commands set/clear
  manual unread and read/set/clear MDK chat mute state; chat-list subscriptions
  publish these changes, including automatic finite-mute expiry. Manual unread
  remains separate from the monotonic message read marker, MDK mute remains
  separate from host notification modes such as all/mentions/nothing, and no
  wire protocol changes are involved.
- The Hermes and OpenClaw release installers can now securely import an existing
  Nostr identity from an owner-only file, optionally pin it to an expected npub,
  and bootstrap that exact account without creating a replacement identity.
  Interactive installs also provide a masked `/dev/tty` identity prompt.
- MarmotKit now exposes the durable pending leave intent, so a cold launch can
  rediscover a leave whose request has not resolved yet — including one whose
  publish failed. `ChatListRowFfi`, `AppGroupRecordFfi`, and
  `GroupManagementStateFfi` carry `leave_request_pending` plus
  `leave_requested_at_ms` (always equal to `leave_requested_at_ms != null`),
  derived at read time from the engine-owned `cgka_leave_requests` rows rather
  than a denormalized projection column, so the value cannot go stale when the
  engine clears a request without notifying the app layer. The flag is
  orthogonal to `self_membership`, which records the locally classified
  departure: `Left` is written as soon as the SelfRemove proposal publishes, so
  a pending request and `Left` routinely coexist while the group waits for a
  member to commit the removal. `GroupManagementStateFfi.can_leave` is now
  `false` while a leave is pending, and a repeat leave returns the new
  `MarmotKitError::LeaveAlreadyRequested` instead of an opaque runtime error.
  A failed leave now also publishes a group-state update, so subscribers see the
  pending flag without waiting for an unrelated refresh. `chats list --json` /
  `chat_list_row` rows gain a matching `leave_requested_at_ms` field; no other
  JSON response shapes changed.
- TUI: the daemon auto-starts at launch when it is down and the TUI holds a relay source to give it (the
  `--discovery-relays`/`--default-account-relays` passthrough flags, a global `--relay`, or `WN_RELAY`) — exactly as
  `/daemon start` would, but off the event loop, since `wn daemon start` blocks up to five seconds on its readiness
  poll. The status line shows `starting daemon...` and then the outcome, the status-bar dot flips green when the start
  lands, and the daemon-backed live subscriptions attach without any manual action. Without a relay source no start is
  attempted (it would fail requiring a relay URL): one honest status says so and the login/main flow continues degraded
  exactly as before. Deliberate divergence from the retired reference client, which killed its auto-started daemon on
  exit: the TUI never stops the daemon, because other `wn` commands share it — stop it explicitly with `/daemon stop`.
- TUI: `f`/`x` on a highlighted user-search result follow/unfollow that user directly — the same key letters as the
  Profile screen's `f`/`x`, but acting directly on the highlighted result (Profile's go through popups) instead of a
  round-trip through the Profile screen with a pasted pubkey. Both run
  `follows add`/`follows remove` on the background worker with in-flight feedback, and the outcome folds into a
  per-row `[following]` badge. Rows an account already follows are badged up front from a `follows list` snapshot (one
  local directory read per search, not a `follows check` per row). A fold whose search screen was left, whose acting
  account was switched, or whose user is no longer among the results is dropped rather than badging the wrong row; the
  results-focus hints line and the help card name the new keys.
- TUI: inbound media renders inline in the message pane. Image attachments are downloaded and decoded off the event
  loop (a worker thread runs `wn media download <group> <plaintext-hash> --output <cache path>` and the `image`
  decode, delivering the result over an `mpsc` channel drained on tick) and drawn via `ratatui-image` as cell-exact
  half-block glyphs (`▀` colored cells) on any image-capable terminal. The fidelity choice is deliberate: half-blocks
  are ordinary colored cells rather than a native pixel image (iTerm2/Kitty/Sixel), so an image is bounded strictly to
  its reserved block and can never overdraw a neighboring message or leave a terminal-side artifact behind on scroll.
  Placeholders walk `[img name]` -> `[downloading name...]` -> `[loading name...]` -> the image, or
  `[name failed: err]`, and stay `[img name]` on a terminal with no image capability. `o` opens the selected message's
  image full-size in a dismiss-on-any-key viewer, drawn with the terminal's native pixel protocol when it has one and
  the same cell-exact rendering otherwise. Decrypted media is held in memory only; the downloaded artifact is removed
  right after decode rather than cached on disk. No JSON response shapes changed (the existing `media download --json`
  `output_path` is passed via `--output`).

### Changed

- `Marmot.start()` now returns when persisted account sessions and projections
  are locally ready. Relay activation, subscriptions, directory sync, and
  initial catch-up continue asynchronously; local reads remain available while
  mutating commands are deferred and replayed in order. New privacy-safe host
  performance telemetry separates local-ready and network-ready timing.
- A leave request that already covers the current epoch is now reported as
  `EngineError::LeaveAlreadyRequested` instead of
  `EngineError::InvalidTransition`, which is documented as indicating an engine
  bug and was flattened to an opaque error at the UniFFI boundary. A user
  double-tapping Leave is routine input, and the classification is made inside
  the engine — under the same lock as the durable read and write — so concurrent
  leaves cannot race past a caller-side precheck and lose the reason. Forensic
  audit records and conformance observations for this case change from
  `invalid_transition` to `leave_already_requested`.
- TUI polish bundle: `Esc` on the main view is now spatial back (Composer → Messages → Chats, a no-op from Chats)
  after the armed-interaction clear, and never destroys a hand-typed draft. The messages-pane row highlight renders
  when that pane holds focus or while an interaction is armed — arming `/react`/`/reply`/`/delete` moves focus to the
  composer, but the target row stays lit so you can see what the action is aimed at; a flick-through preview (focus on
  the chat list with nothing armed) still shows no stray highlight. The chat sidebar shrinks to at
  most a third of the width on narrow terminals (was a fixed 36 columns). Color roles are split: cyan for
  chrome/labels/focused borders/selected markers, green reserved strictly for your own messages and the
  daemon-connection dot; the unread badge stays yellow. The login screen centers its brand/menu block as a focused
  card.
- TUI: loading and empty states are now centered and color-coded — yellow while a load is in flight
  (`loading messages...`, `searching...`, and the group-detail/profile/relay-health screen loads), dark gray when
  genuinely empty (`no chats yet`, `no messages yet`). The messages pane distinguishes its three cases: no chat loaded
  ("select a chat to start messaging"), a load in flight, and a loaded-but-empty chat.
- TUI: popups are now sized to their content in cells and centered exactly, instead of always covering 70% of the
  screen — a short confirmation is a small box, not a full panel. Confirmation bodies render yellow, the irreversible
  typed-token logout body renders red, the title shows as a cyan-bold ` Title ` on the cyan border, and the hint row is
  centered at the bottom. Every popup's key/paste modality and purpose is unchanged (styling and geometry only); the
  image viewer keeps its aspect-fit 80%×80% card.
- TUI: the hints bar now renders each key as a keycap (bold white text on a dark-gray block) followed by a dim label,
  instead of one uniform gray string. The armed-interaction hint keeps its priority over the keymap while a
  `/react`/`/reply`/`/delete` prefill is held, and boxes its `Enter`/`Esc` key references the same way. Popup hint rows
  color the bracketed `[key]` cyan with a gray description.
- TUI: the bottom status bar is now a full-width bar with a green ● / red ○ daemon-connection dot, the account display
  name styled distinctly from its shortened npub, gray `│` separators, and hide-when-zero badges — the unread count
  (yellow) only shows when nonzero instead of a permanent `0 unread`. Our last-action/error status segment is kept as a
  trailing bar segment, truncated to fit. Existing redactions (terminal-safe account label and status, no relay URLs)
  are unchanged.
- TUI: user-initiated actions no longer freeze the interface for a `wn` subprocess round-trip. Sending a message,
  replying, reacting/unreacting, deleting, opening a chat, searching users, opening group detail, and listing invites
  now run on a dedicated background worker and fold their result back into the view on the next frame, so typing,
  scrolling, and input stay responsive while the command runs. The ambient chat-list re-read that a notification for a
  non-selected chat triggers runs on that same worker (behind any queued mutations, so a re-read reflects a send that
  preceded it), so a notification burst never blocks key handling either. Each shows honest in-flight feedback
  (`sending...`, `loading chat...`, `searching...`, `loading invites...`, `loading group detail...`, and a
  `loading chat...` placeholder in the message pane) and reports the outcome when it lands. User-initiated mutations
  keep their submission order (a single worker drains a FIFO queue), optimistic send rows keep their by-id upsert
  semantics, and a result whose target the user has already moved past — an open-chat load for a chat they left, a
  search whose query changed, an invites list or a chat re-list whose account changed — is dropped instead of
  clobbering the current view. A same-chat reload merges its page by id rather than replacing, so a live subscription
  insert during the load window survives. Failures are still caught to the status line and never tear down the session.
  Genuinely modal or rare flows (login/create-identity, logout, daemon start/stop, popup submits such as
  rename/add-member/follow, profile, relay health, and stream compose) stay synchronous. No JSON response shapes
  changed.
- TUI: `j`/`k` in the chat list now live-previews the highlighted conversation while focus stays on the list
  (flick-through browsing). The preview is debounced to ~150ms of quiet after the last movement, so racing through the
  list loads only the chat you settle on rather than one load per row; a preview superseded by further movement is
  dropped, and it marks the previewed chat read the same way opening it does (it is on screen — matching the reference
  client's select-clears-unread precedent). The composer's send target follows the previewed chat (WYSIWYG), and the
  messages-pane title now names the loaded chat (terminal-safe, shortened, falling back to "Messages"), keeping the
  `[N older | M newer]` overflow annotation alongside — so the pane always shows which conversation you are reading and
  sending to, whether it was opened or previewed. `Enter` is unchanged — it opens the highlighted chat and moves focus
  to the message pane, cancelling any pending preview; opening the chat already settled in the pane is a focus move
  only (no redundant reload). No JSON response shapes changed.
- TUI: inline images are no longer pixelated, and `o` now shows the actual image on pixel-capable terminals. Inline
  previews stay cell-exact half-blocks but downscale through a proper resampling filter (Lanczos3) instead of
  `ratatui-image`'s nearest-neighbor default, so the 8-row preview reads as a legible thumbnail. On a terminal whose
  startup capability query reported a real pixel protocol, the `o` full-size viewer draws the image with that native
  protocol (inside an iTerm2 session the misdetected kitty answer is overridden to iTerm2's own inline-image
  protocol); every popup close now forces a full terminal clear and repaint so a terminal-side image can never linger
  after dismissal. Decoded images are capped to a 2100x1400 fit box at decode time — a general memory bound on every
  decode, so neither the inline preview nor any retained copy ever holds an unbounded camera-photo pixel buffer.
  Separately, viewer pixels are retained in memory only: at most four viewer copies are kept (oldest evicted first,
  worst case ~47 MB), so the decrypted download artifact is still removed right after decode and nothing is written
  back to disk. That ~47 MB bounds the viewer pool only. The inline image maps are decode-capped per image but not
  bounded in aggregate: every image scrolled past keeps one decode-capped protocol (at most ~11.8 MB) alive for the
  life of the session, so the session ceiling is ~47 MB plus that per-image cost times the images ever rendered, not
  ~47 MB flat. LRU-bounding that inline retention needs re-download support (status un-tracking plus re-entrant
  downloads) and is a deliberate follow-up, not this change. The Lanczos3 downscale runs synchronously on the render
  thread and is cached per target size, so
  scrolling never re-resizes; changing the terminal width does re-resize every visible image on that one frame, an
  accepted cost of the sharper preview. Halfblock-only terminals, and evicted images, keep the cell-exact viewer popup.
- TUI: unread badges are now runtime-backed instead of counted in the TUI. Each chat row's badge and the status
  bar's `{u} unread` total derive from the `chats list` projection (`unread_count`), so they survive a TUI restart;
  the TUI-local unread tally and its plain-`messages subscribe`-feed counting are gone (that feed now serves only
  QUIC stream previews). Chat rows gained a wn-tui-style last-message preview line (sender plus truncated text, dark
  gray; group-system rows render their summary, deleted rows a tombstone), and the chat list orders by last activity
  (`last_message.timeline_at` descending; equal-activity chats keep the `chats list` order). Opening a chat clears
  its badge immediately by calling `chats mark-read` and folding the returned projection (a failed mark-read leaves
  the badge untouched and surfaces on the status line — never zeroed locally). Live badge/preview deltas for the open
  chat ride the `messages timeline subscribe` feed's `chat_list_row`; for other chats the TUI consumes
  `notifications subscribe` and, on a NewMessage for a non-selected chat, does one debounced `chats list` re-read per
  tick (notification events deduplicated by `notification_key`), run on the background worker rather than the event
  loop. Group-invite notifications surface as a status-line notice. Background re-lists and reorders keep the
  highlighted chat selected by group id. No JSON response shapes changed.

### Security

- `wn-agent import-identity` keeps secret material out of argv, environment,
  output, and bootstrap/config artifacts; rejects symlinked, shared, or
  non-regular credential files; verifies the expected public identity before
  persistence; and makes duplicate or interrupted imports recoverable.

### Fixed

- OpenClaw inbound agent replies now travel through the registered message
  adapter and are durably routed back to the source Marmot channel with reply
  threading and idempotent retry. Inbound live previews are temporarily
  final-only so durable delivery has a single owner.
- Hermes setup now uses persisted gateway configuration for readiness, installs
  the Marmot sender-authorization policy without losing rollback metadata, and
  rejects ambiguous environment-only dry runs. Hermes and OpenClaw also detect
  existing account profiles before onboarding instead of overwriting them when
  relay lookup succeeds.
- Hermes streaming previews now recognize and remove Markdown-balancing
  backticks that Hermes appends after its streaming cursor, preserving the
  append-only preview transcript instead of misclassifying the update as a
  durable final.
- TUI chat ordering now follows the durable `activity_sort_at` anchor exposed on
  `chats list`/`subscribe`/`mark-read` rows (and timeline `chat_list_row`
  updates) instead of re-sorting by `last_message.timeline_at`, so all-pruned
  chats keep their storage position. Equal-activity rows tie-break on ascending
  `group_id`, matching storage.
- TUI: main-view keyboard accelerators now fire only on a plain keypress and ignore `Ctrl`/`Alt` chords. Previously
  `Ctrl-U` in the message pane matched the bare `u` (unreact) accelerator and published an unconfirmed reaction
  removal, and `Ctrl-Q` quit through the bare `q` accelerator. The whole accelerator family (`r`/`u`/`d`/`R`/`o`/`i`
  and `g`/`G` in the message pane, `q`/`A`/`s`/`p`/`h`/`I` and `j`/`k` list navigation elsewhere) is now guarded, while
  `Ctrl-U` stays the composer kill-line and `Ctrl-C` still quits. `Shift` is still tolerated, so the uppercase
  accelerators keep working under the kitty keyboard protocol. No JSON response shapes changed.
- TUI: logging out now reports the outcome faithfully when the follow-up account-list reload fails. Previously a reload
  failure after a successful, irreversible wipe was reported with an `error:` prefix while the removed account and its
  stale subscriptions lingered on screen. The logout is now reported as done and the status names `/refresh` to retry
  the reload; a failure of the wipe itself is still reported as an error. No JSON response shapes changed.
- TUI: a message-interaction command typed with a leading space now shows the armed-interaction hint and can be
  cleared with `Esc`, matching how it submits. `parse_slash_command` already trims the composer text, so `/react`,
  `/reply`, and `/delete` submit even with surrounding whitespace; the armed hint and the `Esc` escape hatch now trim
  the same way instead of treating a space-prefixed command as an invisible, un-clearable armed state. Plain text with
  a leading space is still a hand-typed draft and is preserved by `Esc`. No JSON response shapes changed.

## [0.9.7] - 2026-07-26

### Fixed

- Agent text-stream QUIC starts now accept zero broker candidates for durable
  final-message fallback, validate complete candidate values against the
  adopted 512-byte authority rules, preserve ordered candidate failover, and
  durably reserve encrypted publisher sequences so repeated `stream send`,
  reconnect, or daemon reuse cannot restart at sequence 1 for one start.
  Zero-candidate daemon compose returns a `streaming` payload with
  `candidate: ""` for TUI and script consumers instead of failing the start.
- KeyPackage deletion during sign-out, wipe, and explicit deletion now uses one
  scoped, account-bound relay connection set for the complete batch instead of
  cold-connecting a throwaway client for every deletion event. Relay
  acknowledgement and local-cache removal remain tracked per event.
- The Hermes plugin now maps explicitly non-final assistant commentary to
  durable kind-1201 agent activity while retaining kind-9 delivery for final
  answers and compatibility with Hermes versions that do not yet provide
  delivery metadata.

### Security

- Updated `quinn-proto` and `crossbeam-epoch` to patched releases, clearing the
  active RustSec vulnerabilities in the QUIC and OpenMLS dependency paths.
  Also removed the remaining unsoundness and yanked-package findings without
  adding audit ignores; unmaintained-only dependencies remain tracked in
  issue #1116.

## [0.9.6] - 2026-07-26

### Added

- MarmotKit now exposes account-signed public profile-image uploads to Blossom,
  with validated raster content and returned HTTPS URLs.
- MarmotKit profile metadata now includes an optional `banner` field while
  preserving the existing banner when partial updates omit it.

### Fixed

- `keys list` now reports every durably device-owned KeyPackage, including
  retained private material, and merges relay visibility without losing
  distinct relay event ids.
- MarmotKit key-package ownership now reflects durable, Welcome-usable private
  material across manual publication, automatic maintenance, and runtime
  restarts; matching relay events merge with their local record.

## [0.9.5] - 2026-07-25

### Changed

- TUI: `a` on a user-search result now picks which chat the found user is added to. It opens a group picker over the
  loaded chats list (`j`/`k` move, `Enter` picks, `Esc` closes without side effects), one row per chat in the list's
  order with the open chat preselected when one is loaded; `Enter` then opens the same confirm popup that guards the
  add (`groups add-members`), naming both the user and the chosen chat. With no chats a status notice explains and
  points at `c` (start a new chat with the found user). Previously the action targeted only the open chat and errored
  without one. No JSON response shapes changed.
- TUI: made the armed message-interaction state durable and guarded reaction content, fixing a field report where a
  user armed `/react` (via `r`), did not register the prefill, typed a whole message, and published his prose as a
  reaction. While the composer begins with `/react`, `/reply`, or `/delete`, the hints line now shows a persistent
  hint recomputed each frame from the composer text and the selected row — `reacting to <sender>: <preview> — Enter
  sends the reaction, Esc clears` — instead of a one-shot status a later event could overwrite. `Esc` clears an armed
  interaction prefill (pristine or edited) as that escape hatch, while leaving a hand-typed draft intact; `Ctrl-U` is
  the readline kill-line that clears the whole composer whatever it holds (armed prefill or hand-typed draft) and also
  clears the masked nsec-entry field, so the idle composer hint reads `Enter send  Ctrl-U clear`. `/react` accepts
  only one emoji — exactly one grapheme cluster carrying a non-ASCII scalar (real emoji, including ZWJ families, skin
  tones, flags, and keycaps), or the NIP-25 `+`/`-` sentinels — and refuses anything else (multi-word prose,
  plain-ASCII tokens, and non-Latin or accented words like `café`, `你好吗`, and `привет`) with `reactions are a single
  emoji (Enter sends the default +); Esc clears`. The `messages react` CLI command stays protocol-faithful and is
  unchanged. No JSON response shapes changed.
- TUI: `R` on the selected message replies to it. It prefills `/reply` followed by a space in the composer
  (draft-protected like the `r`
  and `d` accelerators) and names the reply target on the status line; you type the reply and `Enter` sends it. Also
  available as the `/reply <text>` slash command. The target resolves at submit against the selected row (a clear
  status-line error when nothing is selected), the send runs `messages send --group <loaded-group> --reply-to
  <selected-message-id> <text>` with `--reply-to` before the text as the guard requires, and the sent reply upserts
  optimistically without a list reload.
- TUI: added three full-view screens reached from the chat list — user search (`s` or `/users [query]`), your own
  profile (`p`), and relay health (`h`) — each a one-shot load that returns to the main view on `Esc`. User search runs
  `users search` (default radius `0..2`) over the cached follow graph; its two-region screen types the query in query
  focus (`Enter` runs it) and navigates results in results focus, where `Enter` opens a profile card (`users show`),
  `c` starts a new chat, and `a` adds the user to an existing chat (via the group picker described above) — both
  return to the main view on the affected chat on success. Profile shows your
  `profile show` fields (picture URL as literal text — no avatar fetch) and `follows list`; editing a field publishes
  only that field via `profile update --<field>`, `f` follows (`follows add`) and `x` unfollows (`follows remove`), and
  there is no nsec export. Relay health renders the redacted `relay-stats` snapshot — health summary, counters,
  delivery spread with histogram p50/p99, sync timing, and per-relay first-deliverer/timing rows keyed by an opaque
  device-local index — with no relay URLs shown (privacy decision); `r` refreshes and `j`/`k` scroll. The popup system
  gained profile-field-edit, follow-by-pubkey, new-chat-name, unfollow, and add-to-chat purposes; help and the hints
  lines cover the new screens. No JSON response shapes changed.
- TUI: added a modal popup system and a group-detail screen. One `Option<Popup>` captures every key while open
  (the screen behind it is inert), with text-entry, confirm, list-picker, and dismiss-on-any-key card variants; the
  help overlay became a card, which fixes `q` under help quitting the app. `g` on the selected chat opens a
  group-detail screen showing members (with admin and `(you)` badges), relays, and name/description loaded on entry
  from `groups members`/`groups admins`/`groups relays`/`groups show`; from it `A` adds a member (`groups
  add-members`), `x` removes one (`groups remove-members`), `P` promotes to admin (`groups promote`), `R` renames the
  group (`groups rename`), and `L` leaves (`groups leave`) — an admin is blocked from leaving with a "Cannot Leave
  Group" info card (sole-admin vs step-down message) while a non-admin gets a confirm, and `?` shows the help card.
  `I` (from the chat list or group detail) opens a pending-invites picker over `groups invites`, accepting
  (`groups accept`) or declining (`groups decline`) in place; the picker stays open across actions and closes only
  once no invites remain, and accepting from the group-detail screen returns to the main view. The group-invite
  status notice now prompts `I`. No JSON response shapes changed.
- WN Agent control clients and the connector now speak the incompatible `marmot.agent-control.v2` protocol.
  `stream_begin` returns a random per-stream bearer capability that every later stream operation must present; exact
  request-id retries return the original begin receipt, and stream-id collisions no longer replace active sessions.
- WN Agent documentation and command help now state that a configured control token replaces peer-UID authorization
  and grants the full API for every hosted account. Separate trust domains require separate connector instances.
- TUI: adopted a chat-first shell. A screen model replaces the fixed four-pane dashboard: a login/account-select
  screen (create identity, nsec login, or pick from several accounts) opens when there is no single obvious account,
  and the main view is the chat list plus the message timeline plus the composer, with the reclaimed space going to
  the chat/messages row. The 12-row status panel and 3-row header collapse into a one-line status bar
  (`{account} · daemon {on|off} · {n} chats · {u} unread · {latest status}`) and a per-focus hints line. Default
  focus is the chat list, so `j`/`k` works immediately; `Enter` opens a chat and focuses the messages pane; `A`
  reopens the account picker. Group MLS/component diagnostics move behind a new `/diagnostics` slash command that
  toggles a diagnostics panel above the composer. An explicit `--account`/`WN_ACCOUNT` selection that resolves to a
  loaded account opens the main view directly, even when several accounts exist. No JSON response shapes changed.
- TUI: the messages pane now renders the materialized message timeline (`messages timeline list` /
  `messages timeline subscribe`) with reactions, reply context, deletion tombstones, and `[img name]`/`[file name]`
  media placeholders. Scrolling uses a
  message-offset model — `j`/`k` select, `G`/`g` jump to newest/oldest, `PageUp`/`PageDown` page, and scrolling past
  the oldest loaded message pages in older history; incoming messages hold your position unless you are pinned to the
  bottom. Timestamps render in local wall-clock time. No JSON response shapes changed.
- TUI: rewrote the composer with a cursor-editing input. `Left`/`Right`/`Home`/`End` move the cursor,
  `Backspace`/`Delete` remove a character, and mid-string edits keep multi-byte characters intact. `Enter` still
  submits and there is no keyboard newline; multi-line content arrives only by paste (bracketed paste keeps its
  newlines). The composer auto-grows with its wrapped content up to 8 rows, taking the space from the messages pane.
  The login nsec-entry field reuses this input's masked mode. No JSON response shapes changed.
- TUI: unread badges are now runtime-backed instead of counted in the TUI. Each chat row's badge and the status
  bar's `{u} unread` total derive from the `chats list` projection (`unread_count`), so they survive a TUI restart;
  the TUI-local unread tally and its plain-`messages subscribe`-feed counting are gone (that feed now serves only
  QUIC stream previews). Chat rows gained a wn-tui-style last-message preview line (sender plus truncated text, dark
  gray; group-system rows render their summary, deleted rows a tombstone), and the chat list orders by last activity
  (`last_message.timeline_at` descending; equal-activity chats keep the `chats list` order). Opening a chat clears
  its badge immediately by calling `chats mark-read` and folding the returned projection (a failed mark-read leaves
  the badge untouched and surfaces on the status line — never zeroed locally). Live badge/preview deltas for the open
  chat ride the `messages timeline subscribe` feed's `chat_list_row`; for other chats the TUI consumes
  `notifications subscribe` and, on a NewMessage for a non-selected chat, does one debounced `chats list` re-read per
  tick (notification events deduplicated by `notification_key`). Group-invite notifications surface as a status-line
  notice. Background re-lists and reorders keep the highlighted chat selected by group id. No JSON response shapes
  changed.

### Added

- Durable KeyPackage and group self-update maintenance. KeyPackages now rotate under one stable kind-30443 `d` slot
  with exact signed-event retry, persisted lifetime/refresh/retry state, consumed-key retention until replacement
  acknowledgement, and no routine kind-5 deletion. New `keys maintenance-status` and `groups maintenance-status`,
  `schedule-self-update`, `maintenance-policy`, `pause-maintenance`, `resume-maintenance`, and `run-maintenance`
  commands expose the lifecycle. New groups are periodically enrolled by default; existing groups remain manual-only.
  Successful application-send JSON now includes `maintenance_disposition` without blocking sends while post-join
  rotation is pending. ([#1103](https://github.com/marmot-protocol/mdk/pull/1103))
- TUI: `/logout` removes the currently selected account. `wn logout` is destructive — it permanently erases the
  account's local data (messages, group membership, and MLS state) from this device and, for a local-signing account,
  deletes its signing key too — so the confirmation scales to the consequence. A local-signing logout is irreversible,
  so it requires typing the literal word `logout` and pressing `Enter`; an empty or mismatched entry keeps the popup
  open (so the wipe is never reachable by a stray Enter-then-Enter) and `Esc` cancels. A public-only account is
  re-addable and keeps the lighter `y`/`Enter` confirm (`n` or `Esc` cancels). The confirmation body states the
  consequences plainly, never softens the wording, tailors the irreversibility line to the account type (a public-only
  account has no key to erase), and always shows the account npub so it is unambiguous which account is destroyed. On
  confirmation the command runs, the account list reloads, and the TUI lands on a remaining account or drops back to the
  login menu when the last account is removed — never left pointing at a removed account or a stale subscription. Listed
  in the in-app help card and slash-command suggestions. No JSON response shapes changed.
- TUI: inbound media renders inline in the message pane. Image attachments are downloaded and decoded off the event
  loop (a worker thread runs `wn media download <group> <plaintext-hash> --output <cache path>` and the `image`
  decode, delivering the result over an `mpsc` channel drained on tick) and drawn via `ratatui-image` as cell-exact
  half-block glyphs (`▀` colored cells) on any image-capable terminal. The fidelity choice is deliberate: half-blocks
  are ordinary colored cells rather than a native pixel image (iTerm2/Kitty/Sixel), so an image is bounded strictly to
  its reserved block and can never overdraw a neighboring message or leave a terminal-side artifact behind on scroll.
  Placeholders walk `[img name]` -> `[downloading name...]` -> `[loading name...]` -> the image, or
  `[name failed: err]`, and stay `[img name]` on a terminal with no image capability. `o` opens the selected message's
  image full-size (same cell-exact rendering) in a dismiss-on-any-key viewer. Decrypted files cache under the TUI home
  in `tui-media-cache/`. No JSON response shapes changed (the existing `media download --json` `output_path` is passed
  via `--output`).
- TUI: message interactions on the selected message. New `/react [emoji]` (default `+`), `/unreact`, `/delete`, and
  `/retry <event-id>` slash commands call the real `messages react|unreact|delete|retry` commands; keyboard
  accelerators `r` (prefills `/react` followed by a space), `u` (removes your reaction immediately), and `d`
  (prefills `/delete`) drive
  them from the messages pane. Reaction and deletion results fold in from the timeline projection, so the list is not
  reloaded on success. `/delete` is refused for messages you did not send, and `/retry` takes an event id rather than
  acting on the selection because timeline rows carry no per-message failed-send state. No JSON response shapes
  changed.
- Markdown autolinks now carry a renderer-facing destination classification across Rust and MarmotKit surfaces. The
  original destination is preserved, while web, contact, app, public Nostr, relative, unknown, dangerous, and
  sensitive targets are distinguished for client policy.
- Explicit Markdown links and images now carry the same destination classification, including reference-style links,
  so clients can independently decide whether to navigate to or fetch an untrusted target.
- `wn tui` gained optional `--discovery-relays` and `--default-account-relays` flags (comma-separated, matching
  `wn daemon start`). They are forwarded to the `daemon start` child and to `create-identity`/`login` account setup
  so a first run with no relay configuration can supply relays without dead-ending. Flag passthrough only; no JSON
  response shapes changed.
- `wn messages send` (and the older `wn message send`) accept `--reply-to <message-id>` to send the text as a reply to
  an existing message. The reply carries the same `q`/`e` reference tags other Marmot clients produce, so recipients'
  timelines parse it into `reply_to_message_id` with a hydrated `reply_preview`. `--reply-to` is additive input only:
  the JSON response shape is unchanged, pass the group with `--group` when replying, and a reply to a not-yet-synced
  parent is still sent (its preview hydrates when the parent arrives). No new runtime API was needed; the CLI routes
  reply sends through the existing `MarmotAppRuntime::reply_to_message`. Because the trailing message text is
  hyphen-tolerant, a `--reply-to` placed *after* the text (either spelling: `--reply-to <id>` or `--reply-to=<id>`) is
  read as literal text; rather than silently sending that stray flag as part of the body, the send now fails loudly with
  error code `reply_to_after_message_text` (put `--reply-to` before the text with `--group`). Tradeoff: the guard
  rejects any message whose text contains a bare `--reply-to` or `--reply-to=<id>` token anywhere (e.g.
  `hello --reply-to friend`), so such text can no longer be sent this way.
- `chats list`, `chats list-archived`, and the `chats subscribe`/`subscribe-archived` feeds now project the runtime's
  durable per-chat state onto each chat row as additive JSON keys, so a chat list can render unread badges and a
  last-message preview without a second query. New keys: `unread_count` (number), `has_unread` (bool), `last_message`
  (`{ message_id_hex, sender, sender_display_name, plaintext, kind, timeline_at, deleted }` or `null`),
  `last_read_message_id_hex` (string or `null`), and `last_read_timeline_at` (number or `null`). The names and the
  `last_message` shape match the `chat_list_row` object already emitted on the `messages timeline subscribe` feed so
  the two feeds agree; a chat with no messages or reads yet reports empty defaults (`0`/`false`/`null`) rather than
  omitting the keys. All existing chat-row keys are unchanged.
- `chats mark-read <group-hex> [<message-id-hex>]` advances a chat's read marker and clears its unread count, giving the
  chat-list projection a CLI read path (previously unread cleared only when the account itself sent into the chat). With
  no message id it marks the newest message read (the "clear on chat open" case); with an explicit message id it marks
  read up to that message. The read marker is a forward-only high-water mark, so marking an older message leaves newer
  ones unread and re-marking never moves it backward; a chat with no messages is a no-op success. The JSON response
  carries `account_id`, `npub`, `group_id`, and the refreshed projection as the same five keys the chat rows expose
  (`unread_count`, `has_unread`, `last_message`, `last_read_message_id_hex`, `last_read_timeline_at`).
### Fixed

- `wn relays add/remove --type nip65` now round-trips the complete directional NIP-65 list instead of deleting
  read-only relays or flattening existing role markers. Relay-list JSON adds `read_relays` and `write_relays` alongside
  the existing write-target `relays` view.
- Release builds now fail app startup with a clear error when `WN_DEV_SETTLEMENT_QUIESCENCE_MS` is set instead of
  allowing it to override the protocol-pinned convergence window. Debug builds retain the override for local
  development and integration tests.
- `wnd` streaming subscription responses now have a 15-second whole-frame write deadline, including socket flush, so
  a client that stops reading cannot retain a connection permit indefinitely.
- `wnd` one-shot responses now apply the same deadline across write, flush, and socket shutdown, preventing a
  non-reading local client from pinning status, stop, or command workers.
- `wn-agent` now denies path-based media sends by default and accepts only regular, non-symlink files beneath explicit
  repeatable `--media-allowed-root` directories. Bundled Hermes and OpenClaw launchers stage short-lived copies in a
  dedicated approved directory and clean them up after each send.
- `wn-agent` replaced the ambiguous `--allow-any` invite bypass with `--dev-allow-any-invites`, requires
  `--debug-controls` alongside it, warns when the policy is active, and still rejects welcomes that lack an
  MLS-authenticated author.
- `wn-agent` now applies a 15-second whole-operation deadline to the initial unauthenticated control frame and to
  request-scoped QUIC candidate DNS lookup, preventing silent or slow peers from pinning connection permits forever.
- Every `wn-agent` control response and inbound-subscription event write now has the same 15-second whole-frame
  deadline, including socket flush, so a non-reading client cannot retain a connection permit indefinitely.
- `wnd` now caps long-lived subscriptions at 64 within its 256-connection global ceiling, preserving one-shot status,
  shutdown, and command capacity. Quota rejection is reported as the typed `server_busy` protocol error instead of an
  empty response that could be mistaken for a stopped daemon.
- `wn-agent` now caps `SubscribeInbound` streams at 16 within its 64-connection global ceiling, and both quota
  boundaries return a typed `server_busy` response so subscriptions cannot starve durable one-shot operations.
- Public Nostr relay connections now require `wss://`; `ws://` is limited to loopback development relays behind
  `WN_ALLOW_LOOPBACK_RELAYS`.
- Received-message chronology and retention now use the MLS-authenticated inner app-event timestamp instead of the
  replayable outer Nostr event timestamp. Runtime, daemon JSON, and MarmotKit surfaces expose that send time alongside
  the device-local observation time.
- WN Agent, Hermes, and OpenClaw now carry the triggering prompt message id on agent text-stream start events through
  the protocol `parent` tag, preserving the durable reply chain after timeline reloads.
- Encrypted media uploads now fail over, in order, across a default list of Blossom endpoints that accept opaque
  `application/octet-stream` ciphertext, and encrypted group-image uploads use that list's primary endpoint, replacing
  the media-only Primal default that returned HTTP 415. Blossom upload failures also retain bounded, privacy-filtered
  server rejection reasons for actionable diagnostics. Group images store no endpoint in group state, so clients
  compiled with different defaults resolve them against different endpoints until the group image is re-set on a
  current build.

### Security

- TUI: inline media no longer leaves decrypted image files in the home directory. The decrypted download artifact is
  removed immediately after it is decoded (on both the success and decode-failure paths) instead of accumulating under
  `tui-media-cache/`, and any files a prior crashed session left behind are swept from that directory at startup. The
  files had no reuse value — the viewer draws the in-memory image and a new session never reads them — so they were
  decrypted plaintext at rest, outliving message deletion, with nothing to gain by keeping them.

## [0.9.4] - 2026-07-10

### Added

- MarmotKit/UniFFI now exposes encrypted per-account composer draft storage with metadata-only list, full load, upsert,
  and delete operations. Drafts retain their text, reply target, ordered attachment bytes, and attachment presentation
  metadata in the account's SQLCipher database; attachment bytes are loaded only for the selected draft.
- MarmotKit/UniFFI now exposes the cached Nostr Kind 0 `website` field through a read-only profile accessor so app
  profile surfaces can display it without widening the writable profile record.

## [0.9.3] - 2026-07-07

### Added

- Added host-provided external signer account support for app integrations whose Nostr private key stays outside MDK.
  UniFFI can now register/login external signer accounts, account summaries expose whether signing is local or
  external, and runtime signing paths cover media upload auth, push/gift-wrap publishing, relay auth, directory
  publishing, and account identity proofs.
- UniFFI now exposes encrypted Blossom group avatars to host apps through `AppGroupRecordFfi.image_hash_hex` and
  `download_group_blossom_image`, allowing clients to detect, cache, fetch, verify, and decrypt encrypted group avatar
  images.
- Added production-shaped `wn-opencode` release packaging alongside `wn-agent`: versioned harness binaries, the
  `install-opencode-marmot.sh` installer, service setup paths, deterministic installer tests, and connector E2E
  coverage.
- Added SafeAAD app-component support advertisement so engine leaves declare support for the SafeAAD component and reject
  attempts to override it as caller-supplied group component data.

### Changed

- Account identity proofs now use a v2 canonical unpublished Nostr event signature, making account setup compatible
  with platform signers that can sign Nostr events but do not expose raw digest signing.
- WN Agent non-draft releases refresh `wn-agent-latest` installer aliases for Hermes, OpenClaw, and OpenCode while
  keeping versioned release assets pinned to their immutable `wn-agent-v<version>` release.
- Release metadata now uses standardized titles across the MDK, WN Agent, and MarmotKit tracks, and the new
  `just release-all <version>` coordinator cuts the whole cohort from one checked `origin/master` commit.

### Fixed

- Android MarmotKit binding generation now keeps the host UniFFI dylib unstripped and fails loudly if Kotlin output is
  missing, avoiding empty binding bundles when release builds set `RUSTFLAGS="-C strip=symbols"`.
- External signer account setup now discovers existing account profiles before setup and keeps account discovery
  relay-scoped.
- Push owner proof verification accepts the new event-based proof while retaining legacy verification fallback for
  already-published owner proofs.

## [0.9.2] - 2026-07-06

### Changed

- Workspace version unified at `0.9.0` across all crates (successor to MDK `0.8.0`).
- Documentation refresh: current-state inventory, missing crate READMEs, agent integration agent maps, and release
  doc alignment.
- The TUI now supports `/image <file-path> [caption]` by calling the real encrypted `wn media upload --send` path for
  the selected chat instead of rejecting image sends or inventing a plaintext placeholder.
- `wn groups invites`, `wn groups accept <group>`, and `wn groups decline <group>` now use the app runtime's
  pending-invite state and accept/decline paths instead of returning `unsupported_command`.
- `wn notifications subscribe` is now visible in help and streams daemon-backed local notification updates instead of
  returning `unsupported_command`.
- `wn keys list` now returns KeyPackage event ids and local/relay origin, and `wn keys delete` / `wn keys delete-all
  --confirm` publish real Nostr deletion events through the app runtime.
- The daemon-backed `wn stream compose-open`, `compose-append`, `compose-finish`, and `compose-cancel` commands are now
  visible in help and return a daemon-required error instead of `unsupported_command` when `wnd` is unavailable.
- `wn chats mute <group> <duration>`, `wn chats unmute <group>`, `/chat mute`, and `/chat unmute` now manage real
  per-chat local notification suppression instead of hiding or rejecting that surface.
- `wn sync` is visible in top-level help as the CLI diagnostic/repair catch-up path. The TUI still rejects `/sync`
  because live updates come from daemon subscriptions.
- `export-nsec`, relay type validation, and confirmation-gated destructive commands now return specific JSON error
  codes instead of sharing a generic unsupported-command shape.
- `wn-agent` stream finalization now accepts idempotency keys, and the OpenClaw/Hermes adapters retry
  `stream_finalize` with stable per-stream keys so a post-write timeout does not duplicate the durable final.
- Hermes dev setup now mirrors OpenClaw by passing custom QUIC preview candidates through the generated
  `bootstrap-agent.sh` helper and syntax-checking every generated helper script in its contract test.
- WN Agent release assets now include Hermes and OpenClaw one-line installers that perform guided full setup for
  `wn-agent`, gateway plugin config, and same-user service startup while preserving existing gateway connectors/channels.
- The Hermes and OpenClaw installers now use connector-specific default homes, service names, and bootstrap labels so
  default installs create separate Marmot/Nostr agent identities on the same machine.
- WN Agent release assets now include the `wn-opencode` Marmot harness and `install-opencode-marmot.sh`, providing a
  service-backed setup path for machines that already have OpenCode installed.
- The OpenCode installer uses the terminal-harness agent home (`~/.marmot-agents/harnesses`) and connector-specific
  `wn-agent` service identity by default, leaving room for future terminal harness backends to share that agent.
- Non-draft WN Agent releases now refresh a `wn-agent-latest` installer-only release so curl setup commands can default
  to the latest connector/harness installers while versioned releases remain available for pinned installs.

### Security

- Every outbound relay connection now passes through one host-safety chokepoint: relay endpoints whose literal host is
  loopback, RFC1918/private, link-local (including `169.254.169.254`), CGNAT, multicast, or IPv6 ULA are rejected before
  a socket is opened, so a poisoned routing record or relay-list event can no longer steer the relay pool at internal
  services (SSRF). Local relays (e.g. an in-process `MockRelay` or a dev `nostr-rs-relay`) are reachable only when
  `WN_ALLOW_LOOPBACK_RELAYS=1` is set, mirroring `WN_ALLOW_LOOPBACK_BLOB_ENDPOINTS`; production installs leave it unset.
- The `wn-agent` connector no longer connects to an agent-supplied `quic://` broker candidate that resolves to a
  non-public address, and no longer derives no-cert-verification (`insecure_local`) trust from a candidate that merely
  resolves to loopback. Loopback brokers are reachable, without certificate verification, only when `wn-agent serve` is
  started with the new `--insecure-local-broker` dev flag and the candidate host is a literal loopback (SSRF + trust
  downgrade hardening).
- The `wnd` daemon control socket (and the `wn-agent` connector socket) is now created owner-only (0600)
  atomically — bound inside a private 0700 staging directory and linked into place — instead of being chmod-ed
  after `bind`, removing the brief window where the socket was reachable at umask-default permissions (for
  example under a caller-supplied `--socket` in a pre-existing shared directory).
- Daemon auto-watch of inbound agent stream starts (kind:1200) no longer derives no-cert-verification
  (`insecure_local`) trust from the sender-controlled `quic://` candidate, and QUIC candidate resolution now rejects
  sender-provided candidates that resolve to loopback, RFC1918/private, link-local (including `169.254.169.254`),
  multicast, unspecified, broadcast, IPv6 unique-local (ULA), or IPv6 unicast link-local endpoints. Local endpoints are
  only reachable when the local user explicitly passes `--insecure-local` (SSRF + trust downgrade hardening).
- The direct and broker QUIC preview transports now share one hardening profile: the `marmot-quic-broker` no longer
  enables replayable TLS 0-RTT early data (an off-path attacker could replay captured publish control frames to
  create/feed rooms); every preview dial (`wn stream send/watch`, broker publish/subscribe) is bounded by a 15 s
  connect timeout and a client-side idle/keepalive transport config; `wn stream receive` bounds its wait for a sender
  to dial (300 s) and the TLS handshake; broker control frames are capped at 256 bytes pre-auth (previously a peer
  could demand a ~66 KB allocation per stream before validation); and broker frame reads apply one deadline across the
  whole frame, so a peer dribbling one byte per timeout window can no longer stretch pre-auth reads.
- Group creation now enforces the same admin-policy invariants every commit already enforces. A group can no longer be
  created listing an admin who is not one of the initial members (a "phantom" admin that would silently gain admin
  rights the moment a matching member joined, with no admin-grant event anyone observes), and admin identities are
  validated as real secp256k1 keys rather than accepted on length alone. The engine-owned profile and admin-policy
  components are also non-negotiable: an invitee whose KeyPackage omits them is rejected up front instead of the group
  being created with an empty admin set that permanently freezes all membership changes. Welcome-join applies the same
  admin-leaf check before accepting a group.
- A single group member can no longer permanently disable another member's ability to send by broadcasting one crafted
  far-future-epoch message. The convergence send-gate now bounds the future side of the horizon the same way it already
  bounds the past: a buffered convergence input more than `max_rewind_commits` epochs ahead of the group tip (which can
  never chain from the tip) no longer counts as unresolved work, and a convergence row that fails to decode/project now
  fails open instead of closed. Previously such an input left the group reporting "unsettled" forever, so every outbound
  send was queued and never drained, with no recovery short of manual database surgery.

### Fixed

- `wnd` now buffers daemon request frames before scanning for the newline delimiter, avoiding one async `read()` call per
  byte for large `Execute` requests while preserving the existing 1 MiB request cap and stalled-client timeout.
- A legitimate long agent preview (more than 4096 records or 1 MiB of cumulative deltas) is no longer silently
  terminated mid-stream by the QUIC broker: the broker's publish path previously enforced the subscriber-sized receive
  defaults on the publisher and closed the room when they tripped. Forward-role limits now come from broker
  configuration (see the new `--publish-max-records` / `--publish-max-frame-bytes` flags) with defaults far above
  the receive defaults; subscribers still enforce their own receive limits. The byte bound counts record frame bytes
  as forwarded on the wire (ciphertext, including the per-record AEAD tag, for encrypted previews) since the broker
  never decrypts.
- A single non-UTF-8 frame on a text-bearing preview record no longer tears down the whole received preview (direct
  receive and broker subscribe): the frame renders as replacement characters and the stream continues. Transcript
  hashing covers the raw bytes, so sender/receiver transcript verification is unaffected.
- A subscriber joining a broker room with a large retained backlog no longer copies the backlog while holding the
  broker-wide lock (records are now reference-shared), so one subscribe cannot head-of-line-block publish/forward
  across every other room.
- A group copy that realized your own removal no longer stays self-quarantined when the removing commit later loses
  branch selection: the convergence apply clears the removed marker whenever the selected canonical branch records your
  membership, so `message send` works again on that group instead of failing `invalid_transition` ("local group copy is
  marked removed"). The removal's system rows are withdrawn through the existing invalidation event; rejoining via a new
  Welcome is only required while the removal remains canonical.

### Changed

- `marmot-quic-broker` gained `--publish-max-records` (default 65536) and `--publish-max-frame-bytes` (default
  64 MiB) flags bounding what the broker forwards per publish stream (frame bytes counted as carried on the wire);
  both appear in the startup output. The broker's
  publish path also now applies the same generous 120 s quiet-gap deadline to record reads that the direct path and
  the subscriber loop already used, so an alive-but-wedged publisher (kept alive by QUIC keepalives) can no longer pin
  a room indefinitely; agents quiet for under two minutes between records are unaffected.

- **Breaking:** retired the experimental "darkmatter" naming. The crate is now `wn-cli` and installs the `wn` CLI and
  `wnd` daemon; the connector daemon is `wn-agent`. Env vars moved from `DM_*` to `WN_*` (`WN_ACCOUNT`, `WN_RELAY`,
  `WN_SOCKET`, `WN_SECRET_STORE`, `WN_HOME`, `WN_KEYCHAIN_SERVICE`, `WN_ALLOW_LOOPBACK_BLOB_ENDPOINTS`,
  `WN_DEV_SETTLEMENT_QUIESCENCE_MS`), the default data directory moved from `darkmatter` to `whitenoise` (dev fallback
  `.whitenoise`), the default keychain service is `com.marmot.whitenoise`, daemon sockets are `wnd.sock` /
  `wn-agent.sock`, the profile deep-link scheme is `marmot://`, release tags follow `wn-agent-v*`, and the Homebrew
  formula is `marmot-protocol/tap/wn`. There is no automatic compatibility fallback: stop any still-running legacy
  daemon **before** the first `wnd` start (`dm daemon stop` with the old binary, or kill the pid recorded in the old
  data directory's `dev/dmd.pid`) — the renamed socket/pid files make an old `dmd` invisible to `wn daemon status`.
  Then move the data directory (for example
  `mv ~/Library/Application\ Support/darkmatter ~/Library/Application\ Support/whitenoise`), update `DM_*` env vars in
  shell profiles and service units, and reinstall from the new formula. If the data directory is not moved, `wn` starts
  with an empty account list rather than a targeted error. Keychain entries stored under the old
  `com.marmot.darkmatter` service can still be read manually by setting `WN_KEYCHAIN_SERVICE=com.marmot.darkmatter`, or
  re-import the account to write them under the new service.

- `message send` (and every other group send) on a group whose local copy records your own removal now fails with the
  deterministic JSON error code `invalid_transition` ("local group copy is marked removed (self-evicted)") instead of an
  opaque `engine_error`, matching the engine's realized self-eviction semantics (#376).

## [0.2.0] - 2026-06-21

### Added

- Added the `dm-agent` local connector daemon with `serve` and `bootstrap --qr`, bridging Marmot encrypted groups to
  agent gateways through the `marmot.agent-control.v1` Unix-socket NDJSON protocol.
- Added the Hermes Marmot platform plugin (`integrations/hermes/marmot`) and `install-hermes-marmot.sh` for downloading
  versioned `dm-agent` binaries plus the plugin from `dm-agent-v*` GitHub Releases.
- Added the OpenClaw Marmot channel plugin (`integrations/openclaw/marmot`) and `install-openclaw-marmot.sh` for the
  same release cohort; supports durable sends, live QUIC preview streaming, inbound media, reactions, deletes, ambient
  messages, and NIP-27 mention routing through OpenClaw agent tools.
- Added a versioned DM Agent release track (`dm-agent-v<version>`) publishing `dm-agent` for linux-x86_64,
  linux-aarch64, darwin-aarch64, and darwin-x86_64, Hermes and OpenClaw plugin bundles, and pinned installer scripts.
- UniFFI: added `reveal_nsec` to export the selected account private key as `nsec1` bech32 for in-app key backup.
- UniFFI: added NIP-49 encrypted private-key export for password-wrapped backup.
- UniFFI: added per-account `unread_count` without loading a full app session.
- UniFFI: added `retry_group_convergence` for non-duplicating group repair resends.
- Added app-side per-group recovery for hydration-quarantined groups.
- Added engine `sign_out_and_wipe` for full local and remote account teardown, and non-destructive `sign_out` with
  optional relay KeyPackage cleanup.
- Added rich reaction notifications scoped to the reacted-to message author.

- Added `--data-dir` to `dm daemon start` (an alias for `--home`), completing `wnd`/`dmd` setup-flag parity
  alongside the existing `--logs-dir`, `--discovery-relays`, and `--default-account-relays`. The resolved home is
  forwarded to the spawned `dmd` child as before; `--home` still takes precedence when both are given.

- Added `dm groups set-avatar-url <group> --url <https-url> [--dim WxH] [--thumbhash <hex>]` (and `--clear`) to set,
  update, and clear the group URL avatar (`marmot.group.avatar-url.v1`) over the existing app runtime path; a parallel
  legacy `dm group set-avatar-url` form is also available. `dm groups show` / `dm chats show` now surface the
  `avatar_url` component in both human and `--json` output, and an invalid (non-HTTPS / disallowed-host) URL returns
  the stable `invalid_group_avatar_url` JSON error. `set-avatar-url` now requires exactly one of `--url` / `--clear`
  (`--dim` / `--thumbhash` only accompany `--url`), and an explicit empty `--url ""` is rejected as
  `invalid_group_avatar_url` rather than silently clearing the avatar. Human `show` output also surfaces
  `avatar_dim` / `avatar_thumbhash` render hints when present.

- The TUI now renders kind-1210 group system rows as friendly lines (e.g. "alice added bob", "bob left",
  "alice renamed the group") instead of raw JSON. These durable rows are synthesized locally from authenticated group
  state changes (member added/removed/left, admin granted/revoked, group renamed, avatar changed) and appear inline in
  message and timeline history.

- Added `dm relay-stats`, which prints the device-local relay performance telemetry (aggregate lifecycle counters,
  cross-relay arrival spread, per-relay first-deliverer and first-event/EOSE timing, and redacted relay health). The
  command runs against the live `dmd` runtime when a daemon socket exists. Output is aggregate-only and uses opaque
  device-local relay indices — never relay URLs.
- Added Whitenoise-shaped identity and plural command entrypoints: `dm create-identity`, `dm login`, `dm whoami`,
  `dm accounts`, and `dm groups`.
- Added the remaining Whitenoise-shaped top-level command names (`debug`, `logout`, `export-nsec`, `media`,
  `follows`, `profile`, `relays`, `settings`, `users`, `notifications`, and `reset`) with real local behavior where
  the app runtime supports it and explicit `unsupported_command` errors where lower-layer behavior does not exist yet.
- Added `dm chats subscribe`, `dm chats subscribe-archived`, and `dm groups subscribe-state`, which stream typed
  daemon responses for chat rows and group state.
- Added `dm messages search` and `dm messages search-all` over local projected message history.
- Added Whitenoise-shaped cursor flags for `dm messages list`: `--before`, `--before-message-id`, `--after`, and
  `--after-message-id`.
- Added real `dm groups leave` support over the Marmot SelfRemove path, including app-runtime SelfRemove capability
  advertisement.
- Added real `dm groups promote`, `dm groups demote`, and `dm groups self-demote` support over the Marmot admin-policy
  app component.
- Added typed app-message payloads for `dm messages react`, `dm messages unreact`, `dm messages delete`, and
  `dm messages retry` group-convergence retries. Message projections and `messages subscribe` now expose typed
  `app_message` metadata for reactions, deletions, and media references.
- Added `dm media list <group>`, which lists typed media references already projected from group message history.
- Added `dm media upload` and `dm media download` over `encrypted-media-v1` media and Blossom, using
  `https://blossom.primal.net` as the default upload server.
- Added `dm messages subscribe <group>`, a daemon-backed newline-delimited stream that emits typed `message`,
  `agent_stream_start`, `agent_stream_final`, `agent_stream_delta`, and `stream_preview` updates, including live
  brokered QUIC text chunks from runtime-owned stream watch state.
- Added `dm stream watch --background`, which starts a brokered QUIC stream watch through `dmd` and reports
  runtime-managed running/completed/failed preview state through `dm daemon status --json`.
- Added redacted relay-plane health to `dm daemon status --json`.
- Added `dmd --default-account-relays`, matching `wnd` setup flags and applying daemon account-relay defaults to
  daemon-forwarded account creation.
- Added TUI `/stream` slash commands for starting, watching, finishing, verifying, and inspecting brokered agent text
  stream previews from the selected chat.
- Added a TUI status panel below the composer with the latest status line, selected-chat MLS epoch/group/member state,
  and raw app-component data from `dm groups show --json`.
- Added `dm stream start`, `dm stream finish`, and `dm stream verify` for anchoring agent text
  stream starts/finals through normal encrypted Marmot messages and checking QUIC transcript hashes.
- Added `dm stream watch` and `dm stream send --broker` for brokered QUIC preview streams anchored by the
  durable start message.
- Added `dm stream receive` and `dm stream send` for provisional raw QUIC agent text stream previews.
- Added `dm keys rotate` as an explicit repair command that force-mints and publishes a fresh replacement KeyPackage.
- Added TUI unread badges for chats that receive messages while another chat is selected.
- Added a TUI slash-command suggestion popup that opens on `/` and filters as the composer input narrows.
- Added a scrollable TUI messages panel: Tab to the Messages focus and use Up/Down or `j`/`k` to scroll, plus
  PageUp/PageDown and Home/End from any focus. New messages stay pinned to the bottom unless you have scrolled up.

### Fixed

- CLI and daemon command JSON builders now return the existing `invalid_public_key` error instead of panicking if a
  stored account id cannot be converted to `npub`.

- `dm --help`, `dm <subcommand> --help`, and `dm --version` now print to stdout instead of stderr (exit code 0 was
  already correct). Previously every clap parse result — including the help/version display "errors" that carry exit
  code 0 — was routed to stderr, leaving stdout empty and breaking shell piping and scripts (e.g. `dm --help | less`).
  With `--json`, help/version are now reported as `{"ok": true, "result": {"help"|"version": "..."}}` rather than being
  wrapped as an error object; genuine usage errors still go to stderr (and `ok: false` in JSON mode). Routing is gated
  on clap's exit code, not just the error kind: a missing required subcommand (e.g. `dm messages` with no subcommand)
  renders help text but exits nonzero, so it stays a usage error on stderr / `ok: false` instead of being reported as
  successful help output.
- The distributed-convergence canonicalization apply path now persists its multi-write merge atomically. The
  `merge_staged_commit` replay, Marmot group-record refresh, and message-disposition writes that run when a stored
  out-of-order commit is replayed are wrapped in a single SQLite transaction, closing the residual torn-write window
  left after #157/#421 (which only covered the live state-transition paths). A crash mid-merge now rolls back to the
  prior consistent epoch instead of stranding torn group state and an orphaned apply snapshot.
- OpenMLS group state transitions are now persisted atomically. The multi-write commit-merge path (engine state,
  pending-commit cleanup, and OpenMLS value-store updates) is wrapped in a single SQLite transaction, so a crash or
  interruption mid-merge can no longer leave torn group state on disk; the device either advances to the new epoch
  fully or rolls back to the prior consistent state on next load.
- `dmd` now moves peer authorization and request-frame reads onto per-connection tasks immediately after accept, so a
  client that writes a partial frame and stalls can only stall itself; other clients can still reach Ping, Status, and
  Shutdown without waiting for the stalled request timeout.
- `dmd` now handles daemon-forwarded Execute and subscription setup work on spawned connection tasks instead of awaiting
  worker-mutating requests in the single accept loop. `dm daemon status` and `dm daemon stop` remain responsive while a
  long Execute owns daemon worker state; status falls back to a best-effort worker snapshot when that state is busy.
- `dm stream receive`, unanchored `dm stream send`, and foreground `dm stream watch` now stay client-hosted when a
  daemon socket is configured, and direct daemon Execute requests for those long-running stream commands return
  `daemon_forbidden` instead of blocking `dmd`'s accept loop.
- `dm logout` now stays client-hosted when `dmd` is only auto-discovered from the default socket, so signing out works
  while the daemon is running; explicitly socket-targeted logout requests still fail instead of mutating account state
  inside `dmd`.
- Auto-discovered daemon command forwarding now falls back to local execution only when the client cannot connect to
  `dmd`. If the daemon accepts a command but closes or returns malformed/no output before responding, `dm --json` now
  reports `daemon_state_unknown` instead of silently re-running the command locally.
- `dm messages list` now validates its pagination cursor flags instead of silently mishandling them. Previously,
  `--before-message-id`/`--after-message-id` were ignored unless the matching `--before`/`--after` timestamp was also
  supplied, and any lone cursor flag combined with `--limit` returned the oldest N messages instead of the newest.
  Supplying a message-id cursor without its timestamp (or vice versa), or combining `--before*` with `--after*`, now
  returns a clear error (`message_pagination_cursor_mismatch` / `message_pagination_conflicting_cursors`), matching the
  `dm messages timeline list` behavior.
- Fixed TUI live message subscription gating so highlighted-chat navigation cannot append another chat's incoming
  messages into the loaded conversation or count the visible chat as unread.
- The TUI composer now accepts a leading `?` instead of swallowing it to toggle help. Previously, typing or pasting a
  message that started with `?` into an empty composer toggled the help panel and dropped the character, making it
  impossible to compose such messages. The `?` help shortcut now applies only when the composer is not focused; the
  `/help` and `/?` slash spellings remain available.
- The TUI no longer exits the whole session when an error occurs while a stream composer is active. Failures from
  finishing or cancelling a stream (daemon gone, broker/QUIC error, relay publish rejection) are now caught into the
  status line — mirroring the non-streaming Enter path — so the composer stays open and the user can retry Enter/Esc.
- TUI stream compose now pins the live preview to the group the stream was opened on instead of the
  currently-selected chat. Previously, if a background subscription tick shifted the chat selection while streaming
  (e.g. the streamed-into chat was archived or removed by another member/device), each keystroke upserted the streamed
  text under the wrong group and finishing/cancelling left a permanent ghost "streaming" row under the original group.
- `dm profile update` no longer wipes the rest of your published Nostr profile. It previously published a fresh kind-0
  metadata event built only from the flags you passed, so e.g. `dm profile update --picture URL` erased
  name/display_name/about/nip05/lud16, and `dm profile update` with no flags published an empty profile that wiped
  everything. It now fetches your current published profile from the selected relay, overlays only the provided
  fields, and publishes the merged result. A no-flags invocation is rejected with `empty_profile_update`, and when the
  selected relay holds no current profile event the command refuses with `profile_update_inconclusive` (retry with a
  `--relay` that has your current profile) instead of clobbering it.
- `dmd` no longer exits when a single client connection is abrupt, empty, oversized, malformed, or stalled.
  Per-connection read failures (a client that closes before sending, a mid-write interrupt, a request over the 1 MiB
  cap, or invalid JSON) are now reported to that client and skipped like authorization failures, instead of propagating
  out of the accept loop and killing the daemon (which left a stale socket and pid file). The accept loop also bounds
  how long it waits for a client to send its request frame, so a same-UID client that connects but never sends data can
  no longer wedge the loop and starve other clients. `dm` rejects oversized requests client-side before sending — even
  on the default implicit daemon socket — so e.g. `dm messages send` with a body over the limit fails locally with a
  clear size-limit error instead of silently falling back to local execution or reaching the daemon.
- dm-agent: hardened group-system id deduplication and `send_final` idempotency keys.
- marmot-app: retry distributed convergence after admin promote.
- Engine: tightened MLS proposal ordering and member departure handling.
- agent-connector: replay lagged ambient inbound events after subscription reconnect.
- marmot-account: keep exposed group evolution commits instead of rolling them back after publish.
- Hermes Marmot adapter: select the local-signing account, clamp stream chunks to the policy cap, per-conversation inbound
  concurrency, `send_final` idempotency with bounded retry, rename dead `stream_tool` client method to
  `stream_progress`, and align transcript seed lengths with QUIC varint framing.
- OpenClaw Marmot plugin: filter QUIC candidates to `quic://`, accept singular `MARMOT_QUIC_CANDIDATE`, guard concurrent
  live-preview `ensureBegun`, allowlist outbound media paths, preserve debounced inbound media and signals, cancel
  in-flight live preview begins, and cache per-group `is_direct` with fail-closed lookup errors.
- OpenClaw/Hermes connector parity: mentions via NIP-27 `p` tags, media upload/download, deletes, and ambient inbound
  routing aligned across both adapters.
- marmot-account: confirm relay-accepted auto-publishes instead of rolling back on publish shortfall.
- marmot-app: schedule group convergence retries correctly; serve account-worker reads after hydration, not after catch-up.
- storage-sqlite: retry `SQLITE_BUSY` and classify transient lock contention.
- transport-nostr-adapter: normalization-safe relay URL routing matches.
- CLI: strip invisible and terminal format-spoofing control characters from safe terminal output.
- App messages now attach Nostr expiration metadata where the group retention policy requires it.
- marmot-app: fail over encrypted-media uploads across Blossom endpoints.
- marmot-account: tolerate corrupt account records; reject Windows drive-relative account labels.
- UniFFI: normalize group-id hex in `messages()` and `subscribe_messages()`; bound message subscription snapshots.
- storage-sqlite: exclude invalidated tombstones from unread counts and chat-list previews; group-scope
  `invalidate_app_event_by_message_id`; disambiguate `epoch_key_pairs_id` key encoding.
- marmot-account: prune orphaned KeyPackage bundles on publish failure.
- Shared host-safety classifiers for URL validation across app components.
- Blossom media download redirect validation.
- Engine: quarantine bad groups during hydration; lone uncommitted proposals no longer block outbound app payloads.
- storage-sqlite: recover from corrupt proposal-queue ref-list blobs and undeserializable `QueuedProposal` entries;
  incrementally project new timeline events and prune timeline projections.
- traits: accept query strings on encrypted-media endpoint URLs.
- marmot-app: keep confirmed-but-partial group projections on publish shortfall; avoid rollback after exposed create
  welcome.
- cgka-engine: prune fork recovery snapshots.
- CLI: exponential backoff on failed stream append retries.
- Engine: cache member-validation marker to skip O(groups × members) reverify on open.

### Security

- Redacted TUI `/login` `nsec` composer input when users type leading whitespace, repeated whitespace, or tabs before
  submitting the import.
- Hardened `dmd` IPC by making daemon-owned socket directories `0700`, daemon sockets `0600`, requiring same-UID
  peers, bounding request size, and refusing `reset`/`logout` execution through the daemon socket.
- Encrypted-media uploads and downloads no longer act on loopback-HTTP blob endpoints (e.g. `http://127.0.0.1:PORT`)
  unless `DM_ALLOW_LOOPBACK_BLOB_ENDPOINTS=1` is set for local development. Such endpoints stay valid group state, but
  a production install treats them as unusable instead of issuing requests at the local host on behalf of a remote
  group admin.

### Changed

- Aligned the experimental `dm stream` QUIC preview transport with the merged spec (pre-interop breaking change):
  broker connections now negotiate ALPN `marmot.quic_broker.v1` and send a binary broker control envelope instead of
  JSON, the plaintext frame cap is 65519 bytes, transcript hashes use QUIC varint length prefixes, receivers silently
  discard replayed records at or below their seq high-water mark, and brokers serve replay backlog only within a
  configurable `--replay-ttl-secs` window (default 0, cap 300). Old and new `dm`/broker builds do not interoperate.

- Removed the kind `10051` KeyPackage relay list. KeyPackage kind `30443` events now publish to, and are fetched from,
  the account's kind `10002` NIP-65 relays. The `key_package` relay type is no longer accepted by `dm relays`, account
  relay-list status no longer reports a `key_package` list, and account bootstrap only requires the NIP-65 and inbox
  relay lists.
- Added plural `dm messages` command spelling for the message send/list/subscribe surface, matching the daemon-hosted
  runtime subscription model. The older singular `dm message` spelling still works during the transition.
- `dm messages subscribe` can now omit the group argument to stream live updates across all local groups for the
  selected account.
- `dm create-identity` and `dm login --nsec-stdin` now publish the initial local KeyPackage automatically after
  relay-list setup, so the normal invite path does not require a separate `keys publish` repair step.
- `dm keys publish` now republishes the cached initial KeyPackage instead of minting a replacement package during
  normal repair/setup flows.
- Message projections now order history by recorded transport time before local receipt/insertion order, so synced
  stream anchors/finals no longer jump ahead of older chat text merely because they arrived first during catch-up.
- Account list, `whoami`, sync, and message-list JSON now include cached Nostr profile display names where available,
  and the TUI uses those names in account chrome and received-message authors before falling back to npubs.
- `dm groups show --json` now includes selected-group MLS state, and group JSON includes the Nostr routing app
  component alongside the other group components.
- The TUI now tails daemon-backed `messages subscribe` updates for the selected chat, so incoming messages and QUIC
  stream-preview deltas can render without timer-driven message-list refreshes.
- The TUI now tails daemon-backed `chats subscribe` updates for the selected account, so newly processed invites appear
  in the chat list without switching accounts.
- The TUI status panel now tails daemon-backed `groups subscribe-state` updates for the selected chat, so MLS epoch and
  app-component diagnostics refresh after live group evolution events.
- Removed the daemon runtime maintenance timer and the TUI's periodic daemon/account/chat/message refresh paths; runtime
  state now advances from startup, explicit CLI/TUI intents, and subscription events.
- TUI stream compose typing now batches append calls instead of blocking the interface on a daemon round-trip for every
  character.
- TUI stream compose now keeps a daemon-side transcript and treats live QUIC publishing as best-effort, so finishing a
  stream still publishes the full durable final message when the broker is slow or unreachable.
- The TUI uses higher-contrast neutral account labels and green focus accents instead of the low-contrast cyan account
  treatment; daemon controls stay focused on start, status, and stop.
- TUI slash commands now accept quoted multi-word names for `/chat new`, so group names with spaces no longer consume
  the first word after the space as a member pubkey.
- TUI stream compose now defaults to the production QUIC broker candidate at `quic://quic-broker.ipf.dev:4450`, and
  daemon auto-watch paths only request insecure local trust for loopback broker candidates.
- Typed app-message payloads are validated before publish/projection; malformed reaction, media, delete, or retry
  envelopes are rejected instead of being treated as valid typed app messages.
- `dm login` and `dm account create` now reject positional `nsec` values; private-key imports must use
  `--nsec-stdin`, and the TUI pipes `/login <nsec>` to the child `dm` process over stdin instead of argv.
- `dmd` now keeps long-lived per-account relay subscriptions for real WebSocket relays instead of rebuilding
  subscriptions through periodic rebuild loops.
- `dm daemon status --json` now reports `last_runtime_activity` instead of `last_sync`, matching the runtime-owned
  subscription model.
- Nostr SDK relay connect and publish calls are now bounded by timeouts so first-run account setup fails with JSON
  instead of hanging indefinitely when a local relay does not ACK publishes.
- `dm create-identity` and `dm login --nsec-stdin` publish the required NIP-65 and inbox relay lists, plus the initial
  KeyPackage event, for new local signing identities from daemon account-relay defaults when relay-list flags are
  omitted; `dm login --nsec-stdin --relay <url>` remains the command-local import fallback.
- Newly created local identities now publish matching Nostr `name` and `display_name` values using two-word pseudonyms
  instead of account-id-derived Marmot labels.
- Imported `nsec` accounts now require `--publish-missing-relay-lists` before publishing missing required relay
  lists discovered from bootstrap relays.
- Removed the file-backed local transport and Marmot Lab crate; local tests now use Nostr SDK mock relays and
  product flows require relay-backed setup.
- Moved the CLI crate source directory from `crates/dm` to `crates/cli`. The Cargo package remains
  `darkmatter-cli`, and the installed binaries remain `dm` and `dmd`.

## [0.1.0] - 2026-05-17

Initial release of the `dm` command-line app, the `dmd` background daemon, and the Ratatui TUI.

### Added

- `dm` account commands for creating local signing accounts, adding public-only accounts, listing local
  accounts, inspecting account status, and checking relay-list readiness.
- `dm keys` commands for publishing the selected account's KeyPackage and fetching another account's latest
  KeyPackage from bootstrap relays.
- `dm group`, `dm chats`, `dm message`, and `dm sync` commands for creating encrypted groups, managing members,
  sending/listing messages, archiving chat projections, and processing relay events for a local account.
- Stable `--json` response envelopes for scripts, daemon forwarding, and TUI integration.
- `dmd` daemon support for socket-backed command execution, pid/log files, daemon status reporting, background
  sync, and app-level Nostr user-directory warming.
- `dm tui`, a terminal interface over the real CLI/daemon command surface with account selection, chat
  navigation, message sending, slash commands, daemon controls, account onboarding, and member management.
- Local installation docs for `cargo install --path crates/cli --locked --bins`.
- Homebrew release checklist and namespaced tap packaging path for `marmot-protocol/tap/darkmatter`.

[Unreleased]: https://github.com/marmot-protocol/mdk/compare/v0.25.0...HEAD
[0.25.0]: https://github.com/marmot-protocol/mdk/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/marmot-protocol/mdk/compare/v0.20.0...v0.24.0
[0.20.0]: https://github.com/marmot-protocol/mdk/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/marmot-protocol/mdk/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/marmot-protocol/mdk/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/marmot-protocol/mdk/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/marmot-protocol/mdk/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/marmot-protocol/mdk/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/marmot-protocol/mdk/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/marmot-protocol/mdk/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/marmot-protocol/mdk/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/marmot-protocol/mdk/compare/v0.10.4...v0.11.0
[0.10.4]: https://github.com/marmot-protocol/mdk/compare/v0.10.3...v0.10.4
[0.10.3]: https://github.com/marmot-protocol/mdk/compare/v0.10.2...v0.10.3
[0.10.2]: https://github.com/marmot-protocol/mdk/compare/v0.10.1...v0.10.2
[0.9.20]: https://github.com/marmot-protocol/mdk/compare/v0.9.19...v0.9.20
[0.9.19]: https://github.com/marmot-protocol/mdk/compare/v0.9.18...v0.9.19
[0.9.18]: https://github.com/marmot-protocol/mdk/compare/v0.9.17...v0.9.18
[0.9.17]: https://github.com/marmot-protocol/mdk/compare/v0.9.16...v0.9.17
[0.9.16]: https://github.com/marmot-protocol/mdk/compare/v0.9.15...v0.9.16
[0.9.15]: https://github.com/marmot-protocol/mdk/compare/v0.9.14...v0.9.15
[0.9.14]: https://github.com/marmot-protocol/mdk/compare/v0.9.13...v0.9.14
[0.9.13]: https://github.com/marmot-protocol/mdk/compare/v0.9.12...v0.9.13
[0.9.12]: https://github.com/marmot-protocol/mdk/compare/v0.9.11...v0.9.12
[0.9.11]: https://github.com/marmot-protocol/mdk/compare/v0.9.10...v0.9.11
[0.9.10]: https://github.com/marmot-protocol/mdk/compare/v0.9.9...v0.9.10
[0.9.9]: https://github.com/marmot-protocol/mdk/compare/v0.9.8...v0.9.9
[0.9.8]: https://github.com/marmot-protocol/mdk/compare/v0.9.7...v0.9.8
[0.9.7]: https://github.com/marmot-protocol/mdk/compare/v0.9.6...v0.9.7
[0.9.6]: https://github.com/marmot-protocol/mdk/compare/v0.9.5...v0.9.6
[0.9.5]: https://github.com/marmot-protocol/mdk/compare/v0.9.4...v0.9.5
[0.9.4]: https://github.com/marmot-protocol/mdk/compare/v0.9.3...v0.9.4
[0.9.3]: https://github.com/marmot-protocol/mdk/releases/tag/v0.9.3
[0.2.0]: https://github.com/marmot-protocol/mdk/releases/tag/v0.2.0
[0.1.0]: https://github.com/marmot-protocol/mdk/releases/tag/v0.1.0
