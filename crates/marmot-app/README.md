# marmot-app

`marmot-app` is the multi-account app runtime for Marmot clients. It wires the app-owned `AccountHome` to encrypted
session storage, the Nostr MLS peeler, the Nostr transport adapter, and relay-backed transport state, and exposes the
result as `MarmotApp` / `MarmotAppRuntime`. It sits below presentation layers (`wn`, the UniFFI and C bindings) and above
the generic account, session, and engine crates. Read this if you are building a host app or binding on top of MDK.

Device groups are on by default; a host turns them off with `MarmotAppConfig::with_device_groups(false)`. An account that holds or is joining a device group opens only with them on: otherwise its session fails with
`AppError::ExperimentalDeviceGroupsRequired` before anything of it is read, sent or subscribed (mdk#3012).
See [device linking](../cli/README.md#device-linking).

## Contents

- [Runtime overview](#runtime-overview)
- [Remote signer accounts](#remote-signer-accounts)
- [SOCKS5 routing](#socks5-routing)
- [Local storage](#local-storage)
- [Account bootstrap and KeyPackages](#account-bootstrap-and-keypackages)
- [User directory and search](#user-directory-and-search)
- [Groups and invitations](#groups-and-invitations)
- [Conversations](#conversations)
- [Agent events](#agent-events)
- [Encrypted media endpoints](#encrypted-media-endpoints)
- [Custom emoji sets](#custom-emoji-sets)
- [Application-owned group state](#application-owned-group-state)
- [Explicit full-history repair](#explicit-full-history-repair)
- [History may be incomplete notices](#history-may-be-incomplete-notices)
- [User blocking](#user-blocking)
- [Group reports and admin deletion](#group-reports-and-admin-deletion)
- [Moderation reports to the operator](#moderation-reports-to-the-operator)
- [Audit v5 Welcome evidence](#audit-v5-welcome-evidence)
- [Run the tests](#run-the-tests)

## Runtime overview
The opt-in native startup recorder distinguishes task dispatch, account/key lookup, store-opening waits, SQLCipher phases, schema inspection and each migration transaction. `set_startup_diagnostics_enabled` and `startup_diagnostics_snapshot` change only bounded process-local diagnostic memory. Snapshots use their own short lock and remain readable while an account open is blocked; they do not open storage or query the keystore. Successful cached attachment reads and account-store lookups omit history events so ordinary reads preserve first-open evidence. An attachment read shares one active scope across queueing, account opening and result delivery; cache/admission waits remain visible, and misses, failures or unwinds retain evidence. Dropping its host future leaves running native work observable until the worker exits. Normal construction leaves capture disabled. Host exports must be explicitly requested and serialized within a separate size bound.


`MarmotAppRuntime` owns restored signing accounts, a shared relay plane, live per-account workers, and runtime event
hubs. The relay plane also owns shared directory discovery fetches for relay lists,
profiles, follow lists, and KeyPackages, including endpoint safety and in-flight coalescing. The daemon path is
runtime-owned subscriptions plus typed events; explicit catch-up remains available for repair and tests.

Account workers start authenticated rejoin for durably and natively `Unrecoverable` copies without
restarting healthy peers or requiring a host Repair command. The existing Repair action can rearm an eligible
parked episode; restarting alone does not reset its budget. Usable forks retain explicit replacement consent.
See the [automatic rejoin contract](../../docs/marmot-architecture/invitation-recovery.md#automatic-rejoin-of-an-unrecoverable-copy)
for device authorization, durable retries and the limits of history recovery.

The runtime exposes account status, group listing/showing, message listing, and snapshot-plus-live subscription APIs,
so CLI and native surfaces never open the databases directly.

**Startup.** `MarmotAppRuntime::start()` returns at local readiness: persisted account sessions are hydrated and
worker-routed local reads are available. Relay activation, group-subscription registration, shared-directory
synchronization, and initial catch-up continue asynchronously. Hosts should render local chat projections at that
point, show network progress separately, and let later relay events refresh or reorder rows. Mutating worker commands
received during initial catch-up are deferred and replayed in order once the live client is ready. While an owned
comparison's network request runs outside the worker, an empty deferred queue permits both direct sends and durable
local submissions to use the live client. Durable submissions retain the same completion, retry and projection path
as steady-state sends; they do not bypass an earlier deferred command. Automatic push-registration gossip after startup, worker reconnect, catch-up, or a receive/recovery pass arms the
durable retry timer (and retries firing during startup drain wait until the drain settles) rather than awaiting the
gossip batch before servicing sends.
Inline activation and KeyPackage maintenance can still delay sends. A running push pass, scheduled or explicit, gives
way to a waiting durable submission instead. It stops waiting for acknowledgements and leaves what it has already
prepared to the outbox. It still finishes the group or the repair reply that it is at, which can mean waiting for that
group's subscription, and leaves the rest to its next retry. Direct sends still wait for the pass.
The push gossip that a leave or a local chat deletion has to publish first does not give way.

Engine-queued sends receive an ordinary worker wakeup when their group's required publication acknowledgements and
MLS confirmation are complete, even if a secondary relay still has a later replication retry scheduled. The runtime
keeps the original relay event and retry deadline. Unmet required acknowledgements and pending MLS confirmation keep
their publication barrier.

A queued direct send (plain text, draft, or app event) or a new same-account durable admission lets the managed worker
yield a scheduled secondary retry that is already waiting on a relay. Direct commands retain FIFO order. This applies
only after required acknowledgements and MLS confirmation are complete. Unfinished attempts remain conservatively
recorded as possibly exposed and retry their exact saved bytes after backoff. The
worker finishes its current local effects before servicing the new send; required publication and confirmation work
is not cancelled. A waiting durable submission runs after the worker commands queued by the time the worker sees it at
the front of the outbox: commands that arrive later wait behind it, so a steady stream of reads cannot hold it back.
Earlier blocked commands keep their ordering and do not delay it, and a temporarily unavailable submission keeps its
existing retry deadline. Outside catch-up, submissions take turns with convergence passes, live input, and recovery,
avatar, presentation and scheduled work. A convergence pass between two submissions handles group updates and required
publishes, but a secondary retry yields to the next queued submission without trying its relay. While one is overdue,
its passes can take every one of those turns, so the retry, live input, and avatar and presentation work wait until no
submission is queued. Each worker pass also serves one ready recovery-runner turn and one short native-replay turn
before it looks for a submission. Usually four or five passes separate two submissions.

For new durable admissions in the current runtime, `send_queue` and `outbound_message_queue_wait` measure the interval
from the committed admission to its first worker execution. Execution and publication remain separate measurements.
Repeated tokens and completion retries do not restart that observation. The private correlation map is bounded to
1,024 observations per runtime; capacity omissions and shutdown cancellation count as cancelled observations, without
a successful queue-duration sample. A retained admission can remain observed across sign-out within the same runtime.
Permanent account removal cancels its remaining observations. Admission and selection use per-account gates;
observing a send does not add a cross-account database lock.
Rows restored in a new runtime have no original monotonic admission instant and produce no fabricated queue-duration
sample. These measurements do not include host rendering or every subsequent engine/retry wait.

**Per-account worker isolation.** A failed account open does not discard a sibling that reached local readiness.

- A failed account gets an in-memory retry delay starting at one second and doubling to a 60-second cap. The next
  reconcile or worker request after expiry admits one attempt; there is no background retry timer.
- `restart_account` explicitly retries an eligible account. Successful sign-in, signer registration, and committed
  setup/onboarding transitions reset that account's delay; successful startup clears its failure record; account
  removal, deactivation, and runtime shutdown discard it.
- Reconcile and start still report an error if any eligible account failed or is cooling down, while healthy workers
  stay usable through account-scoped commands.
- Signed-out, missing-signer, and onboarding-gated accounts remain ineligible even after a reset.

**Relay settings.** `account_relay_liveness` reads configured relay URLs with the account's socket status,
last attempt time, and available connection-error category. `subscribe_relay_liveness` supplies an initial snapshot
and event-driven replacement lists; `RuntimeRelayLivenessSubscription::close` stops only the observer.
`reconnect_relay` requires a running managed account and checks configured membership and dial safety. Its worker
serializes reconnect with configuration reconciliation. The response wait is capped at sixteen minutes to allow
queued long-running commands; after dispatch, the dial wait is capped at five seconds.
Existing roles and ownership remain unchanged. Managed workers
retire newly dialed manual connections when their configured membership ends, independently of UI observers.
Configuration-cache errors are reported and retried on worker maintenance ticks without blocking receive startup.
Reconciliation is rearmed on transport activation, including in-place startup retries.
These session-local rows do not establish message delivery.
See the [binding contract](../marmot-uniffi/README.md#relay-liveness) for state and privacy semantics.

**Shutdown.** Hosts whose process can be suspended must call `MarmotAppRuntime::shutdown_and_close`, which closes every
database and releases file locks; `shutdown` alone does not. See
[local artifact safety](../../docs/marmot-architecture/overview/local-artifact-safety.md). A projection update
reaches live subscriptions only after the write behind it has committed, so an update a host received that way is
still stored after `shutdown_and_close`.

For where the code lives (`src/runtime/`, `src/client/`, `src/media/`, and so on; the user directory is the [`nostr-directory`](../nostr-directory) crate
and the diagnostics exporters are the [`marmot-observability`](../marmot-observability) crate) see
[`AGENTS.md`](AGENTS.md).

## Remote signer accounts

The runtime owns NIP-46 sessions for `bunker://` and client-initiated
`nostrconnect://` pairing. Each account has an independent transport and
communication key. Permission approval precedes connection, and stored sessions
restore before account workers without host signer callbacks. Sign-out and wipe
erase the communication key; terminal storage close preserves it for restart.
Native login/register adoption is runtime-owned once admitted: dropping its future
stops waiting, not adoption. First await successful session `connect`; `nip46_login`
accepts only an already-verified `Ready` session and never silently connects.
Poll `Nip46Session::state_json` for login progress, signer requests, and KeyPackage
publication. The worker prioritizes initial external-signer publication over inbox catch-up.
To change an existing pairing, call `nip46_replace(current, replacement)` with
the handle from `nip46_resume` and a fresh `Ready` session for the same user.
Login and registration refuse a different attached session with `AccountBound`.
`ClientKeyInUse` means the communication key is bound. `Busy` means the local request queue is full.
Pairing is separately caller-owned and cancellable, with no account mutation while unbound.
Reconnect never resumes an adoption retired by an earlier disconnect.
Rollback still cleans its binding without cancelling a newer generation.
Account deletion excludes session resume until credential erasure and removal finish;
a queued resume reports the removed account, leaving a fresh pairing free to log in.
Explicit session cancellation, disconnect, or logout interrupts adoption; shutdown
interrupts and settles owned adoption before returning. Failed completed-account
rebind restores prior local signer state and activation, but does not retract
already-published KeyPackages. These rollback guarantees exclude host callback/NIP-55 login.
See [external signer accounts](../../docs/external-signer-accounts.md#nip-46-sessions)
for pairing, permission versions, recovery, cancellation, and credential storage.

## SOCKS5 routing

Hosts install an installation-wide policy before constructing any runtime:

- **Off** connects directly, with the existing DNS validation and pinning.
- **Required** connects only through the configured numeric SOCKS5 endpoint. It never falls back to direct.

`set_network_policy(root, keychain_service, policy)` stores the policy in the root's `shared.sqlite3` with one durable
(`synchronous = FULL`) commit, so a save that returned survives a system crash. Once that commit succeeds the save
returns success, even if restoring the connection's `synchronous` setting or closing the connection fails afterwards.
Proxy credentials are sealed there with ChaCha20-Poly1305 under the root's network policy key, bound to the endpoint and
Tor flag. That key is the only secret in the platform keyring. Only a root that records no key creates one: its first
authenticated save writes a new key under `keychain_service` and records which entry holds it in the same commit as the
credential sealed under it. If that commit fails, nothing is recorded and the new keyring entry is left unreferenced.
Every later save reuses the recorded key and writes or deletes no keyring entry. A recorded key this process cannot
read fails the save closed with `NetworkPolicyUnavailable`, exactly as it fails a load; a save never replaces it, so
`reset_local_root` is the way forward. Loading reads the key from the service that created it, so loading and
installing take only the root. The IPv6 endpoint's scope id and flow label must be zero, since the saved endpoint keeps
neither.

A keyring write or delete that the backend reports failed fails the save or reset. On Android, `marmot-account` depends
directly on a pinned Git backport of `android-native-keyring-store` (open-source-cooperative/android-native-keyring-store#80)
that reports a `SharedPreferences` commit that fails to reach disk, rather than the crates.io `1.0.0` release, which
discards that result. Because it is a direct dependency and not a workspace `[patch]`, an app pulling MDK through Git
resolves the same source. A failed first key write therefore returns `NetworkPolicyUnavailable` before the policy commit:
the previous policy stays in place, in this process and after a restart, and the save can be retried without a reset.
A failed key deletion during reset returns `NetworkPolicyKeyForget::RemovalFailed` after the wipe finishes. The backend
keeps each named store in its own `SharedPreferences` file that each process loads into memory once, so MDK keeps each
root's key in its own named store: a process holding a stale copy of one file can only write over that root's key, whose
saves and resets the root's lease already serializes. Opening a key's store creates it if it is missing, and each such
store's file and Android Keystore key stay behind, empty, after a reset.

Every process opening that root, including notification extensions and background workers, loads and installs the
policy before constructing a relay plane or HTTP client. An unreadable saved policy, a missing key or a credential that
fails to open fails closed with `NetworkPolicyUnavailable`. No stored override preserves the legacy `WN_SOCKS5_*`
fallback. With no saved policy, an invalid value fails client construction with `InvalidInput` and installs nothing, so
the host can save a valid policy and open the client again in the same process. Only a routing call made before any
policy is installed, outside client construction, latches the invalid value; recovery then needs a restart. A process
routes by one policy for its lifetime: a change made after any client exists is saved and returns
`NetworkPolicySave::SavedForRestart`, `network_status` keeps reporting the live policy, and the next launch starts
from the saved one. Until then, clients that process opens on that root keep the live policy; a root whose saved
policy differs for any other reason, or that has no saved policy and whose `WN_SOCKS5_*` fallback differs, fails to
open with `NetworkPolicyUnavailable` rather than route by a policy it did not choose.

Before opening a client, use the free `set_network_policy`, `load_network_policy` and `install_network_policy`. Each
takes the root's runtime lease and refuses while a client or a reset holds it. With a client open, use
`MarmotApp::set_network_policy` and `MarmotApp::load_network_policy`: they hold the client's storage admission, so
`close_storage` waits for them and refuses later calls, and a closed client holds no lock in the root. Loads finish their
SQLite read before any keyring I/O.

`reset_local_root(root)` removes the policy key and wipes the root's data while holding its exclusive runtime lease. It
leaves the directory and lock file in place and refuses while the root is in use. Before deleting the key or any file it
creates a reset marker in the root and syncs the directory; once every file is gone it syncs the directory again, then
removes the marker and syncs once more. While the marker exists, opening the root and installing, loading or saving its
policy fail with `NetworkPolicyUnavailable`, and running the reset again finishes it. Outside Unix, where directories
cannot be synced, the marker covers an interrupted process but not a system crash. The reset reports an unreadable store
as `NetworkPolicyKeyForget::StoreUnreadable` after wiping the data, and a key the keyring refused to delete as
`NetworkPolicyKeyForget::RemovalFailed`, also after wiping it: the key protects only credentials the wipe removed, and a
reset stopped by a failing keyring would refuse the root on every retry. A stored key reference that MDK did not generate
(`network-policy-key-` plus 32 lowercase hex digits) is never passed to the keyring, since it could name an unrelated
entry such as an account signing key: loads and saves fail closed, and reset wipes the files and reports
`NetworkPolicyKeyForget::InvalidKeyReference`. The reset marker is only ever created new, never opened for writing, so a
pre-existing marker hard-linked to another file cannot truncate it. A reset resumed after an earlier attempt already
removed the shared store reports `NetworkPolicyKeyForget::RemovalUncertain` unless that attempt recorded the key's
deletion. On Windows, reset refuses a root that is a symlink or junction rather than wiping its target.

Opening the shared store creates a missing root owner-only and leaves an existing root's mode as the host set it; the
database and its sidecars are always owner-only.

`tor_egress: true` is an explicit declaration that the endpoint provides Tor egress. Only then may HTTP use Tor's
`RESOLVE` extension instead of local DNS. The returned address is still validated and pinned, and the HTTP connection
uses `socks5://` with that IP. Generic SOCKS5 always keeps local resolve/validate/pin behavior. A successful Tor check
reports whether the connection arrived through Tor; it does not attest the proxy's destination policy.

`check_network_policy(policy)` tests a candidate without installing it. Off does no I/O. Required performs one bounded
HTTPS request to `check.torproject.org` through the candidate only, with no redirects and a 16 KiB response limit.

SOCKS5 has no encryption of its own. RFC 1929 sends the username and password in cleartext on the TCP connection to
the proxy, before any TLS to the destination starts; this is unchanged from the environment variables. On a loopback
endpoint that connection never leaves the device. On a LAN endpoint, such as a Tor daemon on another machine, anyone
on that network path can read the credentials, so treat them as a way to separate circuits (Tor's
`IsolateSOCKSAuth`), not as a secret, or protect the link itself (a VPN or an SSH tunnel to the daemon).

The policy covers relays, directory clients, NIP-46 sessions, media, Open Ranking, collectors and audit uploads.
`ALL_PROXY` cannot replace it and `NO_PROXY` cannot bypass it. Invalid configuration, connection failure and
authentication rejection never fall back to direct. `.onion` endpoints and Preferred mode are not part of this API.

Legacy environment variables remain supported until a host installs a policy:

| Variable | Value |
| --- | --- |
| `WN_SOCKS5_PROXY` | Numeric IP and nonzero port, such as `127.0.0.1:9050` or `[::1]:9050`. |
| `WN_SOCKS5_USERNAME` / `WN_SOCKS5_PASSWORD` | Both empty, or both nonempty UTF-8 without NUL totaling at most 234 bytes. |
| `WN_SOCKS5_TOR` | `1` explicitly enables Tor remote resolution; empty or `0` disables it. Any other value is a configuration error. |
| `WN_NETWORK_MODE` | `off` selects direct routing before stale proxy settings are read; `required` requires an endpoint. |

## Local storage

The runtime owns these local SQLite stores:

- **Per-account session database** (`accounts/<label>/session.sqlite`, SQLCipher): authoritative protocol and recovery
  state plus app projections: joined groups, app-component profile/image/admin/Nostr-routing projections, pending invite
  confirmation state, seen relay events, and sent/received message projections. It has a numbered migration history;
  [the storage policy](../../docs/marmot-architecture/storage-format-v2.md#operational-policy) names the oldest version
  it upgrades from directly.
- **Per-account directory cache** (`accounts/<label>/app-cache.sqlite3`, SQLCipher): the Nostr user directory —
  local-account links, profile metadata, follow-list caches, bounded search-graph edges, discovered user relay lists,
  and KeyPackages.
- **Installation-wide `shared.sqlite3`** (owner-only, unencrypted): a provenance-stripped public-directory mirror,
  relay-telemetry and audit-log preferences, and the telemetry installation id.

For `N` active signing accounts whose stores have been opened, this is up to `2N + 1` current SQLite files.

The two directory tiers are reconcilable caches, but normal upgrades should preserve them, and `shared.sqlite3` also
holds durable installation settings that are not disposable. The per-account cache has its own numbered
`app_cache_schema_migrations` ledger and refuses versions newer than the binary supports. Each migration commits its
schema/data changes and ledger row atomically; version 1 validates and adopts existing unversioned tables without
discarding directory or search data. Invalid shapes or migration names fail closed. The shared store still initializes
tables without a numbered ledger; neither tier uses the session database's migration version.

## Account bootstrap and KeyPackages

**New accounts.** Bootstrap publishes the required NIP-65 kind `10002` and inbox kind `10050` relay-list events, a
kind `0` profile, and an initial last-resort Marmot kind `30443` KeyPackage from a default relay set. Account setup
requires acknowledgements from its operational relays. Generated setup also reads both relay lists back and stays
`Publishing`, retrying without an attempt limit, until a relay its current NIP-65 list advertises serves both: an
acknowledgement alone is not availability. Each relay on the route or in the NIP-65 list that has not been seen serving
a list keeps owing it, across restarts: setup and then account maintenance resend the signed event to a relay whose read
finished without it, read back once on each start and then at most hourly, and stop once every relay serves it. A newer
list the account signs becomes the one owed. A setup already past its bootstrap publication when the app upgraded has
no recorded lists, and finishes on its acknowledgements as before (mdk#4202).

Interactive sign-in keeps a notice before initial KeyPackage publication: signing
in alone does not restore existing chats or messages. The historical `SingleDevice`
step and acknowledgment APIs retain their names and consent rules, but current
findings no longer declare all multi-device use unsupported. Hosts may opt in via
`OnboardingOptions::pass_device_notice_when_none_found` to pass `SingleDevice`
automatically after complete empty discovery (while keeping `single_device_notice`
populated) and `OnboardingOptions::create_missing_inbox_list` to publish the
recommended kind `10050` inbox list automatically after complete discovery confirms
none exists (reported in `OnboardingSnapshot::created_inbox_list`).
`OnboardingOptions::selected_relays_only`, `AccountSetupRequest::selected_relays_only` and
`MarmotApp::set_account_selected_relays_only` keep an account
[off public indexers](../marmot-uniffi/README.md#keeping-an-account-off-public-indexers). See the shared
[notice copy and advisory discovery limits](../marmot-uniffi/README.md#single-device-notice).
Hosts adopt that presentation through localization; MDK owns the pause, discovery
and publication gate.

- KeyPackages are published to (and fetched from) the account's NIP-65 relays; there is no dedicated KeyPackage relay
  list.
- Generated account setup can supply public indexers for copies of the relay lists and kind `0` metadata. Indexers are
  publication-only: they are not declared in NIP-65, used for KeyPackages, or recorded as bootstrap relays. Indexer
  copies are best-effort per endpoint, start after operational bootstrap confirmation and before initial KeyPackage
  publication, never delay account readiness, and are cancelled on runtime shutdown or account removal.
- Import flows can check whether those lists already exist before writing local account state. The same status API can
  fetch relay-list events from supplied bootstrap relays and store discovered user relay/KeyPackage data for
  deterministic CLI development.
- A KeyPackage publish or rotation never replaces lists the identity already published. When the cached lists are
  incomplete (an identity imported offline, or a kind `10002` with read relays only), it first reads the published
  lists from the app's relays and the outboxes they advertise, and adopts what it finds. It publishes the app's relays
  only for a list that read proved absent. A read that could not finish fails with `DirectoryLookupIncomplete`, and a
  published list with no usable relay fails with `MissingRelayLists`; neither publishes anything. An open generated
  setup still owns its lists.

**Publication.** KeyPackage publication keeps a stable replaceable `d` tag per account and tracks the decoded
KeyPackage ref separately. Normal publish reuses only a cached current-profile last-resort package; explicit rotate, a
legacy cache entry, or a lifetime-policy rejection creates a new current-profile package under the same slot. The
session runtime refreshes the slot at least weekly, after a consumed Welcome and when supported capabilities change;
see [marmot-session](../marmot-session/README.md#this-devices-keypackage-slot).

**Inventory.** `account_key_package_records` / `account_key_packages` expose one current relay event per addressable
slot in the validated fetch window. `account_key_package_relay_events` returns that window's current and superseded
public events, so a client can delete a superseded event id without targeting the current winner or inventing a second
Published row.

Local-first hosts should call `local_account_key_packages` immediately, then independently await
`refresh_account_key_packages` and replace the displayed snapshot.

- The local read is storage-only: it does not wait for network startup, start a worker, or query relays. It is
  synchronous SQLCipher I/O on the caller's thread, so keep it off a UI or main thread. All local rows have
  `relay == false`.
- `local_state` is the durable lifecycle (`Current`, `PendingReplacement`, `RetainedPrivateMaterial`, `OtherOwned`);
  `record.relay` is a validated relay observation. Do not infer lifecycle from empty event IDs or `published_at`. A
  retained row stays `RetainedPrivateMaterial` even when that exact event is observed (`record.relay` becomes true).
- A failed or cancelled refresh must keep the local result. Empty bootstrap relays remain network-enabled. After a
  mutation, re-read local inventory rather than applying an older refresh.

**Legacy cutover.** Account open performs the strict profile cutover before transport processing: the encrypted session
transactionally retires every locally stored legacy KeyPackage private bundle, then the app best-effort deletes cached
and relay-discoverable legacy kind `30443` events. A private owner-only retry marker is written before relay cleanup, so
a crash or relay failure cannot restore legacy join capability or lose the obligation to publish a current replacement.
Legacy Welcomes are terminally rejected. Already-joined legacy groups remain usable by their existing members,
including their Media V1 state, but membership additions and re-additions are refused.

## User directory and search

The user directory is keyed by Nostr pubkey. Account setup and the daemon can refresh a local account's contact-list
event, pre-cache direct follows, and cache profile metadata for those likely contacts. Runtime startup builds chunked
directory subscriptions for local accounts and known users so profile, follow-list, relay-list, and KeyPackage updates
keep warming the cache.

**Direct-follow availability.** `follow_availability_page(account_ref, after, limit)` reads a keyset-paged projection
of the selected account's direct cached follows without networking. `ready` records a selected current compatible
KeyPackage and its `fresh_until` deadline (the earlier of MLS expiry and publication freshness), not proof that a
particular client is installed. `unknown` covers missing, stale,
incomplete, malformed, replaced, and expired results. A completed clean, deleted, or obsolete miss is `not_found` for 15
minutes, with check and expiry timestamps plus network provenance.

`refresh_follow_availability` processes at most 100 follows with four concurrent target lookups, a 10-second target
deadline, and a five-minute target-processing budget. Results persist per target and remain readable while the refresh runs.
Poll `follow_availability_status` for aggregate progress and call `cancel_follow_availability` with
the observed operation id to stop it without cancelling a newer operation. Completed refreshes have a 60-second
cadence. Pages contain at most 100 rows and always join the current follow list, so account switches and unfollows do
not expose another account's projection.

**Profile sanitization.** Incoming kind `0` strings are sanitized in `nostr-directory`'s `src/records.rs` before they
are cached:

- `about` keeps normalized line breaks: adjacent CRLF and a lone CR become LF, U+2028 and U+2029 become LF, and interior
  blank lines stay. Every other known string (`name`, `display_name` / `displayName`, `picture`, `banner`, `nip05`,
  `lud16`) stays single-line.
- Both modes remove tab and every other control, including NUL, ESC, BEL, DEL, and C1 (U+0085 is removed, not treated as
  a newline). Ends are trimmed after filtering, the value is capped at 4,096 Unicode scalars, and any trailing whitespace
  exposed by that cap is trimmed.
- A previously cached bio that already lost its line breaks stays until a newer event is accepted; an equal
  `created_at` does not replace the cached row. Publishing a local profile caches the submitted value directly without
  reparsing it.

**Cache-only search.** `search_cached_users(searcher, query, limit)` searches public profiles learned through **any
connected account**, including un-promoted profiles from previous searches, without relay access or group membership
reads. A profile learned during a search under one account is intentionally searchable under another. Private
labels/nicknames do not participate. `is_followed_by_searcher` is relative only to the selected account; another
account's follows never confer that label.

**Streaming search.** `search_users` emits a `CachedResultsFound` batch, then streams Vertex (Open Ranking) profile
discovery independently of the bounded follow-graph traversal. The runtime resolves group co-members on the graph path,
after the subscription is returned.

- Consumers insert `new_results` and replace `updated_results` by `account_id_hex`, then re-sort. `total_result_count`
  counts unique people. Deduplicate by account ID across searches and pages as well as within a stream.
- Radius 255 means no established graph distance yet; one may arrive later. Radius 1 also includes group co-members, so
  only the explicit follow flag means "You follow". Requested radius windows filter known distances; other
  cached/provider identities remain discoverable and can recur on later pages.
- Cache materialization is capped at 10,000 distinct identities per account cache (in account-ID order), matching the
  shared directory's cap; the cache-only API and the stream's initial cache batch return at most 10,000 results. At that
  scale local results can be partial; network enrichment remains available.

Hosts should run the cache-only call off the UI thread on each query change, debounce network searches separately, and
discard results when the query or selected account changes. Dropping the streaming subscription cancels both network
sources, including blocked membership reads. A failed cache read or unavailable group membership is an optional-source
failure: search continues without that input rather than emitting a terminal error. Vertex's signed profiles are cached
only in the un-promoted search tier; discovering a stranger never creates a live per-author subscription. Traversal
keeps its radius, candidate, batch, and timeout bounds. Aggregate `search_stage` timings separate cache reads,
membership, provider response, profile hydration, and network completion, without logging queries or identities.

## Groups and invitations

### Start a direct conversation

```rust
pub async fn start_direct_conversation(
    &self,
    account_ref: &str,
    peer_account_id: &str,
) -> Result<GroupId, AppError>

pub async fn start_direct_conversation_with_options(
    &self,
    account_ref: &str,
    peer_account_id: &str,
    options: DirectConversationOptions,
) -> Result<GroupId, AppError>
```

`MarmotAppRuntime::start_direct_conversation` accepts a hex or npub peer identity. The account worker serializes the
existing deterministic direct-conversation lookup with creation. If no reusable conversation exists, it creates an unnamed
group with the creator and peer as admins in the same founding state and Welcome. Reusing a group preserves its roles
without an admin-policy update. Generic creation remains separate and does not infer direct-chat intent from a name or roster.

The returned opaque MLS group id confirms canonical local state, not Welcome delivery. Retained Welcome delivery continues
independently. Cancellation after command admission detaches the caller while the worker completes creation and retains
delivery work. Retry after cancellation, response loss, or projection failure recovers and reuses the canonical engine group,
even when the chat-list projection is missing. If a matching canonical group is eligible for reuse but cannot hydrate, retry
returns an error rather than creating another group. Removed and disbanded copies do not block a fresh start. Concurrent
starts on the same account return one local group. Simultaneous starts by different accounts can create two groups, each
with both accounts as founding admins.

`start_direct_conversation_with_options` takes founding options for a new group. A nonzero
`DirectConversationOptions::disappearing_message_secs` is written into the founding MLS state and Welcome, as
`AppCreateGroupOptions` does for generic creation, so the recipient joins with that duration and no retention commit
follows. Options apply only when the call creates the group: reuse, retry, and same-account concurrent starts return the
existing group with its founding duration and roles, whatever duration they propose. A nonzero duration requires the
peer's KeyPackages to support message retention. When a lookup finds only KeyPackages incompatible with the chat's
founding requirements, the start returns `AppError::IncompatibleKeyPackage` if relay-list discovery, the KeyPackage
reads and one more read all completed. KeyPackage reads return only the deletion requests tagged with the KeyPackage
kind, so on every relay they covered the lookup also asks for a deletion request naming the newest refused KeyPackage or
its `d` slot. If it finds one, that KeyPackage is dropped and the peer's remaining KeyPackages decide the result. If any
of the three did not complete, the start returns `AppError::DirectoryLookupIncomplete`. Either refusal creates no chat.
The lookup is bounded: complete discovery requires reading relay lists on the configured directory relays and on every
eligible outbox the newest list names. KeyPackage reads cover those outboxes, a tied list's outboxes when one read admits
them, and at most eight more configured directory relays. A relay that a list names twice, or with and without a
trailing root slash, is one relay: it is read once and counts once toward a read's limit. A compatible KeyPackage
published only elsewhere is not seen.

If the newest list names an eligible outbox not queried for relay lists, finding no usable KeyPackage returns
`AppError::DirectoryLookupIncomplete`, even after a deletion removes the last known slot. Finding no usable KeyPackage
also returns this error while the journal keeps a publication of the peer in a `d` slot that the lookup did not account
for: the reads returned neither that publication nor a newer one in the same slot (not counting one dated past the
clock-skew allowance), the journal knows no newer one there either, and no deletion request covers it. The journal keeps
a publication for 30 days and five minutes from its creation and holds a bounded number of publications and deletion
requests. A publication it has dropped no longer blocks a verdict, and a deletion request it has dropped no longer
accounts for one. A relay list published in the same second as the peer's and naming other relays never supports an
incompatibility. If a tied list names an eligible outbox that no KeyPackage read covered, the start reports an
incomplete lookup rather than a missing KeyPackage. This can happen when the two lists together name more outboxes
than one read admits.
`start_direct_conversation` is the same call with default options, which leave disappearing messages disabled.

There is no immutable cross-client DM provenance, so MDK cannot prove legacy groups eligible for automatic admin repair.
Legacy and generic groups retain their authoritative roles, including unnamed two-member groups. Clients using generic
creator-only creation remain interoperable: recipients accept the founding admin set through the Welcome, but cannot
self-promote if they are not admins. Those clients must adopt the explicit start operation to create symmetric direct chats.

**Experimental shared invitation decisions.** With device groups enabled, updated clients share Accept/Decline for
one authenticated admission generation and its automatic sibling Adds (mdk#2628 D96). A separate external Add batch
or admission fork can prompt again; older unidentified invites stay local-only. A sibling Add forwards how the adding
device holds the chat: its original inviter, and for an unidentified copy whether it is confirmed, so the new device
shows it confirmed or as an invitation from that inviter (mdk#3546). Higher version wins, with decline
winning an equal version. Acceptance preserves membership, block/rejoin checks and explicit archive intent. Decline
records durable work for this matching local leaf's ordinary Leave; a later accept never cancels an already-requested
Leave or joins a device. `published = 0` with `CompletionUnknown` reports pending work, not completed departure by
all devices. An explicit user Leave, including declining an invitation, also records Decline for the current identified
admission before departure publication when this device trusts a device group. Archive, local deletion, sign-out and removal never create that
choice. Unknown admissions, absent device-group trust and a held maximum decision version keep ordinary leaf Leave
independent; a maximum skips a new choice rather than preventing departure.

A known decline for the current admission also holds new automatic sibling Adds, even before ordinary Leave can be
requested. Private KeyPackage requests follow the ordinary stock rules. A decline does not reach a copy this device
already deleted locally. A later winning accept can resume an existing opted-in
flow; it creates no Add or join obligation. Other generations and new founding admissions stay independent, and
already admitted or signed traffic follows its ordinary settlement rules.

This uses kind475 plus versioned sibling Welcomes, with no new host command or capability negotiation. Custom
experimental senders and receivers must update together before using invitation sync; V1 Welcomes and their retries
are not retrofitted. Hosts continue to render MDK's invitation and membership projections and must not infer broader
account-wide departure across unrelated generations.

`AppCreateGroupOptions::initial_admins` names invited account references to grant admin in the founding group state.
The creator remains an admin. Omitting this option preserves creator-only admin authority.

**Creating and inviting.** Group creation and invites take pubkeys at the action boundary. The app canonicalizes and
deduplicates the requested roster and fetches current KeyPackages in bounded multi-author relay batches before building
the MLS add.

Create and invite return `GroupMemberResult<T>`: an optional operation result and ordered `member_outcomes`, one per
canonical account. Each selected account reports its device count; selection does not imply Welcome delivery or joining.
Unavailable accounts carry typed package, inbox-route, or incomplete-lookup outcomes and are omitted from the one MLS
operation. If a nonempty roster has no eligible account, `operation` is `None` and no group or commit is created.
An explicitly empty create still creates a creator-only group.

Invalid input, self-inclusion, invalid admin intent, and authorization failures remain whole-operation errors.
Empty invitations and invitations that add no device remain errors, even when another requested account is unavailable.
Storage failures propagate instead of being classified as unavailable recipients. Initial admins must belong to the
requested roster, but only selected accounts receive their requested role.
`AppCreateGroupOptions::member_resolution` defaults to `Partial`; `Atomic` rejects the entire roster on its first
recipient failure. `invite_members_with_initial_admins` takes the same policy explicitly. `start_direct_conversation`
uses atomic resolution, preserving its existing failure behavior.
Simulator app/process membership actions also use atomic resolution before mutating their tracked groups.

- Cached packages are useful for discovery, but cannot authorize an invitation or substitute for a failed relay lookup.
  This also applies to another account on the same installation: its local package record is not an invitation
  shortcut, and its published package must be reachable on relays. Relay freshness is not proof that the recipient still
  owns private material; it avoids authorizing from a stale local copy.
- Hosts may prewarm the same bounded composition lookup without reserving packages or durably admitting strangers; the
  final action still discovers routes, reads unexpired prewarmed outboxes only as hints, and fetches packages again
  before the mutation validates them; only a later prewarm skips discovery. Each prewarm call
  requests a fresh readiness signal, so debounce roster changes. The process-local prewarm cache keeps only bounded
  relay metadata; only completed discovery and advertised-outbox metadata hops renew its freshness deadline, and a
  usable package returned after an incomplete metadata hop does not make previously cached routes fresh.
- Directory diagnostics (such as `wn keys check` / `keys fetch`) may still describe cached public packages. Their availability
  result is advisory and does not guarantee a fresh relay lookup or acceptance by the create/invite admission policy.

When advertised outboxes have no usable invitation package, lookup makes one supplementary pass over up to eight
safe configured discovery endpoints that were not already searched. Explicit bootstrap endpoints supply this set for
direct directory lookups. Successful advertised lookups skip the supplementary pass. Recovery keeps observed
replacement barriers and requires complete package coverage and completed deletion queries for each usable candidate
across the searched routes, and for the newest refused candidate before it reports an incompatibility. Separate exact-event and timestamp-scoped coordinate filters ask for one signed deletion;
unrelated deleted posts cannot fill their limits. Any verified matching deletion rejects the candidate, even when
another route is incomplete. Accepting a candidate requires complete empty queries on every required route; unknown
coverage and the twelve-candidate budget remain retryable. Signed deletions cannot revive an older slot version.
For direct diagnostics, the existing future-record cache fallback also requires this proof for its cached public
metadata. Incomplete recovery refuses that fallback; a revoked or superseded cache entry is never returned.
Cached entries without a usable public event identifier are ineligible for this fallback.
Member resolution and direct lookup each have a 50-second overall deadline. Relay visibility still cannot prove that
the recipient retains the private package, or that every relay disclosed all replacements and deletions.

**Routing.** New Nostr-routed groups generate `marmot.transport.nostr.routing.v1` at creation, store the component bytes
in signed MLS app data, and project the decoded `nostr_group_id` plus relay list into group subscriptions and publish
targets.

**Leaving.** An admin account's Leave, including declining a pending invitation that made it an admin, is refused with
`AdminCannotSelfRemove` before anything is written or sent; the host demotes it first (`self_demote_admin`) and then
leaves, and a last admin first makes another member an admin. `requires_self_demote_before_leave` says so. With
device groups on (the default; `MarmotApp::admin_leave_steps_down`), User Leave instead records the leave and lets the
engine step this account down when another active administrator account remains, then request its own leaf's SelfRemove;
the call returns before the step-down is published. The last active administrator account is refused on all its devices
before a choice or departure is published (mdk#3014 keeps that automatic step-down off elsewhere). Queued work is
pending, not completed departure; native Leave owns its retry. Sign-out never records a shared Decline; in a chat its
account administers with another account it steps the account down and then leaves (mdk#2818, below). The coarse
chat-list Leave action only opens this authoritative flow. A recorded Decline remains if a later eligibility check
refuses departure. Without a trusted device group there is no new shared departure obligation. Already admitted native
work follows its ordinary retry rules.

**Welcomes.** Incoming welcomes are joined automatically at the MLS/session layer, then projected as pending local
chats. Clients render accept/decline UI from the group record: accept clears `pending_confirmation`; decline publishes a
leave, clears the pending flag, and archives the local projection so normal chat lists hide it.

For outbound Welcomes, canonical group creation or a confirmed Add can succeed while delivery fails. Subscribe to
`WelcomeDeliveryPending` and read `pending_welcome_deliveries` for the retained repair handles. Their optional
`size_class` explains an all-target size refusal on the observed attempt, without relay details or an assumed relay
limit. A legacy Welcome can have earlier exposure hidden by a crash or expired bookkeeping: neither a present class
nor Unknown proves delivery or non-delivery. This also applies to a Welcome `EventTooLarge` error; keep native retry
work and confirmed state. A specific diagnosis may become Unknown after a coarse legacy retry, while the same delivery
debt and membership remain. Notices remain once per process/Welcome; use the query or an explicit retry's error for
later causes. Diagnosis storage is best effort and never owns retries, adds another member, or rolls back the Add.

**Members are accounts.** An account with several devices holds one MLS leaf per device in a group. Every member
projection groups leaves by account: member records, rosters, member-id pages and conversation snapshots list each
account once with its `device_count`, and `member_count`, admin counts and direct-chat detection count accounts. A chat
between two accounts stays direct, and takes its title and avatar from the other account, whatever devices either
person uses. Membership rows follow the engine's account-level changes: a second device joining, or one of several
leaving, makes no row; an account's first device joining or last device leaving does.

**Committed group activity.** Commands and maintenance retain native cleanup and commit activity before subscription
work can suspend. Manual and scheduled convergence retain subscriber deltas through route refresh, checkpoints,
notifications and invitation recovery. Quiet observations return repaired deltas once without republishing the accepted
MLS commit. Cancellation preserves the owning client's pending work; these queues are session-local, not a crash-durable
event journal.

## Conversations

**Consuming received messages in local insertion order.** Rust consumers can subscribe to runtime events before
their initial read, then call `messages_after_insert_order(account, query, after)` with a group, a positive page
limit and a saved `AppMessageRecord::insert_order` (zero for a first read). The query returns matching source rows in
ascending local insertion order, including late arrivals with older sender timestamps. Process each page in order and
save the position of the last successfully handled row, including rows deliberately skipped (for example, sent or
invalidated rows). Repeat until empty. Keep the mark with the account-device database, group and kind filter that
produced it. Coordinate checkpointing with consumer side effects if processing must survive a crash without duplicates.

Use `MessageReceived` to wake the reader for that group. After receiver lag or restart, drain every tracked group.
Ordinary inbound projection commits a retained source before broadcasting. Recovery can announce an existing row
again. Imported history can add rows without a `MessageReceived`, and an edit targeting erased content can have no
stored row. Reconcile periodically if silent inserts matter.
Each page excludes blocked authors, blocked pending invites, retired stream starts and rows past their stored expiry.
Unblocking, updates and invalidations can change earlier results without moving their positions. Reread earlier rows
when reconciling those changes. The existing `messages_with_query` limit selects the newest window by sender timestamp.

- **Timeline search.** `timeline_messages_with_query` and `subscribe_timeline_messages` accept `TimelineMessageQuery`.
  The query combines literal Unicode-lowercased substring search, sender, inclusive `since`, exclusive `until`, and
  `TimelineAttachmentType` filters before the page limit. Time bounds use `timeline_at`. Attachment types are `Any`
  (the default), `Image`, `Video`, `Audio`, `File`, and `Attachment` (any attachment).
  Group queries retain canonical chat order unless `search_wall_clock` is true. With that flag, searches order by
  `(timeline_at, message_id_hex, group_id_hex)`; account-wide search cursors also require `cursor_group_id`.
  Default account-wide queries and windows retain timestamp/message-id ordering and cursors.
  Subscription windows retain filters and ordering through paging and live refreshes, use each
  edge row's group for cursors, and preserve a scrolled-back window's inclusive upper bound. Filtered and explicit
  wall-clock windows refresh from storage instead of applying unfiltered projection deltas.
- **Drafts.** Rust app/runtime draft commands expose selected metadata, conditional save/clear, keyed attachment bytes,
  and revision-bound sends. Post-commit invalidations let conversation owners reload the selected composer; durable
  outbox acceptance clears only the submitted revision. See the
  [draft lifecycle contract](../../docs/marmot-architecture/further-context/conversation-drafts.md).
- **Presentation.** The shared conversation presentation builds a compact header, shared capability hints, and a
  complete dictionary for its bounded visible identity references from local caches. Native management policy delegates
  to the same Rust selector. See the
  [conversation presentation contract](../../docs/marmot-architecture/further-context/conversation-presentation.md).
- **Live window.** `MarmotAppRuntime::open_conversation_window` combines that presentation with bounded history,
  retained read state, and the selected draft in one initial/live handle. It opens at first unread or latest, follows
  new arrivals in latest mode, preserves explicit/history anchors, and serializes paging with refreshes. A draft save
  with no other change re-reads only the draft: the replacement keeps its rows and asks nothing of the account worker.
  Capture failures keep timed retries; account teardown and subscription drop close the handle. It never marks read or
  loads attachment bytes. UniFFI and C expose the same handle.

`MarmotAppRuntime::submit_media_attachments` admits previously uploaded references
with an optional `reply_to_message_id` before its client-token argument. A target
adds `e` and `q` reply tags to the same kind-9 message as every attachment and the
optional caption. `None` sends ordinary media. The method validates the target
as exactly 32 bytes of hexadecimal and persists it in lowercase without reading,
consuming, or changing the composer draft.

`upload_media_with_client_token` and `upload_media_files_with_client_token`
capture the reply from their request's `message_tags` when `send` is true, as
White Noise Linux does before its upload worker starts. Either `e` or `q` may
name the target; multiple references must agree, ignoring hexadecimal case.
Reply references with missing, malformed, or conflicting targets fail before
any PUT. Both wrappers retain the lowercase target through upload and durable
admission without consulting the composer. With `send` false, their existing
upload-only behavior is unchanged.

## Agent events

Agent programs (marmot-agents) send agent items as kind 1201 and people's answers and controls as kind 1202, in the
shape of marmot-agents `docs/design/agent-kinds.md` (D-076). The content is a plain rendering; everything else is in
tags. MDK renames one tag of that design: a turn names the chat message that started it with
`["started_by", <event id>]`, not `e`, so an edit of the item still has exactly one `e` tag.

- **Sending.** `submit_custom_event` (crash-safe, by client token) and `send_custom_event` take kinds 1201 and 1202.
  An item must carry `v`, `state`, `title`, `harness`, `item_id`, `seq` and `fields` (JSON with a `type`), and an `e`
  only as the parent of an item in a thread (below); a request must carry one `p` and `details` (JSON with an
  `action`). Every other tag passes through unchanged. Each
  encoded event, an item's edits included, is at most `AGENT_EVENT_MAX_BYTES` (64 KiB); a larger one is refused.
- **Later versions.** `submit_tagged_edit_for_local_send(original_token, content, tags, token)` with the original
  item's token sends a kind-1009 edit naming the item's first event and carrying the whole item again with a higher
  `v`. Resubmitting a token after a restart returns the same event and sends nothing new.
- **Only to the members it was for.** `submit_custom_event_to_members` and
  `submit_tagged_edit_for_local_send_to_members` take the member accounts (hex pubkeys, the sender's included) the
  event may reach. The engine checks the group's member accounts when it encrypts the event, so an event still queued
  when another account joins is not sent: `local_send_status` reports `RefusedNewMembers` and its row is retracted.
  A listed account's devices, including ones it links later, receive it.
- **Projection.** One row per item at its first event, holding the version with the highest `v`: its content and
  tags replace the row's, an older version that arrives late changes nothing, and an edit that arrives before its
  item is applied when the item arrives. The row is not marked edited. Within one second a turn's rows are
  ordered by the first event's `seq`. `TimelineMessageRecord::agent_item` is the parsed latest version, with its
  `settles`; it is `None` for an item MDK cannot read, such as the old shape. A kind 1202 has no row.
- **Late joiners.** A member added after an item began never gets its first event, only its later edits, and each
  edit carries the whole item. Until the first event arrives (it may come in a sibling's history), the first edit
  this device received stands in for it (not the one with the earliest `created_at`, which its sender chooses): the row has the first event's id, sits at that edit's place, shows the highest version, and has
  `agent_item_first_event_missing` set, so the app can say the item started earlier. An item in a thread stays in
  it when its edits repeat `E`/`K`/`P`; without them it shows in the main timeline. Only the sender of that
  edit can change or delete the row, and its retention and import source are that edit's. Once retention removes
  an item, an edit of it that arrives later does not show it again.
- **Subagent threads.** A subagent is a thread hanging from its `task` item (marmot-agents D-121). Every item in it
  carries NIP-22's tags: `E`/`K`/`P` name the top-level subagent's `task` item and `e`/`k`/`p` the immediate parent,
  and the subagent's words are kind 1111 comments with the same tags. MDK places such an item in its thread
  (`TimelineMessageRecord::thread`) and quotes its parent in `reply_to_message_id_hex` unless it names `started_by`.
  An edit names its target with `e`, so it carries no parent `e`; it may repeat `E`/`K`/`P`, and the item stays
  where its first event placed it. A person answers in the thread with `send_thread_message`, which names the item's
  root and the item as its parent. The rules are in
  [Replies and Thread Messages](../../docs/marmot-architecture/overview/thread-messages.md#agent-items-in-threads).
- **Alerts.** An item notifies only while its latest version is an approval or a question that is `waiting`, or a
  turn that ended `failed`; its notification is keyed by the item's first event. Kind 1202 never notifies, and nor
  does a chat message tagged `["phase", "commentary"]` or the agent's own words in a thread under one of its items;
  those words never count as unread either.
- **Receiving requests.** A kind 1202 arrives as `MessageReceived` like any other message and is read with
  `message_by_id` or `messages_after_insert_order`; `AgentRequest::from_tags` reads its agent, item and action.

## Encrypted media endpoints

Encrypted media and encrypted group images are uploaded as opaque `application/octet-stream` blobs. A compatible Blossom
server must accept arbitrary binary data rather than only recognizable image, audio, or video payloads. New groups sign
the deployment's `MarmotDeployment::new_group_media_endpoints` into their encrypted-media component.

**Default upload routing and deployment mirroring.** When an upload names no explicit `blossom_server` override (across
byte, file-backed, draft-attachment, and epoch re-uploads), MDK tries usable `blossom-v1` group endpoints strictly in
group policy order as primary targets, falling back to remaining usable `MarmotDeployment::new_group_media_endpoints`
only if every usable group endpoint fails or none exist. If the winning primary server is already in the sender's
receiver-fetchable deployment media endpoints (validated `new_group_media_endpoints` entries whose `<base>/<sha256>.bin`
fetch URL fits within 2,048 bytes), no mirror upload is made. Otherwise, MDK performs a bounded, best-effort mirror of
the exact same ciphertext and ephemeral upload key to a receiver-fetchable server in the sender's
`new_group_media_endpoints` (preferring one that also appears in the group's endpoints, skipping mirror servers that
already failed in the same batch, and staying within a 30-second per-batch mirror budget). Mirror failure is non-fatal.
A mirror of at most 8 MiB of ciphertext, or of a payload the host handed over as bytes, finishes before the upload
returns, so its message never overtakes it. File uploads with more to mirror return as soon as the primary servers
have everything, and the mirror runs in the background (two batches at a time per account; a further one waits as a small
one does). A background mirror ends early when its upload is cancelled or fails before its references are handed on, or
is made again for a new epoch, and when the account worker stops; it is not resumed. A send refused before admission
stops the mirror; an admitted or uncertain send does not, since a message may already carry the references.
Passing an explicit `blossom_server` pins the upload to that single server without failover or deployment mirroring.

**Automatic fetch under `TrustedServersOnly`.** Receivers under `AutoFetchHostPolicy::TrustedServersOnly` dial only
their own deployment's validated `new_group_media_endpoints` by hash. Automatic fetch therefore requires a server
trusted by the receiver's deployment to hold the ciphertext (in addition to passing the receiver's category, network,
sender, and size rules) — for example, when the receiver shares a deployment with the winning primary server or with
the sender's succeeded mirror. For any receiver whose own deployment does not hold the blob (such as a receiver on a
third deployment, a same-deployment receiver whose deployment mirror failed, timed out or was cut off when the primary
was on another deployment, or a cross-deployment receiver after every group endpoint failed and the upload fell back to
the sender's deployment server), terminal misses on its trusted deployment servers park the attachment at
`PolicyBlocked(UntrustedHost)` until explicit user tap (when another usable non-deployment locator exists), while
transient failures on trusted servers (such as HTTP 503 or timeouts) retain normal retry behavior. A receiver whose
deployment trusts the winning primary or fallback server can still auto-fetch. Because a sender may still be mirroring a
large file, an attachment of a message less than five minutes old that gets a missing-blob (HTTP 404) response from
trusted servers shows as parked between lookups and is looked up again after a delay equal to the message age clamped
between 15 seconds and two minutes (other terminal responses such as integrity mismatches or non-404 protocol errors
park immediately without retrying). Older receivers that predate this retry window still park at
`PolicyBlocked(UntrustedHost)` if the message arrives before the background mirror finishes, and load on tap. These
lookups spend none of a host-managed row's four acquisition attempts (including across a restart before the request
completes), though each request counts towards its 64 network requests. They do not lengthen the backoff of a later
failure, and a tap does not wait for the next one.

**Mirror exposure and retention.** Replacing group endpoints (`replace_encrypted_media_blob_endpoints` /
`wn media set-endpoints`) configures the group's primary upload targets, not an exclusive storage boundary: unless a
sender passes an explicit `blossom_server` or runs with an empty `new_group_media_endpoints` (a neutral deployment),
every default upload (including draft uploads and epoch re-uploads) whose winning primary server is not in the
sender's receiver-fetchable `new_group_media_endpoints` also best-effort uploads the ciphertext to a receiver-fetchable
server in the sender's `new_group_media_endpoints`.
That deployment mirror server observes the sender's IP address (unless routed over SOCKS5), upload timing, ciphertext
size, ciphertext SHA-256 hash, and ephemeral upload key, and retains the blob under its own retention policy (MDK does
not delete media blobs from Blossom servers; MDK issues Blossom `DELETE` only for backups and condemned ratchet-tree
blobs). There is no group-level or admin opt-out today.

Encrypted group images use the deployment's `group_image_endpoint`.
`MarmotDeployment::white_noise()` sets White Noise's ordered ciphertext-compatible list and primary endpoint. The
neutral default sets neither: new groups then carry no encrypted-media component and stay text-only, and setting or
fetching a group image is refused. Nothing falls back to White Noise's servers.

These endpoints are also the only hosts an invitation's ratchet tree is fetched from automatically. When a Welcome carries its tree by
reference, the recipient would otherwise fetch the tree before the user accepts the invite, so MDK fetches it automatically only from
the recipient's own deployment servers: an invite whose usable tree locators lie only on other hosts is persisted without contacting
those hosts (and with the KeyPackage untouched) and surfaced via `pending_external_tree_invites`, where the host app can prompt for
explicit consent before calling `accept_external_tree_invite` or `decline_external_tree_invite`. Re-add and rejoin Welcomes follow the
same automatic rule, since the group a Welcome names is only its sender's claim until the tree arrives; a `ReInit` successor of a group
the user accepted may auto-fetch only from the deployment's servers plus that predecessor group's already-authenticated
`encrypted-media.v2` `default_blob_endpoints` (unknown third-party locators are held for explicit consent), while explicit
`confirm_group_rejoin` stays unrestricted. Removing a server from this list moves invites into groups that still upload there onto the explicit consent path.

The endpoint list is embedded in the signed `marmot.group.encrypted-media.v1` component. Changing application defaults
does not rewrite existing group state. An active group admin can migrate an existing group with
`replace_encrypted_media_blob_endpoints` through the app runtime or UniFFI API.

Encrypted group images differ: no endpoint is stored in group state, so upload and fetch both resolve against the
deployment's `group_image_endpoint`. Clients configured with different values therefore look for group images in
different places; re-setting the group image republishes it to the current endpoint.

### Attachment derivative eviction

`MarmotAppRuntime::attachment_removals(account_ref, cursor, limit)` reads
historical body removals without starting acquisition, a worker, or network
activity. Each record identifies the group, message, original source message,
and attachment index, with a `CleanedBySetting`, `Removed`,
`CompletedUnretained`, or `Unavailable` state. Expiry records follow native
cleanup; attachment reads still enforce the deadline immediately.

Keep one cursor per account-device store. Pages contain at most `limit`
records (`1..=256`), and the journal retains the latest 4,096 records.

1. Read with your saved cursor, or `None` on first use.
2. If `reset_required`, keep the returned cursor while reconciling every
   derivative against fresh native attachment state. Save that cursor after
   reconciliation, then read from it to catch concurrent removals.
3. Otherwise, evict each listed derivative before saving `next_cursor`.
   Repeat while `has_more`.

Evictions must be idempotent. A record describes a past loss, so a body may
have been downloaded again by the time you apply it. Never use the journal
to authorize a derivative read; retain the fresh native-state check.
An interrupted eviction can replay its page. A cursor from another store,
a store reset, or trimmed history requires full reconciliation.

## Custom emoji sets

`MarmotApp` reads NIP-51 emoji sets (kind 30030) so a host can offer opt-in custom emoji. Every network step is a
separate call the host makes after a user action:

| Call | Network | What it reaches |
| --- | --- | --- |
| `sync_emoji_sets`, `fetch_emoji_set`, `user_emoji_list` | Relays, text only | Sets: the account relays and the runtime's configured relays (the sticker pack read relays), plus up to 8 relay hints from a pasted `naddr`. The account's own kind-10030 list: the account relays only |
| `fetch_emoji_set_asset`, `fetch_emoji_set_cover` | One image host | The host the set's author chose for that emoji or the cover; nothing is stored |
| `install_emoji_set` | Every image host in the set | Downloads each emoji once and stores the bytes |
| `emoji_sets`, `emoji_set`, `installed_custom_emoji`, `read_installed_custom_emoji`, `uninstall_emoji_set` | None | Local storage only, read on the blocking pool |

Sync never fetches an image. Image fetches reveal the user's IP address to the image host, so hosts disclose them
before calling. Each image fetch takes the `event_id_hex` of the set version the user was shown and fails with
`EmojiSetChanged`, before any request, when a sync or fetch has stored another version since: a newer version can
name other hosts, and the user must see those before revealing their address to them. Install does not fetch the set
text either; with nothing stored it fails with `EmojiSetNotFound`. They use the hardened Blossom fetch: HTTPS on public hosts only, with loopback, private, link-local,
unspecified and IPv4-mapped addresses refused before connecting and again after every redirect.

Installing pins one set version (its event id) and stores each emoji's bytes and SHA-256 in the account database. A
later change to the set's URLs or images reaches nothing until the user reinstalls; reads check the stored hash.
Install is all-or-nothing. An `EmojiSetInstallControl` passed with it reports progress (entries finished of entries to
try, bytes received) and cancels: no new download starts, those in flight are dropped and nothing is stored, so a
cancelled reinstall keeps the previous snapshot. Runtime shutdown and storage close cancel running installs the same
way. The final write is atomic and not interruptible.
`user_emoji_list` reads the account's kind-10030 list for suggestions; MDK never publishes or edits it. Installed
emoji carry no URL: to use one in a chat, upload its bytes as an encrypted attachment, so the set's image URL and
address never reach a group.

Limits:

| Limit | Value |
| --- | --- |
| Sets per discovery sync | 60 newest, at most 16 versions of one address per fetch |
| Emoji per set | 500 (later entries skipped as over the cap) |
| Shortcode | 1–64 bytes of ASCII letters, digits, `-` and `_` (the chat custom-emoji rule) |
| Image | 4 MiB, 4096 px per side, 200 frames; PNG/APNG, GIF, WebP or JPEG, decided by the bytes. A response typed as a non-image (such as `text/html`) is refused; any `image/*` type, right or wrong, is not checked against them |
| Installed sets | 50 |
| Stored bytes | 32 MiB per set, 128 MiB in all |

Invalid, duplicate, failed and over-cap entries are dropped and reported in `skipped`; a set fails only when no entry
is usable. Reinstalling the installed version keeps each verified image whose refresh fails or does not fit: that
entry stays installed, counts in `installed_count` and is not in `skipped`. Shortcode collisions between installed sets are flagged on each `installed_custom_emoji` row and left to
the host.

## Application-owned group state

`MarmotAppRuntime::group_app_component` reads opaque application-owned component bytes from local MLS state;
`update_app_component` replaces one optional component through an admin-authorized MLS commit. The same methods are
exported by UniFFI and C. Updates to required components are rejected; use the existing typed APIs for protocol
settings.

Applications allocate their own component ids at or above `APP_OWNED_APP_COMPONENT_ID_START` (`0xf000`) and version
their own payloads. Ids below that boundary are refused. The boundary exists because the protocol registry allocates
upward from `0x8001` and is still growing: an application that picked the next unassigned private-use id would have that
id assigned out from under it by a later registry entry, which both breaks its own writes and starts applying protocol
format validation to bytes already committed in live groups. Nothing coordinates ids between applications, so treat the
range as first-come and version the payload.

Payloads are capped at `APP_COMPONENT_DATA_MAX_LEN` (4096 bytes). Before staging an application update, MDK limits the
resulting application-owned state to 32 entries and 8192 encoded bytes, including each entry's id and TLS length prefix.
Replacements count once; empty values still occupy a slot. These are local authoring limits; unknown optional state
received from peers stays opaque. Component state is re-encoded into the GroupContext of every later commit and into the
GroupInfo of every Welcome, so an oversized value inflates every commit and can push a Welcome past a relay's event-size
limit — after the commit is already staged. This is a settings channel, not a blob store; put bulk data behind a
reference.

An absent component returns `None`; a present empty payload returns `Some(Vec::new())`. Empty payloads do not remove a
component. The state survives message expiry and reaches newly invited members in their Welcome, without sharing earlier
application-message history. Unsupported clients preserve optional component bytes without interpreting them.

Refresh on runtime group events (including `EpochChanged` and convergence) and after local updates. Reads are serialized
through the account worker and may wait behind an in-flight mutation. Updates use existing publication and convergence
semantics; hosts must handle publication uncertainty and `GroupChangeSuperseded` rather than assuming a successful local
change wins every later concurrent commit. This API does not add automatic retries of an application's desired value.

## Explicit full-history repair

`MarmotAppRuntime::repair_full_history` requests one owner-authorized explicit-history obligation and runs the account's
one recovery job for it in place: a NIP-77 comparison of every route over the retained-inventory window, then bounded
admission of what it fetched through ordinary ingest. It installs and replays no subscription. It never reports
complete: full history has no lower bound, and no comparison searches below the inventory floor. When every required
relay certified its route's window and every difference was durably admitted, the repair returns `BelowRetentionWindow`,
naming the unsearched older history, and closes its request: it leaves no explicit-history debt, raises no "history may
be incomplete" notice, publishes no `AccountError` and records no coverage. Otherwise it returns `CoverageUnproven` and
its debt stays open for the owner's ordinary retries. A large gap can take further repairs or automatic passes, because
a repair ends with its time budget. On a relay without NIP-77 the repair reads the ranges a group still owes, but
nothing of the inbox, so a missed invitation stays missed there. Known-event recovery can instead complete from a
validated retained copy. Maintenance uses its separately fenced boundary.

The Rust `AppError::FullHistoryRepairIncomplete` preserves a bounded `FullHistoryRepairIncompleteReason` and an
independent `delivery_loss_pending` flag. Worker/binding calls retain their existing error channel; their safe error
code reports outstanding delivery loss when present, with cancellation taking precedence. No incomplete attempt is
converted to a success. Rust callers can inspect `AppError::full_history_repair_incomplete()` for the typed reason and
independent loss flag, including through `AccountCatchUp`. It never parses display strings.
`MarmotAppRuntime::repair_full_history_reporting` is the same repair and also returns what it applied: a `SyncSummary`,
which the `SyncFailure` of a failed or incomplete repair carries too.

The explicit attempt has one cooperative budget of 60 seconds for setup, comparison and admission. Waiting for a process
credit counts against it. The end of the budget or a cancellation discards a comparison in flight and stops admission at
a turn boundary. A started ingest/checkpoint finishes first, so this is not a hard bound on an individual storage
operation. A certified window still wins over the clock: the attempt reports `Cancelled` if cancelled, `Deadline` if the
budget ran out before the window was certified, and otherwise `BelowRetentionWindow` or `CoverageUnproven`. Partial
progress remains durable, outstanding loss survives reopen, and only qualified completion plus the exact live
acknowledgment can reclaim captured loss evidence. The only other way to release its cursor fence is the user dismissing
that loss's "history may be incomplete" notice (below), which is never coverage.

The account remains serialized during repair. The worker can serve committed member/roster snapshots while the
comparison runs off the worker; mutations, subsequent repair requests, and reads behind queued mutations retain FIFO
order. Send fairness remains #1947 work. All automatic history triggers use the same owner, job and durable pacing;
bounded investigation can leave unresolved debt parked for new evidence or explicit repair.

## Linked devices

While device groups are enabled, creating a chat includes linked siblings from the start when this device holds compatible
private KeyPackages for them. This applies even with "Add to all my chats" off, which covers older chats. Missing private
KeyPackages never delay creation or fall back to public slots; the missing device needs a later Add or invite. Sibling
Welcomes travel privately through the device group, independently of the other accounts' Welcome deliveries.

`MarmotAppRuntime::linked_devices(account_ref)` lists this account's own devices as `LinkedDevice`s, from the roster of
the device group this device trusts (mdk#2628): this device first (`is_this_device`), then by `linked_at`. Each carries
its KeyPackage slot (`slot_id_hex`, the handle device actions take), label, client and platform, who linked it, its
`LinkedDeviceStatus` and its settings. It is empty until this device trusts a device group, or while the host keeps device groups off. The device group's own events never reach hosts; `MarmotAppEvent::LinkedDevicesChanged`
says to re-read. It also fires once each time the account's worker opens or reconnects, so it may fire with no visible
change.

`MarmotAppRuntime::device_security_status(account_ref)` returns a `DeviceSecurityStatus` for a device-group security
screen: the trusted device group's ciphersuite, required app components and the account post-quantum key each roster
device's leaf carries (`DeviceGroupSecurity`), this device's own account key, and one `KeyPackageSlotStatus` per
configured ciphersuite, primary first, saying whether it is published and which account key it carries. Keys are
SHA-256 hashes, as `PeerPqKeyAlert` shows them; the read returns no secret and changes nothing. Re-read it on
`LinkedDevicesChanged`.

Each device writes its own `client` and `platform`: `MarmotAppConfig::key_package_client_name` and
`MarmotAppConfig::device_platform` (a short name such as `iOS`), trimmed, and empty when blank or over 64 bytes. It
writes them with its next KeyPackage announcement in the device group.

`MarmotAppRuntime::rename_linked_device(account_ref, slot_id_hex, label)` renames any of the account's devices, this one
included: one roster commit in the device group, through the same roster write path as slot announcements, that changes
only that entry's label and rename id. The label is at most 64 bytes of UTF-8; empty clears it. While the device group
has an earlier change of this device's in flight, the rename is refused as `DeviceGroupRefused("device_group_busy")`
with nothing sent, since a commit then could build on a roster that is about to change; retry later. A rename whose
commit loses a fork is made again on a later maintenance pass, unless another user edit of that device won; that one
stands. Show the label the next list returns after `LinkedDevicesChanged`, not the one the user typed.

`MarmotAppRuntime::update_linked_device_settings(account_ref, slot_id_hex, add_to_all_chats, bring_history, keep_while_inactive)`
changes any linked device's supplied settings, this device included. Each setting is optional: omitted values come
from the current roster on the account worker, so changing one toggle does not restore another from a stale screen.
A patch that still matches after earlier-edit recovery sends no new edit. Enabling **Add to all my chats** permits
eligible direct post-link Adds while that flow is still adding, and gap filling under its conditions; turning it off
does not leave joined chats. The approving device's direct post-link pass sends no gap-fill claim (kind 458), so
other devices leave a newly linked device to it, in the chats it is in, while it is active: for up to a week after
the link, until two hours pass without a heartbeat from the approver. The approver does not add the device to a chat
another device holds a live claim for. This prevents competing Adds in the usual case only: a claim that arrives late
at the hand-off, or a device running a version before this rule, which gap-fills at once, can still race the
approver; selected-parent presence checks and ordinary branch selection still apply.
**Bring chat history** applies to future sibling Adds and transfers still owed; enabling
it does not backfill chats already joined or recreate a transfer discarded while it was off. **Keep while inactive**
stops automatic removal of an `Inactive` device; it does not stop the mark, explicit removal or sign-out. The devices
mark and remove inactive siblings themselves; see the [shared linked-devices contract](../marmot-uniffi/README.md#linked-devices).

On the editing device, new automatic Adds and history transfers wait for a differing local setting intention to
settle. Existing history debt keeps its original expiry; once ready, a history setting that is off discards that debt.
This does not recall deliveries already handed off or change what another device sends before it learns the edit.

A rename and a settings change share one recovery record. Before accepting another edit of that device, the runtime
tries the existing recovery of an earlier lost edit and re-reads the roster. Retry `device_group_busy` only while it
remains unsettled. A successful no-op never leaves an opposite lost intention to apply later. A competing user edit
of that device wins as a whole, even if it changed a different toggle. Refresh the displayed label and flags on
`LinkedDevicesChanged`. These commands are refused only while the host keeps device groups off. Custom clients writing post-link settings must adopt
this user-edit marker rule before using the feature; earlier draft writers must update first.

When another of the account's devices removes this one, the account stops on this device once it reads the removal, and
nothing more is sent from it. `MarmotAppEvent::DeviceUnlinked` fires once, after the account is signed out; from then on
`ManagedAccount::unlinked` and `signed_out` stay set, and signing in, logging in, importing its key or starting
onboarding for it fails with `AccountHomeError::AccountUnlinked`. Stop showing its local history; reads still return it,
as for any signed-out account. `sign_out_and_wipe` wipes the account without leaving its chats or deleting its slot,
which the other devices did; signing in again is then a new link.

`sign_out_and_wipe` signs out through the account's other devices when this device has a linked device that is not
signing out too. It records in the device group that it is leaving, which can take about 30 seconds to settle, then
leaves only the chats no other device can take it out of, deletes its slot and wipes; the other devices then remove it
from the device group and from the rest. `WipeOutcome::groups_left_to_siblings` counts the chats it left to them. When
it can't ask them in time, it tries to leave every chat itself, reporting any it can't in `group_leave_failures`, and
sets `siblings_not_reached`: tell the user its other devices couldn't be asked, and that they may still list it until
the user removes it from one of them. The other devices show it as `LinkedDeviceStatus::Leaving` until they remove it. A
device removed while it signs out finishes signing out and is not unlinked. If the app ends before the wipe, the next
start removes the account from this device without repeating the other steps; a cancelled sign-out is not finished
later. Signing out targets this device only; it
does not submit an account-wide Leave decision. An active admin's SelfRemove is refused, so in a chat its account
administers with another account, where none of the account's other devices has a leaf, it steps the account down first
and then leaves, as an admin's Leave does (mdk#2818). One wait of about 30 seconds covers all such chats, and each
counts in `groups_left` only once this device sees the commit that removes it. Otherwise `group_leave_failures` reports
it: its step-down was not accepted in time, the account is off the admin list but the removal was not seen in time (it
stays a member), or the account became the chat's last admin. A blocked leave ends that chat's wait; the sign-out does
not wait for a branch change that could unblock it. A chat this device was already leaving gets nothing new and joins
the same wait. This device keeps its leaf, and the sign-out reports the chat, where the account is the chat's last
admin, where another of the account's devices stays in it (a step-down takes the admin rights from every device), and
once its device group removed it during the sign-out. An eligible sibling can still remove this device while the account
remains an admin.

Sibling assistance requires a trusted device group with another Active or Inactive device and this device's own
roster entry already carrying its tag signature key. It applies only to chats that support same-account device
removal and have the required tagged leaves. `groups_left_to_siblings` records a handoff, not confirmation that removal
completed. Outside admin chats, `groups_left` counts successful local leave calls, not confirmed membership removal. The call still attempts
local account deletion when remote departure fails: show the chats in `group_leave_failures` and check
`local_cleanup.completed` separately. Completed local cleanup does not prove this device left every chat.
A queued member Leave appears in `group_leave_failures`.

An account that cannot run a worker here (signed out, lacking its registered external signer, or excluded by
onboarding's worker gate) signs out on its own immediately. Unfinished onboarding that runs setup traffic but still
refuses ordinary commands also signs out on its own immediately. Temporary worker-start failures and unreadable
onboarding state retry within the same deadline. Runtime shutdown ends the sibling wait promptly and reports `siblings_not_reached`; any remaining cleanup failure is reported separately.

### Chat history from another device

A device linked with "Bring chat history" receives each chat's history from the device that added it (mdk#2628 4.2).
Each sibling-imported `TimelineMessageRecord` names its source in `imported_from` (`HistoryImportSource`: the device's
slot and its roster name now). Draw "Imported from <device>" for that source, and say "another device" for an empty
name: a device with no name, one no longer linked, or before this device first read the roster. Names are resolved
when rows are read, so a rename shows after `LinkedDevicesChanged`. The additive `history_import_provenance` field
identifies either `Device(slot)` or `Backup(source)` in core timeline pages, incremental projections and conversation
windows. Live rows have no provenance. The legacy `imported_from` field remains sibling-only: its absence alone does
not distinguish live history from a backup. A backup is "restored from backup", never an unnamed device; its public
archive identity proves neither its writer nor historical authorship. The UniFFI and C timeline/conversation DTOs
carry the same typed provenance; their legacy sibling field stays unchanged.

Imported history carries the chat's app events (messages, reactions, edits, polls, attachment keys and the like)
but deliberately leaves out two kinds of timeline rows, so a chat's imported stretch shows neither:

- **Group system rows** (kind 1210: renames, photo changes, admin changes, members added, removed or leaving,
  disappearing-timer changes). Each device derives these from the commits its own MLS state processed, and the
  timeline marks them as authenticated group state. A new device never processed the commits before it joined, so
  it cannot vouch for them, and MDK does not present a sibling's account of them as authenticated.
- **Deleted and admin-removed messages.** The deletion erased the message's content, so no placeholder can be
  checked against the message's id. An author's kind 5 or an admin's kind 4891 is imported with the history, so it
  still hides the message if the original arrives later. A legacy kind 5 that removed another author's message is not
  honored on the new device.

A backup leaves out the same two kinds of rows. Changes made after the device joined show as usual. To explain the
gap, a host can say that group changes and deleted messages from before this device was linked are not shown.

`MarmotAppRuntime::chat_history_imports(account_ref)` lists each held chat whose history is `Receiving` (a delivery
waits to be imported; `retrying` once an attempt to get its bundle failed) or `Imported` (the latest import's source and time).
It shows facts only: a chat with nothing to bring sends nothing, so no chat waits for one, and a delivery that expired
after a week leaves nothing. A delivery for a chat this device does not hold yet appears once it joins.
`MarmotAppEvent::ChatHistoryImportsChanged` fires whenever that answer changes, as rows are pruned or a source device
is renamed too, and once each time the account's worker opens or reconnects. Everything here is empty and silent unless
`device_groups` is on.

### Recovery words

An account's backups are sealed to a Recovery Key v2 derived from 24 BIP-39 English words (`MLKEM768-X25519` / `HKDF-SHA384` / `ChaCha20Poly1305`, stored as tagged `0x02 || ...` `recovery_public_key`), separate from the nsec (mdk#2628, mdk#3975, marmot#545). Existing unreplaced 32-byte v1 roster keys continue writing `"v": 1` backups until replaced with new 24-word v2 words.
`MarmotAppRuntime::begin_recovery_words(account_ref)` makes new words as `RecoveryWords`: show the 24 `words` once,
then ask for the words at `confirm_positions` (1-based) and pass them, in order, to `confirm_recovery_words`. MDK holds
the words in memory only and forgets them once their change went out or after `cancel_recovery_words`; a restart
starts over with new words. Confirming keeps only the key's public half: in the device group's roster, or on this
device while it has no device group, until the device group it founds carries it. A device that joins a device group
instead leaves the group's backups as they are and forgets the key it kept. The first device to turn backups on writes
them, and new words from any device keep that writer. A mismatch (`recovery_words_mismatch`), a busy device group
(`device_group_busy`) or an unreadable roster (`roster_unavailable`) keeps the words for another try;
`recovery_words_not_started` means there are none to confirm. After any other error the words may have been accepted all
the same, and nothing shows for certain which words are current. Have the user keep these words and any earlier ones.
`turn_off_backups` turns backups off for every device of the account by clearing the writer
and the key; backups already written stay until deleted, and turning backups on again takes new words. Both are
refused as `device_group_busy` while the device group can't take the change, including while a change of this
device's is still in flight. `backup_settings` says whether backups are on and whether this device writes them, as the
device group's roster holds them now. Two devices changing backups at once can drop one change: MDK commits it again
only while what it changed still stands, and otherwise it stays lost. Read `backup_settings` each time backup settings
are shown, rather than showing what the user chose, so the user sees a lost change and can make it again. The selected
writer writes bounded backup passes during maintenance; only an accepted pointer publication counts as a backup.
Report `set_runtime_backup_background_conditions(wifi, charging)` once per runtime, before workers exist and
when either fact changes. Background writer work requires both facts. Same-runtime worker restarts retain the report;
a new runtime starts closed. Already admitted passes finish and settle after false, while later work waits.
The account-shaped `set_backup_background_conditions` remains a compatibility wrapper: it validates an active,
signable, fully onboarded account before updating the same runtime-wide facts, without starting a worker.
External-signing accounts may report before the host registers its signer; signed worker work still requires that signer.

An OS background task can await `run_due_backup_pass(account_ref)`. It joins a pass already running, or tries existing
due/writer/backoff/media-credit admission once. The admission wait includes other queued work and startup catch-up.
`NotStarted` means none was admitted; `FinishedAttempt` means the
pass and serialized settlement attempt ended, including credit release. It does not prove successful pointer publication,
force a backup, wait for future due work or establish global idle state. Cancelling that caller detaches its wait;
worker stop/replacement returns `TransportClosed`. Once queued, this caller's wait has no additional timeout; the host
bounds its OS execution opportunity. Manual restore and
supported lower-level `AppClient` APIs remain independent.

Backup setup and manual restore require `device_groups` (on by default); unsupported setup/restore returns `DeviceGroupRefused("roster_unsupported")`.
The runtime-wide fact report remains local, and the due-pass wait returns `NotStarted` when device groups are disabled.

### Manual backup history restore

The Rust runtime accepts words (either 24-word v2 or legacy 12-word v1) for one on-demand operation with
`begin_backup_restore(account_ref, BackupRestoreWords::new(words))`. Move the owned input into MDK and clear any
copies the caller retains; the Rust input guard has redacted Debug output and zeroizes its owned phrase. This is
best-effort erasure of owned buffers, not a guarantee about upstream parser/hash scratch or compiler/register copies. Restore
uses those words independently of the account's current recovery key and never changes that key or enables backups.
It considers every listed archive, one bounded unexpired blob at a time through the existing media lane. A valid
pointer from an incomplete relay view can recover history with a Partial result; a missing pointer in that view is
Unavailable. Only fully completed discovery covering at least one requested relay can prune cached private catalog metadata.

Restore imports only into ordinary chats whose selected MLS tree currently contains this device's own leaf. It checks
before content fetch and again when the worker applies the result; another device's membership is insufficient.
A known current chat is loaded on demand without loading unrelated chats; an unreadable held candidate is skipped
and leaves a Partial result. An
unknown chat gets only private availability metadata in the encrypted account database, without a transcript, MLS
group, routing, membership or KeyPackage. After a real later join, the restore watch wakes and
`backup_history_availability(account_ref, group_id)` can say that history may be available and identify the variable-length
`recovery_public_key: Vec<u8>` (1,223-byte `tagged_pk` for v2, 32-byte raw X25519 for legacy v1)
of the words needed. No automatic join, re-add, history-absence proof or full account disaster recovery is performed.
Archived read positions, pins, mutes, archive choices and invitation decisions are not applied.

`begin_backup_restore` returns a status with an opaque operation handle; a second active job is refused as
`backup_restore_busy`. Read `backup_restore_status` or use `watch_backup_restore` for aggregate progress. Complete
means the eligible work from that pointer settled, not that all past history was found; Partial keeps successful
imports when a blob fails or membership disappears. Existing live rows win, imported rows create no unread counts,
and the shared history validator handles retained content and attachment keys. Core row provenance identifies the
actual backup source; `history_import_provenance` also queries an exact held event when needed.

`cancel_backup_restore(account_ref, operation)` names the job so an old action cannot cancel a newer one. Cancellation
and worker shutdown drop the operation's words, entropy and archive keys and stop active work; valid committed history
stays. Already-running bounded crypto work may finish off the worker; it owns no database lease, cannot apply a
cancelled result, and drops its keys with that work. Closing a watch only stops observing. No secret-backed job or
cursor is persisted or resumed: a later explicit
attempt supplies words again. Core Rust operation handles and methods are available here; complete UniFFI/C controls,
provenance DTOs and operation-token codecs remain separate work. Restore uses the same device-group gate
as the writer.

### Overdue KeyPackage refresh

While this device trusts a device group, each KeyPackage it publishes is first announced in its own roster entry there,
so a device group that can't take that Commit holds the refresh back.
`MarmotAppRuntime::key_package_refresh_overdue(account_ref)` is true once a refresh is owed, the KeyPackage it would
publish is still unannounced, and the slot's newest publication by this device is a week old, or there is none. Inviters stop treating the device as fresh at 30
days, so tell the user. A routine refresh announces and publishes in one maintenance pass and never shows; one that is
announced but failing at the relays doesn't count. The client recomputes the answer after each maintenance pass, and
`MarmotAppEvent::KeyPackageRefreshOverdueChanged` says to re-read. Like `LinkedDevicesChanged`, it also fires once each
time the account's worker opens or reconnects. It is false, and the event silent, while device
groups are off.

## Unrecognized sign-ins

`MarmotAppRuntime::unrecognized_sign_ins(account_ref)` lists sign-ins of this account that this device does not
recognize as `UnrecognizedSignIn`s (mdk#2628), the earliest to appear first. Each is a fresh, valid KeyPackage of the
account in a slot that neither this device nor the roster of its device group knows. One that is
`before_this_device` was found by this device's first check: ask whether the user still has it. Any other is new: ask
whether it was them. The account checks its slots at open, every six hours, and soon after one of its KeyPackages
arrives live; `check_sign_ins` checks now. `answer_sign_in` takes a `SignInResponse`: `NotNow` keeps one listed
without a prompt, `Reject` records it as rejected in the device group's roster, and `Dismiss` ends a prompt another
device answered first. Linking one is device pairing's. `MarmotAppEvent::UnrecognizedSignInsChanged` says to re-read,
and also fires once each time the account's worker opens or reconnects. All of it is empty and silent while device
groups are off.

`start_fresh` is the answer when the user no longer has the devices the first check found: every sign-in from before
this device is answered Not now, now and when one is listed later, and nothing is rejected, so one of them can still
link this device. It is refused before the first check and once this device trusts a device group. `started_fresh`
says whether it did so and still has no device group, so the app can say that only chats it is invited to from now on
are here.

`UnrecognizedSignIn::previously_linked_here` is optional local context for a retained link missing from the
currently trusted, settled roster; false means no affirmative context, and the flag neither authenticates the current
publication nor proves permanent loss.

`UnrecognizedSignIn::other_pq_key` (mdk#4241) means the sign-in's KeyPackage carries another post-quantum key than the
account's, or none: contacts who pinned the account's key will see a security warning, hold its invites and leave it
out of theirs. Offer "Another device is using your account. Link it, or your contacts will see a security warning."
Linking it from this device hands it the account's key and ends the sign-in; there is no separate answer. It is set
only while this device holds the account's key in a post-quantum device group, so it stays off with a classical device
group, without one, and on a linked device that has not taken the account's key yet.

## Compromise warning

`MarmotAppRuntime::compromise_warning(account_ref)` lists the account's open compromise warning on this device as
`CompromiseWarningItem`s (mdk#2628), the earliest gathered first; it is empty when no warning is open. Each item means
someone holding the account's signing key published where the account's devices did not: a sign-in answered This
wasn't me (`RejectedSignIn`), on this device or another, or a KeyPackage this device found in its own slot that it did
not make (`ForeignOwnSlotKeyPackage`), which warns on this device only and which it has replaced. The warning gathers
this device's rejections and those in its device group's roster; rejections
already in the first roster this device trusts count as seen, and a rejected sign-in leaves once its slot is linked as
a device. `dismiss_compromise_warning` marks everything it gathers as seen, on this device only; a rejection that
branch selection drops and restores stays seen. `CompromiseWarningReason` gains reasons in later releases; show one the
host does not know as a generic one. `MarmotAppEvent::CompromiseWarningChanged` says to re-read, and also fires once
each time the account's worker opens. All of it is empty and silent while device groups
are off.

## Peer key alerts

Each device pins every peer account to the post-quantum (`ML-DSA-44`, `0x8011`) keys it verifies for it on first
contact, from the KeyPackages it selects to invite the account or the leaves of a group it joins (mdk#4157): every key
that one observation shows, since an account whose devices have not yet converged on one key shows a key per device
(marmot#562). A peer seen later with another key, or with none while pinned, may be someone holding that peer's signing
key, a contact who lost their key and made a new one, or another of the contact's devices that does not hold its
account's key yet: nothing a contact sees tells these apart.
`MarmotAppRuntime::peer_pq_key_alerts(account_ref)` lists those sightings as `PeerPqKeyAlert`s, the earliest first:

- `KeyPackage`: a KeyPackage chosen to invite the account. It is not used; an account left with none reports
  `MemberResolutionStatus::InvalidKeyPackage`, and an atomic invite fails with `AppError::PeerPqKeyUnconfirmed`. One
  that carries no key, as an old install's, raises no alert while another of the account's KeyPackages is used.
- `Welcome`: a leaf of a group this device was invited to. `accept_group_invite` fails with
  `AppError::PeerPqKeyUnconfirmed`, and the invite stays pending.
- `Commit`: a leaf another member added or replaced in a group this device is in. The change applies; the alert stays
  until the leaf goes or the user answers. A leaf that never carried `0x8011` does not raise one.

`confirm_peer_pq_key` accepts the key seen and adds it to the account's pinned keys (`None` forgets them all), dropping
the account's alerts for it; `dismiss_peer_pq_key_alert` hides them and keeps the pins. A pinned key that a leaf moves
off to another pinned key, as a device taking its account's key does, is unpinned once no leaf carries it. A group that
ended here (left, removed, disbanded or replaced by a ReInit) drops its alerts, and a later selection of an account's
KeyPackages that raises none drops that account's KeyPackage alerts. `pinned_pq_key_hash_hex` is the key most recently
pinned. Key hashes are SHA-256 in lowercase hex. `MarmotAppEvent::PeerPqKeyAlertsChanged` says to re-read. This
account's own devices are not pinned.

## Linking a new device

After pairing reaches `Linked`, read `chat_progress` on each `DeviceLinkChanged`. Each entry identifies the new device by
`slot_id_hex`. On the approver, `remaining` counts eligible chats that still need an Add. On the new device,
`on_new_device` is true and `remaining` counts expected chats that have yet to join locally. Show the joining banner while
that count is positive. Zero means complete for the reported `total`. The total can change as the approver's chats change.
`closed` counts the approver's chats that take no device of this account, which `total` leaves out, so the new device can
say how many stayed behind; the approver lists them, each with its reason, through `chats_closed_to_linked_devices`.
An absent entry means progress is unavailable, including before a complete report arrives, with older peers, after opt-out,
or when the direct-add window expires. History import and chats known only to other siblings have their own lifecycles.

Device linking (mdk#2628) runs through the account runtime. It requires the per-client `device_groups` switch
(on by default); every call is refused otherwise. Each call returns a `DeviceLinkSnapshot`: the new device's own
link (`new_device`) and the prompts for sign-ins this device can link (`prompts`).

- On the new device, `start_device_link` asks a device already signed in to link this one. Its state goes from
  `WaitingForAnswer` to `Comparing`, with seven emoji and their English descriptions for screen readers, then
  `WaitingForOtherDevice` after `confirm_device_link_match`, `Joining`, and `Linked`. `cancel_device_link` requests cancellation; see the [cancellation contract](../marmot-uniffi/API-GUIDE.md#marmotcancel_device_link) for limits.
- On a device already signed in, a prompt shows the same code once that device checked the new device's KeyPackage.
  `link_device` takes the prompt id, the new device's label and its two settings, both on by default.
  `decline_device_link` is Not now. The prompt stays `Linking` until the new device's first change in the device
  group arrives, which the new device makes as soon as it joins; with none within an hour, this device removes it
  again and both sides show `LinkFailed`. A prompt also says when the sign-in can't be linked, when the account has
  20 devices, when several sign-ins compete, and who added the device on another device.
- When the user says the emoji differ, `report_device_link_mismatch` on the new device, or
  `report_device_link_prompt_mismatch` on the other one, ends the link with `CodesDiffer` on both.
- For explicit local repair, `reset_device_group_for_repair` follows the [shared reset contract](../marmot-uniffi/README.md#explicit-local-device-group-reset-before-fresh-pairing)
  before fresh pairing: it preserves ordinary data but discards this copy's device-group continuity, may refuse while
  busy, and does not guarantee fresh admission. Offer it when the snapshot's `device_group_stalled` is set: this device
  can no longer catch up with its device group.
- `device_link_snapshot` returns current linking and move progress. `MarmotAppEvent::DeviceLinkChanged` says to re-read. It
  also fires once each time the account's worker opens or reconnects. Unconfirmed comparisons end because their
  secrets are memory-only; admitted move bookkeeping resumes from storage.
- For incoming-link notices, `device_link_activity` returns the worker's last published requests without starting a worker,
  advancing pairing or waiting for signer approval. Refresh on `MarmotAppEvent::DeviceLinkActivityChanged`, which can
  fire before `DeviceLinkChanged`. `None` means the view is unavailable (including during reconnect); `Some` with an empty
  list means no observed incoming requests. Each `DeviceLinkAttempt` has a local attempt ID, receipt time and display state.
  `Linking` and `Linked` come only from links this device approved. An attempt for a device another device added to the
  roster (`AddedElsewhere`) is omitted unless this device has attempt-level evidence about it (it already ended, was
  superseded as `CancelledElsewhere`, or arrived for a slot already listed in the roster such as a move request); a
  `Pending` entry can therefore disappear once another device adds the new device.
- On an approving device, `pending_post_link_sender_work` returns whether outbound post-link sender work is still
  pending or in flight (owed `kind:461` sibling Welcomes or outbound `history_deliveries_owed`, queued or unresolved
  in-flight history sends, or Blossom uploads). Host apps that pause maintenance in the background should keep
  maintenance resumed while this returns `true`, even after `LinkChatProgress.remaining` drops to `0`, subject to a
  host-side time cap (the value can stay `true` for days while a relay or Blossom server is unreachable, so hosts must
  bound how long they stay awake for it), and re-check on
  `MarmotAppEvent::PendingPostLinkSenderWorkChanged` (when device groups are enabled, fires once each time the worker
  opens or reconnects and on active/idle transitions; when device groups are disabled, no event is emitted).

Starting that same linking flow while this device already trusts a device group moves only this device. The snapshot's
`moves` distinguishes WaitingForWelcome, Joining and Made: the old trust remains until the destination's first selected
own change is present. A pre-Made failure forgets only the destination. The move preserves ordinary chat membership,
local small-state values and their versions; old admitted group-pinned traffic can settle before old local storage is
forgotten. There is no cross-device-group delivery guarantee or immediate quiet deadline. An unrecoverable destination
before Made retains old trust and ordinary repair; it can stay pending indefinitely and need manual local recovery.
Corrupt or unreadable local move facts can fail progress/status reads and need manual recovery or reset/relink; no
automatic unlinked state or notification is promised, and old trust is never reconstructed.

Move views carry local recognition hints for old siblings and destination rejection collisions.
`dismiss_device_group_move_sibling` dismisses only one hint. `LinkedDeviceStatus::Moved` distinguishes old-roster
cleanup from removing a device from its chats. Recognition hints apply only on the mover: old siblings may ask “Was this
you?” after cleanup, and the user can dismiss that prompt. See the [host move guidance](../marmot-uniffi/README.md#moving-this-device-to-another-device-group).

## History may be incomplete notices

Recovery parks an obligation after its fixed budget of fruitless attempts instead of retrying forever.
Native replay whose original range has no serving source parks immediately, without spending that budget or
inventing delivery loss. It uses the existing incremental-history notice; a new source generation can rearm
the preserved range. Removing or disbanding a group retires its obsolete native scopes, not unrelated history debt.
`MarmotAppRuntime::history_notices(account_ref)` lists each parked occurrence as a `HistoryNotice`: an opaque
`notice_id`, a `HistoryNoticeCause` (delivery loss, notification loss, a group's epoch gap, incremental or explicit
history), the group for a group-scoped occurrence, and when it parked. Show it as "history may be incomplete". A group's
own occurrences also set `GroupRecoveryStatus::history_may_be_incomplete` and list their ids in `history_notice_ids`;
account-wide ones (loss, incremental and explicit history) appear only in the list.
`MarmotAppEvent::HistoryNoticesChanged` announces any change, and a group whose own notices changed also gets
`GroupStateUpdated`.

`MarmotAppRuntime::account_recovery_status(account_ref)` reads the account's recovery as one `AccountRecoveryStatus`:
the groups whose history is still being fetched, whether the inbox's is, and every notice as `history_notices` lists
them. Re-read it on `MarmotAppEvent::RecoveryStatusChanged`; the recovery runner supplies the catching-up fields.
Current epoch-gap exhaustion emits `EpochGap`. Other cause labels preserve compatibility; keep exhaustive matches.
`HistoryNoticeCause::UnprovenHistory` is no longer emitted: what the coverage ledger parks (a relay that refused or
could not prove a route's history, or history the retention window passed before anything proved it) is no evidence
that messages are missing, so it raises no notice. The recovery runner probes a broken relay quietly, an hour after it
breaks and then on an interval doubling to a day.

A rejoin emits one `HistoryNoticeCause::BeforeRejoin` per new copy of the group. A replacement Welcome (the copy's
install epoch moved and its join epoch was reset) makes the recovery runner retire what the group's routes owed or
parked below the new copy's standing floor, never as coverage. A restart raises no second notice, and dismissing it
retires nothing further. Retired spans stay in the relay re-check; loss inside them reopens them and explicit repair
re-arms them.

`dismiss_history_notice(account_ref, notice_id)` runs on the account worker. After the user accepts that the history may
be incomplete, it durably retires exactly the shown occurrence (a parked obligation or a rejoin), never as coverage or a
recovery success. Loss import, not dismissal, releases the delivery-loss fence; unchanged loss evidence is not imported
again. It returns false for a stale id, including any `UnprovenHistory` notice id an older build showed, which changes
nothing. A malformed id is `AppError::Hex`. A higher missing epoch starts a new epoch-gap occurrence.

A relay the recovery runner gave up on raises no notice and needs no dismissal: its unit probes again on its own an hour
after it parks, doubling to a day, under the same park (mdk#3308). New loss over a parked span earns a probe at once.
Explicit full-history repair re-arms every unit.

## User blocking

`MarmotAppRuntime` exposes `block_user`, `unblock_user`, `get_blocked_users`, `is_user_blocked`, and
`subscribe_blocked_users`. The same API is available in UniFFI (Swift/Kotlin) and the C ABI. All calls resolve an
existing account reference; user keys use the existing public-key parser. Blocking yourself and repeating an already
completed operation succeed without changing state.

Reads use the account's SQLCipher database. Lists contain `public_key`, `is_private`, and local `created_at_ms`, sorted
newest first with public key as the tie-breaker. The subscription supplies an initial snapshot and subsequent complete
snapshots with a durable revision. Intermediate revisions may coalesce; subscribers replace their local list with each
snapshot.

Changes fetch the latest readable [NIP-51 kind 10000 list](https://github.com/nostr-protocol/nips/blob/master/51.md)
from the account's NIP-65 relays (or configured discovery relays). New entries are private NIP-44 tags; legacy NIP-04
content remains readable. Other public and private tags retain their placement. Startup, reconnect, and owned-account
subscriptions synchronize published lists. Whole-list replacement can still cause independent cross-device edits to
compete.

`BlockListUnavailable` means synchronization or definite publication failed; changes learned during the preceding fetch
are retained. `BlockPublicationUncertain` means delivery or local completion is unresolved. The exact signed event
remains in the account database. While it is unresolved, other edits return the same uncertainty error. Retrying the
original operation reuses it after fetching again; a newer remote replacement supersedes the old intent. Startup
reconciles retained intents against relays. A definite rejection on a later retry cannot disprove delivery of the
original attempt: the intent still fences other edits until that original operation succeeds or a current relay
replacement resolves it. Restoring relay write access may be necessary; retrying alone does not guarantee recovery.
Success requires relay acceptance and committed local state. An unreadable authenticated replacement prevents edits
until a readable replacement catches up, including after restart. Private plaintext never enters the shared directory.

Blocking retains history and existing DMs, disables their user-authored sends, and rejects new DMs with `UserBlocked`.
It hides blocked authors from app message reads, search, timelines, media lists, reactions, quotes, previews, and
attention counts. Chat-list activity ordering deliberately still advances on blocked traffic; when the latest message's
author is blocked, its preview is blank and no older visible message is substituted. Manual-unread reminders remain
independent. Shared groups continue to process MLS state and permit communication with other members. Pending
invitations from blocked inviters remain stored but hidden; new Welcomes are checked against their authenticated sender
before admission and durably dismissed. Unblocking refreshes retained content and invitations without replaying
suppressed notifications. Raw storage and the runtime diagnostic event stream remain separate from these presentation
APIs. Notification suppression records are removed when their source event or group is physically deleted. Dismissed
Welcome IDs remain for the account's lifetime: they have no admitted group or event to attach retention to, and
forgetting them would allow an old relay delivery to create an invitation after unblocking.

Native screens and imports of old White Noise local databases are outside this feature. Existing published lists migrate
through relay synchronization.

## Group reports and admin deletion

`report_message` sends a kind-1984 NIP-56 report with a category and optional explanation. It references a message event
directly, without a revision tag or per-reporter deduplication. Admins use `dismiss_reports` to label specific report
events with kind 1985 and an optional explanation. Each label is independent.

The existing `delete_message` API sends kind 4891 for admin deletion of another account's whole chat, reported or not.
An admin deleting their own message sends kind 5 like any author, so it shows as deleted by its author. Kind 5 remains
author-only retraction. Admin authorization comes from authenticated source
state; later demotion does not revoke an established verdict. Group size and name do not affect authorization.

`content_reports` lists individual reports, optionally filtered to a message. `report_dismissals` lists admin labels.
`reported_message` returns a reported target's current deletion-masked projection, bypassing personal blocking. Timeline
records expose `has_reports` through existing subscriptions. There is no shared queue, counter, or aggregate review
status. Hosts choose review UI and notifications. Report explanations follow their own retention and survive target
deletion while retained.

See [the implementation contract](../../docs/marmot-architecture/overview/content-moderation.md) for source-state
authorization, durable recovery, retention, and client compatibility.

## Moderation reports to the operator

`MarmotAppRuntime::submit_moderation_report` privately reports an account to the deployment's moderation team. It
sends a kind-1984 NIP-56 rumor, sealed by the account key and gift-wrapped per NIP-59 to the configured reports key.
The rumor carries the reported key, its report type, a `chat.whitenoise.report` label (`report`) and
the optional explanation, with a NIP-59-randomized `created_at` timestamp. It never carries conversation identifiers or
whether the reporter also blocked the account. This channel is additive: `report_message` and
the rest of group moderation are unchanged.

The destination is `MarmotAppConfig::moderation_report_config` or `MarmotApp::set_moderation_report_config`. An
invalid key or any unsafe relay rejects it whole. Wraps go only to the configured relays, through a publisher that
never authenticates as the account. The signed wrap is staged in the account database first. `AcceptedPending` and
`CompletionUnknown` outcomes are retried in the background after `catch_up_accounts`, or on demand with
`retry_pending_moderation_reports`. Repeats within 10 minutes return the existing outcome. Each account may send 20
reports per hour. Sign-out and wipe delete the account's queued reports.

See [moderation reports](../../docs/marmot-architecture/moderation-reports.md) for the wire format and reader steps.

## Audit v5 Welcome evidence

Opt-in audit recording writes v5 files (see [`marmot-forensics`](../marmot-forensics/README.md)); historical v4 files
stay local until retention expires them. With audit logging enabled, the app records v5 Welcome evidence from
real founding, publication, receipt, peel, join and checkpoint boundaries. The
[Welcome probe notes](tests/audit-v5-welcome-probe.md) describe those boundaries and the unit tests that exercise them:

```sh
cargo test -p marmot-app --lib audit_v5_probe -- --nocapture --test-threads=1
```

Local forensic files expire automatically 30 days after their last write, including files that have not been
uploaded. Daily rotation keeps roughly 30 days of history with up to one extra day. Cleanup runs on exclusive app
open and hourly across every account and failed-wipe remnant, even with recording or uploads disabled. Legacy files
age out without rewriting their contents. The separate key-reveal security log is excluded.

## Run the tests

Unit tests run with `-p marmot-app`; the integration tests in `tests/` are the separate `marmot-app-tests` package.

```sh
cargo test -p marmot-app -p marmot-app-tests
# Accelerated recovery/retry scenarios (also enabled by workspace CI):
cargo test -p marmot-app -p marmot-app-tests --features test-policy-overrides
# Opt-in OTLP exporter wire encoding and push:
cargo test -p marmot-app -p marmot-app-tests --features otlp-export
```

Cargo and nextest normally enable an extra live read after read-state publications in integration tests.
The startup (including retained history), DM, group-image and send benchmarks run each case in a fresh
process without the runner’s package name. This keeps those test-only reads out of the timings while
preserving the production publication path and the fixture assertions. The small startup and DM smoke
cases exercise the same harness and check that the oracle ran zero times. Process startup is outside
the reported timings.

See [`AGENTS.md`](AGENTS.md) for the module map, invariants, and privacy-safe telemetry rules.
