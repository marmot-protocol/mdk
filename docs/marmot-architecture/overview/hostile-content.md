---
title: "Hostile Content"
created: 2026-12-13
updated: 2026-12-30
tags: [marmot, overview, security, links, attachments, media, app-core]
status: overview
---

# Hostile Content

How MDK and every White Noise client (Android, iOS, macOS, Linux, the `wn` CLI) treat links and attachments from a
group member who has turned hostile. MDK owns the verdicts: what a link or file *is*, and what may be fetched. Each
client enforces them with platform mechanisms and the two shared confirmations below. This is the content twin of
[Dial Safety](dial-safety.md), which keeps those fetches off the LAN; this page decides whether they happen at all and
what the user sees first.

Tracker [mdk#4220](https://github.com/marmot-protocol/mdk/issues/4220) holds each client's status against these
rules. This page holds the rules.

## The threat

A member of a group, or anyone who can send an invite, whose account is compromised. They control:

- message text, including Markdown link labels and destinations;
- attachment bytes and their metadata: declared media type (`m`), file name and locator URLs;
- their profile (`picture` URL, name) and the relay hints in what they send;
- an invite's contents, including where its ratchet tree is stored.

Group keys don't help. The sender holds them, so hostile content passes every MLS, hash and decryption check that
honest content does. Defenses that only authenticate the sender do nothing here: the sender is who they say they are.

What the attacker wants: code execution through a parser that runs before any tap, a tap that does something other
than what the user saw, or a network request that reveals the recipient's IP address and online times.

## The rules

Each rule names its owner. *MDK verdict* means MDK computes the answer and exposes it through the bindings; clients act
on it and never recompute it. *Platform* means each client enforces the rule itself.

| Rule | Owner |
| --- | --- |
| R1. No zero-click parsing of attacker bytes outside a sandbox | MDK and platform |
| R2. Type comes from the bytes, not the sender | MDK verdict |
| R3. Automatic decoding uses a short format allowlist | Platform |
| R4. Every link shows its real destination before opening, unless its text is the URL | MDK verdict, one shared dialog |
| R5. Links only navigate | Platform |
| R6. Opening an attachment in another app is explicit, and risky files warn first | MDK verdict, platform warning |
| R7. No automatic fetch to a host someone else chose, unless the user's policy allows it | MDK |
| R8. Display-safe names | MDK verdict |
| R9. Respect the OS high-security mode | Platform |

### R1. No zero-click parsing outside a sandbox

Anything that parses attacker bytes without a tap runs in memory-safe code, in an OS-isolated process that holds no
keys and has no network, or on a format from R3's allowlist. Native parsers on the receive path are fuzzed
continuously.

MDK's share: its own parsers of received message content and attachment metadata are pure Rust, including the Markdown
parser (`crates/marmot-markdown`, `#![forbid(unsafe_code)]`), which parses every received message with no tap. MDK reads
image headers, never pixels: avatars and group images pass
`media::avatar::validate` (PNG, JPEG, GIF or WebP by signature, at most 10 MiB and 4096 px per side) before they are
cached, and attachment type checks read a bounded header ([R2](#r2-type-comes-from-the-bytes)). The nightly fuzz job
([`fuzz/`](../../../fuzz/README.md)) runs the receive-path targets `marmot_markdown`, `image_headers`,
`nip19_references` and `attachment_sniff` alongside the MLS, peeler and media-event targets. Whether a parser failure on
a stored message should be contained (for example, rendering it as plain text after a restart) is undecided
([mdk#4221](https://github.com/marmot-protocol/mdk/issues/4221)).

The clients' share, decoding and playing media, is [Containment](#containment) below.

### R2. Type comes from the bytes

The declared media type and the file name's extension are hints the sender chose. Decoding, handler choice and the
extension of any written file use the kind MDK reads from the bytes.

MDK exposes `AttachmentVerificationFfi` (C: `MarmotAttachmentVerification`), built by
`crates/marmot-app/src/media/attachment_type.rs` from a bounded read of the stored body: a 4 KiB header, plus a ZIP's
tail and up to 256 KiB of its central directory. It decodes nothing. It rides on every available
`AttachmentLocalAssetFfi`, every `AttachmentHandoffFfi` and every `MediaDownloadResultFfi`:

- `kind` (`AttachmentKindFfi`): `jpeg`, `png`, `gif`, `webp`, `heic`, `avif`, `mp4`, `m4a`, `mp3`, `ogg`, `wave`,
  `pdf`, `plainText`, `zip`, `apk`, `executable` or `unknown`. Decode and present by this alone.
- `declaredMatch`: `matches` (the declared type names the bytes' family, such as any `image/` type for an image, or
  is only `application/octet-stream`), `differs` (the bytes are a recognized kind outside the declared family) or
  `unrecognized`.
- `declaredMediaType`: what the sender said, unchecked; show it only as that.
- `openClass` and `fileName`: see [R6](#r6-opening-an-attachment-elsewhere-is-explicit).

Before a download, the bytes don't exist yet, so the automatic-download category (images, video, audio, files) comes
from the declared type. That decides only whether to fetch, never how to decode.

Binding detail: [Verified type](../../../crates/marmot-uniffi/ATTACHMENT-ACCESS.md#verified-type).

### R3. Automatic decoding uses a short format allowlist

Without a tap, a client decodes only `kind` values `jpeg`, `png`, `gif`, `webp` and `heic`. Whether `avif` joins them
is undecided. Everything else, including video posters and audio, waits for a tap unless the client decodes it inside
an isolated worker ([Containment](#containment)). The allowlist also bounds which decoders a client enables: a decoder
library that accepts more formats than the allowlist is narrowed to it.

### R4. Every link shows its real destination

MDK exposes one verdict per rendered link, so every client treats a hostile link the same way.
`crates/marmot-app/src/link_safety.rs` computes it; each Markdown `Link` and `Autolink` carries it as
`MarkdownLinkVerdictFfi` (C: `MarmotMarkdownLinkVerdict`):

- `Inert`: render the label as text with no tap action. Every scheme except `http`, `https`, `mailto` and the app's
  own routes is inert, as are relative paths and unparseable web URLs.
- `InApp { url }`: a `marmot:`, `whitenoise:`, `whitenoise-staging:` or `nostr:` route, or a bare public Nostr
  entity. Navigate without confirmation ([R5](#r5-links-only-navigate)).
- `External { url, displayHost, confirmationReasons }`: open `url`, the destination as the WHATWG URL parser
  serializes it, never the source text. With no reasons, open on tap. Otherwise show the
  [link confirmation](#link-confirmation) first.

`confirmationReasons` (`MarkdownLinkConfirmationReasonFfi`) lists every reason that applies: `LabelNotUrl`,
`LabelHiddenCharacters`, `InternationalizedHost` (a punycode label; every mixed-script host is one), `IpAddressHost`,
`NonPublicHost`, `Userinfo`, `NonDefaultPort`. Act on the verdict alone; never reclassify the destination.

Binding detail: [Link safety](../../../crates/marmot-uniffi/README.md#link-safety).

### R5. Links only navigate

A link, `InApp` routes included, opens a screen or a browser and nothing more. Joining a group, adding a contact,
pairing a device, paying or accepting anything happens only on that screen's own explicit confirmation, never from the
tap on the link.

### R6. Opening an attachment elsewhere is explicit

Handing an attachment to another app (open with, share, install, Quick Look) is always the user's explicit act. A file
that can run code, or whose bytes differ from what the sender declared, shows the
[attachment confirmation](#attachment-confirmation) first. **Decided 2026-12-12: warn, then open.** No type is limited
to Save; the warning is the gate.

MDK exposes, on the same `AttachmentVerificationFfi`:

- `openClass` (`AttachmentOpenClassFfi`): `media` (decoded and shown by the app itself), `document` (another app's
  viewer opens it without running anything), `archive` (an unarchiver opens it, and what it unpacks is not vouched
  for), `runsCode` (it can run code, install software or change settings: programs, scripts, installers, Android
  packages, an archive seen to hold an app bundle, or a name the system launches, such as `.command`, `.webloc`,
  `.mobileconfig`, `.html` or `.docm`). MDK only ever raises an archive to `runsCode`; it never claims an archive holds
  no app.
- `fileName`: the name any written copy carries, with the extension of `kind` (a photo named `x.apk` is written as
  `x.jpg`). A sender's risky extension is kept only when the bytes could carry it, so the user opens what they were
  warned about.

The warning shows when `openClass` is `runsCode` or `declaredMatch` is `differs`. A client may also warn for
`archive`. Hand another app only the copy `openAttachmentHandoff` writes under a lease, never a file the client named
itself. MDK sets no quarantine attribute: a macOS client sets `com.apple.quarantine` on the copy before handing it
over.

Binding detail: [Handoff leases](../../../crates/marmot-uniffi/ATTACHMENT-ACCESS.md#handoff-leases).

### R7. No automatic fetch to a host someone else chose

A fetch the user didn't ask for tells the host that serves it the recipient's IP address and when they're online.
Every fetch to a host another person chose (an attachment locator, a `picture` URL, a relay hint, an invite's tree
locator) follows one MDK-owned policy. Scrolling never overrides it, nothing goes to an inviter's host before the user
accepts, and web link previews stay off by default. Dial safety still applies to every fetch the policy allows.

This is enforced across attachments, `RemoteImage` avatars, and event-preview refreshes; pre-accept invite ratchet trees are handled separately under [mdk#4224](https://github.com/marmot-protocol/mdk/issues/4224). What MDK enforces today and what is open:
[Fetch policy](#fetch-policy).

### R8. Display-safe names

File names and hosts are shown with bidirectional, control and invisible characters removed and at bounded length.

- File names: show `MediaAttachmentReferenceFfi.displayName`, never `fileName`. MDK removes the path, control,
  bidirectional-formatting and invisible characters and `:`, and caps it at 128 UTF-8 bytes, cutting the stem and
  keeping the extension (`display_file_name` in `attachment_type.rs`). The extension it shows is still the sender's,
  so write files under the verification's `fileName` instead.
- Hosts: show `displayHost.unicode` beside `displayHost.ascii` when they differ. `unicode` has punycode decoded and
  bidirectional and invisible characters removed; `ascii` is the host that opens.

### R9. Respect the OS high-security mode

Under the OS's high-security mode (Lockdown Mode on iOS and macOS), a client decodes no media automatically, renders no
previews and autoplays nothing. Android and Linux have no equivalent mode today.

## The shared confirmations

Every client shows the same two confirmations. This section says what each must show and do, not how it looks.

### Link confirmation

Shown before opening an `External` verdict whose `confirmationReasons` is not empty.

- **The real host**: `displayHost.ascii`, and `displayHost.unicode` beside it when they differ. For `mailto`, the first
  recipient's domain; `displayHost` is absent for a `mailto` with no recipients, and the URL alone names it.
- **The full URL**: the verdict's `url`, which is what opens.
- **The sender**: who sent the message holding the link.
- **Why it asks**: each reason in plain words (the text isn't the address, the address hides characters, it uses
  letters from another script, it's a raw IP address, it isn't on the public internet, it carries a user name, it
  uses an unusual port).

Opening is a separate, deliberate action; dismissing the confirmation opens nothing. The client opens the verdict's
`url` and never the label or the source destination.

### Attachment confirmation

Shown before handing an attachment to another app when [R6](#r6-opening-an-attachment-elsewhere-is-explicit) calls
for a warning.

- **The sender**: who sent the attachment.
- **The real type**: what `kind` says the bytes are, in plain words, and, when `declaredMatch` is `differs`, the
  `declaredMediaType` the sender claimed next to it.
- **What opening does**: for `runsCode`, that opening it can run code, install software or change settings; for
  `archive`, that what it unpacks is not checked.
- **The name**: the `displayName`, and the `fileName` the copy will carry when its extension differs.

Opening is a separate, deliberate action; dismissing the confirmation hands nothing over. The open goes through the
handoff lease ([R6](#r6-opening-an-attachment-elsewhere-is-explicit)), so the file that opens is the file the user was
warned about.

## Containment

R1's client half: decoding and playing received media. MDK keeps account keys, MLS state, network acquisition,
decryption and retained-asset authorization, and does not run media decoders. Process creation and OS sandbox policy
stay with each platform. The shared design is
[mdk#4227](https://github.com/marmot-protocol/mdk/issues/4227), which is open.

### The common contract

Proposed in mdk#4227 and **not yet agreed**. Every client's containment meets it:

- **Authorization.** A worker gets only the bytes of the asset it was asked for, read through the retained-asset API
  (`attachmentLocalAssets`, then `readAttachmentAsset` by opaque reference in chunks of at most 1 MiB) or a handoff
  lease. It gets no account or group secrets, no history, no URLs and no network.
- **Bounded input and output.** Each format has input size, dimension, frame and duration limits. A worker returns a
  bounded bitmap, PCM buffer or error, and the parent checks the result's size and shape before using it.
- **Cancellation.** Leaving the conversation, switching accounts or an asset's reference becoming unavailable
  (`readAttachmentAsset` returns `available = false`) cancels the work, and a result that arrives afterwards is
  discarded.
- **Safe failure.** A rejected format, a limit hit, a crash or a timeout shows a recoverable placeholder. Nothing falls
  back to decoding in the process that holds the account.
- **Conformance tests.** Shared benign fixtures cover accepted and rejected formats, resource limits, cancellation,
  worker failure and discard of stale results.

Containment is local capability and policy. It never enters group or protocol state and doesn't depend on the
sender's device.

**Not yet decided:** whether the existing retained-asset API plus this contract and fixtures suffice, or a separately
packaged keyless Rust component should do common bounded media operations. A library linked into the app process is
not isolation. No new binding or worker command until maintainers agree.

### Per platform

| Platform | Mechanism | Covers | Limits |
| --- | --- | --- | --- |
| Android | Non-exported `isolatedProcess` services: separate UID, no app permissions. Audio/video workers also require a seccomp filter and `NO_NEW_PRIVS` (no new processes or exec) or refuse to decode. Input is a read-only descriptor; the parent copies output from shared memory it owns. Watchdogs; no in-process fallback. | Still images, animation, video posters and duration, voice waveforms, playback and transcription decoding. | A compromised worker can read other media in its trust domain (one conversation) until it is recycled. Workers share the zygote's address-space layout. Audio/video containment is not yet qualified on devices. Design: [`docs/media-containment.md`](https://github.com/marmot-protocol/whitenoise-android/blob/develop/docs/media-containment.md). |
| iOS | Design proposed in [whitenoise-ios#1521](https://github.com/marmot-protocol/whitenoise-ios/issues/1521): use a supported Apple API only where it documents a process boundary for the media operation; no app-owned helper process, no reuse of a privileged app extension. Where no such boundary exists, bounded memory-safe processing for suitable formats, and a tap for the rest. | Previews, avatars, GIFs, audio and video playback. | Which operations have a supported isolated route is not yet established. Until then decoding runs in the app process behind the R3 allowlist. No device qualification yet. |
| macOS | Design proposed in [whitenoise-mac#1313](https://github.com/marmot-protocol/whitenoise-mac/issues/1313): a sandboxed XPC service with no network, no keychain and no file access beyond the bytes passed in, returning a bounded bitmap or an error. Must not fall back to in-process decoding. | Image decoding and video posters; playback (audio, full-screen, shared media) is in scope. | Until it ships, decoding runs in the app process behind the R3 allowlist, with the App Sandbox as the only containment. Playback must be qualified on supported macOS versions before claiming parity with Android. |
| Linux | A broker starts `wn-*` helper processes from fixed paths with an empty environment, stdio pipes only and resource limits (1 GiB memory, 5 CPU seconds, 10 s wall time). On OpenBSD helpers also `pledge` and `unveil`. The parent checks output size and exit status; no in-process fallback. | Still images, PDF, archives, 3D models, fonts and other previews. | Outside OpenBSD, helpers have resource limits but no syscall or filesystem sandbox. Video, audio, GIF and animated WebP (libmpv/FFmpeg) and font attachments still parse in the main process. Proposed scope: OS-enforced containment on Linux, keep the OpenBSD policy, cover previews and playback. Design: [`docs/security.md`](https://github.com/marmot-protocol/whitenoise-linux/blob/17ecdd403841bb8a5f86f1e270f3519a0a113091/docs/security.md). |

## Fetch policy

R7 is MDK's to enforce, so every client gets the same answer. Each fetch it allows also passes
[Dial Safety](dial-safety.md), which keeps it off the LAN but doesn't hide the recipient from the host it reaches.

### On `master`

| Fetch | Who chose the host | What MDK does |
| --- | --- | --- |
| Attachment bodies | The deployment (`MarmotDeployment::new_group_media_endpoints`) for automatic fetches; group endpoints and sender `imeta` locators on explicit tap | MDK owns the durable per-account `AutomaticFetchPolicy` (`category × network × sender_audience × host_policy`) in SQLite; hosts report only `RuntimeNetworkClass` (`Unknown`, `Offline`, `Metered`, `Unmetered`, `Restricted` for R9 OS Lockdown Mode) via a single-use generation fence (`beginNetworkClassUpdate` / `setRuntimeNetworkClass`). Defaults: `images = Always`, `audio = Always`, `videos = UnmeteredOnly`, `files = Never`, `sender_audience = AllMembers` (opt-in `TrustedOnly` with private account-scoped `trusted_fetch_senders` allowlist), `host_policy = TrustedServersOnly`. Under `TrustedServersOnly`, automatic fetches dial only the receiver's own `MarmotDeployment::new_group_media_endpoints` by hash; automatic fetch requires a server trusted by the receiver's deployment to hold the ciphertext (alongside the receiver's category, network, sender, and size rules), so when trusted servers terminally miss the blob and another usable locator exists (such as a third deployment, a same-deployment receiver after a failed mirror from an external primary, or a cross-deployment receiver after fallback to the sender's deployment), the attachment parks at `UntrustedHost` until explicit tap (for a new message, MDK first asks the trusted servers a few more times over about five minutes, because the sender may still be mirroring a large file), while transient failures on trusted servers retain normal retry behavior and receivers trusting the winning primary or fallback server can still auto-fetch. Sender `imeta` locators and non-deployment group endpoints are contacted only on explicit tap (`requestExplicitAttachment`, `Retry`, `downloadAttachmentAgain`). On default uploads (`blossom_server: None`), MDK tries usable group endpoints in group policy order (falling back to deployment servers only if every group endpoint fails) and, when the winning primary server is not in the sender's receiver-fetchable `new_group_media_endpoints` subset (`.bin` fetch URL <= 2,048 bytes), runs a bounded best-effort mirror of the same ciphertext and ephemeral upload key to a receiver-fetchable deployment server (preferring one also in group endpoints; skipped when the primary is already receiver-fetchable in that deployment). **Mirror exposure and retention:** default uploads (including draft uploads and epoch re-uploads) send ciphertext to the sender's deployment mirror even when a group admin set different endpoints (or when a boundary-length deployment primary is not `.bin`-fetchable); that mirror server observes sender IP (unless routed over SOCKS5), upload timing, ciphertext size, hash, and ephemeral upload key, and retains the blob (MDK does not delete media blobs from Blossom, and there is no group/admin opt-out — only an explicit `blossom_server` or neutral deployment avoids mirroring). See [Encrypted media endpoints](../../../crates/marmot-app/README.md#encrypted-media-endpoints). Blocked rows surface `PolicyBlocked` with typed `PolicyBlockReason` (`NetworkOrCategory`, `UntrustedSender`, `UntrustedHost`, `SizeLimit`, `Disabled`). Enforced identically even under `NetworkPolicy::Required`. `setAttachmentAutomaticPermission` remains as a deprecated compatibility shim for category masks. Blocked senders are refused right before a fetch starts: durable transfers check visibility, and one-shot `downloadMedia` checks the carrying message's author and fails with `HeldForBlockedAccount` (`MediaUnfetchable` when no stored message carries the reference). |
| Avatars and group images | The member, for a `picture` URL; a group image comes from the deployment's group-image server | `EncryptedGroupImage` avatars always fetch from `MarmotDeployment::group_image_endpoint`. `RemoteImage` avatars are held for blocked accounts (`HeldForBlockedAccount`, checked right before each fetch starts even when requested by the host or tapped) and pending/left/removed chats, and are gated by `AutomaticFetchPolicy` (`remote_avatars` × `RuntimeNetworkClass`, `sender_audience`, and `host_policy`). Under the default `AllMembers` + `TrustedServersOnly`, `RemoteImage` avatars auto-load from arbitrary HTTPS hosts (subject to dial safety) for accepted groups and DMs, members of any accepted chat, locally cached Nostr follows (`kind:3`), own account, `trusted_fetch_senders`, and owners previously approved via explicit tap (`approved_avatar_owners`); pending or ended chats from strangers remain restricted to deployment-trusted origins (`new_group_media_endpoints`, `group_image_endpoint`, `profile_image_endpoint`, for the initial URL) and report `HeldForPolicy` otherwise. In that restricted case each redirect must reach a deployment-trusted origin or stay on the redirecting host's registrable domain, scheme and port. An explicit user tap (`request_explicit_avatar_assets`) bypasses automatic fetch policy holds, queues durable acquisition into MDK's avatar cache, and persists owner approval (cleared on block) while still respecting `HeldForBlockedAccount` and `disable_public_avatar_acquisition`. |
| An invite's ratchet tree, when the Welcome carries it by reference | The inviter | When the Welcome names its sender, a blocked sender's Welcome is dismissed with no fetch. Automatic fetches use only the deployment's own media servers (`MarmotDeployment::new_group_media_endpoints`); an invite whose usable locators lie only on other hosts is persisted without contacting them and surfaced via `pending_external_tree_invites` until the user explicitly consents (`accept_external_tree_invite`) or declines (`decline_external_tree_invite`). A `ReInit` successor of an accepted group may auto-fetch from the deployment's media servers plus that predecessor group's already-authenticated `encrypted-media.v2` `default_blob_endpoints` (holding unknown third-party locators for explicit consent), while explicit `confirm_group_rejoin` may use any usable locator. |
| Event previews (`note`, `nevent`, `naddr` in a message) | Configured directory relays only | Automatic event-preview refreshes drop sender-supplied relay hints and query only configured directory relays (`crates/nostr-directory/src/previews.rs`). |
| `downloadProfileImage` | Whoever published the URL | Takes the viewing account and the profile's owner alongside the URL and byte limit. Reads the block list right before the fetch starts and refuses with `HeldForBlockedAccount` without dialing while the viewing account blocks the owner. |

A tap or host request does not override a block; a fetch already running when the block lands may finish. Web link previews are not an MDK feature; a client that offers them keeps them off by default. A user who wants to
hide their IP address from every fetch can route through SOCKS5 ([SOCKS5 routing](../../../crates/marmot-app/README.md#socks5-routing)).

### Still open

Update this section as each lands.

- **Host-set proxy policy** ([#4075](https://github.com/marmot-protocol/mdk/pull/4075), open). Lets a mobile host
  require SOCKS5 or Tor for every process; today routing is set by environment variables at startup.

## Related

- [App Core Boundary](app-core-boundary.md#host-app-boundary): why the verdicts live in MDK and clients only enforce
  them.
- [Dial Safety](dial-safety.md): the address discipline every allowed fetch passes.
- [Local Artifact Safety](local-artifact-safety.md): how handoff copies and media files are created owner-only.
