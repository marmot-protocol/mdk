//! Declarative `clap` command-line argument surface for the `wn` CLI.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

/// mdk#2258: a group change on a group that is still catching up fails with
/// `group_catching_up` unless the caller accepts the fork risk.
const ACCEPT_STALE_HELP: &str = "If the group is still catching up on missed changes, make this \
group change anyway. The device may be behind, so the change can split the group for everyone";

/// mdk#2255: a group change while the group's last change has not reached
/// every relay fails with `group_commit_undelivered` unless the caller accepts it.
const ACCEPT_UNDELIVERED_HELP: &str = "If the group's last change has not reached every relay yet, make this group change anyway. Members who read only those relays may not follow either change";

#[derive(Parser, Clone, Debug, Serialize, Deserialize)]
#[command(
    name = "wn",
    version,
    about = "White Noise account, group, message, and daemon CLI",
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "Use this White Noise data directory"
    )]
    pub(crate) home: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "Connect to this wnd daemon socket"
    )]
    pub(crate) socket: Option<PathBuf>,
    // Also holds the `--relay` that a login declares for its help: clap copies
    // the value up.
    #[arg(long, global = true, value_name = "URL", hide = true)]
    pub(crate) relay: Option<String>,
    #[arg(
        long,
        global = true,
        value_enum,
        value_name = "STORE",
        help = "Store account secrets in the OS keychain or local files"
    )]
    pub(crate) secret_store: Option<SecretStoreKind>,
    #[arg(
        long,
        global = true,
        value_name = "SERVICE",
        help = "Use this OS keychain service name for local secret storage"
    )]
    pub(crate) keychain_service: Option<String>,
    #[arg(
        long,
        value_name = "NPUB_OR_HEX",
        help = "Select the account by npub or hex pubkey"
    )]
    pub(crate) account: Option<String>,
    #[arg(long, global = true, help = "Emit machine-readable JSON")]
    pub(crate) json: bool,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum DevicesCommand {
    #[command(about = "List devices from this account's trusted device group")]
    List,
    #[command(
        about = "Show the device group's ciphersuite and required components, this device's KeyPackage slots, and each device's account quantum-safe key"
    )]
    Status,
    #[command(about = "Compare the seven emoji and link a device")]
    Link {
        #[command(subcommand)]
        command: DeviceLinkCommand,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum DeviceLinkCommand {
    #[command(about = "On the new device, request a link")]
    Start,
    #[command(about = "Read the code, pending prompts and link progress")]
    Status,
    #[command(about = "On the new device, confirm both screens show the same seven emoji")]
    ConfirmMatch,
    #[command(about = "On the existing device, approve after comparing both screens")]
    Approve {
        prompt_id: String,
        #[arg(long, help = "Name the new device (at most 64 bytes)")]
        label: String,
        #[arg(
            long,
            help = "Do not add the new device to this account's existing chats"
        )]
        no_add_to_all_chats: bool,
        #[arg(long, help = "Do not bring existing chat history to the new device")]
        no_bring_history: bool,
    },
    #[command(about = "On the new device, cancel the link")]
    Cancel,
    #[command(about = "Discard only this device's local device-group copy before fresh pairing")]
    Reset {
        #[arg(
            long,
            help = "Confirm abandoning local device sync; keeps ordinary chats and credentials"
        )]
        confirm: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
pub enum SecretStoreKind {
    Keychain,
    File,
}

impl SecretStoreKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            SecretStoreKind::Keychain => "keychain",
            SecretStoreKind::File => "file",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
pub(crate) enum MaintenancePolicySetting {
    Enabled,
    Disabled,
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum Command {
    #[command(about = "Link and list this account's devices (requires wnd)")]
    Devices {
        #[command(subcommand)]
        command: DevicesCommand,
    },
    #[command(about = "Inspect local runtime diagnostics")]
    Debug {
        #[command(subcommand)]
        command: DebugCommand,
    },
    #[command(
        name = "create-identity",
        about = "Create a new local signing identity"
    )]
    CreateIdentity,
    #[command(
        about = "Import an nsec from stdin, pair a NIP-46 remote signer, or add a public npub identity"
    )]
    Login {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "npub or hex pubkey to track as a public account"
        )]
        identity: Option<String>,
        #[serde(default)]
        #[arg(long, help = "Read an nsec private key from stdin instead of argv")]
        nsec_stdin: bool,
        #[serde(flatten)]
        #[command(flatten)]
        nip46: Nip46PairArgs,
        #[arg(
            long,
            value_name = "URL",
            help = "Command-local relay used for account setup"
        )]
        relay: Option<String>,
        #[serde(default)]
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated account relay list to publish when missing (NIP-46 login)"
        )]
        default_relays: Vec<String>,
        #[serde(default)]
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated bootstrap relays used to find account records (NIP-46 login)"
        )]
        bootstrap_relays: Vec<String>,
    },
    #[command(about = "Show current account identities")]
    Whoami,
    #[command(about = "Log out and remove a local account")]
    Logout {
        #[arg(value_name = "NPUB_OR_HEX", help = "Account to remove")]
        pubkey: String,
    },
    #[command(
        name = "export-nsec",
        about = "Exporting private keys is disabled by White Noise CLI policy"
    )]
    ExportNsec {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "Account whose secret key was requested"
        )]
        pubkey: String,
    },
    #[command(hide = true)]
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    #[command(about = "Manage local account identities and relay lists")]
    Accounts {
        #[command(subcommand)]
        command: AccountCommand,
    },
    #[command(about = "Inspect and repair MLS KeyPackage publication")]
    Keys {
        #[command(subcommand)]
        command: KeyPackageCommand,
    },
    #[command(about = "List chats and subscribe to chat projection updates")]
    Chats {
        #[command(subcommand)]
        command: ChatsCommand,
    },
    #[command(about = "List media references in a group")]
    Media {
        #[command(subcommand)]
        command: MediaCommand,
    },
    #[command(hide = true)]
    Group {
        #[command(subcommand)]
        command: GroupCommand,
        #[arg(long, global = true, help = ACCEPT_STALE_HELP)]
        #[serde(default)]
        accept_stale: bool,
        #[arg(long, global = true, help = ACCEPT_UNDELIVERED_HELP)]
        #[serde(default)]
        accept_undelivered: bool,
    },
    #[command(about = "Create groups and manage membership and admin state")]
    Groups {
        #[command(subcommand)]
        command: GroupsCommand,
        #[arg(long, global = true, help = ACCEPT_STALE_HELP)]
        #[serde(default)]
        accept_stale: bool,
        #[arg(long, global = true, help = ACCEPT_UNDELIVERED_HELP)]
        #[serde(default)]
        accept_undelivered: bool,
    },
    #[command(hide = true)]
    Message {
        #[command(subcommand)]
        command: MessageCommand,
    },
    #[command(about = "Send, list, search, delete, retry, and react to messages")]
    Messages {
        #[command(subcommand)]
        command: MessageCommand,
    },
    #[command(about = "Manage the local account follow list")]
    Follows {
        #[command(subcommand)]
        command: FollowsCommand,
    },
    #[command(about = "Show or publish the selected account Nostr profile")]
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    #[command(
        about = "Inspect and update account relay lists and health",
        alias = "relay"
    )]
    Relays {
        #[command(subcommand)]
        command: RelaysCommand,
    },
    /// Inspect or change the local Share usage and diagnostics permission.
    UsageDiagnostics {
        #[command(subcommand)]
        command: UsageDiagnosticsCommand,
    },
    #[command(about = "Read and update local CLI preferences")]
    Settings {
        #[command(subcommand)]
        command: SettingsCommand,
    },
    #[command(about = "Look up known Nostr users from the local directory")]
    Users {
        #[command(subcommand)]
        command: UsersCommand,
    },
    #[command(about = "Subscribe to local notification updates")]
    Notifications {
        #[command(subcommand)]
        command: NotificationsCommand,
    },
    #[command(about = "Start, stop, and inspect the local wnd runtime")]
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
    #[command(about = "Process relay events for the selected account")]
    Sync,
    #[command(
        name = "relay-stats",
        about = "Show device-local relay performance telemetry (aggregate, no relay URLs)"
    )]
    RelayStats,
    #[command(about = "Delete all local White Noise CLI data after confirmation")]
    Reset {
        #[arg(long, help = "Required safety flag before deleting local data")]
        confirm: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum DebugCommand {
    #[command(
        name = "relay-control-state",
        about = "Show the relay-plane subscription and control-state snapshot"
    )]
    RelayControlState,
    #[command(about = "Run a local runtime health check for the selected account")]
    Health,
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum AccountCommand {
    #[command(about = "Create a local account and publish its bootstrap records")]
    Create {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "Optional npub or hex pubkey to track"
        )]
        identity: Option<String>,
        #[serde(default)]
        #[arg(long, help = "Read an nsec private key from stdin instead of argv")]
        nsec_stdin: bool,
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated account relay list to publish"
        )]
        default_relays: Vec<String>,
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated bootstrap relays used to find account records"
        )]
        bootstrap_relays: Vec<String>,
        #[arg(
            long,
            help = "Publish missing relay-list records during account creation"
        )]
        publish_missing_relay_lists: bool,
    },
    #[command(about = "List local accounts")]
    List,
    #[command(about = "Show account readiness, relay-list, and KeyPackage status")]
    Status {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "Optional account npub or hex pubkey"
        )]
        account: Option<String>,
    },
    #[command(
        name = "relay-lists",
        about = "Fetch and inspect published relay lists"
    )]
    RelayLists {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "Account to inspect; defaults to selected account"
        )]
        account: Option<String>,
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated relays to use for relay-list discovery"
        )]
        bootstrap_relays: Vec<String>,
    },
    #[command(about = "Manage NIP-46 remote-signing sessions")]
    Nip46 {
        #[command(subcommand)]
        command: Nip46Command,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, clap::Args)]
pub(crate) struct Nip46PairArgs {
    #[serde(default)]
    #[arg(long, help = "Read a NIP-46 bunker:// URI from stdin instead of argv")]
    pub(crate) bunker_stdin: bool,
    #[serde(default)]
    #[arg(long, help = "Start client-initiated NIP-46 nostrconnect:// pairing")]
    pub(crate) nostrconnect: bool,
    #[serde(default)]
    #[arg(
        long,
        value_name = "URLS",
        value_delimiter = ',',
        help = "Comma-separated NIP-46 signer relay URLs for --nostrconnect pairing"
    )]
    pub(crate) signer_relays: Vec<String>,
    #[serde(default)]
    #[arg(
        long,
        value_name = "NAME",
        help = "Client display name sent to the NIP-46 remote signer"
    )]
    pub(crate) client_name: Option<String>,
    #[serde(default)]
    #[arg(
        long,
        help = "Explicitly approve the required NIP-46 permissions without an interactive prompt"
    )]
    pub(crate) approve_permissions: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum Nip46Command {
    #[command(
        about = "Log in with a NIP-46 remote signer (bunker:// via stdin or nostrconnect:// pairing)"
    )]
    Login {
        #[serde(flatten)]
        #[command(flatten)]
        pair: Nip46PairArgs,
        #[arg(
            long,
            value_name = "URL",
            help = "Command-local relay used for account setup"
        )]
        relay: Option<String>,
        #[serde(default)]
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated account relay list to publish when missing"
        )]
        default_relays: Vec<String>,
        #[serde(default)]
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated bootstrap relays used to find account records"
        )]
        bootstrap_relays: Vec<String>,
    },
    #[command(
        about = "Re-register or rebind a NIP-46 remote-signing session for an existing external account"
    )]
    Register {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "Account to rebind; defaults to the selected account"
        )]
        account: Option<String>,
        #[serde(flatten)]
        #[command(flatten)]
        pair: Nip46PairArgs,
    },
    #[command(about = "Show persisted NIP-46 session and signing-mode status for an account")]
    Status {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "Account to inspect; defaults to the selected account"
        )]
        account: Option<String>,
    },
    #[command(
        about = "Disconnect and remove local NIP-46 pairing credentials while keeping encrypted history"
    )]
    Remove {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "Account whose NIP-46 session should be removed; defaults to the selected account"
        )]
        account: Option<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum KeyPackageCommand {
    #[command(about = "List local KeyPackage publication records")]
    List,
    #[command(about = "Publish or retry the durable stable-slot KeyPackage replacement")]
    Publish,
    #[command(
        name = "maintenance-status",
        about = "Show durable KeyPackage lifecycle and replacement status"
    )]
    MaintenanceStatus,
    #[command(
        about = "Force mint and publish a fresh replacement KeyPackage",
        alias = "force-publish"
    )]
    Rotate,
    #[command(about = "Publish a Nostr deletion for one KeyPackage event")]
    Delete { event_id: String },
    #[command(
        name = "delete-all",
        about = "Publish Nostr deletions for all relay-published KeyPackage events"
    )]
    DeleteAll {
        #[arg(long)]
        confirm: bool,
    },
    #[command(about = "Check whether a user has relay lists and a fetchable KeyPackage")]
    Check {
        #[arg(value_name = "NPUB_OR_HEX", help = "User to check")]
        pubkey: String,
    },
    #[command(about = "Fetch and cache another user's KeyPackage")]
    Fetch {
        #[arg(
            value_name = "NPUB_OR_HEX",
            help = "User to fetch; defaults to selected account"
        )]
        account: Option<String>,
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated relays to use for relay-list discovery"
        )]
        bootstrap_relays: Vec<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum ChatsCommand {
    #[command(about = "List current chats")]
    List {
        #[arg(long, help = "Include archived chats")]
        include_archived: bool,
    },
    #[command(about = "Show one chat")]
    Show {
        #[arg(help = "Group id to show")]
        group: String,
    },
    #[command(about = "Subscribe to live chat-list updates through the daemon")]
    Subscribe,
    #[command(about = "Archive a chat locally")]
    Archive {
        #[arg(help = "Group id to archive")]
        group: String,
    },
    #[command(about = "Unarchive a chat locally")]
    Unarchive {
        #[arg(help = "Group id to unarchive")]
        group: String,
    },
    #[command(name = "list-archived", about = "List archived chats")]
    ListArchived,
    #[command(
        name = "subscribe-archived",
        about = "Deprecated: subscribe to live archived-chat updates through the daemon"
    )]
    SubscribeArchived,
    #[command(about = "Mute local notifications for a chat")]
    Mute {
        #[arg(help = "Group id to mute")]
        group: String,
        #[arg(help = "Mute duration: forever, or a number with s/m/h/d/w suffix")]
        duration: String,
    },
    #[command(about = "Unmute local notifications for a chat")]
    Unmute {
        #[arg(help = "Group id to unmute")]
        group: String,
    },
    #[command(
        name = "mark-read",
        about = "Mark a chat read, clearing its unread count"
    )]
    MarkRead {
        #[arg(help = "Group id to mark read")]
        group: String,
        #[arg(help = "Message id to mark read up to; defaults to the newest message")]
        message_id: Option<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum MediaCommand {
    #[command(about = "Encrypt and upload one or more media files to Blossom")]
    Upload {
        #[arg(help = "Group id that owns the media key")]
        group: String,
        #[arg(
            value_name = "FILE_PATH",
            required = true,
            help = "Paths to the plaintext media files, sent in this order"
        )]
        file_paths: Vec<String>,
        #[arg(long, help = "Send one kind-9 media message carrying every upload")]
        send: bool,
        #[arg(long, help = "Caption to send with --send")]
        message: Option<String>,
        #[arg(long, value_name = "MIME", help = "Override MIME type")]
        media_type: Option<String>,
        #[arg(
            long,
            value_name = "URL",
            help = "Pin upload to one Blossom server URL without failover or deployment mirroring; without it, uses group endpoints in order with bounded best-effort deployment mirroring"
        )]
        server: Option<String>,
    },
    #[command(about = "Download and decrypt a media file from Blossom")]
    Download {
        #[arg(help = "Group id that owns the media key")]
        group: String,
        #[arg(help = "Plaintext SHA-256 hash from media list")]
        file_hash: String,
        #[arg(
            long,
            value_name = "PATH",
            help = "Output file, or an existing directory; defaults to the original filename in the current directory"
        )]
        output: Option<String>,
    },
    #[command(about = "List media references for a group")]
    List {
        #[arg(help = "Group id to inspect")]
        group: String,
    },
    #[command(about = "Send already-uploaded media references as one ordered kind-9 media message")]
    Send {
        #[arg(help = "Group id to send to")]
        group: String,
        #[arg(
            value_name = "ATTACHMENT",
            required = true,
            help = "A complete `media upload` JSON object including source_epoch_identity; projected/hash references require a fresh upload"
        )]
        attachments: Vec<String>,
        #[arg(long, help = "Caption to send with the attachments")]
        message: Option<String>,
    },
    #[command(
        name = "set-endpoints",
        about = "Replace the group's encrypted-media default blob endpoints (admin only)"
    )]
    SetEndpoints {
        #[arg(help = "Group id to update")]
        group: String,
        #[arg(value_name = "URL", required = true, help = "Blob endpoint base URLs")]
        urls: Vec<String>,
        #[arg(
            long,
            value_name = "KIND",
            default_value = "blossom-v1",
            help = "Locator kind for every endpoint"
        )]
        locator_kind: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum GroupCommand {
    Create {
        name: String,
        #[arg(value_name = "MEMBER")]
        members: Vec<String>,
        #[arg(long)]
        description: Option<String>,
    },
    Members {
        group: String,
    },
    Invite {
        group: String,
        #[arg(value_name = "MEMBER", required = true)]
        members: Vec<String>,
        #[arg(long = "admin", value_name = "MEMBER")]
        admins: Vec<String>,
    },
    Remove {
        group: String,
        #[arg(value_name = "MEMBER", required = true)]
        members: Vec<String>,
    },
    #[command(group = clap::ArgGroup::new("group_update_fields").required(true).multiple(true))]
    Update {
        group: String,
        #[arg(long, group = "group_update_fields")]
        name: Option<String>,
        #[arg(long, group = "group_update_fields")]
        description: Option<String>,
    },
    #[command(name = "set-avatar-url")]
    SetAvatarUrl {
        group: String,
        #[arg(long, conflicts_with = "clear", required_unless_present = "clear")]
        url: Option<String>,
        #[arg(long, requires = "url")]
        dim: Option<String>,
        #[arg(long, requires = "url")]
        thumbhash: Option<String>,
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum GroupsCommand {
    #[command(about = "List groups for the selected account")]
    List,
    #[command(about = "Create a group and invite members by pubkey")]
    Create {
        #[arg(help = "Group display name")]
        name: String,
        #[arg(value_name = "MEMBER", help = "Member npub or hex pubkey to add")]
        members: Vec<String>,
        #[arg(long, help = "Optional group description")]
        description: Option<String>,
        #[arg(
            long,
            value_name = "DURATION",
            help = "Founding disappearing-message retention: seconds, or a number with s/m/h/d/w suffix; 0 or off disables"
        )]
        retention: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Founding encrypted group image file (PNG, JPEG, GIF, or WebP)"
        )]
        image: Option<String>,
        #[arg(
            long,
            value_name = "MIME",
            requires = "image",
            help = "Override the founding image MIME type"
        )]
        image_media_type: Option<String>,
    },
    #[command(about = "Show group metadata and membership state")]
    Show {
        #[arg(help = "Group id to show")]
        group_id: String,
    },
    #[command(
        name = "add-members",
        about = "Add members to a group, optionally granting admin to some invitees in the same commit"
    )]
    AddMembers {
        #[arg(help = "Group id to update")]
        group_id: String,
        #[arg(
            value_name = "MEMBER",
            required = true,
            help = "Member npub or hex pubkey to add"
        )]
        members: Vec<String>,
        #[arg(
            long = "admin",
            value_name = "MEMBER",
            help = "Invitee to make an admin in the same invite commit (repeatable)"
        )]
        admins: Vec<String>,
    },
    #[command(name = "remove-members", about = "Remove members from a group")]
    RemoveMembers {
        #[arg(help = "Group id to update")]
        group_id: String,
        #[arg(
            value_name = "MEMBER",
            required = true,
            help = "Member npub or hex pubkey to remove"
        )]
        members: Vec<String>,
    },
    #[command(about = "List group members")]
    Members {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(about = "List group admins")]
    Admins {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(about = "List group relay hints")]
    Relays {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(about = "Leave a group")]
    Leave {
        #[arg(help = "Group id to leave")]
        group_id: String,
    },
    #[command(about = "Rename a group")]
    Rename {
        #[arg(help = "Group id to rename")]
        group_id: String,
        #[arg(help = "New group name")]
        name: String,
    },
    #[command(
        about = "Update the group name and/or description",
        group = clap::ArgGroup::new("groups_update_fields").required(true).multiple(true)
    )]
    Update {
        #[arg(help = "Group id to update")]
        group_id: String,
        #[arg(long, group = "groups_update_fields", help = "New group name")]
        name: Option<String>,
        #[arg(long, group = "groups_update_fields", help = "New group description")]
        description: Option<String>,
    },
    #[command(about = "Show or set the group's disappearing-message retention policy")]
    Retention {
        #[arg(help = "Group id to inspect or update")]
        group_id: String,
        #[arg(
            long,
            value_name = "DURATION",
            help = "Set the policy: seconds, or a number with s/m/h/d/w suffix; 0 or off disables. Omit to show it"
        )]
        set: Option<String>,
    },
    #[command(
        name = "enable-disbanding",
        about = "Install and require lifecycle-v1 so admins can disband the group"
    )]
    EnableDisbanding {
        #[arg(help = "Group id to update")]
        group_id: String,
    },
    #[command(
        about = "Durably request an irreversible group disband; completion is observed through disband-status"
    )]
    Disband {
        #[arg(help = "Group id to disband")]
        group_id: String,
        #[arg(long, help = "Required safety flag; disbanding cannot be undone")]
        confirm: bool,
    },
    #[command(
        name = "disband-status",
        about = "Show the durable disband request, gating, and terminal state for a group"
    )]
    DisbandStatus {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(
        name = "acknowledge-disband-failure",
        about = "Clear a failed disband request after reviewing its failure reason"
    )]
    AcknowledgeDisbandFailure {
        #[arg(help = "Group id whose failed request should be cleared")]
        group_id: String,
    },
    #[command(
        about = "Show which group-management actions the selected account can take right now"
    )]
    Management {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(
        name = "commit-delivery",
        about = "Show the relays still owed the group's oldest undelivered change, if any"
    )]
    CommitDelivery {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(
        name = "pending-commit",
        about = "Show the group's own commit that has not confirmed yet, if any"
    )]
    PendingCommit {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(
        name = "changes-not-delivered",
        about = "List your group changes that were given up after their call returned, until acknowledged"
    )]
    ChangesNotDelivered {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(
        name = "acknowledge-change-not-delivered",
        about = "Clear one change listed by changes-not-delivered once you have seen it"
    )]
    AcknowledgeChangeNotDelivered {
        #[arg(help = "Group id holding the record")]
        group_id: String,
        #[arg(help = "The record's commit id (hex)")]
        commit_id: String,
    },
    #[command(
        name = "recovery-status",
        about = "Show the durable recovery snapshot and pending rejoin offers for a group"
    )]
    RecoveryStatus {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(
        name = "resync-from-device",
        about = "Request trusted device-group sibling chat resync from another linked device (requires wnd)"
    )]
    ResyncFromDevice {
        #[arg(help = "Group id to resync")]
        group_id: String,
    },
    #[command(
        name = "confirm-resync",
        about = "Confirm a pending pre-grant sibling chat resync offer (awaiting_grant_confirmation) and issue its grant (requires wnd)"
    )]
    ConfirmResync {
        #[arg(help = "Group id with a pending pre-grant sibling resync offer")]
        group_id: String,
        #[arg(
            long,
            help = "Required safety flag; authorizes a sibling to replace this device's leaf for the group"
        )]
        confirm: bool,
    },
    #[command(
        name = "cancel-resync",
        about = "Cancel an active sibling chat resync episode without discarding the local copy (requires wnd)"
    )]
    CancelResync {
        #[arg(help = "Group id whose sibling resync episode should be cancelled")]
        group_id: String,
    },
    #[command(
        name = "confirm-rejoin",
        about = "Replace the local group copy with a reviewed rejoin offer; needs the exact offer id and token"
    )]
    ConfirmRejoin {
        #[arg(
            value_name = "WELCOME_ID",
            help = "Rejoin offer (Welcome) id from recovery-status"
        )]
        welcome_id: String,
        #[arg(
            long,
            value_name = "HEX",
            help = "The local_state_token shown by recovery-status for that offer"
        )]
        local_state_token: String,
        #[arg(
            long,
            help = "Required safety flag; the current local copy is discarded"
        )]
        confirm: bool,
    },
    #[command(name = "decline-rejoin", about = "Decline a pending rejoin offer")]
    DeclineRejoin {
        #[arg(
            value_name = "WELCOME_ID",
            help = "Rejoin offer (Welcome) id from recovery-status"
        )]
        welcome_id: String,
    },
    #[command(about = "List stored groups that failed hydration and were quarantined")]
    Quarantined,
    #[command(
        name = "retry-hydrate",
        about = "Re-attempt hydration of one quarantined group without discarding state"
    )]
    RetryHydrate {
        #[arg(help = "Quarantined group id to retry")]
        group_id: String,
    },
    #[command(
        name = "delete-local",
        about = "Delete this group's local app data without leaving, disbanding, or archiving"
    )]
    DeleteLocal {
        #[arg(help = "Group id whose local data should be deleted")]
        group_id: String,
        #[arg(long, help = "Required safety flag before deleting local group data")]
        confirm: bool,
    },
    #[command(
        name = "set-image",
        about = "Encrypt, upload, and commit a new group image (PNG, JPEG, GIF, or WebP)"
    )]
    SetImage {
        #[arg(help = "Group id to update")]
        group_id: String,
        #[arg(help = "Path to the plaintext image file")]
        file_path: String,
        #[arg(long, value_name = "MIME", help = "Override the image MIME type")]
        media_type: Option<String>,
    },
    #[command(name = "clear-image", about = "Remove the encrypted group image")]
    ClearImage {
        #[arg(help = "Group id to update")]
        group_id: String,
    },
    #[command(
        name = "download-image",
        about = "Download and decrypt the encrypted group image to a file"
    )]
    DownloadImage {
        #[arg(help = "Group id whose image to download")]
        group_id: String,
        #[arg(
            long,
            value_name = "PATH",
            help = "Output file, or an existing directory; defaults to group-image.<ext> in the current directory"
        )]
        output: Option<String>,
    },
    #[command(
        name = "pending-welcomes",
        about = "List Welcomes a confirmed create/invite could not deliver yet"
    )]
    PendingWelcomes,
    #[command(
        name = "redeliver-welcome",
        about = "Re-publish one undelivered Welcome by its stored message id without re-committing"
    )]
    RedeliverWelcome {
        #[arg(
            value_name = "MESSAGE_ID",
            help = "Stored Welcome message id from pending-welcomes"
        )]
        message_id: String,
    },
    #[command(
        name = "set-avatar-url",
        about = "Set, update, or clear the group URL avatar"
    )]
    SetAvatarUrl {
        #[arg(help = "Group id to update")]
        group_id: String,
        #[arg(
            long,
            conflicts_with = "clear",
            required_unless_present = "clear",
            help = "HTTPS avatar URL"
        )]
        url: Option<String>,
        #[arg(long, requires = "url", help = "Optional avatar dimensions as WxH")]
        dim: Option<String>,
        #[arg(long, requires = "url", help = "Optional thumbhash hex")]
        thumbhash: Option<String>,
        #[arg(long, help = "Clear the group URL avatar")]
        clear: bool,
    },
    #[command(about = "List pending group invites for the selected account")]
    Invites,
    #[command(about = "Accept a pending group invite")]
    Accept {
        #[arg(help = "Group id to accept")]
        group_id: String,
    },
    #[command(about = "Decline a pending group invite by leaving and archiving it")]
    Decline {
        #[arg(help = "Group id to decline")]
        group_id: String,
    },
    #[command(about = "Promote a member to group admin")]
    Promote {
        #[arg(help = "Group id to update")]
        group_id: String,
        #[arg(help = "Member npub or hex pubkey to promote")]
        pubkey: String,
    },
    #[command(about = "Demote a group admin")]
    Demote {
        #[arg(help = "Group id to update")]
        group_id: String,
        #[arg(help = "Admin npub or hex pubkey to demote")]
        pubkey: String,
    },
    #[command(name = "self-demote", about = "Demote the selected account from admin")]
    SelfDemote {
        #[arg(help = "Group id to update")]
        group_id: String,
    },
    #[command(
        name = "maintenance-status",
        about = "Show durable self-update maintenance state for a group"
    )]
    MaintenanceStatus {
        #[arg(help = "Group id to inspect")]
        group_id: String,
    },
    #[command(
        name = "schedule-self-update",
        about = "Schedule one manual own-leaf rotation"
    )]
    ScheduleSelfUpdate {
        #[arg(help = "Group id to update")]
        group_id: String,
    },
    #[command(
        name = "maintenance-policy",
        about = "Show or configure automatic periodic maintenance for newly enrolled groups"
    )]
    MaintenancePolicy {
        #[arg(
            long,
            value_enum,
            value_name = "enabled|disabled",
            help = "Set the persisted policy; omit to show it"
        )]
        set: Option<MaintenancePolicySetting>,
    },
    #[command(
        name = "pause-maintenance",
        about = "Pause new maintenance preparations until this runtime resumes"
    )]
    PauseMaintenance,
    #[command(
        name = "resume-maintenance",
        about = "Resume maintenance preparations for this runtime"
    )]
    ResumeMaintenance,
    #[command(name = "run-maintenance", about = "Run one due-maintenance pass now")]
    RunMaintenance,
    #[command(
        name = "subscribe-state",
        about = "Deprecated: subscribe to live group-state updates through the daemon"
    )]
    SubscribeState {
        #[arg(help = "Group id to watch")]
        group_id: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum MessageCommand {
    #[command(about = "Send a message to a group")]
    Send {
        #[arg(long = "group", value_name = "GROUP", help = "Group id to send to")]
        group_flag: Option<String>,
        #[arg(
            long = "reply-to",
            value_name = "MESSAGE_ID",
            help = "Send as a reply to this message id (use with --group, before the text)"
        )]
        reply_to: Option<String>,
        #[arg(
            long = "client-token",
            value_name = "TOKEN",
            help = "Send at most once under this token, 1 to 128 bytes (use with --group, before the text)"
        )]
        #[serde(default)]
        client_token: Option<String>,
        #[arg(
            long = "text-stdin",
            help = "Read the message text from stdin, not the arguments (before the group)"
        )]
        #[serde(default)]
        text_stdin: bool,
        /// What `--text-stdin` read. The client fills it in before the command
        /// runs or is forwarded to `wnd`, whose stdin is not the caller's.
        #[arg(skip)]
        #[serde(default)]
        stdin_text: Option<String>,
        #[arg(
            value_name = "GROUP_OR_TEXT",
            allow_hyphen_values = true,
            help = "Either GROUP TEXT... or TEXT... when --group is provided"
        )]
        args: Vec<String>,
    },
    #[command(
        about = "Edit one of your own messages by publishing a kind-1009 replacement to the group"
    )]
    Edit {
        #[arg(help = "Group id containing the message")]
        group_id: String,
        #[arg(help = "Message id to edit; it must be authored by the selected account")]
        message_id: String,
        #[arg(
            value_name = "TEXT",
            required = true,
            allow_hyphen_values = true,
            help = "Replacement text"
        )]
        text: Vec<String>,
    },
    #[command(
        about = "Publish an authenticated delete tombstone (kind 5) for a message to the group"
    )]
    Delete {
        #[arg(help = "Group id containing the message")]
        group_id: String,
        #[arg(help = "Message id to delete; recipients hide it, but this is not secure erasure")]
        message_id: String,
    },
    #[command(
        name = "send-status",
        about = "Show what became of a message sent with --client-token"
    )]
    SendStatus {
        #[arg(help = "Group id the message was sent to")]
        group_id: String,
        #[arg(help = "The --client-token the message was sent with")]
        client_token: String,
    },
    #[command(
        about = "Retry pending group convergence for a group; retained events are republished, never fresh plaintext"
    )]
    Retry {
        #[arg(help = "Group id whose durable pending work should be retried")]
        group_id: String,
        #[arg(
            help = "Optional event id echoed back for context; the retry is always group-scoped"
        )]
        event_id: Option<String>,
    },
    #[command(
        name = "sweep-expired",
        about = "Run the disappearing-message retention sweep for the selected account using the current clock"
    )]
    SweepExpired,
    #[command(about = "React to a message")]
    React {
        #[arg(help = "Group id containing the message")]
        group_id: String,
        #[arg(help = "Message id to react to")]
        message_id: String,
        #[arg(default_value = "+", help = "Emoji reaction to add")]
        emoji: String,
    },
    #[command(about = "Remove your reaction from a message")]
    Unreact {
        #[arg(help = "Group id containing the message")]
        group_id: String,
        #[arg(help = "Message id to unreact from")]
        message_id: String,
    },
    #[command(
        name = "send-event",
        about = "Send an app-defined custom event with an arbitrary non-reserved kind"
    )]
    SendEvent {
        #[arg(help = "Group id to send to")]
        group_id: String,
        #[arg(help = "Inner app-event kind; MDK-reserved kinds are rejected")]
        kind: u64,
        #[arg(
            long = "tag",
            value_name = "TAG_JSON",
            help = "Event tag as a JSON array of strings (repeatable), e.g. '[\"e\",\"<id>\"]'"
        )]
        tags: Vec<String>,
        #[arg(
            value_name = "CONTENT",
            allow_hyphen_values = true,
            help = "Event content"
        )]
        content: Vec<String>,
    },
    #[command(about = "List messages from one group")]
    List {
        #[arg(value_name = "GROUP", help = "Group id to list")]
        group_id: Option<String>,
        #[arg(long, help = "Group id to list")]
        group: Option<String>,
        #[arg(
            long = "kind",
            value_name = "KIND",
            help = "Restrict to this inner app-event kind (repeatable)"
        )]
        kinds: Vec<u64>,
        #[arg(long, help = "Before-cursor timestamp; requires --before-message-id")]
        before: Option<u64>,
        #[arg(long, help = "Before-cursor message id; requires --before")]
        before_message_id: Option<String>,
        #[arg(long, help = "After-cursor timestamp; requires --after-message-id")]
        after: Option<u64>,
        #[arg(long, help = "After-cursor message id; requires --after")]
        after_message_id: Option<String>,
        #[arg(long, help = "Maximum number of messages to return")]
        limit: Option<usize>,
    },
    #[command(about = "List, search, and subscribe to the materialized message timeline")]
    Timeline {
        #[command(subcommand)]
        command: MessageTimelineCommand,
    },
    #[command(about = "Search messages in one group")]
    Search {
        #[arg(help = "Group id to search")]
        group_id: String,
        #[arg(help = "Search query")]
        query: String,
        #[arg(long, help = "Maximum number of results to return, the newest ones")]
        limit: Option<usize>,
    },
    #[command(name = "search-all", about = "Search messages across all local groups")]
    SearchAll {
        #[arg(help = "Search query")]
        query: String,
        #[arg(long, help = "Maximum number of results to return, the newest ones")]
        limit: Option<usize>,
    },
    #[command(about = "Subscribe to live message updates through the daemon")]
    Subscribe {
        #[arg(help = "Group id to watch; omit to watch all local groups")]
        group: Option<String>,
        #[arg(
            long = "kind",
            value_name = "KIND",
            help = "Restrict to this inner app-event kind (repeatable)"
        )]
        kinds: Vec<u64>,
        #[arg(long, help = "Initial replay limit")]
        limit: Option<usize>,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ValueEnum)]
pub(crate) enum SearchAttachmentType {
    Any,
    Image,
    Video,
    Audio,
    File,
    Attachment,
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum MessageTimelineCommand {
    #[command(about = "List materialized timeline messages")]
    List {
        #[arg(value_name = "GROUP", help = "Group id to list")]
        group_id: Option<String>,
        #[arg(long, help = "Group id to list")]
        group: Option<String>,
        #[arg(long, help = "Before-cursor timestamp; requires --before-message-id")]
        before: Option<u64>,
        #[arg(long, help = "Before-cursor message id; requires --before")]
        before_message_id: Option<String>,
        #[arg(long, help = "After-cursor timestamp; requires --after-message-id")]
        after: Option<u64>,
        #[arg(long, help = "After-cursor message id; requires --after")]
        after_message_id: Option<String>,
        #[arg(long, help = "Maximum number of timeline rows to return")]
        limit: Option<usize>,
    },
    #[command(about = "Search materialized timeline messages")]
    Search {
        #[arg(help = "Search query")]
        query: String,
        #[arg(value_name = "GROUP", help = "Optional group id to search")]
        group_id: Option<String>,
        #[arg(long, help = "Group id to search")]
        group: Option<String>,
        #[arg(long, help = "Exact sender pubkey (npub or hex)")]
        sender: Option<String>,
        #[arg(long, help = "Inclusive timeline timestamp in Unix seconds")]
        since: Option<u64>,
        #[arg(long, help = "Exclusive timeline timestamp in Unix seconds")]
        until: Option<u64>,
        #[arg(long, value_enum, help = "Attachment MIME category")]
        attachment_type: Option<SearchAttachmentType>,
        #[arg(long, requires = "before_message_id", conflicts_with = "after")]
        before: Option<u64>,
        #[arg(long, requires = "before")]
        before_message_id: Option<String>,
        #[arg(long, requires = "after_message_id", conflicts_with = "before")]
        after: Option<u64>,
        #[arg(long, requires = "after")]
        after_message_id: Option<String>,
        #[arg(long, help = "Cursor row's group id; required for account-wide paging")]
        cursor_group_id: Option<String>,
        #[arg(long, help = "Maximum number of results to return")]
        limit: Option<usize>,
    },
    #[command(
        about = "Deprecated: subscribe to live materialized timeline updates through the daemon"
    )]
    Subscribe {
        #[arg(help = "Group id to watch; omit to watch all local groups")]
        group: Option<String>,
        #[arg(long, help = "Initial replay limit")]
        limit: Option<usize>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum FollowsCommand {
    #[command(about = "List followed users")]
    List,
    #[command(about = "Follow a user")]
    Add {
        #[arg(value_name = "NPUB_OR_HEX", help = "User to follow")]
        pubkey: String,
    },
    #[command(about = "Unfollow a user")]
    Remove {
        #[arg(value_name = "NPUB_OR_HEX", help = "User to unfollow")]
        pubkey: String,
    },
    #[command(about = "Check whether a user is followed")]
    Check {
        #[arg(value_name = "NPUB_OR_HEX", help = "User to check")]
        pubkey: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum ProfileCommand {
    #[command(about = "Show the selected account Nostr profile")]
    Show,
    #[command(about = "Update and publish the selected account Nostr profile")]
    Update {
        #[arg(long, help = "Set the short profile name")]
        name: Option<String>,
        #[arg(long, help = "Set the display name")]
        display_name: Option<String>,
        #[arg(long, help = "Set the profile bio")]
        about: Option<String>,
        #[arg(long, help = "Set the profile picture URL")]
        picture: Option<String>,
        #[arg(long, help = "Set the NIP-05 identifier")]
        nip05: Option<String>,
        #[arg(long, help = "Set the Lightning address")]
        lud16: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RelayRepairScopeArg {
    /// Inspect and repair both kind 10050 (inbox) and kind 10002 (NIP-65) relay lists.
    #[default]
    All,
    /// Inspect and repair only the kind 10050 inbox relay list.
    Inbox,
    /// Inspect and repair only the kind 10002 NIP-65 relay list.
    Nip65,
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum RelaysCommand {
    #[command(about = "List account relay URLs")]
    List {
        #[arg(
            long = "type",
            value_name = "TYPE",
            help = "Relay list type: nip65 or inbox"
        )]
        relay_type: Option<String>,
    },
    #[command(about = "Add a relay URL to an account relay list")]
    Add {
        #[arg(help = "Relay URL to add")]
        url: String,
        #[arg(
            long = "type",
            value_name = "TYPE",
            help = "Relay list type: nip65 or inbox"
        )]
        relay_type: String,
    },
    #[command(about = "Remove a relay URL from an account relay list")]
    Remove {
        #[arg(help = "Relay URL to remove")]
        url: String,
        #[arg(
            long = "type",
            value_name = "TYPE",
            help = "Relay list type: nip65 or inbox"
        )]
        relay_type: String,
    },
    #[command(about = "Inspect account relay health and inbox warnings")]
    Health {
        #[arg(
            long,
            help = "Actively probe allowed inbox relays before reporting health"
        )]
        #[serde(default)]
        check: bool,
    },
    #[command(about = "Preview or apply consent-gated relay-list repairs")]
    Repair {
        #[arg(
            long,
            value_enum,
            default_value_t = RelayRepairScopeArg::All,
            help = "Repair scope: all, inbox, or nip65"
        )]
        #[serde(default)]
        scope: RelayRepairScopeArg,
        #[arg(
            long,
            help = "Sign and publish the proposed repair instead of previewing only"
        )]
        #[serde(default)]
        apply: bool,
        #[arg(
            long = "proposal-id",
            value_name = "ID",
            requires = "apply",
            required_if_eq("apply", "true"),
            help = "Proposal ID from preview (`wn relays repair`) that binds confirmation to the reviewed diff"
        )]
        #[serde(default)]
        proposal_id: Option<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum SettingsCommand {
    #[command(about = "Show local CLI settings")]
    Show,
    #[command(about = "Set the local UI language")]
    Language {
        #[arg(help = "Language tag such as en")]
        lang: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum UsersCommand {
    #[command(about = "Show a known user from the local directory")]
    Show {
        #[arg(value_name = "NPUB_OR_HEX", help = "User to show")]
        pubkey: String,
    },
    #[command(about = "Search users across your follow graph")]
    Search {
        #[arg(help = "Search query")]
        query: String,
        #[arg(
            long,
            default_value = "0..1",
            value_parser = parse_radius,
            help = "Follow-graph radius as START..END (0 is you, 1 who you follow, 2 follows-of-follows)"
        )]
        radius: (u8, u8),
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum NotificationsCommand {
    #[command(about = "Deprecated: subscribe to notification updates")]
    Subscribe,
}

#[derive(Clone, Debug, Serialize, Deserialize, Subcommand)]
pub(crate) enum DaemonCommand {
    #[command(about = "Start wnd in the background")]
    Start {
        #[arg(
            long,
            value_name = "PATH",
            help = "Use this White Noise data directory (alias for --home)"
        )]
        data_dir: Option<PathBuf>,
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated discovery relays for profiles, relay lists, and KeyPackages"
        )]
        discovery_relays: Vec<String>,
        #[arg(
            long,
            value_name = "URLS",
            value_delimiter = ',',
            help = "Comma-separated default account relays used when creating identities"
        )]
        default_account_relays: Vec<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Write daemon logs in this directory"
        )]
        logs_dir: Option<PathBuf>,
    },
    #[command(about = "Stop the background wnd daemon")]
    Stop,
    #[command(about = "Show daemon status and relay health")]
    Status,
}

pub(crate) fn parse_radius(s: &str) -> Result<(u8, u8), String> {
    let Some((start, end)) = s.split_once("..") else {
        return Err("expected format START..END".to_owned());
    };
    let start = start
        .parse::<u8>()
        .map_err(|_| format!("invalid radius start: {start}"))?;
    let end = end
        .parse::<u8>()
        .map_err(|_| format!("invalid radius end: {end}"))?;
    if start > end {
        return Err(format!("radius start ({start}) must be <= end ({end})"));
    }
    Ok((start, end))
}

#[derive(Clone, Debug, clap::Subcommand, serde::Serialize, serde::Deserialize)]
pub(crate) enum UsageDiagnosticsCommand {
    Show,
    Enable,
    Disable,
}
