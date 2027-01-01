//! Out-of-band external ratchet-tree receive orchestration (`marmot-protocol/mdk#3516` PR 3).
//!
//! Coordinates pre-fetch non-consuming inspection, cache lookup, R10 budgets,
//! off-worker bounded Blossom retrieval, cryptographic verification, held retries
//! with exponential backoff, per-delivery rejoin offers, `SiblingWelcomeV4`
//! forwarding, and Decision 7 expired-invite notices.
//!
//! An invitation's tree is fetched automatically only from the deployment's
//! own Blossom servers (`MarmotDeployment::new_group_media_endpoints`): its
//! sender chose the locators, and a request to a host of the sender's choosing
//! would tell that host the recipient's address and when it is online before
//! the user accepts (mdk#4224). A delivery whose usable locators lie only
//! outside the deployment's servers is persisted as awaiting explicit user
//! consent without contacting those hosts (mdk#4312), while one with no usable
//! locator at all is discarded without a validity claim. Re-add and rejoin
//! Welcomes follow the same rule; a `ReInit` successor of a group the user
//! accepted may fetch automatically only from the deployment's servers plus
//! that predecessor group's already-authenticated `encrypted-media.v2`
//! `default_blob_endpoints`, holding unknown third-party locators for explicit
//! user consent (mdk#4432; see `tree_hosts`).

use std::collections::{HashMap, HashSet, VecDeque};

use cgka_traits::error::EngineError;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::message::MessageState;
use cgka_traits::transport::Timestamp;
use cgka_traits::welcome::SiblingWelcomeJoin;
use cgka_traits::{
    GroupId, IngestOutcome, MessageId, MessageStorage, RatchetTreeReference, StorageError,
    TransportMessage, WelcomeStorage,
};
use marmot_session::{
    AccountIngestEffects, ExpectedSiblingRecoveryGrant, RatchetTreeBlobError, RatchetTreeBlobKey,
    RatchetTreeFetchInspection, RejoinRatchetTreeResolution, SIBLING_RECOVERY_WELCOME_SOURCE,
    SiblingRecoveryJoinOutcome, SiblingRecoveryMessage, SiblingWelcome,
    decrypt_and_verify_ratchet_tree_blob,
};
use serde::{Deserialize, Serialize};
use storage_sqlite::{
    DEFAULT_MAX_HELD_IDENTITY_FREE_PER_ACCOUNT, DEFAULT_MAX_HELD_IDENTITY_FREE_PER_KEY_PACKAGE,
    ExpiredRatchetTreeInvite, HeldRatchetTreeUpsertOutcome, HeldRatchetTreeWelcome,
    HeldRatchetTreeWelcomeKind, SiblingRecoveryEpisodeRecord, SqliteAppStorage,
    StashedSiblingRecoveryWelcome, StashedSiblingWelcome, identity_free_held_partition_key,
    is_identity_free_held_partition,
};
use url::Url;

use super::AppClient;
use crate::media::{
    BlossomHttpTransport, RatchetTreeBlobFetchResult, fetch_ratchet_tree_blob,
    usable_ratchet_tree_blossom_urls,
};
use crate::{AppError, GroupRecoveryStatus};

const TRACE_TARGET: &str = "marmot_app::client::ratchet_tree_receive";
const DUE_FETCH_SCAN_LIMIT: usize = 32;
const DOWNLOAD_BUDGET_DEFER_SECS: u64 = 60;

/// Enforceable local and per-sender bounds for receiving external ratchet-tree
/// blobs (Rules R4 and R10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RatchetTreeFetchBudgets {
    pub(crate) clock_skew_secs: u64,
    pub(crate) max_blob_size_bytes: u32,
    pub(crate) max_held_per_account: usize,
    pub(crate) max_held_per_sender: usize,
    pub(crate) max_concurrent_fetches: usize,
    pub(crate) max_cached_blobs_bytes: u64,
    pub(crate) max_download_bytes_window: u64,
    pub(crate) max_sender_download_bytes_window: u64,
    pub(crate) download_window_secs: u64,
    pub(crate) max_attempts_per_delivery: u32,
    pub(crate) max_hold_from_receipt_secs: u64,
    pub(crate) initial_retry_backoff_secs: u64,
    pub(crate) max_retry_backoff_secs: u64,
    pub(crate) max_held_identity_free_per_key_package: usize,
    pub(crate) max_held_identity_free_per_account: usize,
    pub(crate) max_identity_free_download_bytes_window: u64,
    pub(crate) max_identity_free_key_package_download_bytes_window: u64,
}

impl Default for RatchetTreeFetchBudgets {
    fn default() -> Self {
        Self {
            clock_skew_secs: 300,
            max_blob_size_bytes: 16 * 1024 * 1024,
            max_held_per_account: 64,
            max_held_per_sender: 8,
            max_concurrent_fetches: 2,
            max_cached_blobs_bytes: 64 * 1024 * 1024,
            max_download_bytes_window: 128 * 1024 * 1024,
            max_sender_download_bytes_window: 32 * 1024 * 1024,
            download_window_secs: 3600,
            max_attempts_per_delivery: 48,
            max_hold_from_receipt_secs: 30 * 86_400,
            initial_retry_backoff_secs: 30,
            max_retry_backoff_secs: 86_400,
            max_held_identity_free_per_key_package: DEFAULT_MAX_HELD_IDENTITY_FREE_PER_KEY_PACKAGE,
            max_held_identity_free_per_account: DEFAULT_MAX_HELD_IDENTITY_FREE_PER_ACCOUNT,
            max_identity_free_download_bytes_window: 32 * 1024 * 1024,
            max_identity_free_key_package_download_bytes_window: 16 * 1024 * 1024,
        }
    }
}

/// Process-local rate limits and in-flight tracking for external ratchet-tree
/// fetches.
#[derive(Debug, Default)]
pub(crate) struct RatchetTreeReceiveState {
    pub(crate) budgets: RatchetTreeFetchBudgets,
    account_downloads: VecDeque<(u64, u64)>,
    identity_free_account_downloads: VecDeque<(u64, u64)>,
    sender_downloads: HashMap<String, VecDeque<(u64, u64)>>,
    in_flight_reservations: HashMap<String, (String, u64)>,
    next_rejoin_reservation_id: u64,
    pub(crate) in_flight: HashSet<String>,
}

impl RatchetTreeReceiveState {
    fn prune_windows(&mut self, now: u64) {
        let cutoff = now.saturating_sub(self.budgets.download_window_secs);
        while self
            .account_downloads
            .front()
            .is_some_and(|(ts, _)| *ts <= cutoff)
        {
            self.account_downloads.pop_front();
        }
        while self
            .identity_free_account_downloads
            .front()
            .is_some_and(|(ts, _)| *ts <= cutoff)
        {
            self.identity_free_account_downloads.pop_front();
        }
        self.sender_downloads.retain(|_, entries| {
            while entries.front().is_some_and(|(ts, _)| *ts <= cutoff) {
                entries.pop_front();
            }
            !entries.is_empty()
        });
    }

    fn available_download_budget(&mut self, sender_hex: &str, now: u64) -> u64 {
        self.prune_windows(now);
        let identity_free = is_identity_free_held_partition(sender_hex);
        let account_downloads = if identity_free {
            &self.identity_free_account_downloads
        } else {
            &self.account_downloads
        };
        let account_cap = if identity_free {
            self.budgets.max_identity_free_download_bytes_window
        } else {
            self.budgets.max_download_bytes_window
        };
        let bucket_cap = if identity_free {
            self.budgets
                .max_identity_free_key_package_download_bytes_window
        } else {
            self.budgets.max_sender_download_bytes_window
        };
        let account_spent: u64 = account_downloads
            .iter()
            .map(|(_, bytes)| *bytes)
            .fold(0u64, u64::saturating_add);
        let account_reserved: u64 = self
            .in_flight_reservations
            .values()
            .filter(|(reserved_sender, _)| {
                is_identity_free_held_partition(reserved_sender) == identity_free
            })
            .map(|(_, bytes)| *bytes)
            .fold(0u64, u64::saturating_add);
        let account_remaining =
            account_cap.saturating_sub(account_spent.saturating_add(account_reserved));

        let sender_spent: u64 = self
            .sender_downloads
            .get(sender_hex)
            .map(|entries| {
                entries
                    .iter()
                    .map(|(_, bytes)| *bytes)
                    .fold(0u64, u64::saturating_add)
            })
            .unwrap_or(0);
        let sender_reserved: u64 = self
            .in_flight_reservations
            .values()
            .filter(|(reserved_sender, _)| reserved_sender == sender_hex)
            .map(|(_, bytes)| *bytes)
            .fold(0u64, u64::saturating_add);
        let sender_remaining =
            bucket_cap.saturating_sub(sender_spent.saturating_add(sender_reserved));

        account_remaining.min(sender_remaining)
    }

    fn reserve_download_budget(
        &mut self,
        key: String,
        sender_hex: &str,
        blob_size: u32,
        locator_count: usize,
        now: u64,
    ) -> Option<u64> {
        let remaining = self.available_download_budget(sender_hex, now);
        let min_needed = u64::from(blob_size);
        if remaining < min_needed {
            return None;
        }
        let multi_locator_cap = min_needed.saturating_mul(locator_count.max(1) as u64);
        let allowance = remaining.min(multi_locator_cap);
        self.in_flight_reservations
            .insert(key, (sender_hex.to_owned(), allowance));
        Some(allowance)
    }

    fn next_rejoin_reservation_key(&mut self, delivery_id_hex: &str) -> String {
        let seq = self.next_rejoin_reservation_id;
        self.next_rejoin_reservation_id = self.next_rejoin_reservation_id.saturating_add(1);
        format!("rejoin:{delivery_id_hex}:{seq}")
    }

    fn release_download_reservation(&mut self, key: &str) {
        self.in_flight_reservations.remove(key);
    }

    fn record_download(&mut self, sender_hex: &str, bytes: u64, now: u64) {
        if bytes == 0 {
            return;
        }
        self.prune_windows(now);
        if is_identity_free_held_partition(sender_hex) {
            self.identity_free_account_downloads.push_back((now, bytes));
        } else {
            self.account_downloads.push_back((now, bytes));
        }
        self.sender_downloads
            .entry(sender_hex.to_owned())
            .or_default()
            .push_back((now, bytes));
    }

    fn reconcile_download(&mut self, key: &str, sender_hex: &str, bytes: u64, now: u64) {
        self.release_download_reservation(key);
        self.record_download(sender_hex, bytes, now);
    }

    fn finish_reserved_download(
        &mut self,
        key: &str,
        sender_hex: &str,
        fetched: RatchetTreeBlobFetchResult,
        now: u64,
        unavailable: &'static str,
    ) -> Result<(Vec<u8>, u64), AppError> {
        let (bytes, downloaded) = match fetched {
            RatchetTreeBlobFetchResult::Fetched {
                bytes,
                downloaded_bytes,
            } => (Some(bytes), downloaded_bytes),
            RatchetTreeBlobFetchResult::Unavailable { downloaded_bytes } => {
                (None, downloaded_bytes)
            }
        };
        self.reconcile_download(key, sender_hex, downloaded, now);
        bytes
            .map(|bytes| (bytes, downloaded))
            .ok_or_else(|| AppError::BlobStore(unavailable.into()))
    }

    fn begin_fetch(
        &mut self,
        row: HeldRatchetTreeWelcome,
        work: RatchetTreeFetchWork,
    ) -> RatchetTreeFetch {
        self.in_flight.insert(row.delivery_id_hex.clone());
        RatchetTreeFetch {
            delivery_id_hex: row.delivery_id_hex,
            transport_sender_hex: row.transport_sender_hex,
            work,
        }
    }

    fn next_retry_at(
        &self,
        attempts: u32,
        now: u64,
        available_until: u64,
        received_at: u64,
    ) -> u64 {
        let shift = attempts.saturating_sub(1).min(16);
        let backoff = self
            .budgets
            .initial_retry_backoff_secs
            .saturating_mul(1u64 << shift)
            .min(self.budgets.max_retry_backoff_secs);
        let expire_at = available_until
            .saturating_add(self.budgets.clock_skew_secs)
            .saturating_add(1);
        let max_hold_at = received_at
            .saturating_add(self.budgets.max_hold_from_receipt_secs)
            .saturating_add(1);
        now.saturating_add(backoff).min(expire_at).min(max_hold_at)
    }
}

/// Display-safe representation of an external host that an external
/// ratchet-tree invite would contact if accepted (`marmot-protocol/mdk#4312`).
///
/// Show `unicode` beside `ascii` when they differ (Hostile Content R8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTreeInviteHost {
    pub ascii: String,
    pub unicode: String,
}

/// An incoming Welcome whose external ratchet tree is hosted only outside the
/// deployment's configured media servers (`new_group_media_endpoints`), held
/// without contacting those hosts until the user explicitly consents
/// (`marmot-protocol/mdk#4312`).
///
/// The `unverified_*` fields come from the Welcome's unverified `GroupInfo` and
/// cannot be MLS-authenticated until the ratchet tree is fetched and verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingExternalTreeInvite {
    pub delivery_id_hex: String,
    pub transport_sender_hex: Option<String>,
    pub unverified_group_id_hex: Option<String>,
    pub unverified_group_name: Option<String>,
    pub unverified_group_description: Option<String>,
    pub external_hosts: Vec<ExternalTreeInviteHost>,
    pub blob_size: u32,
    pub received_at: u64,
    pub available_until: u64,
}

/// Outcome of consenting to fetch an external ratchet-tree invite and
/// completing the MLS Welcome ingest (`marmot-protocol/mdk#4312`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalTreeInviteAcceptOutcome {
    /// The ratchet tree was fetched and verified, and the Welcome joined the
    /// group.
    Joined { group_id_hex: String },
    /// The ratchet tree was fetched and verified, and the Welcome became a
    /// rejoin offer for an already-active local group (confirm via
    /// `confirm_group_rejoin`).
    RejoinOfferCreated { group_id_hex: String },
    /// The Welcome was already settled by another delivery before this consent
    /// fetch completed.
    AlreadyProcessed,
}

/// Serialized durable payload for a held external-tree delivery.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HeldRatchetTreePayload {
    External {
        transport_message: TransportMessage,
        peeled: PeeledMessage,
        source_received_at: u64,
        #[serde(default)]
        unverified_group_id_hex: Option<String>,
        #[serde(default)]
        unverified_group_name: Option<String>,
        #[serde(default)]
        unverified_group_description: Option<String>,
    },
    Sibling {
        message_id_hex: String,
        content: Vec<u8>,
        created_at: u64,
        sender_slot_hex: String,
    },
    SiblingRecovery {
        message_id_hex: String,
        group_id_hex: String,
        content_json: String,
        created_at: u64,
        sender_slot_hex: String,
        expected_grant: ExpectedSiblingRecoveryGrant,
    },
    Rejoin {
        welcome_id_hex: String,
        transport_message: TransportMessage,
        peeled: PeeledMessage,
    },
}

/// Result of handling an unsealed external-tree kind `444` Welcome at ingest time.
pub(crate) enum DeferredRatchetTreeWelcomeResult {
    /// Cached blob (or pre-fetch rejection) settled immediately during ingest.
    Immediate(Box<AccountIngestEffects>),
    /// Held in SQLite for background Blossom retrieval or dropped by deadline/policy.
    HeldOrDiscarded,
}

/// Off-worker unit of work prepared from `held_ratchet_tree_welcomes`.
pub(crate) struct RatchetTreeFetch {
    delivery_id_hex: String,
    transport_sender_hex: String,
    work: RatchetTreeFetchWork,
}

enum RatchetTreeFetchWork {
    Cached { bytes: Vec<u8> },
    Http(Box<RatchetTreeHttpWork>),
    SettleNonReady,
}

struct RatchetTreeHttpWork {
    urls: Vec<Url>,
    blob_sha256: [u8; 32],
    blob_size: u32,
    max_total_bytes: u64,
    transport: BlossomHttpTransport,
}

impl RatchetTreeHttpWork {
    async fn run(self) -> RatchetTreeBlobFetchResult {
        fetch_ratchet_tree_blob(
            &self.transport,
            &self.urls,
            self.blob_sha256,
            self.blob_size,
            self.max_total_bytes,
        )
        .await
    }
}

impl RatchetTreeFetch {
    pub(crate) async fn run(self) -> RatchetTreeFetchOutcome {
        let fetched = match self.work {
            RatchetTreeFetchWork::Cached { bytes } => {
                RatchetTreeFetchResult::Blob(RatchetTreeBlobFetchResult::Fetched {
                    bytes,
                    downloaded_bytes: 0,
                })
            }
            RatchetTreeFetchWork::Http(http) => RatchetTreeFetchResult::Blob(http.run().await),
            RatchetTreeFetchWork::SettleNonReady => RatchetTreeFetchResult::SettleNonReady,
        };
        RatchetTreeFetchOutcome {
            delivery_id_hex: self.delivery_id_hex,
            transport_sender_hex: self.transport_sender_hex,
            fetched,
        }
    }
}

/// Result produced by executing one prepared [`RatchetTreeFetch`].
enum RatchetTreeFetchResult {
    Blob(RatchetTreeBlobFetchResult),
    SettleNonReady,
}

/// Completed off-worker fetch returned to `AppClient` for verification and join.
pub(crate) struct RatchetTreeFetchOutcome {
    delivery_id_hex: String,
    transport_sender_hex: String,
    fetched: RatchetTreeFetchResult,
}

/// Step returned when preparing `confirm_group_rejoin` without blocking the
/// account worker on Blossom HTTP I/O.
pub(crate) enum ConfirmRejoinStep {
    Immediate(Result<GroupRecoveryStatus, AppError>),
    NeedsFetch(PreparedConfirmRejoinFetch),
}

/// Off-worker fetch task for explicit user confirmation of an external-tree
/// rejoin offer.
pub(crate) struct PreparedConfirmRejoinFetch {
    pub(crate) finish: Box<PreparedConfirmRejoinFinish>,
    http: RatchetTreeHttpWork,
}

/// State preserved across off-worker HTTP fetch for `confirm_group_rejoin`.
pub(crate) struct PreparedConfirmRejoinFinish {
    reservation_key: String,
    welcome_id: MessageId,
    token: Vec<u8>,
    transport_message: TransportMessage,
    peeled: PeeledMessage,
    reference: RatchetTreeReference,
    sender_hex: String,
}

impl PreparedConfirmRejoinFetch {
    pub(crate) async fn run(
        self,
    ) -> (Box<PreparedConfirmRejoinFinish>, RatchetTreeBlobFetchResult) {
        (self.finish, self.http.run().await)
    }
}

/// Step returned when preparing `accept_external_tree_invite` without blocking
/// the account worker on Blossom HTTP I/O (`marmot-protocol/mdk#4312`).
pub(crate) enum AcceptExternalTreeInviteStep {
    Immediate(Result<ExternalTreeInviteAcceptOutcome, AppError>),
    NeedsFetch(PreparedAcceptExternalTreeInviteFetch),
}

/// Off-worker fetch task for explicit user consent to download an external
/// ratchet-tree invite.
pub(crate) struct PreparedAcceptExternalTreeInviteFetch {
    pub(crate) finish: Box<PreparedAcceptExternalTreeInviteFinish>,
    http: RatchetTreeHttpWork,
}

/// State preserved across off-worker HTTP fetch for
/// `accept_external_tree_invite`.
pub(crate) struct PreparedAcceptExternalTreeInviteFinish {
    reservation_key: String,
    delivery_id_hex: String,
    sender_hex: String,
    reference: RatchetTreeReference,
}

impl PreparedAcceptExternalTreeInviteFetch {
    pub(crate) fn delivery_id_hex(&self) -> &str {
        &self.finish.delivery_id_hex
    }

    pub(crate) async fn run(
        self,
    ) -> (
        Box<PreparedAcceptExternalTreeInviteFinish>,
        RatchetTreeBlobFetchResult,
    ) {
        (self.finish, self.http.run().await)
    }
}

fn external_tree_invite_hosts(urls: &[Url]) -> Vec<ExternalTreeInviteHost> {
    let mut hosts = Vec::new();
    let mut seen_ascii = HashSet::new();
    for url in urls {
        let Some(host) = url.host() else {
            continue;
        };
        let display = crate::link_safety::display_host(&host.to_owned());
        if seen_ascii.insert(display.ascii.clone()) {
            hosts.push(ExternalTreeInviteHost {
                ascii: display.ascii,
                unicode: display.unicode,
            });
        }
    }
    hosts
}

pub(crate) fn is_deadline_expired(available_until: u64, now: u64, clock_skew_secs: u64) -> bool {
    now > available_until.saturating_add(clock_skew_secs)
}

fn external_sender_hex(peeled: &PeeledMessage) -> String {
    match &peeled.content {
        PeeledContent::Welcome {
            pq_welcome: Some(pq),
            ..
        } => identity_free_held_partition_key(&pq.key_package_ref),
        _ => peeled
            .sender
            .as_ref()
            .map(|member| hex::encode(member.as_slice()))
            .unwrap_or_default(),
    }
}

fn upsert_held_welcome_partitioned(
    storage: &SqliteAppStorage,
    budgets: &RatchetTreeFetchBudgets,
    row: &HeldRatchetTreeWelcome,
) -> Result<HeldRatchetTreeUpsertOutcome, AppError> {
    let (max_per_bucket, max_per_account) =
        if is_identity_free_held_partition(&row.transport_sender_hex) {
            (
                budgets.max_held_identity_free_per_key_package,
                budgets.max_held_identity_free_per_account,
            )
        } else {
            (budgets.max_held_per_sender, budgets.max_held_per_account)
        };
    storage
        .upsert_held_ratchet_tree_welcome(row, max_per_bucket, max_per_account)
        .map_err(Into::into)
}

fn reference_from_peeled(peeled: &PeeledMessage) -> Result<&RatchetTreeReference, EngineError> {
    match &peeled.content {
        PeeledContent::Welcome {
            ratchet_tree_reference: Some(reference),
            ..
        } => Ok(reference),
        _ => Err(EngineError::InvalidWelcome),
    }
}

enum CachedBlobLookup {
    Decrypted(Vec<u8>),
    InvalidBlob,
    MissOrCorrupt,
}

/// Which hosts a delivery's tree may come from without the user asking.
#[derive(Clone)]
enum TreeHosts {
    /// Any usable locator: the Welcome comes from one of this account's own
    /// trusted devices (`SiblingWelcomeV4` authenticated inside the device
    /// group).
    Any,
    /// Only the deployment's own Blossom servers: the Welcome is an invitation,
    /// rejoin, or `ReInit` whose predecessor is not accepted, so dialing an
    /// arbitrary host would tell a host of the sender's choosing the recipient's
    /// address before the user accepts (mdk#4224).
    Deployment,
    /// The deployment's own Blossom servers plus an accepted `ReInit`
    /// predecessor group's already-authenticated `encrypted-media.v2`
    /// `default_blob_endpoints` (`marmot-protocol/mdk#4432`). Unknown
    /// third-party hosts are never dialed before `GroupInfo.signer` is
    /// verified.
    DeploymentAndPredecessor(Vec<String>),
}

/// The hosts a Welcome's tree may come from automatically: deployment servers
/// plus the predecessor's already-authenticated `encrypted-media.v2`
/// `default_blob_endpoints` when it is a `ReInit` Welcome succeeding a group
/// the user accepted, otherwise only the deployment's own servers.
///
/// Before `GroupInfo.signer` is verified (the signer's leaf lives inside the
/// external tree), any non-admin co-member of an accepted `old_group` who knows
/// `new_group_id` could forge a `ReInit` Welcome naming an arbitrary Blossom
/// host (`marmot-protocol/mdk#4432`). Restricting automatic pre-verification
/// fetches to deployment servers and the predecessor's already-authenticated
/// media servers holds unknown third-party locators for explicit user consent.
/// Any other Welcome's group id is the sender's unverified claim until the tree
/// arrives, so a rejoin or re-add Welcome is held to the deployment's servers
/// like an invitation.
fn tree_hosts(
    app: &crate::MarmotApp,
    label: &str,
    reinit_predecessor: Option<&GroupId>,
    reinit_predecessor_blob_endpoints: Vec<String>,
) -> Result<TreeHosts, AppError> {
    let Some(group) = reinit_predecessor else {
        return Ok(TreeHosts::Deployment);
    };
    let accepted = app
        .exact_group(label, &hex::encode(group.as_slice()))?
        .is_some_and(|group| !group.pending_confirmation);
    Ok(if accepted {
        TreeHosts::DeploymentAndPredecessor(reinit_predecessor_blob_endpoints)
    } else {
        TreeHosts::Deployment
    })
}

/// The locators of `reference` this device may fetch from automatically,
/// in the reference's order.
fn ratchet_tree_fetch_urls(
    app: &crate::MarmotApp,
    reference: &RatchetTreeReference,
    hosts: &TreeHosts,
) -> Vec<Url> {
    let mut urls = usable_ratchet_tree_blossom_urls(reference, app.allow_loopback_blob_endpoints());
    let extra_endpoints: &[String] = match hosts {
        TreeHosts::Any => return urls,
        TreeHosts::Deployment => &[],
        TreeHosts::DeploymentAndPredecessor(endpoints) => endpoints.as_slice(),
    };
    let hash_hex = hex::encode(reference.blob_sha256);
    let trusted_urls: Vec<Url> = app
        .deployment()
        .new_group_media_endpoints
        .iter()
        .chain(extra_endpoints.iter())
        .filter_map(|server| {
            Url::parse(&format!("{}/{hash_hex}", server.trim_end_matches('/'))).ok()
        })
        .collect();
    urls.retain(|url| trusted_urls.contains(url));
    urls
}

enum HeldPayloadInspection {
    Ready {
        group_id: GroupId,
        reference: RatchetTreeReference,
        tree_key: RatchetTreeBlobKey,
        hosts: TreeHosts,
        unverified_group_name: Option<String>,
        unverified_group_description: Option<String>,
    },
    AlreadyProcessed {
        not_addressed_to_this_device: bool,
    },
    SiblingHeld {
        group_id: GroupId,
    },
    DeferredSibling,
    DeferredReInit,
    RejectedExternal {
        err: EngineError,
    },
    RejectedSibling {
        carrier_id: MessageId,
        err: EngineError,
    },
    DropHeld,
}

enum ConfirmRejoinAbandon<'a> {
    RejectDeliveryOnly(EngineError),
    Expired {
        sender_hex: &'a str,
        available_until: u64,
        now: u64,
    },
    LocalPolicy(&'static str),
}

fn confirm_tree_key<'a>(
    inspection: RatchetTreeFetchInspection,
    reference: &RatchetTreeReference,
    sender_hex: &'a str,
    now: u64,
    skew: u64,
) -> Result<RatchetTreeBlobKey, ConfirmRejoinAbandon<'a>> {
    let key = match inspection {
        RatchetTreeFetchInspection::Ready { tree_key, .. } => tree_key,
        RatchetTreeFetchInspection::Rejected(error) => {
            return Err(ConfirmRejoinAbandon::RejectDeliveryOnly(error));
        }
        RatchetTreeFetchInspection::AlreadyProcessed { .. }
        | RatchetTreeFetchInspection::SiblingHeld { .. } => {
            return Err(ConfirmRejoinAbandon::RejectDeliveryOnly(
                EngineError::WelcomeAlreadyProcessed,
            ));
        }
    };
    if is_deadline_expired(reference.available_until, now, skew) {
        return Err(ConfirmRejoinAbandon::Expired {
            sender_hex,
            available_until: reference.available_until,
            now,
        });
    }
    Ok(key)
}

fn defer_held_welcome(
    storage: &SqliteAppStorage,
    row: &HeldRatchetTreeWelcome,
    now: u64,
) -> Result<(), AppError> {
    storage.record_held_ratchet_tree_attempt(
        &row.delivery_id_hex,
        row.attempts,
        now.saturating_add(DOWNLOAD_BUDGET_DEFER_SECS),
    )?;
    Ok(())
}

fn lookup_cached_decrypted_tree(
    storage: &SqliteAppStorage,
    reference: &RatchetTreeReference,
    tree_key: &marmot_session::RatchetTreeBlobKey,
    now: u64,
) -> Result<CachedBlobLookup, AppError> {
    let sha_hex = hex::encode(reference.blob_sha256);
    let Some(cached_bytes) = storage.get_ratchet_tree_blob(&sha_hex, now)? else {
        return Ok(CachedBlobLookup::MissOrCorrupt);
    };
    match decrypt_and_verify_ratchet_tree_blob(&cached_bytes, reference, tree_key) {
        Ok(tree_bytes) => Ok(CachedBlobLookup::Decrypted(tree_bytes)),
        Err(RatchetTreeBlobError::HashOrSizeMismatch) => {
            let _ = storage.delete_ratchet_tree_blob(&sha_hex);
            Ok(CachedBlobLookup::MissOrCorrupt)
        }
        Err(RatchetTreeBlobError::InvalidBlob(_)) => Ok(CachedBlobLookup::InvalidBlob),
    }
}

struct RejoinRetrySettlement {
    joined: bool,
    drain: Result<(), AppError>,
    cleanup: Result<(), AppError>,
}

impl AppClient {
    #[cfg(test)]
    pub(crate) fn set_ratchet_tree_fetch_budgets(&mut self, budgets: RatchetTreeFetchBudgets) {
        self.ratchet_tree_receive.budgets = budgets;
    }

    #[cfg(test)]
    pub(crate) fn expired_ratchet_tree_invites(
        &self,
    ) -> Result<Vec<ExpiredRatchetTreeInvite>, AppError> {
        self.app.expired_ratchet_tree_invites(&self.state.label)
    }

    #[cfg(test)]
    pub(crate) fn dismiss_expired_ratchet_tree_invite(
        &self,
        delivery_id_hex: &str,
    ) -> Result<bool, AppError> {
        self.app
            .dismiss_expired_ratchet_tree_invite(&self.state.label, delivery_id_hex)
    }

    pub(crate) fn cancel_prepared_confirm_rejoin_fetch(
        &mut self,
        fetch: PreparedConfirmRejoinFetch,
    ) {
        self.ratchet_tree_receive
            .release_download_reservation(&fetch.finish.reservation_key);
    }

    pub(crate) fn cancel_prepared_accept_external_tree_invite_fetch(
        &mut self,
        fetch: PreparedAcceptExternalTreeInviteFetch,
    ) {
        self.ratchet_tree_receive
            .in_flight
            .remove(&fetch.finish.delivery_id_hex);
        self.ratchet_tree_receive
            .release_download_reservation(&fetch.finish.reservation_key);
    }

    pub(crate) fn note_pending_external_tree_invites_changed(&mut self) {
        self.pending_external_tree_invites_changed = true;
    }

    pub(crate) fn take_pending_external_tree_invites_changed(&mut self) -> bool {
        std::mem::take(&mut self.pending_external_tree_invites_changed)
    }

    pub(crate) fn nudge_sign_in_if_not_addressed(&self) {
        let account_id_hex = hex::encode(self.runtime.self_id().as_slice());
        if self.app.inner.sign_in_nudges.nudge(&account_id_hex) {
            self.app
                .inner
                .device_group_wakes
                .sign_in_nudged(&account_id_hex);
        }
    }

    fn record_expired_ratchet_tree_notice(
        &self,
        storage: &SqliteAppStorage,
        delivery_id_hex: &str,
        kind: HeldRatchetTreeWelcomeKind,
        transport_sender_hex: &str,
        available_until: u64,
        now: u64,
    ) -> Result<(), AppError> {
        let transport_sender_hex = if is_identity_free_held_partition(transport_sender_hex) {
            ""
        } else {
            transport_sender_hex
        };
        storage.record_expired_ratchet_tree_invite(
            &ExpiredRatchetTreeInvite {
                delivery_id_hex: delivery_id_hex.to_owned(),
                kind,
                transport_sender_hex: transport_sender_hex.to_owned(),
                available_until,
                expired_at: now,
                dismissed: false,
            },
            self.ratchet_tree_receive.budgets.max_held_per_sender,
            self.ratchet_tree_receive.budgets.max_held_per_account,
            self.ratchet_tree_receive.budgets.max_hold_from_receipt_secs,
        )?;
        tracing::info!(
            target: TRACE_TARGET,
            method = "record_expired_ratchet_tree_notice",
            "recorded Decision 7 expired external ratchet-tree invite notice"
        );
        Ok(())
    }

    fn is_delivery_or_sender_blocked(
        &self,
        storage: &SqliteAppStorage,
        delivery_id_hex: &str,
        sender_hex: &str,
    ) -> Result<bool, AppError> {
        if storage.is_blocked_welcome_dismissed(delivery_id_hex)? {
            return Ok(true);
        }
        if !sender_hex.is_empty()
            && !is_identity_free_held_partition(sender_hex)
            && storage.is_user_blocked(sender_hex)?
        {
            storage.dismiss_blocked_welcome(delivery_id_hex)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Handle an unsealed kind `444` Welcome carrying a `RatchetTreeReference`
    /// emitted by `AccountDeviceSession::ingest_delivery`.
    ///
    /// Caller (`sync::ingest_delivery`) already holds `block_update_lock`.
    pub(crate) async fn handle_deferred_external_ratchet_tree_welcome(
        &mut self,
        peeled: PeeledMessage,
        source_received_at: u64,
    ) -> Result<DeferredRatchetTreeWelcomeResult, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let transport_message = peeled.origin.clone();
        let delivery_id_hex = hex::encode(transport_message.id.as_slice());
        let sender_hex = external_sender_hex(&peeled);
        let now = self.wall_now_seconds();

        if self.is_delivery_or_sender_blocked(&storage, &delivery_id_hex, &sender_hex)? {
            return Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded);
        }

        let reference = match reference_from_peeled(&peeled) {
            Ok(reference) if reference.validate().is_ok() => reference.clone(),
            _ => {
                let effects = self
                    .runtime
                    .settle_rejected_welcome_delivery(
                        &transport_message,
                        Some(&peeled),
                        EngineError::InvalidWelcome,
                    )
                    .await?;
                return Ok(DeferredRatchetTreeWelcomeResult::Immediate(Box::new(
                    effects,
                )));
            }
        };

        let ready = match self
            .runtime
            .inspect_welcome_for_ratchet_tree_fetch(&transport_message, &peeled)
        {
            Ok(RatchetTreeFetchInspection::Ready {
                group_id,
                tree_key,
                reinit_predecessor,
                reinit_predecessor_blob_endpoints,
                unverified_group_name,
                unverified_group_description,
                ..
            }) => Some((
                group_id,
                tree_key,
                reinit_predecessor,
                reinit_predecessor_blob_endpoints,
                unverified_group_name,
                unverified_group_description,
            )),
            Ok(RatchetTreeFetchInspection::AlreadyProcessed {
                not_addressed_to_this_device,
            }) => {
                if not_addressed_to_this_device {
                    self.nudge_sign_in_if_not_addressed();
                }
                return Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded);
            }
            Ok(RatchetTreeFetchInspection::SiblingHeld { .. }) => {
                return Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded);
            }
            Ok(RatchetTreeFetchInspection::Rejected(err)) => {
                if matches!(err, EngineError::WelcomeNotAddressedToThisDevice) {
                    self.nudge_sign_in_if_not_addressed();
                }
                let effects = self
                    .runtime
                    .settle_rejected_welcome_delivery(&transport_message, Some(&peeled), err)
                    .await?;
                return Ok(DeferredRatchetTreeWelcomeResult::Immediate(Box::new(
                    effects,
                )));
            }
            Err(marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                EngineError::ReInitDeferred,
            ))) => None,
            Err(err) => return Err(err.into()),
        };

        if is_deadline_expired(
            reference.available_until,
            now,
            self.ratchet_tree_receive.budgets.clock_skew_secs,
        ) {
            if ready.is_some() {
                self.record_expired_ratchet_tree_notice(
                    &storage,
                    &delivery_id_hex,
                    HeldRatchetTreeWelcomeKind::External,
                    &sender_hex,
                    reference.available_until,
                    now,
                )?;
            }
            return Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded);
        }

        if let Some((_, tree_key, _, _, _, _)) = &ready {
            match lookup_cached_decrypted_tree(&storage, &reference, tree_key, now)? {
                CachedBlobLookup::Decrypted(tree_bytes) => {
                    let effects = self
                        .runtime
                        .ingest_unsealed_welcome_with_ratchet_tree(
                            transport_message,
                            peeled,
                            Some(&tree_bytes),
                        )
                        .await?;
                    return Ok(DeferredRatchetTreeWelcomeResult::Immediate(Box::new(
                        effects,
                    )));
                }
                CachedBlobLookup::InvalidBlob => {
                    let effects = self
                        .runtime
                        .settle_rejected_welcome_delivery(
                            &transport_message,
                            Some(&peeled),
                            EngineError::InvalidWelcome,
                        )
                        .await?;
                    return Ok(DeferredRatchetTreeWelcomeResult::Immediate(Box::new(
                        effects,
                    )));
                }
                CachedBlobLookup::MissOrCorrupt => {}
            }
        }

        // Oversize blobs and unsupported locator schemes reflect local receiver
        // policy, not invalid Welcome envelopes or content (Rules R4/R10), so
        // they are deliberately discarded without recording delivery or content
        // invalidity markers; a later retry under updated limits or locator
        // support can still ingest redeliveries.
        if reference.blob_size > self.ratchet_tree_receive.budgets.max_blob_size_bytes {
            tracing::debug!(
                target: TRACE_TARGET,
                method = "handle_deferred_external_ratchet_tree_welcome",
                "discarded external ratchet-tree delivery above local blob size cap"
            );
            return Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded);
        }
        let awaiting_consent = match &ready {
            Some((_, _, reinit_predecessor, reinit_predecessor_blob_endpoints, _, _)) => {
                let hosts = tree_hosts(
                    &self.app,
                    &self.state.label,
                    reinit_predecessor.as_ref(),
                    reinit_predecessor_blob_endpoints.clone(),
                )?;
                let auto_urls = ratchet_tree_fetch_urls(&self.app, &reference, &hosts);
                if auto_urls.is_empty() {
                    let external_urls = usable_ratchet_tree_blossom_urls(
                        &reference,
                        self.app.allow_loopback_blob_endpoints(),
                    );
                    if external_urls.is_empty() {
                        tracing::debug!(
                            target: TRACE_TARGET,
                            method = "handle_deferred_external_ratchet_tree_welcome",
                            "discarded external ratchet-tree delivery with no usable locator"
                        );
                        return Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded);
                    }
                    true
                } else {
                    false
                }
            }
            // A deferred `ReInit` names its predecessor only once Phase 1
            // settles and it inspects ready; hold without dialing so
            // `prepare_ratchet_tree_fetch` applies `tree_hosts` then.
            None => {
                if usable_ratchet_tree_blossom_urls(
                    &reference,
                    self.app.allow_loopback_blob_endpoints(),
                )
                .is_empty()
                {
                    tracing::debug!(
                        target: TRACE_TARGET,
                        method = "handle_deferred_external_ratchet_tree_welcome",
                        "discarded external ratchet-tree delivery with no usable locator"
                    );
                    return Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded);
                }
                false
            }
        };

        let (unverified_group_id_hex, unverified_group_name, unverified_group_description) =
            match ready {
                Some((group_id, _, _, _, name, description)) => {
                    (Some(hex::encode(group_id.as_slice())), name, description)
                }
                None => (None, None, None),
            };
        let payload_json = serde_json::to_string(&HeldRatchetTreePayload::External {
            transport_message,
            peeled,
            source_received_at,
            unverified_group_id_hex,
            unverified_group_name,
            unverified_group_description,
        })
        .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

        let upsert = upsert_held_welcome_partitioned(
            &storage,
            &self.ratchet_tree_receive.budgets,
            &HeldRatchetTreeWelcome {
                delivery_id_hex,
                kind: HeldRatchetTreeWelcomeKind::External,
                transport_sender_hex: sender_hex,
                blob_sha256_hex: hex::encode(reference.blob_sha256),
                blob_size: reference.blob_size,
                available_until: reference.available_until,
                received_at: now,
                next_attempt_at: now,
                attempts: 0,
                payload_json,
                awaiting_consent,
            },
        )?;
        if upsert.inserted_or_updated {
            if awaiting_consent {
                self.note_pending_external_tree_invites_changed();
            } else {
                self.note_ratchet_tree_fetch_changed();
                self.note_pending_external_tree_invites_changed();
            }
        }
        tracing::debug!(
            target: TRACE_TARGET,
            method = "handle_deferred_external_ratchet_tree_welcome",
            evicted_sender = upsert.evicted_sender,
            evicted_account = upsert.evicted_account,
            awaiting_consent,
            "held external ratchet-tree Welcome"
        );
        Ok(DeferredRatchetTreeWelcomeResult::HeldOrDiscarded)
    }

    /// Process a stashed `SiblingWelcomeV4` carrying a `RatchetTreeReference`.
    ///
    /// Caller (`private_key_packages::join_each_stashed_sibling_welcome`) already
    /// holds `block_update_lock` and has verified the carrying kind `461` event
    /// is still `MessageState::Processed`.
    pub(super) async fn handle_stashed_sibling_welcome_v4(
        &mut self,
        record: &StashedSiblingWelcome,
        carrier_id: &MessageId,
        welcome: &SiblingWelcome,
        reference: &RatchetTreeReference,
        now: u64,
    ) -> Result<SiblingV4Disposition, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let sender_slot_hex = hex::encode(welcome.from);

        if reference.validate().is_err() {
            self.runtime
                .settle_rejected_sibling_welcome(carrier_id, EngineError::InvalidWelcome)
                .await?;
            storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
            return Ok(SiblingV4Disposition::Refused);
        }

        let expired = is_deadline_expired(
            reference.available_until,
            now,
            self.ratchet_tree_receive.budgets.clock_skew_secs,
        );
        let inspection = self
            .runtime
            .inspect_sibling_welcome_for_ratchet_tree_fetch(
                carrier_id,
                welcome,
                Some(Timestamp(record.created_at)),
            )?;
        let tree_key = match inspection {
            RatchetTreeFetchInspection::Ready { tree_key, .. } => tree_key,
            RatchetTreeFetchInspection::SiblingHeld { group_id } => {
                if expired {
                    storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                    return Ok(SiblingV4Disposition::Expired);
                }
                storage.hold_stashed_sibling_welcome(
                    &record.message_id_hex,
                    &hex::encode(group_id.as_slice()),
                )?;
                return Ok(SiblingV4Disposition::Held);
            }
            RatchetTreeFetchInspection::AlreadyProcessed { .. } => {
                storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                return Ok(SiblingV4Disposition::Refused);
            }
            RatchetTreeFetchInspection::Rejected(err) => {
                self.runtime
                    .settle_rejected_sibling_welcome(carrier_id, err)
                    .await?;
                storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                return Ok(SiblingV4Disposition::Refused);
            }
        };

        if expired {
            storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
            self.record_expired_ratchet_tree_notice(
                &storage,
                &record.message_id_hex,
                HeldRatchetTreeWelcomeKind::Sibling,
                &sender_slot_hex,
                reference.available_until,
                now,
            )?;
            return Ok(SiblingV4Disposition::Expired);
        }

        match lookup_cached_decrypted_tree(&storage, reference, &tree_key, now)? {
            CachedBlobLookup::Decrypted(tree_bytes) => {
                return match self
                    .runtime
                    .join_sibling_welcome_with_ratchet_tree(
                        carrier_id,
                        welcome,
                        Some(Timestamp(record.created_at)),
                        Some(&tree_bytes),
                    )
                    .await
                {
                    Ok(SiblingWelcomeJoin::Held { group_id }) => {
                        storage.hold_stashed_sibling_welcome(
                            &record.message_id_hex,
                            &hex::encode(group_id.as_slice()),
                        )?;
                        Ok(SiblingV4Disposition::Held)
                    }
                    Ok(SiblingWelcomeJoin::Settled(outcome)) => {
                        storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                        if matches!(outcome, IngestOutcome::Processed) {
                            Ok(SiblingV4Disposition::Joined)
                        } else {
                            Ok(SiblingV4Disposition::Refused)
                        }
                    }
                    Err(_) => Ok(SiblingV4Disposition::Failed),
                };
            }
            CachedBlobLookup::InvalidBlob => {
                self.runtime
                    .settle_rejected_sibling_welcome(carrier_id, EngineError::InvalidWelcome)
                    .await?;
                storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
                return Ok(SiblingV4Disposition::Refused);
            }
            CachedBlobLookup::MissOrCorrupt => {}
        }

        if reference.blob_size > self.ratchet_tree_receive.budgets.max_blob_size_bytes
            || usable_ratchet_tree_blossom_urls(reference, self.app.allow_loopback_blob_endpoints())
                .is_empty()
        {
            storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
            return Ok(SiblingV4Disposition::Refused);
        }

        let payload_json = serde_json::to_string(&HeldRatchetTreePayload::Sibling {
            message_id_hex: record.message_id_hex.clone(),
            content: record.content.clone(),
            created_at: record.created_at,
            sender_slot_hex: sender_slot_hex.clone(),
        })
        .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

        let upsert = storage.upsert_held_ratchet_tree_welcome(
            &HeldRatchetTreeWelcome {
                delivery_id_hex: record.message_id_hex.clone(),
                kind: HeldRatchetTreeWelcomeKind::Sibling,
                transport_sender_hex: sender_slot_hex,
                blob_sha256_hex: hex::encode(reference.blob_sha256),
                blob_size: reference.blob_size,
                available_until: reference.available_until,
                received_at: now,
                next_attempt_at: now,
                attempts: 0,
                payload_json,
                awaiting_consent: false,
            },
            self.ratchet_tree_receive.budgets.max_held_per_sender,
            self.ratchet_tree_receive.budgets.max_held_per_account,
        )?;
        if upsert.inserted_or_updated {
            storage.delete_stashed_sibling_welcome(&record.message_id_hex)?;
            self.note_ratchet_tree_fetch_changed();
            self.note_pending_external_tree_invites_changed();
        }
        Ok(SiblingV4Disposition::Held)
    }

    /// Process a stashed `kind 479` `RecoveryWelcome` carrying a `SiblingWelcomeV4`
    /// `RatchetTreeReference` (mdk#5252).
    ///
    /// Caller (`sibling_recovery::join_stashed_sibling_recovery_welcomes`) already
    /// holds `block_update_lock` and has verified the carrying event is still
    /// `MessageState::Processed`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors handle_stashed_sibling_welcome_v4 while carrying the active ExpectedSiblingRecoveryGrant and episode"
    )]
    pub(super) async fn handle_stashed_sibling_recovery_welcome_v4(
        &mut self,
        record: &StashedSiblingRecoveryWelcome,
        carrier_id: &MessageId,
        envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        reference: &RatchetTreeReference,
        episode: &mut SiblingRecoveryEpisodeRecord,
        now: u64,
    ) -> Result<SiblingV4Disposition, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();

        if reference.validate().is_err() {
            storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
            return Ok(SiblingV4Disposition::Refused);
        }

        let expired = is_deadline_expired(
            reference.available_until,
            now,
            self.ratchet_tree_receive.budgets.clock_skew_secs,
        );
        let Ok(sender_slot) = super::device_group::device_slot(&record.sender_slot_hex) else {
            storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                &storage,
                &expected_grant.group_id,
                &expected_grant.request_id,
            )?;
            return Ok(SiblingV4Disposition::Refused);
        };
        let inspection = self
            .runtime
            .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                carrier_id,
                sender_slot,
                envelope,
                expected_grant,
                Some(Timestamp(record.created_at)),
            )?;
        let tree_key = match inspection {
            RatchetTreeFetchInspection::Ready { tree_key, .. } => tree_key,
            RatchetTreeFetchInspection::Rejected(ref err)
                if super::sibling_recovery::is_retryable_sibling_recovery_engine_error(err) =>
            {
                self.device_group_work_changed = true;
                return Ok(SiblingV4Disposition::Held);
            }
            RatchetTreeFetchInspection::AlreadyProcessed { .. }
            | RatchetTreeFetchInspection::Rejected(_)
            | RatchetTreeFetchInspection::SiblingHeld { .. } => {
                storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
                self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                    &storage,
                    &expected_grant.group_id,
                    &expected_grant.request_id,
                )?;
                return Ok(SiblingV4Disposition::Refused);
            }
        };

        if expired {
            storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                &storage,
                &expected_grant.group_id,
                &expected_grant.request_id,
            )?;
            self.record_expired_ratchet_tree_notice(
                &storage,
                &record.message_id_hex,
                HeldRatchetTreeWelcomeKind::Sibling,
                &record.sender_slot_hex,
                reference.available_until,
                now,
            )?;
            return Ok(SiblingV4Disposition::Expired);
        }

        match lookup_cached_decrypted_tree(&storage, reference, &tree_key, now)? {
            CachedBlobLookup::Decrypted(tree_bytes) => {
                let mut effective_grant = expected_grant.clone();
                if self.recheck_post_probe_own_messages(
                    &expected_grant.group_id,
                    episode,
                    &mut effective_grant,
                )? {
                    storage.put_sibling_recovery_episode(episode)?;
                }
                let offers_before = self.rejoin_offer_snapshot()?;
                let join_result = self
                    .runtime
                    .join_sibling_recovery_welcome(
                        carrier_id,
                        sender_slot,
                        envelope,
                        &effective_grant,
                        Some(&tree_bytes),
                        Some(Timestamp(record.created_at)),
                    )
                    .await;
                return match join_result {
                    Ok(SiblingRecoveryJoinOutcome::PendingSettlement { .. }) => {
                        self.reconcile_rejoin_offer_changes(offers_before)?;
                        self.device_group_work_changed = true;
                        Ok(SiblingV4Disposition::Held)
                    }
                    Ok(outcome) => {
                        let installed =
                            matches!(outcome, SiblingRecoveryJoinOutcome::Installed { .. });
                        self.settle_sibling_recovery_join_outcome(
                            &expected_grant.group_id,
                            episode,
                            &effective_grant,
                            outcome,
                            offers_before,
                        )
                        .await?;
                        storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
                        if installed {
                            Ok(SiblingV4Disposition::Joined)
                        } else {
                            Ok(SiblingV4Disposition::Held)
                        }
                    }
                    Err(error) => {
                        self.reconcile_rejoin_offer_changes(offers_before)?;
                        if super::sibling_recovery::is_retryable_sibling_recovery_join_error(&error)
                        {
                            self.device_group_work_changed = true;
                            Ok(SiblingV4Disposition::Held)
                        } else {
                            storage
                                .delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
                            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                                &storage,
                                &expected_grant.group_id,
                                &expected_grant.request_id,
                            )?;
                            Ok(SiblingV4Disposition::Failed)
                        }
                    }
                };
            }
            CachedBlobLookup::InvalidBlob => {
                storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
                self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                    &storage,
                    &expected_grant.group_id,
                    &expected_grant.request_id,
                )?;
                return Ok(SiblingV4Disposition::Refused);
            }
            CachedBlobLookup::MissOrCorrupt => {}
        }

        if reference.blob_size > self.ratchet_tree_receive.budgets.max_blob_size_bytes
            || usable_ratchet_tree_blossom_urls(reference, self.app.allow_loopback_blob_endpoints())
                .is_empty()
        {
            storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                &storage,
                &expected_grant.group_id,
                &expected_grant.request_id,
            )?;
            return Ok(SiblingV4Disposition::Refused);
        }

        let payload_json = serde_json::to_string(&HeldRatchetTreePayload::SiblingRecovery {
            message_id_hex: record.message_id_hex.clone(),
            group_id_hex: record.group_id_hex.clone(),
            content_json: record.content_json.clone(),
            created_at: record.created_at,
            sender_slot_hex: record.sender_slot_hex.clone(),
            expected_grant: expected_grant.clone(),
        })
        .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

        let upsert = storage.upsert_held_ratchet_tree_welcome(
            &HeldRatchetTreeWelcome {
                delivery_id_hex: record.message_id_hex.clone(),
                kind: HeldRatchetTreeWelcomeKind::Sibling,
                transport_sender_hex: record.sender_slot_hex.clone(),
                blob_sha256_hex: hex::encode(reference.blob_sha256),
                blob_size: reference.blob_size,
                available_until: reference.available_until,
                received_at: now,
                next_attempt_at: now,
                attempts: 0,
                payload_json,
                awaiting_consent: false,
            },
            self.ratchet_tree_receive.budgets.max_held_per_sender,
            self.ratchet_tree_receive.budgets.max_held_per_account,
        )?;
        if upsert.inserted_or_updated {
            storage.delete_stashed_sibling_recovery_welcome(&record.message_id_hex)?;
            self.note_ratchet_tree_fetch_changed();
            self.note_pending_external_tree_invites_changed();
        }
        Ok(SiblingV4Disposition::Held)
    }

    fn transfer_held_sibling_to_stash(
        &self,
        storage: &SqliteAppStorage,
        row: &HeldRatchetTreeWelcome,
        payload: &HeldRatchetTreePayload,
        group_id: &GroupId,
        now: u64,
    ) -> Result<(), AppError> {
        let HeldRatchetTreePayload::Sibling {
            message_id_hex,
            content,
            created_at,
            ..
        } = payload
        else {
            return Ok(());
        };
        let stashed = StashedSiblingWelcome {
            message_id_hex: message_id_hex.clone(),
            content: content.clone(),
            created_at: *created_at,
            received_at: row.received_at,
            held_group_id_hex: Some(hex::encode(group_id.as_slice())),
        };
        if !storage.transfer_held_ratchet_tree_to_sibling_stash(&row.delivery_id_hex, &stashed)? {
            defer_held_welcome(storage, row, now)?;
        }
        Ok(())
    }

    fn inspect_held_payload(
        &mut self,
        storage: &SqliteAppStorage,
        row: &HeldRatchetTreeWelcome,
        payload: &HeldRatchetTreePayload,
        defer_sibling_when_unavailable: bool,
    ) -> Result<HeldPayloadInspection, AppError> {
        let account = self.app.account_storage(&self.state.label)?;
        match payload {
            HeldRatchetTreePayload::External {
                transport_message,
                peeled,
                ..
            } => {
                if self.is_delivery_or_sender_blocked(
                    storage,
                    &row.delivery_id_hex,
                    &row.transport_sender_hex,
                )? {
                    return Ok(HeldPayloadInspection::DropHeld);
                }
                let Ok(reference) = reference_from_peeled(peeled) else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                match self
                    .runtime
                    .inspect_welcome_for_ratchet_tree_fetch(transport_message, peeled)
                {
                    Ok(RatchetTreeFetchInspection::Ready {
                        group_id,
                        tree_key,
                        reinit_predecessor,
                        reinit_predecessor_blob_endpoints,
                        unverified_group_name,
                        unverified_group_description,
                        ..
                    }) => Ok(HeldPayloadInspection::Ready {
                        group_id,
                        reference: reference.clone(),
                        tree_key,
                        hosts: tree_hosts(
                            &self.app,
                            &self.state.label,
                            reinit_predecessor.as_ref(),
                            reinit_predecessor_blob_endpoints,
                        )?,
                        unverified_group_name,
                        unverified_group_description,
                    }),
                    Ok(RatchetTreeFetchInspection::AlreadyProcessed {
                        not_addressed_to_this_device,
                    }) => Ok(HeldPayloadInspection::AlreadyProcessed {
                        not_addressed_to_this_device,
                    }),
                    Ok(RatchetTreeFetchInspection::SiblingHeld { .. }) => {
                        Ok(HeldPayloadInspection::DropHeld)
                    }
                    Ok(RatchetTreeFetchInspection::Rejected(err)) => {
                        Ok(HeldPayloadInspection::RejectedExternal { err })
                    }
                    Err(marmot_session::AccountError::Session(
                        marmot_session::SessionError::Engine(EngineError::ReInitDeferred),
                    )) => Ok(HeldPayloadInspection::DeferredReInit),
                    Err(err) => Err(err.into()),
                }
            }
            HeldRatchetTreePayload::Sibling {
                message_id_hex,
                content,
                created_at,
                ..
            } => {
                if defer_sibling_when_unavailable && !self.app.device_groups_enabled() {
                    return Ok(HeldPayloadInspection::DeferredSibling);
                }
                let (Ok(carrier_bytes), Ok(welcome)) =
                    (hex::decode(message_id_hex), SiblingWelcome::decode(content))
                else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                let carrier_id = MessageId::new(carrier_bytes);
                match account.get_message(&carrier_id) {
                    Ok(carrier) if carrier.state == MessageState::Processed => {}
                    Ok(_) | Err(StorageError::NotFound) => {
                        return Ok(HeldPayloadInspection::DropHeld);
                    }
                    Err(err) => {
                        if defer_sibling_when_unavailable {
                            return Ok(HeldPayloadInspection::DeferredSibling);
                        }
                        return Err(err.into());
                    }
                }
                let Some(reference) = welcome.ratchet_tree.clone() else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                match self
                    .runtime
                    .inspect_sibling_welcome_for_ratchet_tree_fetch(
                        &carrier_id,
                        &welcome,
                        Some(Timestamp(*created_at)),
                    )? {
                    RatchetTreeFetchInspection::Ready {
                        group_id, tree_key, ..
                    } => Ok(HeldPayloadInspection::Ready {
                        group_id,
                        reference,
                        tree_key,
                        hosts: TreeHosts::Any,
                        unverified_group_name: None,
                        unverified_group_description: None,
                    }),
                    RatchetTreeFetchInspection::SiblingHeld { group_id } => {
                        Ok(HeldPayloadInspection::SiblingHeld { group_id })
                    }
                    RatchetTreeFetchInspection::AlreadyProcessed { .. } => {
                        Ok(HeldPayloadInspection::DropHeld)
                    }
                    RatchetTreeFetchInspection::Rejected(err) => {
                        Ok(HeldPayloadInspection::RejectedSibling { carrier_id, err })
                    }
                }
            }
            HeldRatchetTreePayload::SiblingRecovery {
                message_id_hex,
                content_json,
                created_at,
                sender_slot_hex,
                expected_grant,
                ..
            } => {
                if defer_sibling_when_unavailable && !self.app.device_groups_enabled() {
                    return Ok(HeldPayloadInspection::DeferredSibling);
                }
                let (Ok(carrier_bytes), Ok(sender_slot), Ok(envelope)) = (
                    hex::decode(message_id_hex),
                    super::device_group::device_slot(sender_slot_hex),
                    SiblingRecoveryMessage::decode(content_json),
                ) else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                let carrier_id = MessageId::new(carrier_bytes);
                match account.get_message(&carrier_id) {
                    Ok(carrier) if carrier.state == MessageState::Processed => {}
                    Ok(_) | Err(StorageError::NotFound) => {
                        return Ok(HeldPayloadInspection::DropHeld);
                    }
                    Err(err) => {
                        if defer_sibling_when_unavailable {
                            return Ok(HeldPayloadInspection::DeferredSibling);
                        }
                        return Err(err.into());
                    }
                }
                let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = envelope else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                let Some(reference) = rw.ratchet_tree.clone() else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                match self
                    .runtime
                    .inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
                        &carrier_id,
                        sender_slot,
                        &envelope,
                        expected_grant,
                        Some(Timestamp(*created_at)),
                    )? {
                    RatchetTreeFetchInspection::Ready {
                        group_id, tree_key, ..
                    } => Ok(HeldPayloadInspection::Ready {
                        group_id,
                        reference,
                        tree_key,
                        hosts: TreeHosts::Any,
                        unverified_group_name: None,
                        unverified_group_description: None,
                    }),
                    RatchetTreeFetchInspection::Rejected(ref err)
                        if super::sibling_recovery::is_retryable_sibling_recovery_engine_error(
                            err,
                        ) =>
                    {
                        Ok(HeldPayloadInspection::DeferredSibling)
                    }
                    _ => Ok(HeldPayloadInspection::DropHeld),
                }
            }
            HeldRatchetTreePayload::Rejoin {
                welcome_id_hex,
                transport_message,
                peeled,
            } => {
                let Ok(id_bytes) = hex::decode(welcome_id_hex) else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                let welcome_id = MessageId::new(id_bytes);
                let still_offered = account
                    .list_welcomes()?
                    .into_iter()
                    .any(|offer| offer.message_id == welcome_id && offer.rejoin.is_some());
                if !still_offered {
                    return Ok(HeldPayloadInspection::DropHeld);
                }
                let Ok(reference) = reference_from_peeled(peeled) else {
                    return Ok(HeldPayloadInspection::DropHeld);
                };
                let hosts = if transport_message.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE {
                    TreeHosts::Any
                } else {
                    TreeHosts::Deployment
                };
                match self
                    .runtime
                    .inspect_rejoin_welcome_for_ratchet_tree_fetch(transport_message, peeled)?
                {
                    RatchetTreeFetchInspection::Ready {
                        group_id, tree_key, ..
                    } => Ok(HeldPayloadInspection::Ready {
                        group_id,
                        reference: reference.clone(),
                        tree_key,
                        hosts,
                        unverified_group_name: None,
                        unverified_group_description: None,
                    }),
                    _ => Ok(HeldPayloadInspection::DropHeld),
                }
            }
        }
    }

    async fn settle_non_ready_held_payload(
        &mut self,
        storage: &SqliteAppStorage,
        row: &HeldRatchetTreeWelcome,
        payload: &HeldRatchetTreePayload,
        inspection: HeldPayloadInspection,
        now: u64,
    ) -> Result<(), AppError> {
        match inspection {
            HeldPayloadInspection::Ready { .. } => {}
            HeldPayloadInspection::AlreadyProcessed {
                not_addressed_to_this_device,
            } => {
                if not_addressed_to_this_device {
                    self.nudge_sign_in_if_not_addressed();
                }
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
            }
            HeldPayloadInspection::SiblingHeld { group_id } => {
                self.transfer_held_sibling_to_stash(storage, row, payload, &group_id, now)?;
            }
            HeldPayloadInspection::DeferredSibling | HeldPayloadInspection::DeferredReInit => {
                defer_held_welcome(storage, row, now)?;
                self.note_ratchet_tree_fetch_changed();
            }
            HeldPayloadInspection::RejectedExternal { err } => {
                if matches!(err, EngineError::WelcomeNotAddressedToThisDevice) {
                    self.nudge_sign_in_if_not_addressed();
                }
                if let HeldRatchetTreePayload::External {
                    transport_message,
                    peeled,
                    ..
                } = payload
                {
                    let _ = self
                        .runtime
                        .settle_rejected_welcome_delivery(transport_message, Some(peeled), err)
                        .await?;
                }
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
            }
            HeldPayloadInspection::RejectedSibling { carrier_id, err } => {
                let _ = self
                    .runtime
                    .settle_rejected_sibling_welcome(&carrier_id, err)
                    .await;
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
            }
            HeldPayloadInspection::DropHeld => {
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                self.reconcile_sibling_recovery_welcome_observed_for_payload(storage, payload)?;
            }
        }
        Ok(())
    }

    pub(super) fn has_held_sibling_recovery_welcome(
        &self,
        storage: &SqliteAppStorage,
        group_id_hex: &str,
        request_id: &[u8; 32],
    ) -> Result<bool, AppError> {
        for held in storage.list_held_ratchet_tree_welcomes()? {
            if let Ok(HeldRatchetTreePayload::SiblingRecovery {
                group_id_hex: held_group_hex,
                expected_grant,
                ..
            }) = serde_json::from_str::<HeldRatchetTreePayload>(&held.payload_json)
                && held_group_hex == group_id_hex
                && &expected_grant.request_id == request_id
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn reconcile_sibling_recovery_welcome_observed_for_payload(
        &mut self,
        storage: &SqliteAppStorage,
        payload: &HeldRatchetTreePayload,
    ) -> Result<(), AppError> {
        if let HeldRatchetTreePayload::SiblingRecovery { expected_grant, .. } = payload {
            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                storage,
                &expected_grant.group_id,
                &expected_grant.request_id,
            )?;
        }
        Ok(())
    }

    /// Prepare at most one due external ratchet-tree fetch without performing
    /// any network I/O on the account worker.
    pub(crate) fn prepare_ratchet_tree_fetch(
        &mut self,
    ) -> Result<Option<RatchetTreeFetch>, AppError> {
        self.prepare_ratchet_tree_fetch_at(self.wall_now_seconds())
    }

    fn prepare_ratchet_tree_fetch_at(
        &mut self,
        now: u64,
    ) -> Result<Option<RatchetTreeFetch>, AppError> {
        if self.signing_out()
            || matches!(
                self.maintenance_passes(),
                Ok(super::MaintenancePasses::Unlinked
                    | super::MaintenancePasses::SignOutHeld
                    | super::MaintenancePasses::Frozen)
            )
        {
            return Ok(None);
        }
        if self.ratchet_tree_receive.in_flight.len()
            >= self.ratchet_tree_receive.budgets.max_concurrent_fetches
        {
            return Ok(None);
        }

        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let skew = self.ratchet_tree_receive.budgets.clock_skew_secs;
        let max_hold = self.ratchet_tree_receive.budgets.max_hold_from_receipt_secs;
        let max_attempts = self.ratchet_tree_receive.budgets.max_attempts_per_delivery;
        let max_blob_size = self.ratchet_tree_receive.budgets.max_blob_size_bytes;
        let _ = storage.prune_expired_ratchet_tree_invites(now.saturating_sub(max_hold));

        const MAX_SCAN_PASSES: usize = 4;
        for _ in 0..MAX_SCAN_PASSES {
            let due_rows = storage.due_held_ratchet_tree_welcomes(now, DUE_FETCH_SCAN_LIMIT)?;
            let row_count = due_rows.len();
            if row_count == 0 {
                return Ok(None);
            }
            let mut progress_made = false;
            for row in due_rows {
                if self
                    .ratchet_tree_receive
                    .in_flight
                    .contains(&row.delivery_id_hex)
                {
                    continue;
                }
                let Ok(payload) = serde_json::from_str::<HeldRatchetTreePayload>(&row.payload_json)
                else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    progress_made = true;
                    continue;
                };

                let expired = is_deadline_expired(row.available_until, now, skew);
                let max_hold_exceeded = now > row.received_at.saturating_add(max_hold);
                let max_attempts_exceeded = row.attempts >= max_attempts;
                if expired || max_hold_exceeded || max_attempts_exceeded {
                    self.retire_or_expire_held_payload(&storage, &row, &payload, expired, now)?;
                    progress_made = true;
                    continue;
                }

                let (
                    inspected_group_id,
                    reference,
                    hosts,
                    unverified_group_name,
                    unverified_group_description,
                ) = match self.inspect_held_payload(&storage, &row, &payload, true)? {
                    HeldPayloadInspection::Ready {
                        group_id,
                        reference,
                        hosts,
                        unverified_group_name,
                        unverified_group_description,
                        ..
                    } => (
                        group_id,
                        reference,
                        hosts,
                        unverified_group_name,
                        unverified_group_description,
                    ),
                    HeldPayloadInspection::SiblingHeld { group_id } => {
                        self.transfer_held_sibling_to_stash(
                            &storage, &row, &payload, &group_id, now,
                        )?;
                        progress_made = true;
                        continue;
                    }
                    HeldPayloadInspection::DeferredSibling
                    | HeldPayloadInspection::DeferredReInit => {
                        defer_held_welcome(&storage, &row, now)?;
                        progress_made = true;
                        continue;
                    }
                    HeldPayloadInspection::AlreadyProcessed { .. }
                    | HeldPayloadInspection::RejectedExternal { .. }
                    | HeldPayloadInspection::RejectedSibling { .. } => {
                        return Ok(Some(
                            self.ratchet_tree_receive
                                .begin_fetch(row, RatchetTreeFetchWork::SettleNonReady),
                        ));
                    }
                    HeldPayloadInspection::DropHeld => {
                        storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                        self.reconcile_sibling_recovery_welcome_observed_for_payload(
                            &storage, &payload,
                        )?;
                        progress_made = true;
                        continue;
                    }
                };

                if reference.validate().is_err() {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    self.reconcile_sibling_recovery_welcome_observed_for_payload(
                        &storage, &payload,
                    )?;
                    progress_made = true;
                    continue;
                }
                if let Some(cached) = storage.get_ratchet_tree_blob(&row.blob_sha256_hex, now)? {
                    return Ok(Some(
                        self.ratchet_tree_receive
                            .begin_fetch(row, RatchetTreeFetchWork::Cached { bytes: cached }),
                    ));
                }

                if row.blob_size > max_blob_size {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    self.reconcile_sibling_recovery_welcome_observed_for_payload(
                        &storage, &payload,
                    )?;
                    progress_made = true;
                    continue;
                }
                let urls = ratchet_tree_fetch_urls(&self.app, &reference, &hosts);
                if urls.is_empty() {
                    if let HeldRatchetTreePayload::External {
                        transport_message,
                        peeled,
                        source_received_at,
                        ..
                    } = &payload
                        && !usable_ratchet_tree_blossom_urls(
                            &reference,
                            self.app.allow_loopback_blob_endpoints(),
                        )
                        .is_empty()
                    {
                        let updated_json =
                            serde_json::to_string(&HeldRatchetTreePayload::External {
                                transport_message: transport_message.clone(),
                                peeled: peeled.clone(),
                                source_received_at: *source_received_at,
                                unverified_group_id_hex: Some(hex::encode(
                                    inspected_group_id.as_slice(),
                                )),
                                unverified_group_name,
                                unverified_group_description,
                            })
                            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;
                        if storage.set_held_ratchet_tree_awaiting_consent(
                            &row.delivery_id_hex,
                            true,
                            Some(&updated_json),
                        )? {
                            self.note_pending_external_tree_invites_changed();
                        }
                    } else {
                        storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                        self.reconcile_sibling_recovery_welcome_observed_for_payload(
                            &storage, &payload,
                        )?;
                    }
                    progress_made = true;
                    continue;
                }

                let Some(max_total_bytes) = self.ratchet_tree_receive.reserve_download_budget(
                    row.delivery_id_hex.clone(),
                    &row.transport_sender_hex,
                    row.blob_size,
                    urls.len(),
                    now,
                ) else {
                    defer_held_welcome(&storage, &row, now)?;
                    progress_made = true;
                    continue;
                };

                let work = RatchetTreeFetchWork::Http(Box::new(RatchetTreeHttpWork {
                    urls,
                    blob_sha256: reference.blob_sha256,
                    blob_size: reference.blob_size,
                    max_total_bytes,
                    transport: self.blossom_http_transport.clone(),
                }));
                return Ok(Some(self.ratchet_tree_receive.begin_fetch(row, work)));
            }
            if row_count < DUE_FETCH_SCAN_LIMIT || !progress_made {
                break;
            }
        }

        Ok(None)
    }

    /// Finish an off-worker external ratchet-tree fetch, acquiring
    /// `block_update_lock` for verification, join, and projection. Returns
    /// whether the outcome joined or changed visible state.
    pub(crate) async fn finish_ratchet_tree_fetch(
        &mut self,
        outcome: RatchetTreeFetchOutcome,
    ) -> bool {
        self.finish_ratchet_tree_fetch_at(outcome, self.wall_now_seconds())
            .await
    }

    async fn finish_ratchet_tree_fetch_at(
        &mut self,
        outcome: RatchetTreeFetchOutcome,
        now: u64,
    ) -> bool {
        match self.finish_ratchet_tree_fetch_try_at(outcome, now).await {
            Ok(joined_or_changed) => joined_or_changed,
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "finish_ratchet_tree_fetch",
                    error_kind = error.privacy_safe_kind(),
                    "failed settling fetched ratchet-tree delivery; delivery remains held"
                );
                false
            }
        }
    }

    /// Fallible variant of [`Self::finish_ratchet_tree_fetch`] used by one-shot
    /// sync callers that must surface settlement errors (with partial progress)
    /// instead of silently dropping them.
    async fn finish_ratchet_tree_fetch_try(
        &mut self,
        outcome: RatchetTreeFetchOutcome,
    ) -> Result<bool, AppError> {
        self.finish_ratchet_tree_fetch_try_at(outcome, self.wall_now_seconds())
            .await
    }

    async fn finish_ratchet_tree_fetch_try_at(
        &mut self,
        outcome: RatchetTreeFetchOutcome,
        now: u64,
    ) -> Result<bool, AppError> {
        self.ratchet_tree_receive
            .in_flight
            .remove(&outcome.delivery_id_hex);
        let downloaded_bytes = match &outcome.fetched {
            RatchetTreeFetchResult::Blob(
                RatchetTreeBlobFetchResult::Fetched {
                    downloaded_bytes, ..
                }
                | RatchetTreeBlobFetchResult::Unavailable { downloaded_bytes },
            ) => *downloaded_bytes,
            RatchetTreeFetchResult::SettleNonReady => 0,
        };
        self.ratchet_tree_receive.reconcile_download(
            &outcome.delivery_id_hex,
            &outcome.transport_sender_hex,
            downloaded_bytes,
            now,
        );
        self.finish_ratchet_tree_fetch_inner(outcome, now).await
    }

    async fn finish_ratchet_tree_fetch_inner(
        &mut self,
        outcome: RatchetTreeFetchOutcome,
        now: u64,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let Some(row) = storage.get_held_ratchet_tree_welcome(&outcome.delivery_id_hex)? else {
            return Ok(false);
        };
        let payload: HeldRatchetTreePayload = serde_json::from_str(&row.payload_json)
            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

        let skew = self.ratchet_tree_receive.budgets.clock_skew_secs;

        let blob_bytes = match outcome.fetched {
            RatchetTreeFetchResult::Blob(RatchetTreeBlobFetchResult::Unavailable { .. }) => {
                return self.record_ratchet_tree_unavailable(&storage, &row, &payload, now);
            }
            RatchetTreeFetchResult::Blob(RatchetTreeBlobFetchResult::Fetched {
                bytes,
                downloaded_bytes,
            }) => {
                if downloaded_bytes > 0 {
                    let _ = storage.put_ratchet_tree_blob(
                        &row.blob_sha256_hex,
                        &bytes,
                        now,
                        self.ratchet_tree_receive.budgets.max_cached_blobs_bytes,
                    );
                }
                Some(bytes)
            }
            RatchetTreeFetchResult::SettleNonReady => None,
        };

        let policy_lock = self.app.block_update_lock(&self.state.label).await;
        let _policy_guard = policy_lock.lock().await;

        if is_deadline_expired(row.available_until, now, skew) {
            self.retire_or_expire_held_payload(&storage, &row, &payload, true, now)?;
            return Ok(false);
        }

        let (reference, tree_key) =
            match self.inspect_held_payload(&storage, &row, &payload, false)? {
                HeldPayloadInspection::Ready {
                    reference,
                    tree_key,
                    ..
                } => (reference, tree_key),
                non_ready => {
                    self.settle_non_ready_held_payload(&storage, &row, &payload, non_ready, now)
                        .await?;
                    return Ok(false);
                }
            };

        let Some(blob_bytes) = blob_bytes else {
            return Ok(false);
        };

        let tree_bytes =
            match decrypt_and_verify_ratchet_tree_blob(&blob_bytes, &reference, &tree_key) {
                Ok(tree_bytes) => tree_bytes,
                Err(RatchetTreeBlobError::HashOrSizeMismatch) => {
                    let _ = storage.delete_ratchet_tree_blob(&row.blob_sha256_hex);
                    return self.record_ratchet_tree_unavailable(&storage, &row, &payload, now);
                }
                Err(RatchetTreeBlobError::InvalidBlob(_)) => {
                    match &payload {
                        HeldRatchetTreePayload::External {
                            transport_message,
                            peeled,
                            ..
                        } => {
                            let _ = self
                                .runtime
                                .settle_rejected_welcome_delivery(
                                    transport_message,
                                    Some(peeled),
                                    EngineError::InvalidWelcome,
                                )
                                .await?;
                        }
                        HeldRatchetTreePayload::Sibling { message_id_hex, .. } => {
                            if let Ok(carrier_bytes) = hex::decode(message_id_hex) {
                                let carrier_id = MessageId::new(carrier_bytes);
                                let _ = self
                                    .runtime
                                    .settle_rejected_sibling_welcome(
                                        &carrier_id,
                                        EngineError::InvalidWelcome,
                                    )
                                    .await;
                            }
                        }
                        HeldRatchetTreePayload::SiblingRecovery { .. } => {}
                        HeldRatchetTreePayload::Rejoin { welcome_id_hex, .. } => {
                            if let Ok(id_bytes) = hex::decode(welcome_id_hex) {
                                let _ = self
                                    .runtime
                                    .reject_rejoin_offer_delivery_only(&MessageId::new(id_bytes));
                            }
                        }
                    }
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    self.reconcile_sibling_recovery_welcome_observed_for_payload(
                        &storage, &payload,
                    )?;
                    return Ok(false);
                }
            };

        match payload {
            HeldRatchetTreePayload::External {
                transport_message,
                peeled,
                ..
            } => {
                let offers_before = self.rejoin_offer_snapshot()?;
                let ingest = self
                    .runtime
                    .ingest_unsealed_welcome_with_ratchet_tree(
                        transport_message,
                        peeled,
                        Some(&tree_bytes),
                    )
                    .await?;
                let joined = matches!(ingest.outcome, IngestOutcome::Processed);
                if joined {
                    // Arm `PostJoin` before subsequent fallible projection and
                    // cleanup steps so a post-commit error cannot drop the wake
                    // for durable post-join work (mdk#3265).
                    self.post_join_wake_owed = true;
                }
                // Project the committed join into app state before deleting the
                // held row, but hold any publish/projection error until
                // held-row deletion and rejoin-offer reconciliation finish so
                // an offline publish failure never leaves a settled row behind
                // (mdk#3265).
                let projection = match self.observe_drained_session_events(&ingest.effects).await {
                    Ok(summary) => {
                        self.pending_applied_sync_summary.merge(summary);
                        Ok(())
                    }
                    Err(error) => Err(error),
                };
                let recovery = self.observe_recovery_health(&ingest.effects);
                let deleted = storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex);
                let reconciled = self.reconcile_rejoin_offer_changes(offers_before);
                projection?;
                recovery?;
                deleted?;
                reconciled?;
                Ok(joined)
            }
            HeldRatchetTreePayload::Sibling {
                message_id_hex,
                content,
                created_at,
                sender_slot_hex,
            } => {
                let Ok(carrier_bytes) = hex::decode(&message_id_hex) else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                };
                let carrier_id = MessageId::new(carrier_bytes);
                let Ok(welcome) = SiblingWelcome::decode(&content) else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                };
                let offers_before = self.rejoin_offer_snapshot()?;
                let join = self
                    .runtime
                    .join_sibling_welcome_with_ratchet_tree(
                        &carrier_id,
                        &welcome,
                        Some(Timestamp(created_at)),
                        Some(&tree_bytes),
                    )
                    .await;
                let drain = if matches!(
                    join,
                    Ok(SiblingWelcomeJoin::Settled(IngestOutcome::Processed))
                ) {
                    // Project the committed join without resuming unrelated
                    // outbound fanouts (so a fanout scan error cannot drop the
                    // drained join effects before retention) and arm `PostJoin`
                    // ahead of cleanup, holding any error until offer-reconcile
                    // and held-row deletion complete (mdk#3265).
                    self.post_join_wake_owed = true;
                    match self
                        .drain_pending_session_events_without_fanout_resume()
                        .await
                    {
                        Ok(summary) => {
                            self.pending_applied_sync_summary.merge(summary);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    Ok(())
                };
                let reconciled = self.reconcile_rejoin_offer_changes(offers_before);
                match join {
                    Ok(SiblingWelcomeJoin::Held { group_id }) => {
                        reconciled?;
                        let payload = HeldRatchetTreePayload::Sibling {
                            message_id_hex,
                            content,
                            created_at,
                            sender_slot_hex,
                        };
                        self.transfer_held_sibling_to_stash(
                            &storage, &row, &payload, &group_id, now,
                        )?;
                        Ok(false)
                    }
                    Ok(SiblingWelcomeJoin::Settled(outcome)) => {
                        let joined = matches!(outcome, IngestOutcome::Processed);
                        let deleted =
                            storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex);
                        drain?;
                        reconciled?;
                        deleted?;
                        Ok(joined)
                    }
                    Err(_) => {
                        reconciled?;
                        Ok(false)
                    }
                }
            }
            HeldRatchetTreePayload::SiblingRecovery {
                message_id_hex,
                group_id_hex,
                content_json,
                created_at,
                sender_slot_hex,
                expected_grant,
                ..
            } => {
                let (Ok(carrier_bytes), Ok(sender_slot), Ok(envelope)) = (
                    hex::decode(&message_id_hex),
                    super::device_group::device_slot(&sender_slot_hex),
                    SiblingRecoveryMessage::decode(&content_json),
                ) else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                };
                let carrier_id = MessageId::new(carrier_bytes);
                let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                };
                let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = envelope else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                };
                let Some(mut effective_grant) = self.expected_grant_for_recovery_welcome(
                    &expected_grant.group_id,
                    &episode,
                    expected_grant.requester_slot,
                    rw.request_id,
                    sender_slot,
                    &rw.key_package_ref,
                )?
                else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                };
                if effective_grant.request_id != expected_grant.request_id
                    || effective_grant.coordinator_slot != expected_grant.coordinator_slot
                    || effective_grant.coordinator_slot != sender_slot
                {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                }
                if self.recheck_post_probe_own_messages(
                    &expected_grant.group_id,
                    &mut episode,
                    &mut effective_grant,
                )? {
                    storage.put_sibling_recovery_episode(&episode)?;
                }
                let offers_before = self.rejoin_offer_snapshot()?;
                let join = self
                    .runtime
                    .join_sibling_recovery_welcome(
                        &carrier_id,
                        sender_slot,
                        &envelope,
                        &effective_grant,
                        Some(&tree_bytes),
                        Some(Timestamp(created_at)),
                    )
                    .await;
                match join {
                    Ok(SiblingRecoveryJoinOutcome::PendingSettlement { .. }) => {
                        self.reconcile_rejoin_offer_changes(offers_before)?;
                        let now = self.wall_now_seconds();
                        let _ = storage.record_held_ratchet_tree_attempt(
                            &row.delivery_id_hex,
                            row.attempts.saturating_add(1),
                            now.saturating_add(5),
                        )?;
                        self.note_ratchet_tree_fetch_changed();
                        Ok(false)
                    }
                    Ok(outcome) => {
                        let installed = self
                            .settle_sibling_recovery_join_outcome(
                                &effective_grant.group_id,
                                &mut episode,
                                &effective_grant,
                                outcome,
                                offers_before,
                            )
                            .await?;
                        storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                        Ok(installed)
                    }
                    Err(error) => {
                        self.reconcile_rejoin_offer_changes(offers_before)?;
                        if super::sibling_recovery::is_retryable_sibling_recovery_join_error(&error)
                        {
                            let now = self.wall_now_seconds();
                            let _ = storage.record_held_ratchet_tree_attempt(
                                &row.delivery_id_hex,
                                row.attempts.saturating_add(1),
                                now.saturating_add(5),
                            )?;
                            self.note_ratchet_tree_fetch_changed();
                        } else {
                            storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                                &storage,
                                &effective_grant.group_id,
                                &effective_grant.request_id,
                            )?;
                        }
                        Ok(false)
                    }
                }
            }
            HeldRatchetTreePayload::Rejoin { welcome_id_hex, .. } => {
                let Ok(id_bytes) = hex::decode(&welcome_id_hex) else {
                    storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                    return Ok(false);
                };
                let welcome_id = MessageId::new(id_bytes);
                let offers = self.rejoin_offer_snapshot()?;
                let settlement = self
                    .retry_rejoins_after_trusted_removal_with_ratchet_trees_locked_with_tree(Some(
                        (&welcome_id, tree_bytes.as_slice()),
                    ))
                    .await;
                let reconciled = self.reconcile_rejoin_offer_changes(offers);
                let settlement = match settlement {
                    Ok(settlement) => settlement,
                    Err(error) => {
                        reconciled?;
                        return Err(error);
                    }
                };
                let deleted = storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex);
                settlement.drain?;
                settlement.cleanup?;
                reconciled?;
                deleted?;
                if settlement.joined {
                    self.reconcile_installed_sibling_recovery_episodes()?;
                }
                Ok(settlement.joined)
            }
        }
    }

    fn is_held_payload_still_applicable(
        &mut self,
        storage: &SqliteAppStorage,
        row: &HeldRatchetTreeWelcome,
        payload: &HeldRatchetTreePayload,
    ) -> Result<bool, AppError> {
        Ok(matches!(
            self.inspect_held_payload(storage, row, payload, false)?,
            HeldPayloadInspection::Ready { .. }
        ))
    }

    fn retire_or_expire_held_payload(
        &mut self,
        storage: &SqliteAppStorage,
        row: &HeldRatchetTreeWelcome,
        payload: &HeldRatchetTreePayload,
        expired: bool,
        now: u64,
    ) -> Result<(), AppError> {
        let applicable = expired && self.is_held_payload_still_applicable(storage, row, payload)?;
        if let HeldRatchetTreePayload::Rejoin { welcome_id_hex, .. } = payload
            && !welcome_id_hex.is_empty()
            && let Ok(id_bytes) = hex::decode(welcome_id_hex)
        {
            let welcome_id = MessageId::new(id_bytes);
            let offers = self.rejoin_offer_snapshot()?;
            let _ = self.runtime.retire_expired_rejoin_offer(&welcome_id);
            self.reconcile_rejoin_offer_changes(offers)?;
        }
        storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
        self.reconcile_sibling_recovery_welcome_observed_for_payload(storage, payload)?;
        if applicable {
            self.record_expired_ratchet_tree_notice(
                storage,
                &row.delivery_id_hex,
                row.kind,
                &row.transport_sender_hex,
                row.available_until,
                now,
            )?;
        }
        Ok(())
    }

    fn record_ratchet_tree_unavailable(
        &mut self,
        storage: &SqliteAppStorage,
        row: &HeldRatchetTreeWelcome,
        payload: &HeldRatchetTreePayload,
        now: u64,
    ) -> Result<bool, AppError> {
        let RatchetTreeFetchBudgets {
            clock_skew_secs: skew,
            max_attempts_per_delivery: max_attempts,
            max_hold_from_receipt_secs: max_hold,
            ..
        } = self.ratchet_tree_receive.budgets;
        let attempts = row.attempts.saturating_add(1);
        let expired = is_deadline_expired(row.available_until, now, skew);
        let over_hold = now > row.received_at.saturating_add(max_hold);
        if expired || attempts >= max_attempts || over_hold {
            self.retire_or_expire_held_payload(storage, row, payload, expired, now)?;
            return Ok(false);
        }
        let next_attempt_at = self.ratchet_tree_receive.next_retry_at(
            attempts,
            now,
            row.available_until,
            row.received_at,
        );
        storage.record_held_ratchet_tree_attempt(
            &row.delivery_id_hex,
            attempts,
            next_attempt_at,
        )?;
        Ok(false)
    }

    /// Retry stored rejoin offers after trusted removal or Unrecoverable repair,
    /// using cached ratchet-tree blobs when present and queuing due `Rejoin`
    /// Blossom fetches otherwise.
    ///
    /// Caller already holds `block_update_lock`.
    pub(crate) async fn retry_rejoins_after_trusted_removal_with_ratchet_trees_locked(
        &mut self,
    ) -> Result<bool, AppError> {
        let settlement = self
            .retry_rejoins_after_trusted_removal_with_ratchet_trees_locked_with_tree(None)
            .await?;
        settlement.drain?;
        settlement.cleanup?;
        Ok(settlement.joined)
    }

    async fn retry_rejoins_after_trusted_removal_with_ratchet_trees_locked_with_tree(
        &mut self,
        direct_tree: Option<(&MessageId, &[u8])>,
    ) -> Result<RejoinRetrySettlement, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        let budgets = self.ratchet_tree_receive.budgets.clone();
        let app = &self.app;
        let mut expired_notices: Vec<(String, String, u64)> = Vec::new();
        let mut to_hold: Vec<HeldRatchetTreeWelcome> = Vec::new();

        let joined_result = self
            .runtime
            .retry_rejoins_after_trusted_removal_with_ratchet_trees(
                |transport_message, peeled, inspection| {
                    let PeeledContent::Welcome {
                        ratchet_tree_reference: Some(reference),
                        ..
                    } = &peeled.content
                    else {
                        return Ok(RejoinRatchetTreeResolution::Inline);
                    };
                    if reference.validate().is_err() {
                        return Ok(RejoinRatchetTreeResolution::RejectDeliveryOnly);
                    }
                    let tree_key = match inspection {
                        Some(RatchetTreeFetchInspection::Ready { tree_key, .. }) => tree_key,
                        Some(RatchetTreeFetchInspection::AlreadyProcessed { .. })
                        | Some(RatchetTreeFetchInspection::Rejected(_)) => {
                            return Ok(RejoinRatchetTreeResolution::RejectDeliveryOnly);
                        }
                        _ => return Ok(RejoinRatchetTreeResolution::HoldPending),
                    };
                    let delivery_id_hex = hex::encode(transport_message.id.as_slice());
                    let sender_hex = external_sender_hex(peeled);
                    if is_deadline_expired(reference.available_until, now, budgets.clock_skew_secs)
                    {
                        expired_notices.push((
                            delivery_id_hex,
                            sender_hex,
                            reference.available_until,
                        ));
                        return Ok(RejoinRatchetTreeResolution::Retire);
                    }

                    if let Some((direct_id, tree_bytes)) = direct_tree
                        && direct_id == &transport_message.id
                    {
                        return Ok(RejoinRatchetTreeResolution::Ready(tree_bytes.to_vec()));
                    }

                    match lookup_cached_decrypted_tree(&storage, reference, tree_key, now)
                        .map_err(|err| EngineError::Backend(err.to_string()))?
                    {
                        CachedBlobLookup::Decrypted(tree_bytes) => {
                            return Ok(RejoinRatchetTreeResolution::Ready(tree_bytes));
                        }
                        CachedBlobLookup::InvalidBlob => {
                            return Ok(RejoinRatchetTreeResolution::RejectDeliveryOnly);
                        }
                        CachedBlobLookup::MissOrCorrupt => {}
                    }

                    let hosts = if transport_message.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE {
                        TreeHosts::Any
                    } else {
                        TreeHosts::Deployment
                    };
                    if reference.blob_size > budgets.max_blob_size_bytes
                        || ratchet_tree_fetch_urls(app, reference, &hosts).is_empty()
                    {
                        return Ok(RejoinRatchetTreeResolution::Retire);
                    }

                    let payload_json = serde_json::to_string(&HeldRatchetTreePayload::Rejoin {
                        welcome_id_hex: delivery_id_hex.clone(),
                        transport_message: transport_message.clone(),
                        peeled: peeled.clone(),
                    })
                    .map_err(|err| EngineError::Serialize(err.to_string()))?;
                    to_hold.push(HeldRatchetTreeWelcome {
                        delivery_id_hex,
                        kind: HeldRatchetTreeWelcomeKind::Rejoin,
                        transport_sender_hex: sender_hex,
                        blob_sha256_hex: hex::encode(reference.blob_sha256),
                        blob_size: reference.blob_size,
                        available_until: reference.available_until,
                        received_at: now,
                        next_attempt_at: now,
                        attempts: 0,
                        payload_json,
                        awaiting_consent: false,
                    });
                    Ok(RejoinRatchetTreeResolution::HoldPending)
                },
            )
            .await;
        let joined = match joined_result {
            Ok(joined) => joined,
            Err(err) => {
                // An earlier offer in the same batch may have committed before
                // a later offer errored: drain and preserve any committed join
                // effects and arm `PostJoin` before surfacing the error
                // (mdk#3265).
                match self
                    .drain_pending_session_events_without_fanout_resume()
                    .await
                {
                    Ok(summary) => {
                        if !summary.joined_groups.is_empty() {
                            self.post_join_wake_owed = true;
                        }
                        self.pending_applied_sync_summary.merge(summary);
                    }
                    Err(drain_err) => {
                        tracing::warn!(
                            target: "marmot_app::ratchet_tree_receive",
                            method = "retry_rejoins_after_trusted_removal_with_ratchet_trees_locked_with_tree",
                            error_kind = drain_err.privacy_safe_kind(),
                            "failed to drain committed rejoin prefix after batch error"
                        );
                    }
                }
                if self.post_join_owed() {
                    self.post_join_wake_owed = true;
                }
                return Err(err.into());
            }
        };
        // Drain and retain committed rejoin effects BEFORE fallible held-row /
        // notice cleanup so a cleanup error can never strand a committed
        // `GroupJoined` in the session queue ahead of `PostJoin` (mdk#3265).
        let drain = if joined {
            self.post_join_wake_owed = true;
            match self
                .drain_pending_session_events_without_fanout_resume()
                .await
            {
                Ok(summary) => {
                    self.pending_applied_sync_summary.merge(summary);
                    Ok(())
                }
                Err(error) => Err(error),
            }
        } else {
            Ok(())
        };

        let cleanup = (|| -> Result<(), AppError> {
            for (delivery_id_hex, sender_hex, available_until) in expired_notices {
                storage.delete_held_ratchet_tree_welcome(&delivery_id_hex)?;
                self.record_expired_ratchet_tree_notice(
                    &storage,
                    &delivery_id_hex,
                    HeldRatchetTreeWelcomeKind::Rejoin,
                    &sender_hex,
                    available_until,
                    now,
                )?;
            }
            let mut added_hold = false;
            for row in to_hold {
                if upsert_held_welcome_partitioned(
                    &storage,
                    &self.ratchet_tree_receive.budgets,
                    &row,
                )?
                .inserted_or_updated
                {
                    added_hold = true;
                }
            }
            if added_hold {
                self.note_ratchet_tree_fetch_changed();
                self.note_pending_external_tree_invites_changed();
            }
            Ok(())
        })();
        Ok(RejoinRetrySettlement {
            joined,
            drain,
            cleanup,
        })
    }

    fn abandon_confirm_rejoin_offer(
        &mut self,
        storage: &SqliteAppStorage,
        welcome_id: &MessageId,
        delivery_id_hex: &str,
        offers: InvitationRowsRejoinSnapshot,
        action: ConfirmRejoinAbandon<'_>,
    ) -> Result<AppError, AppError> {
        let error = match action {
            ConfirmRejoinAbandon::RejectDeliveryOnly(error) => {
                let _ = self.runtime.reject_rejoin_offer_delivery_only(welcome_id);
                storage.delete_held_ratchet_tree_welcome(delivery_id_hex)?;
                AppError::Session(marmot_session::SessionError::Engine(error))
            }
            ConfirmRejoinAbandon::Expired {
                sender_hex,
                available_until,
                now,
            } => {
                let _ = self.runtime.retire_expired_rejoin_offer(welcome_id);
                storage.delete_held_ratchet_tree_welcome(delivery_id_hex)?;
                self.record_expired_ratchet_tree_notice(
                    storage,
                    delivery_id_hex,
                    HeldRatchetTreeWelcomeKind::Rejoin,
                    sender_hex,
                    available_until,
                    now,
                )?;
                AppError::Session(marmot_session::SessionError::Engine(
                    EngineError::InvalidWelcome,
                ))
            }
            ConfirmRejoinAbandon::LocalPolicy(reason) => {
                let _ = self.runtime.retire_expired_rejoin_offer(welcome_id);
                storage.delete_held_ratchet_tree_welcome(delivery_id_hex)?;
                AppError::BlobStore(reason.into())
            }
        };
        self.reconcile_rejoin_offer_changes(offers)?;
        Ok(error)
    }

    /// Prepare recipient confirmation of a rejoin offer. Returns immediately
    /// when inline, cached, expired, or pre-fetch rejected; returns
    /// `NeedsFetch` when an external ratchet-tree blob must be downloaded off
    /// the account worker.
    pub(crate) async fn prepare_confirm_group_rejoin_step(
        &mut self,
        welcome_id: &MessageId,
        token: &[u8],
    ) -> Result<ConfirmRejoinStep, AppError> {
        let policy_lock = self.app.block_update_lock(&self.state.label).await;
        let _policy_guard = policy_lock.lock().await;
        let offers = self.rejoin_offer_snapshot()?;
        let (transport_message, peeled) = self
            .runtime
            .prepare_confirm_group_rejoin(welcome_id, token)
            .await?;

        let PeeledContent::Welcome {
            ratchet_tree_reference: Some(reference),
            ..
        } = &peeled.content
        else {
            let confirmed = self
                .runtime
                .confirm_group_rejoin_with_ratchet_tree(welcome_id, token, peeled, None)
                .await;
            return Ok(ConfirmRejoinStep::Immediate(
                self.finish_confirmed_rejoin_result(welcome_id, offers, confirmed)
                    .await,
            ));
        };

        let reference = reference.clone();
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let delivery_id_hex = hex::encode(welcome_id.as_slice());
        let sender_hex = external_sender_hex(&peeled);
        let now = self.wall_now_seconds();

        let abandon = |client: &mut Self, offers, reason| {
            let error = client.abandon_confirm_rejoin_offer(
                &storage,
                welcome_id,
                &delivery_id_hex,
                offers,
                reason,
            )?;
            Ok(ConfirmRejoinStep::Immediate(Err(error)))
        };
        if reference.validate().is_err() {
            return abandon(
                self,
                offers,
                ConfirmRejoinAbandon::RejectDeliveryOnly(EngineError::InvalidWelcome),
            );
        }

        let inspection = self
            .runtime
            .inspect_rejoin_welcome_for_ratchet_tree_fetch(&transport_message, &peeled)?;
        let tree_key = match confirm_tree_key(
            inspection,
            &reference,
            &sender_hex,
            now,
            self.ratchet_tree_receive.budgets.clock_skew_secs,
        ) {
            Ok(key) => key,
            Err(reason) => return abandon(self, offers, reason),
        };

        match lookup_cached_decrypted_tree(&storage, &reference, &tree_key, now)? {
            CachedBlobLookup::Decrypted(tree_bytes) => {
                let confirmed = self
                    .runtime
                    .confirm_group_rejoin_with_ratchet_tree(
                        welcome_id,
                        token,
                        peeled,
                        Some(&tree_bytes),
                    )
                    .await;
                if confirmed.is_ok() {
                    storage.delete_held_ratchet_tree_welcome(&delivery_id_hex)?;
                }
                return Ok(ConfirmRejoinStep::Immediate(
                    self.finish_confirmed_rejoin_result(welcome_id, offers, confirmed)
                        .await,
                ));
            }
            CachedBlobLookup::InvalidBlob => {
                return abandon(
                    self,
                    offers,
                    ConfirmRejoinAbandon::RejectDeliveryOnly(EngineError::InvalidWelcome),
                );
            }
            CachedBlobLookup::MissOrCorrupt => {}
        }

        // Oversize blobs and unsupported locator schemes reflect local receiver
        // policy, not invalid Welcome envelopes or content (Rules R4/R10), so
        // they are deliberately discarded without recording delivery or content
        // invalidity markers; a later retry under updated limits or locator
        // support can still ingest redeliveries.
        if reference.blob_size > self.ratchet_tree_receive.budgets.max_blob_size_bytes {
            return abandon(
                self,
                offers,
                ConfirmRejoinAbandon::LocalPolicy("ratchet tree blob exceeds local size limit"),
            );
        }
        let urls =
            usable_ratchet_tree_blossom_urls(&reference, self.app.allow_loopback_blob_endpoints());
        if urls.is_empty() {
            return abandon(
                self,
                offers,
                ConfirmRejoinAbandon::LocalPolicy("ratchet tree reference has no usable locator"),
            );
        }

        let reservation_key = self
            .ratchet_tree_receive
            .next_rejoin_reservation_key(&delivery_id_hex);
        let Some(max_total_bytes) = self.ratchet_tree_receive.reserve_download_budget(
            reservation_key.clone(),
            &sender_hex,
            reference.blob_size,
            urls.len(),
            now,
        ) else {
            return Ok(ConfirmRejoinStep::Immediate(Err(AppError::BlobStore(
                "ratchet tree download budget exceeded for rejoin confirmation".into(),
            ))));
        };

        Ok(ConfirmRejoinStep::NeedsFetch(PreparedConfirmRejoinFetch {
            http: RatchetTreeHttpWork {
                blob_sha256: reference.blob_sha256,
                blob_size: reference.blob_size,
                max_total_bytes,
                urls,
                transport: self.blossom_http_transport.clone(),
            },
            finish: Box::new(PreparedConfirmRejoinFinish {
                reservation_key,
                welcome_id: welcome_id.clone(),
                token: token.to_vec(),
                transport_message,
                peeled,
                reference,
                sender_hex,
            }),
        }))
    }

    /// Complete `confirm_group_rejoin` after its off-worker Blossom fetch.
    pub(crate) async fn finish_confirm_group_rejoin_step(
        &mut self,
        state: PreparedConfirmRejoinFinish,
        fetched: RatchetTreeBlobFetchResult,
    ) -> Result<GroupRecoveryStatus, AppError> {
        let now = self.wall_now_seconds();
        let (bytes, downloaded_bytes) = self.ratchet_tree_receive.finish_reserved_download(
            &state.reservation_key,
            &state.sender_hex,
            fetched,
            now,
            "ratchet tree blob unavailable for rejoin confirmation",
        )?;

        let policy_lock = self.app.block_update_lock(&self.state.label).await;
        let _policy_guard = policy_lock.lock().await;
        let offers = self.rejoin_offer_snapshot()?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let delivery_id_hex = hex::encode(state.welcome_id.as_slice());
        let sha_hex = hex::encode(state.reference.blob_sha256);
        if downloaded_bytes > 0 {
            let _ = storage.put_ratchet_tree_blob(
                &sha_hex,
                &bytes,
                now,
                self.ratchet_tree_receive.budgets.max_cached_blobs_bytes,
            );
        }

        let inspection = self.runtime.inspect_rejoin_welcome_for_ratchet_tree_fetch(
            &state.transport_message,
            &state.peeled,
        )?;
        let tree_key = match confirm_tree_key(
            inspection,
            &state.reference,
            &state.sender_hex,
            now,
            self.ratchet_tree_receive.budgets.clock_skew_secs,
        ) {
            Ok(key) => key,
            Err(reason) => {
                return Err(self.abandon_confirm_rejoin_offer(
                    &storage,
                    &state.welcome_id,
                    &delivery_id_hex,
                    offers,
                    reason,
                )?);
            }
        };

        let tree_bytes =
            match decrypt_and_verify_ratchet_tree_blob(&bytes, &state.reference, &tree_key) {
                Ok(tree_bytes) => tree_bytes,
                Err(RatchetTreeBlobError::HashOrSizeMismatch) => {
                    let _ = storage.delete_ratchet_tree_blob(&sha_hex);
                    return Err(AppError::BlobStore(
                        "ratchet tree blob hash mismatch for rejoin confirmation".into(),
                    ));
                }
                Err(RatchetTreeBlobError::InvalidBlob(_)) => {
                    return Err(self.abandon_confirm_rejoin_offer(
                        &storage,
                        &state.welcome_id,
                        &delivery_id_hex,
                        offers,
                        ConfirmRejoinAbandon::RejectDeliveryOnly(EngineError::InvalidWelcome),
                    )?);
                }
            };

        let confirmed = self
            .runtime
            .confirm_group_rejoin_with_ratchet_tree(
                &state.welcome_id,
                &state.token,
                state.peeled,
                Some(&tree_bytes),
            )
            .await;
        if confirmed.is_ok() {
            storage.delete_held_ratchet_tree_welcome(&delivery_id_hex)?;
        }
        self.finish_confirmed_rejoin_result(&state.welcome_id, offers, confirmed)
            .await
    }

    async fn finish_confirmed_rejoin_result(
        &mut self,
        welcome_id: &MessageId,
        offers: InvitationRowsRejoinSnapshot,
        confirmed: Result<GroupId, marmot_session::AccountError>,
    ) -> Result<GroupRecoveryStatus, AppError> {
        self.reconcile_rejoin_offer_changes(offers)?;
        let group_id = confirmed?;
        let summary = self.drain_pending_session_events().await?;
        self.pending_applied_sync_summary.merge(summary);
        self.history_recovery.clear_recovered_group(&group_id);
        self.finish_confirmed_sibling_recovery_episode(&group_id, welcome_id)?;
        self.mark_group_projection_dirty_hex(hex::encode(group_id.as_slice()));
        self.group_recovery_status(&group_id)
    }

    pub(crate) fn wake_held_external_ratchet_tree_welcomes(&self) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        let mut has_external = false;
        for row in storage.list_held_ratchet_tree_welcomes()? {
            if row.kind == HeldRatchetTreeWelcomeKind::External && !row.awaiting_consent {
                has_external = true;
                if row.next_attempt_at > now {
                    let _ = storage.record_held_ratchet_tree_attempt(
                        &row.delivery_id_hex,
                        row.attempts,
                        now,
                    )?;
                }
            }
        }
        if has_external {
            self.note_ratchet_tree_fetch_changed();
        }
        Ok(())
    }

    /// List incoming external ratchet-tree invites awaiting explicit user
    /// consent before contacting hosts outside the deployment's media servers
    /// (`marmot-protocol/mdk#4312`).
    ///
    /// Prunes expired or blocked consent-pending invites locally without making
    /// any network request.
    pub fn pending_external_tree_invites(
        &mut self,
    ) -> Result<Vec<PendingExternalTreeInvite>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        let skew = self.ratchet_tree_receive.budgets.clock_skew_secs;
        let max_hold = self.ratchet_tree_receive.budgets.max_hold_from_receipt_secs;
        let allow_loopback = self.app.allow_loopback_blob_endpoints();

        let rows = storage.list_consent_pending_ratchet_tree_welcomes()?;
        let mut invites = Vec::with_capacity(rows.len());
        let mut changed = false;

        for row in rows {
            if self.is_delivery_or_sender_blocked(
                &storage,
                &row.delivery_id_hex,
                &row.transport_sender_hex,
            )? {
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                changed = true;
                continue;
            }
            let Ok(payload) = serde_json::from_str::<HeldRatchetTreePayload>(&row.payload_json)
            else {
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                changed = true;
                continue;
            };
            let expired = is_deadline_expired(row.available_until, now, skew);
            let max_hold_exceeded = now > row.received_at.saturating_add(max_hold);
            if expired || max_hold_exceeded {
                self.retire_or_expire_held_payload(&storage, &row, &payload, expired, now)?;
                changed = true;
                continue;
            }
            let HeldRatchetTreePayload::External {
                peeled,
                unverified_group_id_hex,
                unverified_group_name,
                unverified_group_description,
                ..
            } = payload
            else {
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                changed = true;
                continue;
            };
            let Ok(reference) = reference_from_peeled(&peeled) else {
                storage.delete_held_ratchet_tree_welcome(&row.delivery_id_hex)?;
                changed = true;
                continue;
            };
            let urls = usable_ratchet_tree_blossom_urls(reference, allow_loopback);
            let external_hosts = external_tree_invite_hosts(&urls);
            if external_hosts.is_empty() {
                continue;
            }
            let transport_sender_hex = if row.transport_sender_hex.is_empty()
                || is_identity_free_held_partition(&row.transport_sender_hex)
            {
                None
            } else {
                Some(row.transport_sender_hex)
            };
            invites.push(PendingExternalTreeInvite {
                delivery_id_hex: row.delivery_id_hex,
                transport_sender_hex,
                unverified_group_id_hex,
                unverified_group_name,
                unverified_group_description,
                external_hosts,
                blob_size: row.blob_size,
                received_at: row.received_at,
                available_until: row.available_until,
            });
        }
        if changed {
            self.note_pending_external_tree_invites_changed();
        }
        Ok(invites)
    }

    /// Decline a consent-pending external ratchet-tree invite without
    /// contacting any external host and without consuming any KeyPackage
    /// (`marmot-protocol/mdk#4312`).
    ///
    /// Marks only the delivery wrapper rejected so relay resync does not
    /// re-surface the same delivery. Returns `true` if a pending invite was
    /// declined, `false` if no matching consent-pending invite existed.
    pub async fn decline_external_tree_invite(
        &mut self,
        delivery_id_hex: &str,
    ) -> Result<bool, AppError> {
        let policy_lock = self.app.block_update_lock(&self.state.label).await;
        let _policy_guard = policy_lock.lock().await;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let Some(row) = storage.get_held_ratchet_tree_welcome(delivery_id_hex)? else {
            return Ok(false);
        };
        if !row.awaiting_consent {
            return Ok(false);
        }
        if let Ok(HeldRatchetTreePayload::External {
            transport_message,
            peeled,
            ..
        }) = serde_json::from_str::<HeldRatchetTreePayload>(&row.payload_json)
        {
            let _ = self
                .runtime
                .settle_rejected_welcome_delivery(
                    &transport_message,
                    Some(&peeled),
                    EngineError::WelcomeAuthorBlocked,
                )
                .await?;
        }
        self.remove_consent_invite(&storage, delivery_id_hex)?;
        Ok(true)
    }

    async fn complete_external_tree_invite_join(
        &mut self,
        storage: &SqliteAppStorage,
        delivery_id_hex: &str,
        transport_message: TransportMessage,
        peeled: PeeledMessage,
        tree_bytes: &[u8],
    ) -> Result<ExternalTreeInviteAcceptOutcome, AppError> {
        let welcome_id = transport_message.id.clone();
        let offers_before = self.rejoin_offer_snapshot()?;
        let ingest = self
            .runtime
            .ingest_unsealed_welcome_with_ratchet_tree(transport_message, peeled, Some(tree_bytes))
            .await?;

        let joined_group_id = if matches!(ingest.outcome, IngestOutcome::Processed) {
            ingest.effects.events.iter().find_map(|event| match event {
                cgka_traits::engine::GroupEvent::GroupJoined {
                    group_id,
                    via_welcome,
                    ..
                } if via_welcome == &welcome_id => Some(group_id.clone()),
                _ => None,
            })
        } else {
            None
        };
        let summary = self.observe_drained_session_events(&ingest.effects).await?;
        self.pending_applied_sync_summary.merge(summary);
        self.observe_recovery_health(&ingest.effects)?;
        let offers_after = self.rejoin_offer_snapshot()?;
        let rejoin_group_id = offers_after
            .get(&welcome_id)
            .filter(|_| !offers_before.contains_key(&welcome_id))
            .cloned();
        self.reconcile_rejoin_offer_changes(offers_before)?;

        if matches!(ingest.outcome, IngestOutcome::Buffered { .. })
            && joined_group_id.is_none()
            && rejoin_group_id.is_none()
        {
            return Err(AppError::BlobStore(
                "external ratchet-tree invite is waiting for its predecessor group".into(),
            ));
        }

        self.remove_consent_invite(storage, delivery_id_hex)?;

        if let Some(group_id) = joined_group_id {
            Ok(ExternalTreeInviteAcceptOutcome::Joined {
                group_id_hex: hex::encode(group_id.as_slice()),
            })
        } else if let Some(group_id) = rejoin_group_id {
            Ok(ExternalTreeInviteAcceptOutcome::RejoinOfferCreated {
                group_id_hex: hex::encode(group_id.as_slice()),
            })
        } else if matches!(ingest.outcome, IngestOutcome::Rejected { .. }) {
            Err(AppError::Session(marmot_session::SessionError::Engine(
                EngineError::InvalidWelcome,
            )))
        } else {
            Ok(ExternalTreeInviteAcceptOutcome::AlreadyProcessed)
        }
    }

    fn remove_consent_invite(
        &mut self,
        storage: &SqliteAppStorage,
        delivery_id_hex: &str,
    ) -> Result<(), AppError> {
        storage.delete_held_ratchet_tree_welcome(delivery_id_hex)?;
        self.note_pending_external_tree_invites_changed();
        Ok(())
    }

    async fn reject_invalid_consent_invite(
        &mut self,
        storage: &SqliteAppStorage,
        delivery_id_hex: &str,
        transport_message: &TransportMessage,
        peeled: &PeeledMessage,
    ) -> Result<AppError, AppError> {
        self.runtime
            .settle_rejected_welcome_delivery(
                transport_message,
                Some(peeled),
                EngineError::InvalidWelcome,
            )
            .await?;
        self.remove_consent_invite(storage, delivery_id_hex)?;
        Ok(AppError::Session(marmot_session::SessionError::Engine(
            EngineError::InvalidWelcome,
        )))
    }

    fn queued_consent_invite(
        &mut self,
        storage: &SqliteAppStorage,
        delivery_id_hex: &str,
    ) -> Result<Option<HeldRatchetTreeWelcome>, AppError> {
        let Some(row) = storage
            .get_held_ratchet_tree_welcome(delivery_id_hex)?
            .filter(|row| row.awaiting_consent)
        else {
            return Ok(None);
        };
        if self.is_delivery_or_sender_blocked(
            storage,
            &row.delivery_id_hex,
            &row.transport_sender_hex,
        )? {
            self.remove_consent_invite(storage, &row.delivery_id_hex)?;
            return Err(AppError::InvalidAppMessagePayload(
                "pending external ratchet-tree invite sender is blocked".into(),
            ));
        }
        Ok(Some(row))
    }

    async fn inspect_consent_welcome_for_accept(
        &mut self,
        storage: &SqliteAppStorage,
        delivery_id_hex: &str,
        transport_message: &TransportMessage,
        peeled: &PeeledMessage,
    ) -> Result<Result<RatchetTreeBlobKey, ExternalTreeInviteAcceptOutcome>, AppError> {
        match self
            .runtime
            .inspect_welcome_for_ratchet_tree_fetch(transport_message, peeled)
        {
            Ok(RatchetTreeFetchInspection::Ready { tree_key, .. }) => Ok(Ok(tree_key)),
            Ok(RatchetTreeFetchInspection::AlreadyProcessed {
                not_addressed_to_this_device,
            }) => {
                if not_addressed_to_this_device {
                    self.nudge_sign_in_if_not_addressed();
                }
                self.remove_consent_invite(storage, delivery_id_hex)?;
                Ok(Err(ExternalTreeInviteAcceptOutcome::AlreadyProcessed))
            }
            Ok(RatchetTreeFetchInspection::SiblingHeld { .. }) => {
                self.remove_consent_invite(storage, delivery_id_hex)?;
                Ok(Err(ExternalTreeInviteAcceptOutcome::AlreadyProcessed))
            }
            Ok(RatchetTreeFetchInspection::Rejected(err)) => {
                if matches!(err, EngineError::WelcomeNotAddressedToThisDevice) {
                    self.nudge_sign_in_if_not_addressed();
                }
                let ret_err = AppError::Session(marmot_session::SessionError::Engine(match &err {
                    EngineError::WelcomeNotAddressedToThisDevice => {
                        EngineError::WelcomeNotAddressedToThisDevice
                    }
                    EngineError::MissingWelcomeKeyPackage => EngineError::MissingWelcomeKeyPackage,
                    EngineError::WelcomeAuthorBlocked => EngineError::WelcomeAuthorBlocked,
                    _ => EngineError::InvalidWelcome,
                }));
                let _ = self
                    .runtime
                    .settle_rejected_welcome_delivery(transport_message, Some(peeled), err)
                    .await?;
                self.remove_consent_invite(storage, delivery_id_hex)?;
                Err(ret_err)
            }
            Err(marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                EngineError::ReInitDeferred,
            ))) => Err(AppError::BlobStore(
                "external ratchet-tree invite is waiting for its predecessor group".into(),
            )),
            Err(err) => Err(err.into()),
        }
    }

    /// Prepare explicit user consent to fetch an external ratchet-tree invite
    /// and complete the MLS join without blocking the account worker on Blossom
    /// HTTP I/O (`marmot-protocol/mdk#4312`).
    pub(crate) async fn prepare_accept_external_tree_invite_step(
        &mut self,
        delivery_id_hex: &str,
    ) -> Result<AcceptExternalTreeInviteStep, AppError> {
        let policy_lock = self.app.block_update_lock(&self.state.label).await;
        let _policy_guard = policy_lock.lock().await;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        let skew = self.ratchet_tree_receive.budgets.clock_skew_secs;
        let max_hold = self.ratchet_tree_receive.budgets.max_hold_from_receipt_secs;

        let invalid = |message: &str| {
            Ok(AcceptExternalTreeInviteStep::Immediate(Err(
                AppError::InvalidAppMessagePayload(message.into()),
            )))
        };
        if self
            .ratchet_tree_receive
            .in_flight
            .contains(delivery_id_hex)
        {
            return Ok(AcceptExternalTreeInviteStep::Immediate(Err(
                AppError::BlobStore(
                    "external ratchet-tree invite fetch already in progress".into(),
                ),
            )));
        }

        let Some(row) = storage.get_held_ratchet_tree_welcome(delivery_id_hex)? else {
            return invalid("pending external ratchet-tree invite not found");
        };
        if !row.awaiting_consent {
            return invalid("external ratchet-tree delivery is not awaiting consent");
        }
        if self.is_delivery_or_sender_blocked(
            &storage,
            &row.delivery_id_hex,
            &row.transport_sender_hex,
        )? {
            self.remove_consent_invite(&storage, &row.delivery_id_hex)?;
            return invalid("pending external ratchet-tree invite sender is blocked");
        }
        let payload: HeldRatchetTreePayload = match serde_json::from_str(&row.payload_json) {
            Ok(payload) => payload,
            Err(_) => {
                self.remove_consent_invite(&storage, &row.delivery_id_hex)?;
                return invalid("corrupt pending external ratchet-tree invite payload");
            }
        };

        let expired = is_deadline_expired(row.available_until, now, skew);
        let max_hold_exceeded = now > row.received_at.saturating_add(max_hold);
        if expired || max_hold_exceeded {
            self.retire_or_expire_held_payload(&storage, &row, &payload, expired, now)?;
            self.note_pending_external_tree_invites_changed();
            return Ok(AcceptExternalTreeInviteStep::Immediate(Err(
                AppError::BlobStore("external ratchet-tree invite expired".into()),
            )));
        }

        let HeldRatchetTreePayload::External {
            transport_message,
            peeled,
            ..
        } = payload
        else {
            self.remove_consent_invite(&storage, &row.delivery_id_hex)?;
            return invalid("pending external ratchet-tree invite has unexpected kind");
        };

        let reference = match reference_from_peeled(&peeled) {
            Ok(reference) if reference.validate().is_ok() => reference.clone(),
            _ => {
                let error = self
                    .reject_invalid_consent_invite(
                        &storage,
                        &row.delivery_id_hex,
                        &transport_message,
                        &peeled,
                    )
                    .await?;
                return Ok(AcceptExternalTreeInviteStep::Immediate(Err(error)));
            }
        };

        let tree_key = match self
            .inspect_consent_welcome_for_accept(
                &storage,
                &row.delivery_id_hex,
                &transport_message,
                &peeled,
            )
            .await
        {
            Ok(Ok(tree_key)) => tree_key,
            Ok(Err(outcome)) => return Ok(AcceptExternalTreeInviteStep::Immediate(Ok(outcome))),
            Err(err) => return Ok(AcceptExternalTreeInviteStep::Immediate(Err(err))),
        };

        match lookup_cached_decrypted_tree(&storage, &reference, &tree_key, now)? {
            CachedBlobLookup::Decrypted(tree_bytes) => {
                let outcome = self
                    .complete_external_tree_invite_join(
                        &storage,
                        &row.delivery_id_hex,
                        transport_message,
                        peeled,
                        &tree_bytes,
                    )
                    .await;
                return Ok(AcceptExternalTreeInviteStep::Immediate(outcome));
            }
            CachedBlobLookup::InvalidBlob => {
                let error = self
                    .reject_invalid_consent_invite(
                        &storage,
                        &row.delivery_id_hex,
                        &transport_message,
                        &peeled,
                    )
                    .await?;
                return Ok(AcceptExternalTreeInviteStep::Immediate(Err(error)));
            }
            CachedBlobLookup::MissOrCorrupt => {}
        }

        if reference.blob_size > self.ratchet_tree_receive.budgets.max_blob_size_bytes {
            self.remove_consent_invite(&storage, &row.delivery_id_hex)?;
            return Ok(AcceptExternalTreeInviteStep::Immediate(Err(
                AppError::BlobStore("ratchet tree blob exceeds local size limit".into()),
            )));
        }
        let urls =
            usable_ratchet_tree_blossom_urls(&reference, self.app.allow_loopback_blob_endpoints());
        if urls.is_empty() {
            return Ok(AcceptExternalTreeInviteStep::Immediate(Err(
                AppError::BlobStore("ratchet tree reference has no usable locator".into()),
            )));
        }

        let reservation_key = self
            .ratchet_tree_receive
            .next_rejoin_reservation_key(&row.delivery_id_hex);
        let Some(max_total_bytes) = self.ratchet_tree_receive.reserve_download_budget(
            reservation_key.clone(),
            &row.transport_sender_hex,
            reference.blob_size,
            urls.len(),
            now,
        ) else {
            return Ok(AcceptExternalTreeInviteStep::Immediate(Err(
                AppError::BlobStore(
                    "ratchet tree download budget exceeded; try again later".into(),
                ),
            )));
        };

        self.ratchet_tree_receive
            .in_flight
            .insert(row.delivery_id_hex.clone());
        Ok(AcceptExternalTreeInviteStep::NeedsFetch(
            PreparedAcceptExternalTreeInviteFetch {
                http: RatchetTreeHttpWork {
                    blob_sha256: reference.blob_sha256,
                    blob_size: reference.blob_size,
                    max_total_bytes,
                    urls,
                    transport: self.blossom_http_transport.clone(),
                },
                finish: Box::new(PreparedAcceptExternalTreeInviteFinish {
                    reservation_key,
                    delivery_id_hex: row.delivery_id_hex,
                    sender_hex: row.transport_sender_hex,
                    reference,
                }),
            },
        ))
    }

    /// Release the in-flight marker and download budget reservation for a
    /// queued `accept_external_tree_invite` task that was cancelled before its
    /// HTTP fetch started.
    pub(crate) fn cancel_queued_accept_external_tree_invite(
        &mut self,
        fetch: PreparedAcceptExternalTreeInviteFetch,
    ) {
        let now = self.wall_now_seconds();
        self.ratchet_tree_receive
            .in_flight
            .remove(&fetch.finish.delivery_id_hex);
        self.ratchet_tree_receive.reconcile_download(
            &fetch.finish.reservation_key,
            &fetch.finish.sender_hex,
            0,
            now,
        );
    }

    /// Re-verify that a queued `accept_external_tree_invite` task still awaits
    /// consent, is not blocked, and has not expired right before dispatching
    /// its off-worker HTTP request.
    ///
    /// Returns `Ok(None)` when the fetch may start, `Ok(Some(outcome))` when
    /// the invite was already settled/declined, or `Err(err)` when the invite
    /// expired or its sender was blocked while waiting for a media permit.
    pub(crate) fn can_dispatch_queued_accept_external_tree_invite(
        &mut self,
        fetch: &PreparedAcceptExternalTreeInviteFetch,
    ) -> Result<Option<ExternalTreeInviteAcceptOutcome>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let Some(row) = self.queued_consent_invite(&storage, &fetch.finish.delivery_id_hex)? else {
            return Ok(Some(ExternalTreeInviteAcceptOutcome::AlreadyProcessed));
        };
        let now = self.wall_now_seconds();
        let skew = self.ratchet_tree_receive.budgets.clock_skew_secs;
        let max_hold = self.ratchet_tree_receive.budgets.max_hold_from_receipt_secs;
        let expired = is_deadline_expired(row.available_until, now, skew);
        let max_hold_exceeded = now > row.received_at.saturating_add(max_hold);
        if expired || max_hold_exceeded {
            let payload: HeldRatchetTreePayload = serde_json::from_str(&row.payload_json)
                .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;
            self.retire_or_expire_held_payload(&storage, &row, &payload, expired, now)?;
            self.note_pending_external_tree_invites_changed();
            return Err(AppError::BlobStore(
                "external ratchet-tree invite expired".into(),
            ));
        }
        Ok(None)
    }

    /// Complete `accept_external_tree_invite` after its off-worker Blossom
    /// fetch. Leaves the consent-pending row intact for retry on transient
    /// fetch or hash errors; retires and records an expired notice if the
    /// deadline passed.
    pub(crate) async fn finish_accept_external_tree_invite_step(
        &mut self,
        state: PreparedAcceptExternalTreeInviteFinish,
        fetched: RatchetTreeBlobFetchResult,
    ) -> Result<ExternalTreeInviteAcceptOutcome, AppError> {
        self.ratchet_tree_receive
            .in_flight
            .remove(&state.delivery_id_hex);
        let now = self.wall_now_seconds();
        let (bytes, downloaded_bytes) = self.ratchet_tree_receive.finish_reserved_download(
            &state.reservation_key,
            &state.sender_hex,
            fetched,
            now,
            "ratchet tree blob unavailable from external host; try again later",
        )?;

        let policy_lock = self.app.block_update_lock(&self.state.label).await;
        let _policy_guard = policy_lock.lock().await;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let sha_hex = hex::encode(state.reference.blob_sha256);
        if downloaded_bytes > 0 {
            let _ = storage.put_ratchet_tree_blob(
                &sha_hex,
                &bytes,
                now,
                self.ratchet_tree_receive.budgets.max_cached_blobs_bytes,
            );
        }

        let Some(row) = self.queued_consent_invite(&storage, &state.delivery_id_hex)? else {
            return Ok(ExternalTreeInviteAcceptOutcome::AlreadyProcessed);
        };
        let payload: HeldRatchetTreePayload = serde_json::from_str(&row.payload_json)
            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

        let skew = self.ratchet_tree_receive.budgets.clock_skew_secs;
        let max_hold = self.ratchet_tree_receive.budgets.max_hold_from_receipt_secs;
        let now = self.wall_now_seconds();
        let expired = is_deadline_expired(row.available_until, now, skew);
        let max_hold_exceeded = now > row.received_at.saturating_add(max_hold);
        if expired || max_hold_exceeded {
            self.retire_or_expire_held_payload(&storage, &row, &payload, expired, now)?;
            self.note_pending_external_tree_invites_changed();
            return Err(AppError::BlobStore(
                "external ratchet-tree invite expired".into(),
            ));
        }

        let HeldRatchetTreePayload::External {
            transport_message,
            peeled,
            ..
        } = payload
        else {
            self.remove_consent_invite(&storage, &row.delivery_id_hex)?;
            return Err(AppError::InvalidAppMessagePayload(
                "pending external ratchet-tree invite has unexpected kind".into(),
            ));
        };

        let tree_key = match self
            .inspect_consent_welcome_for_accept(
                &storage,
                &row.delivery_id_hex,
                &transport_message,
                &peeled,
            )
            .await?
        {
            Ok(tree_key) => tree_key,
            Err(outcome) => return Ok(outcome),
        };

        let tree_bytes =
            match decrypt_and_verify_ratchet_tree_blob(&bytes, &state.reference, &tree_key) {
                Ok(tree_bytes) => tree_bytes,
                Err(RatchetTreeBlobError::HashOrSizeMismatch) => {
                    let _ = storage.delete_ratchet_tree_blob(&sha_hex);
                    return Err(AppError::BlobStore(
                        "ratchet tree blob hash mismatch from external host; try again later"
                            .into(),
                    ));
                }
                Err(RatchetTreeBlobError::InvalidBlob(_)) => {
                    return Err(self
                        .reject_invalid_consent_invite(
                            &storage,
                            &row.delivery_id_hex,
                            &transport_message,
                            &peeled,
                        )
                        .await?);
                }
            };

        self.complete_external_tree_invite_join(
            &storage,
            &row.delivery_id_hex,
            transport_message,
            peeled,
            &tree_bytes,
        )
        .await
    }

    /// Explicitly consent to fetch an external ratchet-tree invite from its
    /// external host(s) and complete the MLS join (`marmot-protocol/mdk#4312`).
    ///
    /// Production workers split this across off-worker media fetches via
    /// [`Self::prepare_accept_external_tree_invite_step`] and
    /// [`Self::finish_accept_external_tree_invite_step`].
    #[cfg(any(test, feature = "test-support"))]
    pub async fn accept_external_tree_invite(
        &mut self,
        delivery_id_hex: &str,
    ) -> Result<ExternalTreeInviteAcceptOutcome, AppError> {
        match self
            .prepare_accept_external_tree_invite_step(delivery_id_hex)
            .await?
        {
            AcceptExternalTreeInviteStep::Immediate(result) => result,
            AcceptExternalTreeInviteStep::NeedsFetch(fetch) => {
                let (state, fetched) = fetch.run().await;
                self.finish_accept_external_tree_invite_step(*state, fetched)
                    .await
            }
        }
    }

    /// Drive any due trusted external ratchet-tree fetches for a one-shot
    /// [`crate::MarmotApp::sync_account`] call, which has no long-lived
    /// `AccountWorker` to run off-worker fetches after the relay drain.
    /// Returns whether any fetch joined a group or changed visible state.
    pub(crate) async fn drive_due_ratchet_tree_fetches_for_one_shot_sync(
        &mut self,
        summary: &mut crate::SyncSummary,
    ) -> Result<bool, AppError> {
        let mut changed = false;
        let mut visited = std::collections::HashSet::new();
        loop {
            let fetch = match self.prepare_ratchet_tree_fetch() {
                Ok(Some(fetch)) => fetch,
                Ok(None) => break,
                Err(error) => {
                    summary.merge(self.take_pending_applied_sync_summary());
                    return Err(error);
                }
            };
            if !visited.insert(fetch.delivery_id_hex.clone()) {
                self.ratchet_tree_receive
                    .in_flight
                    .remove(&fetch.delivery_id_hex);
                break;
            }
            let outcome = fetch.run().await;
            match self.finish_ratchet_tree_fetch_try(outcome).await {
                Ok(joined_or_changed) => {
                    if joined_or_changed {
                        changed = true;
                    }
                }
                Err(error) => {
                    summary.merge(self.take_pending_applied_sync_summary());
                    return Err(error);
                }
            }
        }
        summary.merge(self.take_pending_applied_sync_summary());
        Ok(changed)
    }

    #[cfg(test)]
    pub(crate) async fn drive_ratchet_tree_fetches_for_test(&mut self) -> Result<usize, AppError> {
        self.drive_ratchet_tree_fetches_at(self.wall_now_seconds())
            .await
    }

    #[cfg(test)]
    pub(crate) async fn drive_ratchet_tree_fetches_at(
        &mut self,
        now: u64,
    ) -> Result<usize, AppError> {
        let mut handled = 0usize;
        while let Some(fetch) = self.prepare_ratchet_tree_fetch_at(now)? {
            let outcome = fetch.run().await;
            let _ = self.finish_ratchet_tree_fetch_at(outcome, now).await;
            handled += 1;
        }
        Ok(handled)
    }
}

pub(super) enum SiblingV4Disposition {
    Joined,
    Held,
    Refused,
    Expired,
    Failed,
}

type InvitationRowsRejoinSnapshot = HashMap<MessageId, GroupId>;
