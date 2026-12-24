//! Writing backups (mdk#2628 item 4.4b, D71, D79).
//!
//! The device the roster's account entry names the backup writer, or a
//! device with no device group under the key it keeps, writes the account's
//! backup once a day: an archive (`backup_archive.rs`) on the deployment's
//! Blossom servers, listed in the account's backup pointer under the
//! recovery key. A pass runs from maintenance, once due, on the media lane:
//!
//! 1. [`AppClient::prepare_backup_pass`], on the worker, reads the key and
//!    the writer and, once a pass is due, forgets the ledger under any other
//!    key and abandons a run that stopped before its head.
//! 2. [`BackupPass::run`], off the worker, fetches the pointer only when
//!    every requested relay answers in full and deletes condemned blobs whose
//!    backup it does not list. A run
//!    the pointer lists counts; one past its day, or any once this device no
//!    longer writes, is abandoned. While this device writes, it publishes
//!    again a run no relay accepted yet, or, once the newest listed backup is
//!    a day old, uploads a new one, each blob recorded in the ledger before
//!    its upload. It builds the pointer that lists the run, by retention, and
//!    condemns the blobs of the backups that pointer
//!    drops. Ledger, sealing and hashing work runs on the blocking pool.
//! 3. [`AppClient::finish_backup_pass`], on the worker, checks that this
//!    device still writes under the same key, then signs and publishes the
//!    pointer. A backup counts only once a relay accepts its pointer. Until
//!    one does, later passes publish it again for a day, then abandon it.
//!
//! A condemned blob is deleted only while the pointer fetched in that pass
//! lists no backup it belongs to, and no sooner than an hour after it was
//! condemned; deletes are tried for a week. A run abandoned or cut short
//! has its blobs condemned the same way. A pass deletes only blobs
//! condemned under its own key, so nothing a pointer under other words
//! lists is deleted, and a due pass forgets the ledger under any other key.
//! A pass that began before the words changed may still delete blobs its
//! key's pointer no longer lists.
//!
//! A device that does not write takes over at once when the writer has left
//! the roster or is leaving, and once the writer has listed nothing for a
//! week since this device first saw it named for this key. It commits
//! itself as writer over the entry it read, through the roster's
//! compare-and-set, so concurrent takeovers settle on one. Nothing secret is
//! stored: the archive key lives only in the pass.
//!
//! Because pointer publication accepts a single relay ack (`min_acks = 1`) on
//! a full-replacement NIP-01 replaceable event (`kind: 30078`), a read-modify-
//! write pass requires every requested relay to finish (`discovery.complete`)
//! so a stale partial view from one relay cannot overwrite a newer pointer
//! accepted on an unreachable relay (unlike read-only `backup_restore`, which
//! never replaces the pointer). An unreachable relay in the account's pointer
//! endpoints therefore pauses passes with `warn!` logging and backoff until
//! the relay recovers or is removed from the account's relay list. Likewise,
//! `replaceable_record_floors` is keyed by `(pubkey, kind)`, so a far-future
//! floor authored under an earlier recovery key pauses replacement pointers
//! even after recovery-word rotation until wall time catches up.

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use cgka_traits::app_components::{AccountEntryV1, DeviceSlotId, DeviceStatusV1};
use cgka_traits::{GroupId, MemberId, TransportEndpoint};
use marmot_session::DeviceRosterEdit;
use sha2::{Digest, Sha256};
use storage_sqlite::{BackupRunHead, BackupSchedule, SqliteAccountStorage};
use transport_nostr::DirectoryEventQuery;
use transport_nostr_peeler::{MarmotNostrSigner, NostrTransportEvent};

use super::AppClient;
use super::chat_history::{ExportedBundle, export_history, newest_bundles_start};
use crate::backup_archive::{
    ArchiveKey, BACKUP_ID_LEN, BackupHead, BackupIndex, BackupPointer, BlobLocator, IndexBlob,
    ListedBackup, PointerEntry, SealedBlob, backup_address, new_backup_id, retain,
    seal_backup_bundle, seal_backup_small_state,
};
use crate::history_bundle::{
    ChatPosition, HISTORY_BUNDLE_MAX_PLAINTEXT, HistoryBundle, ReInitLink, is_chat_hex,
};
use crate::history_delivery::{MAX_BLOSSOM_BUNDLES, blossom_server_for_endpoint};
use crate::media::{
    BlossomHttpTransport, delete_blossom_blob, fetch_history_blob, upload_blossom_blob,
};
use crate::{AppError, MarmotApp, QuorumCancelledDelivery, unix_now_seconds};

const TRACE_TARGET: &str = "marmot_app::client::backup_writer";
/// The kind of the backup pointer: NIP-78 application data.
pub(crate) const KIND_BACKUP_POINTER: u64 = 30078;
/// A backup is due once the newest one listed is this old, in seconds.
const BACKUP_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// A device takes over a writer that listed nothing for this long.
const TAKEOVER_AFTER_SECS: u64 = 7 * 24 * 60 * 60;
/// How long a backup whose pointer no relay accepted is published again.
const REPUBLISH_FOR_SECS: u64 = 24 * 60 * 60;
/// How long a condemned blob waits before its first delete, so it outlives
/// the pass that condemned it.
const DELETE_AFTER_SECS: u64 = 60 * 60;
/// The longest wait between deletes of one blob.
const MAX_DELETE_WAIT_SECS: u64 = 24 * 60 * 60;
/// How long a condemned blob's deletes are tried.
const DELETE_FOR_SECS: u64 = 7 * 24 * 60 * 60;
/// The first wait after a failed pass; each further failure doubles it, up
/// to [`MAX_PASS_RETRY_SECS`].
const PASS_RETRY_SECS: u64 = 60;
const MAX_PASS_RETRY_SECS: u64 = 60 * 60;
/// How many versions of the pointer a fetch reads. A relay keeps one; room
/// for a relay that keeps old versions to still answer in full.
const POINTER_FETCH_LIMIT: usize = 10;
/// Largest future clock skew accepted when postdating a replaced pointer.
/// Matches MDK's 5-minute future-event skew bound for replaceable events.
const MAX_POINTER_FUTURE_SKEW_SECS: u64 = 5 * 60;

fn pass_retry_at(now: u64, failed_passes: u64) -> u64 {
    now.saturating_add((PASS_RETRY_SECS << failed_passes.min(6)).min(MAX_PASS_RETRY_SECS))
}

fn delete_retry_at(now: u64, attempts: u64) -> u64 {
    now.saturating_add((DELETE_AFTER_SECS << attempts.min(5)).min(MAX_DELETE_WAIT_SECS))
}

fn pointer_skew_error(now: u64, created_at: u64, method: &'static str) -> AppError {
    tracing::warn!(
        target: TRACE_TARGET,
        method = method,
        skew_secs = created_at.saturating_sub(now),
        "refusing backup pointer whose timestamp exceeds future skew bound"
    );
    backup_error("backup_pointer_clock_skew")
}

fn canonical_endpoint_key(endpoint: &TransportEndpoint) -> String {
    let trimmed = endpoint.as_str().trim();
    nostr::prelude::RelayUrl::parse(trimmed)
        .map(|url| url.to_string())
        .unwrap_or_else(|_| trimmed.to_owned())
}

/// `chats` and every group a `ReInit` chain leads from to one of them: a
/// predecessor a history import linked is stored but not held until the
/// client opens again.
fn with_reinit_predecessors(
    storage: &storage_sqlite::SqliteAppStorage,
    mut chats: Vec<GroupId>,
) -> Result<Vec<GroupId>, AppError> {
    let mut held = chats
        .iter()
        .map(|chat| hex::encode(chat.as_slice()))
        .collect::<std::collections::BTreeSet<_>>();
    let edges = storage.list_reinit_continuity_edges()?;
    // Each pass adds a hop back; the ledger is acyclic, so they end.
    loop {
        let found = edges
            .iter()
            .filter(|edge| {
                held.contains(&edge.successor_group_id_hex)
                    && !held.contains(&edge.predecessor_group_id_hex)
            })
            .map(|edge| edge.predecessor_group_id_hex.clone())
            .collect::<Vec<_>>();
        if found.is_empty() {
            return Ok(chats);
        }
        for predecessor in found {
            chats.push(GroupId::new(hex::decode(&predecessor)?));
            held.insert(predecessor);
        }
    }
}

/// The `ReInit`s whose groups are both among `chats`.
fn backup_lineage(
    storage: &storage_sqlite::SqliteAppStorage,
    chats: &[GroupId],
) -> Result<Vec<ReInitLink>, AppError> {
    let chats = chats
        .iter()
        .map(|chat| hex::encode(chat.as_slice()))
        .collect::<std::collections::BTreeSet<_>>();
    Ok(storage
        .list_reinit_continuity_edges()?
        .into_iter()
        .filter(|edge| {
            chats.contains(&edge.predecessor_group_id_hex)
                && chats.contains(&edge.successor_group_id_hex)
        })
        .map(ReInitLink::from)
        .collect())
}

fn backup_error(reason: &'static str) -> AppError {
    AppError::DeviceGroupRefused(reason)
}

/// Read-only discovery evidence. A partial relay view may supply a usable
/// pointer, but cannot prove absence or authorize catalog pruning.
pub(super) struct BackupPointerDiscovery {
    pub entries: Vec<PointerEntry>,
    pub created_at: Option<u64>,
    pub complete: bool,
    pub requested_endpoints: usize,
    pub incomplete_endpoints: usize,
}

/// Require full-relay completion before condemning blobs, deleting condemned
/// blobs, or replacing an existing backup pointer.
pub(super) async fn read_backup_pointer(
    relay_plane: &crate::MarmotRelayPlane,
    endpoints: &[TransportEndpoint],
    account_id_hex: &str,
    key: &[u8],
) -> Result<(Vec<PointerEntry>, u64), AppError> {
    let discovery =
        read_backup_pointer_discovery(relay_plane, endpoints, account_id_hex, key).await?;
    if !discovery.complete {
        tracing::warn!(
            target: TRACE_TARGET,
            method = "read_backup_pointer",
            requested_endpoints = discovery.requested_endpoints,
            incomplete_endpoints = discovery.incomplete_endpoints,
            "refusing backup pass after incomplete relay pointer discovery"
        );
        return Err(backup_error("backup_pointer_unavailable"));
    }
    Ok((discovery.entries, discovery.created_at.unwrap_or(0)))
}

/// No ledger, deletion, publication, writer or recovery-setting action occurs.
pub(super) async fn read_backup_pointer_discovery(
    relay_plane: &crate::MarmotRelayPlane,
    endpoints: &[TransportEndpoint],
    account_id_hex: &str,
    key: &[u8],
) -> Result<BackupPointerDiscovery, AppError> {
    let address = backup_address(key)?;
    let query = DirectoryEventQuery::address(
        KIND_BACKUP_POINTER,
        account_id_hex,
        address.clone(),
        POINTER_FETCH_LIMIT,
    );
    let outcome = relay_plane
        .fetch_directory_events_with_completion(endpoints.to_vec(), vec![query])
        .await
        .map_err(|_| backup_error("backup_pointer_unavailable"))?;
    let requested: BTreeSet<String> = endpoints.iter().map(canonical_endpoint_key).collect();
    let completed: BTreeSet<String> = outcome
        .complete_endpoints
        .iter()
        .map(canonical_endpoint_key)
        .collect();
    let requested_endpoints = requested.len();
    let complete_endpoints = requested.intersection(&completed).count();
    let incomplete_endpoints = requested_endpoints.saturating_sub(complete_endpoints);
    // An empty request is never evidence that no pointer exists. Require
    // completion from at least one endpoint that was actually requested.
    let complete = outcome.complete && complete_endpoints > 0;
    // Of two versions, the newer stands; on a tie, the lower id (NIP-01).
    let newest = outcome
        .records
        .into_iter()
        .map(|record| record.event)
        .filter(|event| {
            event.kind == KIND_BACKUP_POINTER
                && event.pubkey == account_id_hex
                && event.tag_values("d").contains(&address.as_str())
        })
        .max_by(|a, b| a.created_at.cmp(&b.created_at).then(b.id.cmp(&a.id)));
    let (entries, created_at) = match newest {
        Some(event) => (
            BackupPointer::open(&event.content, key)?.backups,
            Some(event.created_at),
        ),
        None => (Vec::new(), None),
    };
    Ok(BackupPointerDiscovery {
        entries,
        created_at,
        complete,
        requested_endpoints,
        incomplete_endpoints,
    })
}

/// Run `f` on the blocking pool: SQLite, AEAD and hashing on a runtime
/// thread would stall every account's tasks.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| AppError::BlockingTask("backup pass failed".into()))?
}

/// The account's recovery key, and whether this device writes under it.
struct BackupRole {
    key: Vec<u8>,
    writes: bool,
}

/// A backup pass, prepared on the account worker by
/// [`AppClient::prepare_backup_pass`]. Running it fetches the pointer,
/// deletes, and writes off the worker; [`AppClient::finish_backup_pass`]
/// publishes the pointer it built.
pub(crate) struct BackupPass {
    app: MarmotApp,
    account_label: String,
    account_id_hex: String,
    storage: SqliteAccountStorage,
    key: Vec<u8>,
    /// Whether this device is the writer under `key`.
    writes: bool,
    /// What this device writes, while it is the writer, the deployment has
    /// a Blossom server and something can be sealed to `key`.
    write: Option<BackupWrite>,
    started_at: u64,
    servers: Vec<String>,
    signer: Arc<dyn MarmotNostrSigner>,
    transport: BlossomHttpTransport,
    endpoints: Vec<TransportEndpoint>,
    allow_loopback_http: bool,
}

struct BackupWrite {
    writer: DeviceSlotId,
    chats: Vec<GroupId>,
    /// The `ReInit`s between `chats`, so a reader holding only a newer group
    /// restores an older one's history into the same conversation.
    lineage: Vec<ReInitLink>,
}

/// What a [`BackupPass`] found and built, or why it stopped.
pub(crate) struct BackupPassOutcome {
    key: Vec<u8>,
    result: Result<PassReport, AppError>,
}

struct PassReport {
    /// When the newest backup the fetched pointer lists was written.
    newest: Option<u64>,
    /// The pointer to publish.
    pointer: Option<PendingPointer>,
}

/// A pointer listing run `run`, ready to sign.
struct PendingPointer {
    run: [u8; BACKUP_ID_LEN],
    written_at: u64,
    content: String,
    /// When the pointer it replaces was made, which it must postdate.
    replaces: u64,
}

impl BackupPass {
    pub(crate) async fn run(self) -> BackupPassOutcome {
        let result = self.pass().await;
        BackupPassOutcome {
            key: self.key,
            result,
        }
    }

    async fn pass(&self) -> Result<PassReport, AppError> {
        if marmot_session::recovery_key_version(&self.key).is_none() {
            return Ok(PassReport {
                newest: None,
                pointer: None,
            });
        }
        let (listed, replaces) = self.fetch_pointer().await?;
        self.delete_condemned(&listed).await;
        let newest = listed.first().map(|entry| entry.written_at);
        let now = unix_now_seconds();
        let (entry, index) = match (self.settle_runs(&listed, now).await?, &self.write) {
            (Some(entry), _) => {
                self.check_pointer_skew(replaces, now)?;
                (entry, None)
            }
            (None, Some(write))
                if newest.is_none_or(|at| now >= at.saturating_add(BACKUP_INTERVAL_SECS)) =>
            {
                self.check_pointer_skew(replaces, now)?;
                let (entry, index) = self.write_backup(write, now).await?;
                (entry, Some(index))
            }
            (None, _) => {
                return Ok(PassReport {
                    newest,
                    pointer: None,
                });
            }
        };
        let pointer = self.listing(listed, replaces, entry, index, now).await?;
        Ok(PassReport {
            newest,
            pointer: Some(pointer),
        })
    }

    fn check_pointer_skew(&self, replaces: u64, now: u64) -> Result<(), AppError> {
        let floor = self.app.replaceable_identity_floor(
            &self.account_label,
            &self.account_id_hex,
            KIND_BACKUP_POINTER,
        )?;
        let created_at = now.max(replaces.max(floor).saturating_add(1));
        if created_at > now.saturating_add(MAX_POINTER_FUTURE_SKEW_SECS) {
            return Err(pointer_skew_error(now, created_at, "pass"));
        }
        Ok(())
    }

    /// Run `f` on this pass's ledger, on the blocking pool.
    async fn ledger<T: Send + 'static>(
        &self,
        f: impl FnOnce(&SqliteAccountStorage) -> Result<T, AppError> + Send + 'static,
    ) -> Result<T, AppError> {
        let storage = self.storage.clone();
        blocking(move || f(&storage)).await
    }

    /// Settle the runs that have their head by the fetched pointer: a run
    /// it lists counts already; one past its day, or any while this device
    /// does not write, is abandoned. The newest left is the run to publish
    /// again, and any older one is abandoned.
    async fn settle_runs(
        &self,
        listed: &[PointerEntry],
        now: u64,
    ) -> Result<Option<PointerEntry>, AppError> {
        let listed = listed
            .iter()
            .map(|entry| entry.id.clone())
            .collect::<BTreeSet<_>>();
        let writes = self.writes;
        self.ledger(move |storage| {
            let storage = storage.app_storage();
            let mut pending = None;
            for run in storage.backup_runs()? {
                let Some(head) = run.head else {
                    continue;
                };
                if listed.contains(&hex::encode(run.backup_id)) {
                    storage.finish_backup_run(&run.backup_id)?;
                } else if !writes || head.publish_until <= now {
                    storage.abandon_backup_run(&run.backup_id, now, now + DELETE_AFTER_SECS)?;
                } else {
                    let locator = BlobLocator {
                        sha256: head.sha256,
                        size: head.size,
                        server: head.server,
                    };
                    let entry = PointerEntry::new(&run.backup_id, run.written_at, locator);
                    if let Some(older) = pending.replace((run.backup_id, entry)) {
                        storage.abandon_backup_run(&older.0, now, now + DELETE_AFTER_SECS)?;
                    }
                }
            }
            Ok(pending.map(|(_, entry)| entry))
        })
        .await
    }

    /// The backups the account's pointer under this key lists, newest first,
    /// and when that pointer was made: none, and zero, when no relay holds
    /// one. Refused unless every requested relay answered in full, since a
    /// pointer built from a partial view could drop live backups, and when
    /// the newest pointer does not open.
    async fn fetch_pointer(&self) -> Result<(Vec<PointerEntry>, u64), AppError> {
        read_backup_pointer(
            &self.app.inner.relay_plane,
            &self.endpoints,
            &self.account_id_hex,
            &self.key,
        )
        .await
    }

    /// Delete each condemned blob whose delete is due, unless `listed` names
    /// its backup: then it is the pointer's again, and forgotten. A failed
    /// delete waits longer each time and is given up after a week. Once the
    /// signer refused or did not answer a delete, the rest of the due deletes
    /// back off like failed ones without asking it again, and are kept for a
    /// later try even past their week, since they were not tried. Cleanup
    /// never stops the pass: a signer that declines deletes may still sign
    /// backups.
    async fn delete_condemned(&self, listed: &[PointerEntry]) {
        let (key, started_at) = (self.key.clone(), self.started_at);
        let Ok(due) = self
            .ledger(move |storage| {
                Ok(storage
                    .app_storage()
                    .due_condemned_backup_blobs(&key, started_at)?)
            })
            .await
        else {
            return;
        };
        let listed = listed
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<BTreeSet<_>>();
        let mut failed = 0_usize;
        let mut signer_stopped = false;
        for blob in due {
            let listed_again = listed.contains(hex::encode(blob.backup_id).as_str());
            let tried = !listed_again && !signer_stopped;
            let deleted = if listed_again {
                true
            } else if signer_stopped {
                false
            } else {
                match delete_blossom_blob(
                    &blob.server,
                    &blob.sha256,
                    self.signer.as_ref(),
                    &self.transport,
                )
                .await
                {
                    Ok(()) => true,
                    Err(error) => {
                        signer_stopped = error.stops_server_fallback();
                        false
                    }
                }
            };
            let now = unix_now_seconds();
            let forget =
                deleted || (tried && now >= blob.condemned_at.saturating_add(DELETE_FOR_SECS));
            if !forget {
                failed += 1;
            }
            let retry_at = delete_retry_at(now, blob.attempts);
            let settled = self
                .ledger(move |storage| {
                    let storage = storage.app_storage();
                    if forget {
                        storage.forget_condemned_backup_blob(&blob.sha256, &blob.server)?;
                    } else {
                        storage.defer_condemned_backup_blob(
                            &blob.sha256,
                            &blob.server,
                            retry_at,
                        )?;
                    }
                    Ok(())
                })
                .await;
            if settled.is_err() {
                break;
            }
        }
        if failed > 0 {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "delete_condemned",
                failed,
                "condemned backup blobs not deleted; retrying later"
            );
        }
    }

    /// Write a new backup at `now`: each chat's newest bundles, then the
    /// small state, then the head. Each blob is recorded in the run before
    /// it is uploaded, and the head's place once it is.
    async fn write_backup(
        &self,
        write: &BackupWrite,
        now: u64,
    ) -> Result<(PointerEntry, BackupIndex), AppError> {
        let version = marmot_session::recovery_key_version(&self.key)
            .ok_or_else(|| backup_error("backup_recovery_key"))?;
        let id = new_backup_id();
        let archive_key = Arc::new(ArchiveKey::generate(version));
        let key = self.key.clone();
        self.ledger(move |storage| Ok(storage.app_storage().begin_backup_run(&id, &key, now)?))
            .await?;
        let mut index = BackupIndex::new(now, &write.writer);
        index.set_lineage(write.lineage.clone());
        for chat in &write.chats {
            let mut after = self.newest_bundles_start(chat).await?;
            for _ in 0..MAX_BLOSSOM_BUNDLES {
                let number = index.next_blob_number()?;
                let Some((bundle, sealed)) = self
                    .export_sealed(chat, after.take(), &archive_key, number)
                    .await?
                else {
                    break;
                };
                let server = self
                    .upload(&id, sealed.ciphertext.clone(), &sealed.sha256)
                    .await?;
                index.push_blob(chat.as_slice(), IndexBlob::new(&bundle, &sealed, server))?;
                after = Some(bundle.to);
            }
        }
        let small_state = {
            let archive_key = archive_key.clone();
            self.ledger(move |storage| {
                let items = storage.app_storage().small_state_items()?;
                if items.is_empty() {
                    return Ok(None);
                }
                seal_backup_small_state(&archive_key, &items).map(Some)
            })
            .await?
        };
        if let Some(sealed) = small_state {
            let server = self
                .upload(&id, sealed.ciphertext.clone(), &sealed.sha256)
                .await?;
            index.small_state = Some(BlobLocator::new(&sealed, server));
        }
        let (head, sha256) = {
            let (key, index) = (self.key.clone(), index.clone());
            blocking(move || {
                let head = BackupHead::seal(id, &archive_key, &key, &index)?.encode();
                let sha256: [u8; 32] = Sha256::digest(&head).into();
                Ok((head, sha256))
            })
            .await?
        };
        let size = head.len() as u64;
        let server = self.upload(&id, head, &sha256).await?;
        let locator = BlobLocator {
            sha256: hex::encode(sha256),
            size,
            server,
        };
        let run_head = BackupRunHead {
            sha256: locator.sha256.clone(),
            size,
            server: locator.server.clone(),
            publish_until: now.saturating_add(REPUBLISH_FOR_SECS),
        };
        self.ledger(move |storage| {
            Ok(storage
                .app_storage()
                .record_backup_run_head(&id, &run_head)?)
        })
        .await?;
        Ok((PointerEntry::new(&id, now, locator), index))
    }

    /// Upload one blob of run `id` to the first server that takes it,
    /// recording it on each server before trying that server.
    async fn upload(
        &self,
        id: &[u8; BACKUP_ID_LEN],
        blob: Vec<u8>,
        sha256: &[u8; 32],
    ) -> Result<String, AppError> {
        let hash = hex::encode(sha256);
        let blob = Bytes::from(blob);
        let mut last = backup_error("backup_no_blossom");
        for server in &self.servers {
            let (id, record_hash, record_server) = (*id, hash.clone(), server.clone());
            self.ledger(move |storage| {
                Ok(storage.app_storage().record_backup_run_blob(
                    &id,
                    &record_hash,
                    &record_server,
                )?)
            })
            .await?;
            match upload_blossom_blob(
                server,
                blob.clone(),
                &hash,
                self.signer.as_ref(),
                &self.transport,
            )
            .await
            {
                Ok(_) => return Ok(server.clone()),
                Err(error) if error.stops_server_fallback() => return Err(error),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    async fn newest_bundles_start(&self, chat: &GroupId) -> Result<Option<ChatPosition>, AppError> {
        let chat = chat.clone();
        let allow_loopback_http = self.allow_loopback_http;
        self.ledger(move |storage| {
            newest_bundles_start(
                storage,
                &chat,
                &hex::encode(chat.as_slice()),
                &[],
                HISTORY_BUNDLE_MAX_PLAINTEXT,
                MAX_BLOSSOM_BUNDLES,
                allow_loopback_http,
            )
            .map(|(start, _)| start)
        })
        .await
    }

    /// The bundle after `after` in `chat`, and its blob, sealed as blob
    /// `number` under `archive_key`.
    async fn export_sealed(
        &self,
        chat: &GroupId,
        after: Option<ChatPosition>,
        archive_key: &Arc<ArchiveKey>,
        number: u32,
    ) -> Result<Option<(HistoryBundle, SealedBlob)>, AppError> {
        let (chat, archive_key) = (chat.clone(), archive_key.clone());
        let allow_loopback_http = self.allow_loopback_http;
        self.ledger(move |storage| {
            export_history(
                storage,
                &chat,
                &hex::encode(chat.as_slice()),
                &[],
                after.as_ref(),
                HISTORY_BUNDLE_MAX_PLAINTEXT,
                allow_loopback_http,
            )?
            .map(|ExportedBundle { bundle, .. }| {
                let sealed = seal_backup_bundle(&archive_key, number, &bundle)?;
                Ok((bundle, sealed))
            })
            .transpose()
        })
        .await
    }

    /// The pointer listing `own` among `listed`, by retention at `now`, to
    /// replace the one made at `replaces`. The blobs of each backup it drops
    /// are condemned first: if the pointer never lands, the fetched one still
    /// lists them, and no delete touches a listed backup's blobs.
    async fn listing(
        &self,
        listed: Vec<PointerEntry>,
        replaces: u64,
        own: PointerEntry,
        own_index: Option<BackupIndex>,
        now: u64,
    ) -> Result<PendingPointer, AppError> {
        let mut backups = Vec::with_capacity(listed.len() + 1);
        for entry in listed.into_iter().filter(|entry| entry.id != own.id) {
            let index = self.read_index(&entry).await;
            backups.push(ListedBackup { entry, index });
        }
        let index = match own_index {
            Some(index) => Some(index),
            None => self.read_index(&own).await,
        };
        backups.push(ListedBackup {
            entry: own.clone(),
            index,
        });
        let (kept, dropped) = retain(backups, now);
        let condemned = dropped
            .iter()
            .map(|backup| {
                let mut id = [0_u8; BACKUP_ID_LEN];
                hex::decode_to_slice(&backup.entry.id, &mut id)
                    .map_err(|_| backup_error("backup_format"))?;
                let blobs = backup
                    .locators()
                    .into_iter()
                    .map(|locator| (locator.sha256, locator.server))
                    .collect::<Vec<_>>();
                Ok((id, blobs))
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        let key = self.key.clone();
        self.ledger(move |storage| {
            let storage = storage.app_storage();
            for (id, blobs) in &condemned {
                storage.condemn_backup_blobs(&key, id, blobs, now, now + DELETE_AFTER_SECS)?;
            }
            Ok(())
        })
        .await?;
        let version = marmot_session::recovery_key_version(&self.key)
            .ok_or_else(|| backup_error("backup_recovery_key"))?;
        let content = BackupPointer::new(
            version,
            kept.into_iter().map(|backup| backup.entry).collect(),
        )
        .seal(&self.key)?;
        let mut run = [0_u8; BACKUP_ID_LEN];
        hex::decode_to_slice(&own.id, &mut run).map_err(|_| backup_error("backup_format"))?;
        Ok(PendingPointer {
            run,
            written_at: own.written_at,
            content,
            replaces,
        })
    }

    /// The index of the backup `entry` lists, read from its head with the
    /// public half; none when the head cannot be fetched, is another
    /// backup's or does not open.
    async fn read_index(&self, entry: &PointerEntry) -> Option<BackupIndex> {
        let mut hash = [0_u8; 32];
        hex::decode_to_slice(&entry.head.sha256, &mut hash).ok()?;
        // The pointer's own check bounds `size` by MAX_BACKUP_HEAD_BYTES.
        let bytes = fetch_history_blob(&entry.head.server, &hash, entry.head.size, &self.transport)
            .await
            .ok()?;
        if bytes.len() as u64 != entry.head.size {
            return None;
        }
        let (key, id) = (self.key.clone(), entry.id.clone());
        blocking(move || {
            let head = BackupHead::decode(&bytes)?;
            if hex::encode(head.id) != id {
                return Err(backup_error("backup_format"));
            }
            head.open_index(&key)
        })
        .await
        .ok()
    }
}

impl MarmotApp {
    /// The relays the account's backup pointer goes to and is read from:
    /// its NIP-65 write relays, else the directory's.
    pub(super) fn backup_pointer_endpoints(&self, account_id_hex: &str) -> Vec<TransportEndpoint> {
        self.outbox_endpoints(
            account_id_hex,
            self.directory().directory_source_relays(&[]),
        )
    }
}

impl AppClient {
    /// The account's recovery key and whether this device writes under it:
    /// the trusted roster's account entry, or with no device group the key
    /// this device keeps. None while backups are off. Remembers the answer
    /// for history dispatch's deadline (mdk#2923).
    fn backup_role(&mut self) -> Result<Option<BackupRole>, AppError> {
        let eligibility = self.backup_eligibility();
        let role = self.read_backup_role()?;
        if let Some(eligibility) = eligibility {
            self.backups_configured = Some((eligibility, role.is_some()));
        }
        Ok(role)
    }

    /// Reads whether backups are configured, for history dispatch's
    /// deadline, when no pass may start now. A failed read leaves the last
    /// answer (mdk#2923).
    pub(crate) fn refresh_backups_configured(&mut self) {
        if !self.runtime.maintenance_is_paused() {
            let _ = self.backup_role();
        }
    }

    fn read_backup_role(&mut self) -> Result<Option<BackupRole>, AppError> {
        let Some((_, roster)) = self.trusted_device_roster()? else {
            let kept = self
                .app
                .account_storage(&self.state.label)?
                .app_storage()
                .kept_recovery_key()?;
            return Ok(kept.map(|key| BackupRole { key, writes: true }));
        };
        let Some(key) = roster.account.recovery_public_key else {
            return Ok(None);
        };
        Ok(Some(BackupRole {
            key,
            writes: roster.account.backup_writer == Some(self.own_slot()?),
        }))
    }

    /// The chats this device holds, never a device group, nor a chat whose
    /// MLS group id no bundle can name.
    fn backup_chats(&self) -> Result<Vec<GroupId>, AppError> {
        let mut chats = Vec::new();
        for group in &self.state.groups {
            if !is_chat_hex(&group.group_id_hex) {
                continue;
            }
            let Ok(bytes) = hex::decode(&group.group_id_hex) else {
                continue;
            };
            let chat = GroupId::new(bytes);
            if !self.is_device_group(&chat)? {
                chats.push(chat);
            }
        }
        Ok(chats)
    }

    /// The deployment's Blossom servers, in its order.
    fn backup_servers(&self) -> Vec<String> {
        let allow_loopback = self.app.allow_loopback_blob_endpoints();
        self.app
            .deployment()
            .new_group_media_endpoints
            .iter()
            .filter_map(|endpoint| blossom_server_for_endpoint(endpoint))
            .filter(|server| allow_loopback || !crate::media::is_loopback_http_endpoint(server))
            .fold(Vec::new(), |mut servers, server| {
                if !servers.contains(&server) {
                    servers.push(server);
                }
                servers
            })
    }

    /// The backup pass due now, ready to run off the worker. None while
    /// backups are off, device groups are, or nothing is due: no pass
    /// before its scheduled time unless a condemned blob's delete is due. A
    /// pass that cannot be prepared waits as a failed one does.
    pub(crate) fn prepare_backup_pass(&mut self) -> Result<Option<BackupPass>, AppError> {
        if self.runtime.maintenance_is_paused() || !self.app.device_groups_enabled() {
            return Ok(None);
        }
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let schedule = storage.backup_schedule()?;
        let prepared = self.prepare_due_backup_pass(account.clone(), schedule);
        if prepared.is_err() {
            let now = self.wall_now_seconds();
            storage.schedule_backup_pass(BackupSchedule {
                next_pass_at: pass_retry_at(now, schedule.failed_passes),
                failed_passes: schedule.failed_passes.saturating_add(1),
            })?;
        }
        prepared
    }

    fn prepare_due_backup_pass(
        &mut self,
        account: SqliteAccountStorage,
        schedule: BackupSchedule,
    ) -> Result<Option<BackupPass>, AppError> {
        let storage = account.app_storage();
        let Some(role) = self.backup_role()? else {
            return Ok(None);
        };
        let now = self.wall_now_seconds();
        // A due condemned delete wakes a healthy daily schedule early, but
        // must not bypass retry backoff after a failed pass (for example when
        // pointer discovery failed before deletes could run or defer).
        let deletes_due = schedule.failed_passes == 0
            && storage
                .next_condemned_backup_try(&role.key)?
                .is_some_and(|at| at <= now);
        if schedule.next_pass_at > now && !deletes_due {
            return Ok(None);
        }
        storage.forget_backups_except(Some(&role.key))?;
        // No pass is running, so a run without its head stopped short.
        for run in storage.backup_runs()? {
            if run.head.is_none() {
                storage.abandon_backup_run(&run.backup_id, now, now + DELETE_AFTER_SECS)?;
            }
        }
        let summary = self.app.account_home().account(&self.state.label)?;
        let signer = self.app.account_signer_for_summary(&summary)?;
        let servers = self.backup_servers();
        let write = if !role.writes {
            None
        } else if servers.is_empty() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "prepare_backup_pass",
                "no Blossom server for backups; none written"
            );
            None
        } else if marmot_session::seal_to_recovery_key(&role.key, &[], &[]).is_none() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "prepare_backup_pass",
                "recovery key seals nothing; no backup written"
            );
            None
        } else {
            let chats = with_reinit_predecessors(&storage, self.backup_chats()?)?;
            Some(BackupWrite {
                writer: self.own_slot()?,
                lineage: backup_lineage(&storage, &chats)?,
                chats,
            })
        };
        Ok(Some(BackupPass {
            app: self.app.clone(),
            account_label: self.state.label.clone(),
            endpoints: self.app.backup_pointer_endpoints(&summary.account_id_hex),
            account_id_hex: summary.account_id_hex,
            storage: account,
            key: role.key,
            writes: role.writes,
            write,
            started_at: now,
            servers,
            signer: signer.as_nostr_signer(),
            transport: self.blossom_http_transport.clone(),
            allow_loopback_http: self.app.allow_loopback_blob_endpoints(),
        }))
    }

    /// Publish the pointer a pass built, while this device still writes
    /// under its key, and schedule the next pass. A pass that failed, or
    /// whose pointer no relay accepted, waits longer each time; its run is
    /// published again by the next pass. Returns the kind it logged for a
    /// pass that did not settle.
    pub(crate) async fn finish_backup_pass(
        &mut self,
        outcome: BackupPassOutcome,
    ) -> Option<&'static str> {
        let BackupPassOutcome { key, result } = outcome;
        let settled = match result {
            Ok(report) => self.settle_backup_pass(&key, report).await,
            Err(error) => Err(error),
        };
        let failure_kind = settled.as_ref().err().map(AppError::privacy_safe_kind);
        let Ok(storage) = self.app.account_storage(&self.state.label) else {
            return failure_kind;
        };
        let storage = storage.app_storage();
        let schedule = match settled {
            Ok(next_pass_at) => BackupSchedule {
                next_pass_at,
                failed_passes: 0,
            },
            Err(error) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "finish_backup_pass",
                    error_kind = error.privacy_safe_kind(),
                    "backup pass did not settle; retrying later"
                );
                let failed_passes = storage
                    .backup_schedule()
                    .map(|schedule| schedule.failed_passes)
                    .unwrap_or_default();
                BackupSchedule {
                    next_pass_at: pass_retry_at(self.wall_now_seconds(), failed_passes),
                    failed_passes: failed_passes.saturating_add(1),
                }
            }
        };
        let _ = storage.schedule_backup_pass(schedule);
        failure_kind
    }

    /// Publish `report`'s pointer, or decide on a takeover; when the next
    /// pass is due.
    async fn settle_backup_pass(
        &mut self,
        key: &[u8],
        report: PassReport,
    ) -> Result<u64, AppError> {
        let now = self.wall_now_seconds();
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let role = self.backup_role()?.filter(|role| role.key == key);
        if let Some(pointer) = report.pointer {
            // New words, backups turned off or another writer since the
            // pass began: the pointer never goes out.
            if !role.as_ref().is_some_and(|role| role.writes) {
                storage.abandon_backup_run(&pointer.run, now, now + DELETE_AFTER_SECS)?;
                return Ok(now);
            }
            if !self
                .publish_backup_pointer(key, pointer.content, pointer.replaces)
                .await?
            {
                return Err(backup_error("backup_pointer_refused"));
            }
            storage.finish_backup_run(&pointer.run)?;
            return Ok(pointer.written_at.saturating_add(BACKUP_INTERVAL_SECS));
        }
        if role.as_ref().is_some_and(|role| role.writes) {
            // Due a day after the newest backup. A writer that could not
            // write one waits a day too, rather than asking relays each
            // minute.
            let due = report
                .newest
                .map_or(0, |at| at.saturating_add(BACKUP_INTERVAL_SECS));
            return Ok(if due > now {
                due
            } else {
                now.saturating_add(BACKUP_INTERVAL_SECS)
            });
        }
        if role.is_some() {
            self.take_over_a_quiet_writer(key, report.newest, now)
                .await?;
        }
        Ok(now.saturating_add(BACKUP_INTERVAL_SECS))
    }

    /// Sign the pointer with `content`, later than the one it `replaces`
    /// (NIP-01 keeps the newer), and publish it to the account's relays.
    /// Whether a relay accepted it; the others get it later. A publish that
    /// failed is refused, as `EventTooLarge` when every relay refused it for
    /// size.
    async fn publish_backup_pointer(
        &self,
        key: &[u8],
        content: String,
        replaces: u64,
    ) -> Result<bool, AppError> {
        let summary = self.app.account_home().account(&self.state.label)?;
        let signer = self
            .app
            .account_signer_for_summary(&summary)?
            .as_nostr_signer();
        let endpoints = self.app.backup_pointer_endpoints(&summary.account_id_hex);
        let now = self.wall_now_seconds();
        let created_at = now.max(replaces.saturating_add(1));
        let max_created_at = now.saturating_add(MAX_POINTER_FUTURE_SKEW_SECS);
        let event = self
            .app
            .sign_replaceable_identity_event_bounded(
                &self.state.label,
                signer.clone(),
                &NostrTransportEvent::new_unsigned_at(
                    summary.account_id_hex.clone(),
                    KIND_BACKUP_POINTER,
                    vec![vec!["d".to_owned(), backup_address(key)?]],
                    content,
                    created_at,
                ),
                max_created_at,
                |skewed_created_at| {
                    pointer_skew_error(now, skewed_created_at, "publish_backup_pointer")
                },
            )
            .await?;
        let relay_client = self
            .app
            .relay_client_for_account_id(&summary.account_id_hex, signer);
        let outcome = match relay_client.publish_event(&endpoints, &event, 1).await {
            Ok(outcome) => outcome,
            // No host sees a pass: a size refusal by every relay is logged as
            // one and retried like any refused pointer (mdk#2334).
            Err(error) => {
                return Err(AppError::account_publish_failure(&error, || {
                    backup_error("backup_pointer_refused")
                }));
            }
        };
        let accepted = !outcome.accepted.is_empty();
        let mut completion = QuorumCancelledDelivery::new(
            relay_client,
            MemberId::new(hex::decode(&summary.account_id_hex)?),
        );
        completion.add(&event, &endpoints, &outcome);
        self.app.spawn_quorum_cancelled_delivery(completion);
        Ok(accepted)
    }

    /// Take over writing when the roster's writer under `key` listed
    /// nothing, by the newest backup listed at `newest`, for a week since
    /// this device first saw it named.
    async fn take_over_a_quiet_writer(
        &mut self,
        key: &[u8],
        newest: Option<u64>,
        now: u64,
    ) -> Result<(), AppError> {
        let Some((group_id, roster)) = self.trusted_device_roster()? else {
            return Ok(());
        };
        let entry = roster.account;
        let (Some(read_key), Some(writer)) = (&entry.recovery_public_key, entry.backup_writer)
        else {
            return Ok(());
        };
        if read_key != key || writer == self.own_slot()? {
            return Ok(());
        }
        let seen = self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .note_backup_writer(key, &writer, now)?;
        if now
            >= newest
                .unwrap_or(0)
                .max(seen)
                .saturating_add(TAKEOVER_AFTER_SECS)
        {
            self.take_over_backups(&group_id, entry).await?;
        }
        Ok(())
    }

    /// Take over writing the account's backups at once when the roster's
    /// writer has left the roster or is leaving, and note the writer it
    /// names, for the quiet-writer check a pass makes.
    pub(crate) async fn drive_backup_takeover(&mut self) {
        if let Err(error) = self.take_over_from_a_gone_writer().await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "drive_backup_takeover",
                error_kind = error.privacy_safe_kind(),
                "backup takeover not settled; retrying later"
            );
        }
    }

    async fn take_over_from_a_gone_writer(&mut self) -> Result<(), AppError> {
        if !self.app.device_groups_enabled() {
            return Ok(());
        }
        let Some((group_id, roster)) = self.trusted_device_roster()? else {
            return Ok(());
        };
        let entry = roster.account.clone();
        let Some(key) = &entry.recovery_public_key else {
            return Ok(());
        };
        let writer = entry.backup_writer;
        // Noted even when this device writes, so a writer named again
        // after it gets a fresh week.
        if let Some(writer) = writer {
            self.app
                .account_storage(&self.state.label)?
                .app_storage()
                .note_backup_writer(key, &writer, self.wall_now_seconds())?;
        }
        if writer == Some(self.own_slot()?) {
            return Ok(());
        }
        let gone = writer.is_none_or(|writer| {
            roster.devices.get(&writer).is_none_or(|device| {
                matches!(
                    device.status,
                    DeviceStatusV1::Leaving | DeviceStatusV1::Moved
                )
            })
        });
        if gone {
            self.take_over_backups(&group_id, entry).await?;
        }
        Ok(())
    }

    /// Commit this device as the backup writer over `read`, the account
    /// entry it read. Nothing goes out while the device group cannot take a
    /// commit from this device, or once the entry changed: of concurrent
    /// takeovers, the roster's compare-and-set keeps one.
    async fn take_over_backups(
        &mut self,
        group_id: &GroupId,
        read: AccountEntryV1,
    ) -> Result<(), AppError> {
        let held = self.epoch_gap_held_groups()?;
        if !self.runtime.device_group_takes_commit(group_id, &held)? {
            return Ok(());
        }
        let own = self.own_slot()?;
        let edit = self
            .runtime
            .edit_roster_account_entry(group_id, &held, |entry| {
                if *entry == read {
                    entry.backup_writer = Some(own);
                }
            })
            .await?;
        if let DeviceRosterEdit::Committed(effects) = edit
            && let Err(error) = self
                .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                .await
        {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "take_over_backups",
                error_kind = error.privacy_safe_kind(),
                "backup takeover not confirmed; the runtime retries it"
            );
        }
        Ok(())
    }

    /// Run every due backup pass in place, as the account worker does off
    /// it, and return the kind logged for a pass that did not settle. Test
    /// support only.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) async fn drive_backup_pass(&mut self) -> Option<&'static str> {
        let Ok(Some(pass)) = self.prepare_backup_pass() else {
            return None;
        };
        let outcome = pass.run().await;
        self.finish_backup_pass(outcome).await
    }

    /// [`Self::drive_backup_pass`] with the pass's Blossom and pointer requests
    /// signed by what `signer` makes of the account's signer. Test support only.
    #[cfg(all(test, feature = "test-policy-overrides"))]
    pub(crate) async fn drive_backup_pass_signed_by(
        &mut self,
        signer: impl FnOnce(Arc<dyn MarmotNostrSigner>) -> Arc<dyn MarmotNostrSigner>,
    ) -> Option<&'static str> {
        let Ok(Some(mut pass)) = self.prepare_backup_pass() else {
            return None;
        };
        pass.signer = signer(pass.signer.clone());
        let outcome = pass.run().await;
        self.finish_backup_pass(outcome).await
    }
}
