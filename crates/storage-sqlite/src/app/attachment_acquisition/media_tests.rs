#[cfg(test)]
use crate::SqliteAccountStorage;
use std::io::{Cursor, Read};

use media_store::{FileState, MEDIA_DIRECTORY, MediaError, MediaStore, PublishOutcome};

use super::*;
use crate::{AttachmentHistoryEntry, SqliteMediaCatalog, StoredAppEvent};

const GROUP: &str = "abababababababababababababababab";
const NOW: u64 = 1_000;
const LEASE: u64 = 1_000_000;

struct Fixture {
    _dir: tempfile::TempDir,
    store: SqliteAccountStorage,
    media: MediaStore<SqliteMediaCatalog>,
}

fn body() -> Vec<u8> {
    (0..150_000_u32).map(|i| (i * 13 + i / 97) as u8).collect()
}

fn digest(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

impl Fixture {
    /// An in-memory account database beside a media store in a temporary
    /// directory: no test here reopens the database or reads its file.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
                [GROUP],
            )
            .unwrap();
        let media = MediaStore::new(
            dir.path().join(MEDIA_DIRECTORY),
            SqliteMediaCatalog::new(store.app_storage()),
        );
        Self {
            _dir: dir,
            store,
            media,
        }
    }

    fn entry(message: &str, plaintext: &[u8]) -> (StoredAppEvent, AttachmentHistoryEntry) {
        let tag = vec![
            "imeta".to_owned(),
            "m application/octet-stream".to_owned(),
            format!("x {}", hex::encode(digest(plaintext))),
        ];
        let event = StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: message.into(),
            source_message_id_hex: Some(message.into()),
            source_epoch: Some(1),
            direction: "received".into(),
            sender: "author".into(),
            plaintext: String::new(),
            kind: 9,
            tags: vec![tag.clone()],
            recorded_at: NOW,
            received_at: NOW,
            origin_commit_id: None,
            moderation_grant: false,
        };
        let entry = AttachmentHistoryEntry {
            reaction_artwork: false,
            emoji_tags: Vec::new(),
            message_id_hex: message.into(),
            attachment_index: 0,
            source_message_id_hex: message.into(),
            source_epoch: Some(1),
            sender: "author".into(),
            timeline_at: NOW,
            received_at: NOW,
            slot: serde_json::to_value(&tag).unwrap(),
        };
        (event, entry)
    }

    /// A recorded message with one attachment whose download is claimed.
    fn claimed(&self, message: &str, plaintext: &[u8]) -> AttachmentAcquisition {
        let entry = self.recorded(message, plaintext, NOW);
        self.claim(GROUP, &entry, plaintext)
    }

    fn claim(
        &self,
        group: &str,
        entry: &AttachmentHistoryEntry,
        plaintext: &[u8],
    ) -> AttachmentAcquisition {
        let app = self.store.app_storage();
        let AttachmentDemand::Requested(reference) = app
            .request_attachment_acquisition(group, entry, digest(plaintext), NOW)
            .unwrap()
        else {
            panic!("attachment was not requested");
        };
        app.claim_attachment_acquisition(&reference, NOW, LEASE)
            .unwrap()
            .unwrap()
    }

    fn try_publish(
        &self,
        job: &AttachmentAcquisition,
        body: &mut dyn Read,
        len: u64,
    ) -> Result<PublishOutcome, MediaError> {
        self.media.publish(
            &self
                .store
                .app_storage()
                .attachment_publication(job, &|| NOW),
            Category::Retained,
            body,
            len,
            job.plaintext_digest().unwrap(),
            NOW,
            &|| false,
        )
    }

    fn publish(&self, job: &AttachmentAcquisition, plaintext: &[u8]) -> PublishOutcome {
        self.try_publish(job, &mut Cursor::new(plaintext), plaintext.len() as u64)
            .unwrap()
    }

    #[track_caller]
    fn publish_new(&self, job: &AttachmentAcquisition, plaintext: &[u8]) -> FileId {
        let PublishOutcome::Published(id) = self.publish(job, plaintext) else {
            panic!("expected a newly published file");
        };
        id
    }

    /// Reads the whole retained body the way the runtime does: locate it in
    /// the database, then read a media file through the store.
    fn read(&self, job: &AttachmentAcquisition) -> Option<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let window = match self
                .store
                .app_storage()
                .retained_attachment_read(
                    &job.reference,
                    NOW,
                    body.len() as u64,
                    MAX_ATTACHMENT_LOCAL_READ_BYTES,
                )
                .unwrap()?
            {
                RetainedAttachmentRead::Bytes(bytes) => bytes.to_vec(),
                RetainedAttachmentRead::MediaFile(id) => {
                    let mut window = vec![0; MAX_ATTACHMENT_LOCAL_READ_BYTES];
                    let read = self
                        .media
                        .read_at(&id, body.len() as u64, &mut window)
                        .unwrap()?;
                    window.truncate(read);
                    window
                }
            };
            if window.is_empty() {
                return Some(body);
            }
            body.extend_from_slice(&window);
        }
    }

    fn sweep(&self) {
        while !self.media.sweep(64).unwrap().complete {}
    }

    fn count(&self, table: &str) -> i64 {
        self.store
            .lock()
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    fn media_files_on_disk(&self) -> usize {
        let root = self._dir.path().join(MEDIA_DIRECTORY);
        let Ok(shards) = std::fs::read_dir(root) else {
            return 0;
        };
        shards
            .map(|shard| std::fs::read_dir(shard.unwrap().path()).unwrap().count())
            .sum()
    }
}

#[test]
fn downloaded_bodies_are_retained_as_media_files_not_database_rows() {
    let fixture = Fixture::new();
    // An exhausted legacy retained-byte budget does not gate media publication.
    fixture
        .store
        .lock()
        .unwrap()
        .execute(
            "UPDATE attachment_retention_usage SET byte_count=?1 WHERE id=1",
            [i64::MAX / 2],
        )
        .unwrap();
    let app = fixture.store.app_storage();
    let content = body();
    let message = "1".repeat(64);
    let job = fixture.claimed(&message, &content);
    fixture.publish_new(&job, &content);
    assert_eq!(fixture.read(&job).unwrap(), content);

    // No body, chunk or file-import row: only the key and the reference.
    assert_eq!(fixture.count("retained_attachment_bytes"), 0);
    assert_eq!(fixture.count("retained_attachment_chunks"), 0);
    assert_eq!(fixture.count("media_files"), 1);
    assert_eq!(fixture.count("media_file_refs"), 1);
    assert_eq!(fixture.media_files_on_disk(), 1);
    // The database-only read refuses a media body instead of hiding it.
    let refused = app.read_retained_attachment(&job.reference, NOW, 0, 16);
    assert!(
        matches!(&refused, Err(StorageError::Backend(message))
            if message == "retained attachment is a media file; read it through the media store"),
        "{refused:?}"
    );

    let status = app
        .attachment_acquisition_status(&job.reference)
        .unwrap()
        .unwrap();
    assert_eq!(status.state, AttachmentAcquisitionState::Ready);
    assert_eq!(status.byte_count, content.len() as u64);
    let asset = app
        .retained_attachment_asset(GROUP, &message, &message, 0, NOW)
        .unwrap()
        .unwrap();
    assert_eq!(asset.byte_count, content.len() as u64);
    let transfer = app
        .attachment_transfer_status(GROUP, &message, &message, 0, NOW, false)
        .unwrap()
        .unwrap();
    assert_eq!(transfer.state, AttachmentTransferState::Ready);
    // A retained media body is not "previously acquired": no re-download.
    assert!(
        !app.explicitly_retry_attachment(&job.reference, NOW)
            .unwrap()
    );
}

#[test]
fn a_body_that_fails_its_digest_is_invalid_and_leaves_nothing() {
    let fixture = Fixture::new();
    let content = body();
    let job = fixture.claimed(&"3".repeat(64), &content);
    let mut wrong = content;
    wrong[7] ^= 1;
    let result = fixture.try_publish(&job, &mut Cursor::new(&wrong), wrong.len() as u64);
    assert_eq!(
        result,
        Err(MediaError::InvalidBody("media body digest mismatch"))
    );
    assert_eq!(fixture.count("media_files"), 0);
    assert_eq!(fixture.media_files_on_disk(), 0);
}

#[test]
fn removal_during_the_write_supersedes_publication_and_keeps_nothing() {
    let fixture = Fixture::new();
    let content = body();
    let message = "4".repeat(64);
    let job = fixture.claimed(&message, &content);

    struct RemoveMidway<'a>(&'a Fixture, &'a str, Cursor<&'a [u8]>);
    impl Read for RemoveMidway<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.2.position() == 0 {
                assert!(
                    self.0
                        .store
                        .app_storage()
                        .remove_local_attachment(GROUP, self.1, 0)
                        .unwrap()
                );
            }
            let len = out.len().min(10_000);
            self.2.read(&mut out[..len])
        }
    }
    let result = fixture
        .try_publish(
            &job,
            &mut RemoveMidway(&fixture, &message, Cursor::new(&content)),
            content.len() as u64,
        )
        .unwrap();
    assert_eq!(result, PublishOutcome::Superseded);
    assert_eq!(fixture.count("media_files"), 0);
    assert_eq!(fixture.media_files_on_disk(), 0);
}

#[test]
fn checkpoint_target_keeps_exact_identity_and_refreshes_progress_expiry() {
    use media_store::CheckpointTarget;
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let job = fixture.claimed(&"a".repeat(64), b"checkpoint body");
    let identity = AttachmentPartialIdentity {
        ciphertext_digest: [1; 32],
        locator_digest: [2; 32],
        etag: "\"v1\"".into(),
        total: 10,
    };
    let target = app.attachment_checkpoint(&job, identity.clone(), || NOW);
    assert!(fixture.media.checkpoint_append(&target, 0, b"abc").unwrap());
    let (wire, received) = target.current().unwrap().unwrap();
    assert_eq!(received, 3);
    for field in ["ciphertext", "locator", "etag", "total"] {
        let mut changed = identity.clone();
        match field {
            "ciphertext" => changed.ciphertext_digest = [3; 32],
            "locator" => changed.locator_digest = [4; 32],
            "etag" => changed.etag = "\"v2\"".into(),
            "total" => changed.total = 11,
            _ => unreachable!(),
        }
        assert_eq!(
            app.attachment_checkpoint(&job, changed, || NOW)
                .current()
                .unwrap(),
            None,
            "{field}"
        );
        assert_eq!(
            target.current().unwrap(),
            Some((wire, 3)),
            "a mismatch is read-only"
        );
    }
    for expected in [Some(([3; 32], [2; 32])), Some(([1; 32], [4; 32]))] {
        let mismatch = app.attachment_checkpoint_matching(&job, expected, || NOW);
        assert_eq!(mismatch.current().unwrap(), None);
        assert_eq!(mismatch.clear().unwrap(), None);
        assert_eq!(target.current().unwrap(), Some((wire, 3)));
    }
    assert_eq!(
        app.attachment_checkpoint_matching(&job, None, || NOW)
            .current()
            .unwrap(),
        Some((wire, 3))
    );
    let matching = app.attachment_checkpoint_matching(&job, Some(([1; 32], [2; 32])), || NOW);
    assert_eq!(matching.current().unwrap(), Some((wire, 3)));
    assert!(matching.begin().unwrap().is_none());
    assert!(!fixture.media.checkpoint_append(&matching, 3, b"d").unwrap());
    assert_eq!(target.current().unwrap(), Some((wire, 3)));
    let progress = app.attachment_checkpoint(&job, identity.clone(), || NOW + 12 * 60 * 60);
    assert!(
        fixture
            .media
            .checkpoint_append(&progress, 3, b"def")
            .unwrap()
    );
    let restored = app.attachment_checkpoint(&job, identity, || NOW + 24 * 60 * 60 + 1);
    assert_eq!(
        restored.current().unwrap(),
        Some((wire, 6)),
        "progress refreshes the old idle deadline"
    );
    assert_eq!(restored.clear().unwrap(), Some(wire));
    assert_eq!(restored.current().unwrap(), None);
}

#[test]
fn identical_content_is_attached_without_downloading_and_released_by_the_last_removal() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let content = body();
    let first_message = "5".repeat(64);
    let second_message = "6".repeat(64);
    let first = fixture.claimed(&first_message, &content);
    let attach_existing = |job: &AttachmentAcquisition| {
        fixture
            .media
            .attach_existing(
                &app.attachment_publication(job, &|| NOW),
                Category::Retained,
                &job.plaintext_digest().unwrap(),
            )
            .unwrap()
    };
    // No ready file holds the digest yet: the worker downloads as usual.
    assert_eq!(attach_existing(&first), None);
    let id = fixture.publish_new(&first, &content);

    // The check a worker makes before downloading.
    let second = fixture.claimed(&second_message, &content);
    assert_eq!(attach_existing(&second), Some(PublishOutcome::Existing(id)));
    assert_eq!(fixture.read(&second).unwrap(), content);
    assert_eq!(fixture.media_files_on_disk(), 1);

    // Removing one slot keeps the shared file and releases nothing; the last
    // removal deletes the key and reports the file once, and the sweep
    // unlinks it.
    assert_eq!(
        app.remove_attachment_reference_releasing(&first.reference)
            .unwrap(),
        Some(vec![])
    );
    assert_eq!(fixture.read(&second).unwrap(), content);
    assert_eq!(
        app.remove_attachment_reference_releasing(&second.reference)
            .unwrap(),
        Some(vec![id])
    );
    assert_eq!(
        app.remove_attachment_reference_releasing(&second.reference)
            .unwrap(),
        None,
        "nothing left to remove"
    );
    assert_eq!(fixture.count("media_files"), 0);
    fixture.sweep();
    assert_eq!(fixture.media_files_on_disk(), 0);
}

#[test]
fn legacy_database_bodies_stay_readable_beside_media_files() {
    let fixture = Fixture::new();
    let content = body();
    let legacy = fixture.claim_legacy(&"8".repeat(64), &content);
    let mut other = content.clone();
    other[0] ^= 1;
    let media = fixture.claimed(&"9".repeat(64), &other);
    fixture.publish_new(&media, &other);
    assert_eq!(fixture.read(&legacy).unwrap(), content);
    assert_eq!(fixture.read(&media).unwrap(), other);
    // A body smaller than one staging chunk is kept in its row, not chunked.
    let small = sized(4_000, 4);
    let in_row = fixture.claim_legacy(&"7".repeat(64), &small);
    assert_eq!(fixture.read(&in_row).unwrap(), small);
}

// Manage storage (mdk#2314 step 5) across both layouts.

const OTHER_GROUP: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

impl Fixture {
    /// A claimed download for `message` in `group`, received at `received`.
    fn claimed_in(
        &self,
        group: &str,
        message: &str,
        plaintext: &[u8],
        received: u64,
    ) -> AttachmentAcquisition {
        self.store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)
                 ON CONFLICT DO NOTHING",
                [group],
            )
            .unwrap();
        let (mut event, mut entry) = Self::entry(message, plaintext);
        event.group_id_hex = group.into();
        event.received_at = received;
        entry.received_at = received;
        self.store.app_storage().record_app_event(&event).unwrap();
        self.claim(group, &entry, plaintext)
    }

    fn claim_legacy(&self, message: &str, plaintext: &[u8]) -> AttachmentAcquisition {
        let job = self.claimed(message, plaintext);
        self.legacy(&job, plaintext);
        job
    }

    /// Retains `plaintext` in the legacy database layout.
    fn legacy(&self, job: &AttachmentAcquisition, plaintext: &[u8]) {
        assert_eq!(
            self.store
                .app_storage()
                .complete_attachment_acquisition(job, plaintext, NOW, u64::MAX / 2)
                .unwrap(),
            AttachmentPublishResult::Published
        );
    }
}

fn sized(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

/// Usage counts media-store files once and legacy bodies by the database
/// counter; listings order chats and attachments by bytes and page.
#[test]
fn storage_usage_and_listings_cover_both_layouts() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let big = sized(90_000, 1);
    let mid = sized(40_000, 2);
    let small = sized(5_000, 3);
    let first = fixture.claimed_in(GROUP, &"a".repeat(64), &big, NOW);
    fixture.publish_new(&first, &big);
    let twin = fixture.claimed_in(OTHER_GROUP, &"b".repeat(64), &big, NOW);
    assert!(matches!(
        fixture.publish(&twin, &big),
        PublishOutcome::Existing(_)
    ));
    let legacy = fixture.claimed_in(OTHER_GROUP, &"c".repeat(64), &mid, NOW);
    fixture.legacy(&legacy, &mid);
    let tiny = fixture.claimed_in(GROUP, &"d".repeat(64), &small, NOW);
    fixture.publish_new(&tiny, &small);

    let usage = app.attachment_storage_usage(NOW).unwrap();
    assert_eq!(
        usage.media_bytes,
        (big.len() + small.len()) as u64,
        "shared content counted once"
    );
    assert_eq!(usage.legacy_bytes, mid.len() as u64);
    assert_eq!(usage.attachment_count, 4);
    assert!(usage.database_bytes > 0);

    // Shared content counts in each chat that holds it.
    let chats = app.attachment_storage_by_chat(NOW, None, 8).unwrap();
    assert_eq!(
        chats
            .iter()
            .map(|chat| (
                chat.group_id_hex.as_str(),
                chat.bytes,
                chat.attachment_count
            ))
            .collect::<Vec<_>>(),
        vec![
            (OTHER_GROUP, (big.len() + mid.len()) as u64, 2),
            (GROUP, (big.len() + small.len()) as u64, 2),
        ]
    );
    let first_page = app.attachment_storage_by_chat(NOW, None, 1).unwrap();
    let rest = app
        .attachment_storage_by_chat(NOW, Some(&first_page[0].cursor()), 8)
        .unwrap();
    assert_eq!([first_page, rest].concat(), chats);

    let largest = app
        .largest_retained_attachments(NOW, None, None, 8)
        .unwrap();
    assert_eq!(
        largest
            .iter()
            .map(|entry| entry.byte_count)
            .collect::<Vec<_>>(),
        vec![
            big.len() as u64,
            big.len() as u64,
            mid.len() as u64,
            small.len() as u64
        ]
    );
    let mut paged = Vec::new();
    let mut after = None;
    loop {
        let page = app
            .largest_retained_attachments(NOW, None, after.as_ref(), 1)
            .unwrap();
        let Some(last) = page.last() else { break };
        after = Some(last.cursor());
        paged.extend(page);
    }
    assert_eq!(paged, largest);
    let in_group = app
        .largest_retained_attachments(NOW, Some(GROUP), None, 8)
        .unwrap();
    assert_eq!(in_group.len(), 2);
    assert!(in_group.iter().all(|entry| entry.group_id_hex == GROUP));
    let page_limit = |result: StorageResult<()>| {
        matches!(&result, Err(StorageError::Backend(message))
            if message == "invalid attachment storage page limit")
    };
    assert!(page_limit(
        app.largest_retained_attachments(NOW, None, None, 0)
            .map(drop)
    ));
    assert!(page_limit(
        app.attachment_storage_by_chat(NOW, None, 257).map(drop)
    ));
}

/// Bulk removal is explicit Remove: suppression recorded, bodies of both
/// layouts gone, released media files reported for an immediate unlink, and
/// a file another attachment still shares kept.
#[test]
fn bulk_removal_releases_files_and_respects_its_filters() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let shared = sized(60_000, 4);
    let old_media = fixture.claimed_in(GROUP, &"e".repeat(64), &shared, 100);
    let shared_id = fixture.publish_new(&old_media, &shared);
    let new_twin = fixture.claimed_in(OTHER_GROUP, &"f".repeat(64), &shared, 5_000);
    assert!(matches!(
        fixture.publish(&new_twin, &shared),
        PublishOutcome::Existing(_)
    ));
    let own = sized(20_000, 5);
    let old_own = fixture.claimed_in(GROUP, &"1".repeat(64), &own, 200);
    let own_id = fixture.publish_new(&old_own, &own);
    let legacy_body = sized(10_000, 6);
    let old_legacy = fixture.claimed_in(GROUP, &"2".repeat(64), &legacy_body, 300);
    fixture.legacy(&old_legacy, &legacy_body);
    let recent = sized(7_000, 7);
    let recent_job = fixture.claimed_in(GROUP, &"3".repeat(64), &recent, 9_000);
    fixture.publish_new(&recent_job, &recent);

    // Received before 1,000 across the account: the three old attachments.
    let removal = app
        .remove_retained_attachments(NOW, None, Some(1_000))
        .unwrap();
    assert_eq!(removal.removed, 3);
    assert!(!removal.more);
    assert_eq!(
        removal.released_files,
        vec![own_id],
        "the shared file is still held"
    );
    assert_eq!(app.attachment_storage_usage(NOW).unwrap().legacy_bytes, 0);
    for job in [&old_media, &old_own, &old_legacy] {
        assert!(fixture.read(job).is_none());
    }
    assert_eq!(fixture.read(&new_twin).unwrap(), shared);
    assert_eq!(fixture.read(&recent_job).unwrap(), recent);
    let suppressed = fixture.count("attachment_removal_suppression");
    assert_eq!(suppressed, 3);
    for job in [&old_media, &old_own, &old_legacy] {
        assert_eq!(
            fixture.reason(GROUP, &job.message_id_hex),
            Some(0),
            "removed attachments show as removed by you"
        );
    }
    fixture.media.unlink_released(&removal.released_files);
    assert!(
        !fixture.media.path(&own_id).exists(),
        "unlinked at once, not at the sweep"
    );
    assert!(fixture.media.path(&shared_id).exists());

    // One chat: its last holder releases the shared file.
    let chat = app
        .remove_retained_attachments(NOW, Some(OTHER_GROUP), None)
        .unwrap();
    assert_eq!(
        (chat.removed, chat.released_files.clone()),
        (1, vec![shared_id])
    );
    assert_eq!(
        fixture.read(&recent_job).unwrap(),
        recent,
        "other chats untouched"
    );
    assert_eq!(
        app.remove_retained_attachments(NOW, Some(OTHER_GROUP), None)
            .unwrap(),
        AttachmentRemoval::default()
    );
}

/// A file two attachments of one chat share counts once in that chat, while
/// two distinct files of equal length both count.
#[test]
fn a_chat_counts_each_stored_file_once() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let shared = sized(50_000, 10);
    let first = fixture.claimed_in(GROUP, &"5".repeat(64), &shared, NOW);
    fixture.publish_new(&first, &shared);
    let second = fixture.claimed_in(GROUP, &"6".repeat(64), &shared, NOW);
    assert!(matches!(
        fixture.publish(&second, &shared),
        PublishOutcome::Existing(_)
    ));
    let same_len_a = sized(30_000, 11);
    let same_len_b = sized(30_000, 12);
    let a = fixture.claimed_in(GROUP, &"7".repeat(64), &same_len_a, NOW);
    fixture.publish_new(&a, &same_len_a);
    let b = fixture.claimed_in(GROUP, &"8".repeat(64), &same_len_b, NOW);
    fixture.publish_new(&b, &same_len_b);
    let chats = app.attachment_storage_by_chat(NOW, None, 8).unwrap();
    assert_eq!(chats.len(), 1);
    assert_eq!(
        chats[0].bytes,
        (shared.len() + same_len_a.len() + same_len_b.len()) as u64,
        "the shared file once, both equal-length files"
    );
    assert_eq!(chats[0].attachment_count, 4);
    assert_eq!(
        app.attachment_storage_usage(NOW).unwrap().media_bytes,
        chats[0].bytes
    );
}

/// An age bound past SQLite's integer range removes every received time,
/// including the largest storable one; a bound at that value does not.
#[test]
fn an_age_bound_past_the_integer_range_removes_everything() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let content = sized(4_000, 13);
    let job = fixture.claimed_in(GROUP, &"9".repeat(64), &content, i64::MAX as u64);
    fixture.publish_new(&job, &content);
    assert_eq!(
        app.remove_retained_attachments(NOW, None, Some(i64::MAX as u64))
            .unwrap()
            .removed,
        0,
        "received at the bound is not before it"
    );
    assert_eq!(
        app.remove_retained_attachments(NOW, None, Some(u64::MAX))
            .unwrap()
            .removed,
        1
    );
}

// Moving legacy bodies into the media store (mdk#2314 step 6).

impl Fixture {
    /// Moves `body` into the store the way the runtime batch does, without
    /// its disk admission or the row drop.
    fn migrate(&self, body: &LegacyAttachmentBody) -> Result<PublishOutcome, MediaError> {
        let app = self.store.app_storage();
        self.migrate_from(body, &mut app.legacy_attachment_reader(body))
    }

    fn migrate_from(
        &self,
        body: &LegacyAttachmentBody,
        reader: &mut dyn Read,
    ) -> Result<PublishOutcome, MediaError> {
        let app = self.store.app_storage();
        self.media.publish(
            &app.legacy_attachment_publication(body),
            Category::Retained,
            reader,
            body.byte_len(),
            body.digest().unwrap(),
            NOW,
            &|| false,
        )
    }

    fn legacy_bodies(&self) -> Vec<LegacyAttachmentBody> {
        self.store
            .app_storage()
            .legacy_attachment_bodies(ATTACHMENT_ACQUISITION_BATCH_LIMIT)
            .unwrap()
    }

    /// Lets a test damage completed chunks, which triggers otherwise forbid.
    fn unlock_chunks(&self) {
        self.store
            .lock()
            .unwrap()
            .execute_batch(
                "DROP TRIGGER attachment_file_chunk_update_immutable;
                 DROP TRIGGER attachment_file_chunk_delete_immutable;",
            )
            .unwrap();
    }
}

/// Inline and chunked legacy bodies move into store files smallest first,
/// stay readable, and leave no rows or counted bytes behind.
#[test]
fn legacy_bodies_move_into_the_media_store_smallest_first() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let large = sized(200_000, 1);
    let small = sized(1_000, 2);
    let chunked = fixture.claim_legacy(&"a".repeat(64), &large);
    let inline = fixture.claim_legacy(&"b".repeat(64), &small);
    assert_eq!(fixture.count("retained_attachment_files"), 1);
    assert_eq!(app.legacy_attachment_bytes().unwrap(), 201_000);
    assert_eq!(
        app.attachment_storage_usage(NOW).unwrap().migration,
        AttachmentMigrationState::Running {
            remaining_bytes: 201_000
        }
    );

    let bodies = fixture.legacy_bodies();
    assert_eq!(
        bodies
            .iter()
            .map(|body| body.byte_len())
            .collect::<Vec<_>>(),
        vec![1_000, 200_000]
    );
    for body in &bodies {
        assert!(body.media_file().is_none());
        assert!(matches!(
            fixture.migrate(body).unwrap(),
            PublishOutcome::Published(_)
        ));
        assert!(app.drop_migrated_legacy_body(body).unwrap());
    }

    assert!(fixture.legacy_bodies().is_empty());
    let usage = app.attachment_storage_usage(NOW).unwrap();
    assert_eq!(usage.migration, AttachmentMigrationState::NotNeeded);
    assert_eq!((usage.legacy_bytes, usage.media_bytes), (0, 201_000));
    for table in [
        "retained_attachment_bytes",
        "retained_attachment_files",
        "retained_attachment_chunks",
        "attachment_chunk_bodies",
    ] {
        assert_eq!(fixture.count(table), 0, "{table}");
    }
    assert_eq!(fixture.media_files_on_disk(), 2);
    assert_eq!(fixture.read(&chunked).unwrap(), large);
    assert_eq!(fixture.read(&inline).unwrap(), small);
}

/// The drop waits for a ready file. A crash after the publish and before the
/// drop leaves both copies: reads use the file, and the next batch sees it
/// and only drops the rows.
#[test]
fn an_interrupted_move_reads_the_file_and_then_only_drops_the_rows() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let content = sized(90_000, 3);
    let job = fixture.claim_legacy(&"c".repeat(64), &content);
    // The drop is fenced on a ready file: rows whose move never published
    // stay.
    assert!(
        !app.drop_migrated_legacy_body(&fixture.legacy_bodies()[0])
            .unwrap()
    );
    assert_eq!(fixture.read(&job).unwrap(), content);
    let PublishOutcome::Published(id) = fixture.migrate(&fixture.legacy_bodies()[0]).unwrap()
    else {
        panic!("not published");
    };

    let bodies = fixture.legacy_bodies();
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0].media_file(), Some(id));
    assert!(matches!(
        app.retained_attachment_read(&job.reference, NOW, 0, 16)
            .unwrap(),
        Some(RetainedAttachmentRead::MediaFile(read)) if read == id
    ));
    assert_eq!(fixture.read(&job).unwrap(), content);
    assert!(app.drop_migrated_legacy_body(&bodies[0]).unwrap());
    assert!(fixture.legacy_bodies().is_empty());
    assert_eq!(fixture.media_files_on_disk(), 1);
    assert_eq!(fixture.read(&job).unwrap(), content);
}

/// A legacy body that fails its digest, or whose chunks are missing, is
/// refused before anything is kept. Dropping it leaves its slot completed
/// without a body: unavailable, with download-again allowed.
#[test]
fn a_corrupt_legacy_body_is_refused_and_dropped_leaving_the_slot_unavailable() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let damaged = sized(200_000, 5);
    let truncated = sized(150_000, 6);
    let damaged_job = fixture.claim_legacy(&"e".repeat(64), &damaged);
    let truncated_job = fixture.claim_legacy(&"f".repeat(64), &truncated);
    fixture.unlock_chunks();
    let nonce = |job: &AttachmentAcquisition| -> Vec<u8> {
        fixture
            .store
            .lock()
            .unwrap()
            .query_row(
                "SELECT nonce FROM retained_attachment_files WHERE token=?1",
                [&job.reference.token],
                |row| row.get(0),
            )
            .unwrap()
    };
    let (damaged_nonce, truncated_nonce) = (nonce(&damaged_job), nonce(&truncated_job));
    let conn = fixture.store.lock().unwrap();
    conn.execute(
        "UPDATE retained_attachment_chunks SET bytes=zeroblob(length(bytes))
         WHERE token=?1 AND offset=0",
        [damaged_nonce],
    )
    .unwrap();
    conn.execute(
        "DELETE FROM retained_attachment_chunks WHERE token=?1
         AND offset=(SELECT max(offset) FROM retained_attachment_chunks WHERE token=?1)",
        [truncated_nonce],
    )
    .unwrap();
    drop(conn);

    let bodies = fixture.legacy_bodies();
    let [truncated_body, damaged_body] = bodies.as_slice() else {
        panic!("two legacy bodies");
    };
    assert_eq!(
        fixture.migrate(damaged_body),
        Err(MediaError::InvalidBody("media body digest mismatch"))
    );
    let mut reader = app.legacy_attachment_reader(truncated_body);
    assert!(matches!(
        fixture.migrate_from(truncated_body, &mut reader),
        Err(MediaError::Io(_))
    ));
    assert!(reader.body_invalid());
    fixture.sweep();
    assert_eq!(fixture.media_files_on_disk(), 0);
    assert_eq!(fixture.count("media_files"), 0);

    for body in [truncated_body, damaged_body] {
        assert!(app.drop_corrupt_legacy_body(body).unwrap());
    }
    assert!(fixture.legacy_bodies().is_empty());
    assert_eq!(app.retained_attachment_byte_count().unwrap(), 0);
    for job in [&damaged_job, &truncated_job] {
        assert_eq!(fixture.read(job), None);
        assert_eq!(
            app.attachment_acquisition_status(&job.reference)
                .unwrap()
                .unwrap()
                .state,
            AttachmentAcquisitionState::Ready,
            "the slot keeps its completed acquisition without a body"
        );
    }
}

/// A removal while the body streams out supersedes the move: nothing is
/// kept, and the removal's cascade takes the rows.
#[test]
fn removal_during_a_move_supersedes_it_and_keeps_nothing() {
    struct RemovingReader<'a> {
        fixture: &'a Fixture,
        inner: LegacyBodyReader,
        removed: bool,
    }
    impl Read for RemovingReader<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let read = self.inner.read(out)?;
            if !self.removed {
                self.removed = true;
                self.fixture
                    .store
                    .app_storage()
                    .remove_retained_attachments(NOW, None, None)
                    .unwrap();
            }
            Ok(read)
        }
    }
    let fixture = Fixture::new();
    let content = sized(20_000, 7);
    fixture.claim_legacy(&"1".repeat(64), &content);
    let body = fixture.legacy_bodies().remove(0);
    let mut reader = RemovingReader {
        fixture: &fixture,
        inner: fixture.store.app_storage().legacy_attachment_reader(&body),
        removed: false,
    };
    assert_eq!(
        fixture.migrate_from(&body, &mut reader),
        Ok(PublishOutcome::Superseded)
    );
    // A reader opened from the selected legacy descriptor can race that
    // removal. It refuses the stale body without classifying it as corruption.
    let mut stale = fixture.store.app_storage().legacy_attachment_reader(&body);
    assert_eq!(stale.read(&mut []).unwrap(), 0);
    let error = stale.read(&mut [0; 1]).unwrap_err();
    assert_eq!(error.to_string(), "legacy attachment read failed");
    assert!(!stale.body_invalid());
    fixture.sweep();
    assert_eq!(fixture.media_files_on_disk(), 0);
    assert!(fixture.legacy_bodies().is_empty());
}

/// A body whose content the store already holds attaches that file instead
/// of writing another copy.
#[test]
fn a_legacy_body_with_a_stored_twin_attaches_it() {
    let fixture = Fixture::new();
    let content = body();
    let media = fixture.claimed(&"2".repeat(64), &content);
    let id = fixture.publish_new(&media, &content);
    let legacy = fixture.claim_legacy(&"3".repeat(64), &content);
    let body = fixture.legacy_bodies().remove(0);
    assert_eq!(fixture.migrate(&body), Ok(PublishOutcome::Existing(id)));
    assert!(
        fixture
            .store
            .app_storage()
            .drop_migrated_legacy_body(&body)
            .unwrap()
    );
    assert_eq!(fixture.media_files_on_disk(), 1);
    assert_eq!(fixture.read(&legacy).unwrap(), content);
}

/// A chunked import still in progress and a legacy outgoing upload are not
/// legacy bodies to move: they are neither listed nor counted, and stay.
#[test]
fn unfinished_imports_and_legacy_uploads_are_left_alone() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let content = sized(1_000, 8);
    let importing = fixture.claimed(&"4".repeat(64), &content);
    {
        let conn = fixture.store.lock().unwrap();
        conn.execute_batch("INSERT INTO attachment_chunk_bodies(nonce) VALUES(x'0102030405060708090a0b0c0d0e0f10')")
            .unwrap();
        conn.execute(
            "INSERT INTO retained_attachment_bytes(token,byte_len,bytes) VALUES(?1,0,x'')",
            [&importing.reference.token],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO retained_attachment_files(token,nonce,attempt,byte_len)
             VALUES(?1,x'0102030405060708090a0b0c0d0e0f10',zeroblob(16),500000)",
            [&importing.reference.token],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO outgoing_attachment_uploads(token,group_id_hex,source_epoch,plaintext_digest,bytes,expires_at)
             VALUES(zeroblob(16),?1,1,?2,?3,?4)",
            params![GROUP, digest(&content).as_slice(), content, i64::MAX],
        )
        .unwrap();
    }
    assert!(app.retained_attachment_byte_count().unwrap() > 0);
    assert!(fixture.legacy_bodies().is_empty());
    assert_eq!(app.legacy_attachment_bytes().unwrap(), 0);
    assert_eq!(
        app.attachment_storage_usage(NOW).unwrap().migration,
        AttachmentMigrationState::NotNeeded
    );
    assert_eq!(fixture.count("retained_attachment_files"), 1);
    assert_eq!(fixture.count("outgoing_attachment_uploads"), 1);
}

// "Keep media" (mdk#2314 step 10).

const DAY: u64 = 24 * 60 * 60;

impl Fixture {
    fn status(&self, group: &str, message: &str) -> AttachmentTransferState {
        self.store
            .app_storage()
            .attachment_transfer_status(group, message, message, 0, NOW, true)
            .unwrap()
            .unwrap()
            .state
    }

    fn reason(&self, group: &str, message: &str) -> Option<i64> {
        self.store
            .lock()
            .unwrap()
            .query_row(
                "SELECT reason FROM attachment_removal_suppression
                 WHERE group_id_hex=?1 AND message_id_hex=?2",
                [group, message],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    /// Records a message with one attachment, received at `received`, and
    /// no acquisition.
    fn recorded(&self, message: &str, plaintext: &[u8], received: u64) -> AttachmentHistoryEntry {
        let (mut event, mut entry) = Self::entry(message, plaintext);
        event.received_at = received;
        entry.received_at = received;
        self.store.app_storage().record_app_event(&event).unwrap();
        entry
    }
}

/// Forever is the default and removes nothing; the setting round-trips.
#[test]
fn keep_media_defaults_to_forever_and_round_trips() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    assert_eq!(
        app.attachment_keep_media().unwrap(),
        AttachmentKeepMedia::Forever
    );
    let content = sized(8_000, 20);
    let job = fixture.claimed_in(GROUP, &"a".repeat(64), &content, 0);
    fixture.publish_new(&job, &content);
    assert_eq!(
        app.clean_attachments_past_keep_window(1_000 * DAY).unwrap(),
        AttachmentRemoval::default()
    );
    // The stored day counts are the schema's, so an upgraded account's
    // setting decodes to the same window.
    for (keep, days) in [
        (AttachmentKeepMedia::OneYear, Some(365)),
        (AttachmentKeepMedia::SixMonths, Some(183)),
        (AttachmentKeepMedia::ThirtyDays, Some(30)),
        (AttachmentKeepMedia::Forever, None),
    ] {
        app.set_attachment_keep_media(keep).unwrap();
        assert_eq!(app.attachment_keep_media().unwrap(), keep);
        let stored: Option<i64> = fixture
            .store
            .lock()
            .unwrap()
            .query_row(
                "SELECT keep_days FROM attachment_keep_media WHERE id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, days, "{keep:?}");
    }
    assert_eq!(
        app.clean_attachments_past_keep_window(1_000 * DAY).unwrap(),
        AttachmentRemoval::default(),
        "back to Forever removes nothing"
    );
    assert_eq!(fixture.read(&job).unwrap(), content);
}

/// The sweep removes retained attachments of both layouts received before
/// the window, records them as cleaned by the setting, reports the files it
/// released, and leaves newer ones; the boundary itself is kept.
#[test]
fn the_sweep_cleans_both_layouts_past_the_window() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let now = 400 * DAY;
    let cutoff = now - 30 * DAY;
    let old = sized(20_000, 21);
    let old_job = fixture.claimed_in(GROUP, &"b".repeat(64), &old, cutoff - 1);
    let old_id = fixture.publish_new(&old_job, &old);
    let legacy_body = sized(9_000, 22);
    let legacy_job = fixture.claimed_in(GROUP, &"c".repeat(64), &legacy_body, 0);
    fixture.legacy(&legacy_job, &legacy_body);
    let edge = sized(7_000, 23);
    let edge_job = fixture.claimed_in(GROUP, &"d".repeat(64), &edge, cutoff);
    fixture.publish_new(&edge_job, &edge);

    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let removal = app.clean_attachments_past_keep_window(now).unwrap();
    assert_eq!(removal.removed, 2);
    assert!(!removal.more);
    assert_eq!(removal.released_files, vec![old_id]);
    assert!(fixture.read(&old_job).is_none());
    assert!(fixture.read(&legacy_job).is_none());
    assert_eq!(fixture.read(&edge_job).unwrap(), edge, "at the boundary");
    assert_eq!(app.attachment_storage_usage(now).unwrap().legacy_bytes, 0);
    for message in ["b".repeat(64), "c".repeat(64)] {
        assert_eq!(fixture.reason(GROUP, &message), Some(1));
        assert_eq!(
            fixture.status(GROUP, &message),
            AttachmentTransferState::CleanedBySetting
        );
    }
    assert_eq!(
        app.clean_attachments_past_keep_window(now).unwrap(),
        AttachmentRemoval::default()
    );
}

/// The sweep works in bounded batches and says when more remain.
#[test]
fn the_sweep_is_bounded() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    for i in 0..=ATTACHMENT_REMOVAL_BATCH {
        let content = sized(100, i as u8);
        let job = fixture.claimed_in(GROUP, &format!("{i:064x}"), &content, 0);
        fixture.legacy(&job, &content);
    }
    app.set_attachment_keep_media(AttachmentKeepMedia::OneYear)
        .unwrap();
    let first = app.clean_attachments_past_keep_window(400 * DAY).unwrap();
    assert_eq!(
        (first.removed, first.more),
        (ATTACHMENT_REMOVAL_BATCH, true)
    );
    let rest = app.clean_attachments_past_keep_window(400 * DAY).unwrap();
    assert_eq!((rest.removed, rest.more), (1, false));
}

/// Downloading a cleaned attachment again restarts its clock: the next
/// sweep keeps it for the whole window from that request, then cleans it.
#[test]
fn download_again_restarts_the_clock() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let content = sized(12_000, 24);
    let message = "e".repeat(64);
    let job = fixture.claimed_in(GROUP, &message, &content, 0);
    fixture.publish_new(&job, &content);
    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let cleaned_at = 100 * DAY;
    assert_eq!(
        app.clean_attachments_past_keep_window(cleaned_at)
            .unwrap()
            .removed,
        1
    );

    let (_, entry) = Fixture::entry(&message, &content);
    let AttachmentDemand::Requested(reference) = app
        .request_attachment_download_again(GROUP, &entry, digest(&content), cleaned_at)
        .unwrap()
    else {
        panic!("download again is allowed");
    };
    assert_eq!(fixture.reason(GROUP, &message), None);
    let again = app
        .claim_attachment_acquisition(&reference, cleaned_at, cleaned_at + LEASE)
        .unwrap()
        .unwrap();
    fixture.publish_new(&again, &content);
    assert_eq!(
        app.clean_attachments_past_keep_window(cleaned_at + DAY)
            .unwrap()
            .removed,
        0,
        "kept for the window from the request"
    );
    assert_eq!(
        app.clean_attachments_past_keep_window(cleaned_at + 30 * DAY + 1)
            .unwrap()
            .removed,
        1
    );
}

/// An explicit first download of an old attachment is kept for the window
/// from the request, like download-again.
#[test]
fn an_explicit_download_of_an_old_attachment_is_kept() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let content = sized(6_000, 25);
    let entry = fixture.recorded(&"f".repeat(64), &content, 0);
    let now = 100 * DAY;
    let AttachmentDemand::Requested(reference) = app
        .request_explicit_attachment(GROUP, &entry, digest(&content), now)
        .unwrap()
    else {
        panic!("explicit requests pass the window");
    };
    let job = app
        .claim_attachment_acquisition(&reference, now, now + LEASE)
        .unwrap()
        .unwrap();
    fixture.publish_new(&job, &content);
    assert_eq!(
        app.clean_attachments_past_keep_window(now + DAY)
            .unwrap()
            .removed,
        0
    );
}

/// Automatic demand does not fetch an attachment already past the window: it
/// is recorded as cleaned instead. Newer attachments, and slots that already
/// have an acquisition, are requested as before.
#[test]
fn automatic_demand_skips_attachments_past_the_window() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let now = 100 * DAY;
    let old = sized(3_000, 26);
    let old_entry = fixture.recorded(&"1".repeat(64), &old, 0);
    let recent = sized(3_000, 27);
    let recent_entry = fixture.recorded(&"2".repeat(64), &recent, now);

    // Forever: everything is requested.
    assert!(matches!(
        app.request_automatic_acquisition(GROUP, &old_entry, digest(&old), now)
            .unwrap(),
        AttachmentDemand::Requested(_)
    ));
    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    assert!(
        matches!(
            app.request_automatic_acquisition(GROUP, &old_entry, digest(&old), now)
                .unwrap(),
            AttachmentDemand::Requested(_)
        ),
        "an existing acquisition is left to the sweep, which cleans it"
    );

    let older = sized(3_000, 28);
    let older_entry = fixture.recorded(&"3".repeat(64), &older, 0);
    assert_eq!(
        app.request_automatic_acquisition(GROUP, &older_entry, digest(&older), now)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    assert_eq!(
        fixture.status(GROUP, &"3".repeat(64)),
        AttachmentTransferState::CleanedBySetting
    );
    assert!(matches!(
        app.request_automatic_acquisition(GROUP, &recent_entry, digest(&recent), now)
            .unwrap(),
        AttachmentDemand::Requested(_)
    ));
}

/// Removing a slot the setting cleaned records it as removed by you; the
/// setting never relabels a slot the user removed.
#[test]
fn explicit_remove_relabels_a_cleaned_slot() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let content = sized(2_000, 29);
    let message = "4".repeat(64);
    let entry = fixture.recorded(&message, &content, 0);
    assert_eq!(
        app.request_automatic_acquisition(GROUP, &entry, digest(&content), 100 * DAY)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    assert_eq!(fixture.reason(GROUP, &message), Some(1));
    assert!(app.remove_local_attachment(GROUP, &message, 0).unwrap());
    assert_eq!(fixture.reason(GROUP, &message), Some(0));
    assert_eq!(
        fixture.status(GROUP, &message),
        AttachmentTransferState::Removed
    );
    assert_eq!(
        app.request_automatic_acquisition(GROUP, &entry, digest(&content), 100 * DAY)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    assert_eq!(
        fixture.reason(GROUP, &message),
        Some(0),
        "still removed by you"
    );

    // The same through the live Remove: a slot the user removed stays
    // removed by you when automatic demand later finds it past the window.
    let content = sized(2_000, 32);
    let removed = "7".repeat(64);
    let job = fixture.claimed_in(GROUP, &removed, &content, 0);
    fixture.publish_new(&job, &content);
    assert!(
        app.remove_attachment_reference_releasing(&job.reference)
            .unwrap()
            .is_some()
    );
    assert_eq!(fixture.reason(GROUP, &removed), Some(0));
    let (_, mut entry) = Fixture::entry(&removed, &content);
    entry.received_at = 0;
    assert_eq!(
        app.request_automatic_acquisition(GROUP, &entry, digest(&content), 100 * DAY)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    assert_eq!(fixture.reason(GROUP, &removed), Some(0));
    assert_eq!(
        fixture.status(GROUP, &removed),
        AttachmentTransferState::Removed
    );
}

/// An automatic download queued before the window reached it (the setting
/// changed, or it aged while offline) is cleaned by the sweep before it
/// fetches; an explicitly requested one is kept.
#[test]
fn the_sweep_cleans_queued_automatic_downloads_but_not_explicit_ones() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let now = 100 * DAY;
    let automatic = sized(3_000, 30);
    let automatic_entry = fixture.recorded(&"5".repeat(64), &automatic, 0);
    let AttachmentDemand::Requested(queued) = app
        .request_automatic_acquisition(GROUP, &automatic_entry, digest(&automatic), 0)
        .unwrap()
    else {
        panic!("requested under Forever");
    };
    let explicit = sized(3_000, 31);
    let explicit_entry = fixture.recorded(&"6".repeat(64), &explicit, 0);
    let AttachmentDemand::Requested(requested) = app
        .request_explicit_attachment(GROUP, &explicit_entry, digest(&explicit), now)
        .unwrap()
    else {
        panic!("explicit request");
    };

    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let removal = app.clean_attachments_past_keep_window(now).unwrap();
    assert_eq!((removal.removed, removal.released_files.len()), (1, 0));
    assert!(
        app.claim_attachment_acquisition(&queued, now, now + LEASE)
            .unwrap()
            .is_none(),
        "the queued automatic job is gone"
    );
    assert_eq!(
        fixture.status(GROUP, &"5".repeat(64)),
        AttachmentTransferState::CleanedBySetting
    );
    assert!(
        app.claim_attachment_acquisition(&requested, now, now + LEASE)
            .unwrap()
            .is_some(),
        "the explicit request still downloads"
    );
}

/// A ready download whose media file is lost shows as previously acquired
/// and unavailable: automatic demand does not queue it again, and an
/// explicit retry downloads it again.
#[test]
fn a_lost_media_file_is_unavailable_until_an_explicit_retry() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let content = body();
    let message = "d".repeat(64);
    let job = fixture.claimed(&message, &content);
    let id = fixture.publish_new(&job, &content);
    std::fs::remove_file(fixture.media.path(&id)).unwrap();
    assert!(fixture.media.open_reader(&id).unwrap().is_none());
    assert_eq!(
        fixture.media.file_state(&id).unwrap(),
        Some(FileState::Lost)
    );

    let (_, entry) = Fixture::entry(&message, &content);
    let policy = AttachmentDownloadPolicy {
        automatic: true,
        retained_bytes: 1 << 30,
        disk_reserve: 0,
        transfer_limit: 1 << 20,
    };
    for _ in 0..3 {
        let (status, queued, _) = app
            .request_automatic_attachment(GROUP, &entry, digest(&content), NOW, (&policy, true))
            .unwrap();
        assert!(!queued);
        assert_eq!(
            status.unwrap().state,
            AttachmentTransferState::PreviouslyAcquiredUnavailable
        );
    }
    assert!(
        app.attachment_transfer_candidates(NOW, 64, true)
            .unwrap()
            .is_empty()
    );

    assert!(
        app.explicitly_retry_attachment(&job.reference, NOW)
            .unwrap()
    );
    let retry = app
        .claim_attachment_acquisition(&job.reference, NOW, LEASE)
        .unwrap()
        .unwrap();
    fixture.publish_new(&retry, &content);
    assert_eq!(
        fixture.status(GROUP, &message),
        AttachmentTransferState::Ready
    );
    assert_eq!(fixture.read(&retry).unwrap(), content);
}

/// The attachment types a host may log print lengths and offsets only: no
/// token, attempt, group, message, file or slot.
#[test]
fn attachment_debug_output_names_no_identifier() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let content = b"abc";
    let job = fixture.claimed(&"f".repeat(64), content);
    fixture.legacy(&job, content);
    let body = fixture.legacy_bodies().remove(0);
    let entry = app
        .largest_retained_attachments(NOW, None, None, 1)
        .unwrap()
        .remove(0);
    for (debug, expected) in [
        (
            format!("{body:?}"),
            "LegacyAttachmentBody { byte_len: 3, .. }",
        ),
        (
            format!("{:?}", app.legacy_attachment_reader(&body)),
            "LegacyBodyReader { byte_len: 3, offset: 0, .. }",
        ),
        (
            format!("{entry:?}"),
            "RetainedAttachmentEntry { byte_count: 3, .. }",
        ),
        (format!("{:?}", job.reference), "AttachmentAssetRef { .. }"),
        (format!("{job:?}"), "AttachmentAcquisition { .. }"),
    ] {
        assert_eq!(debug, expected);
    }
}

/// Both the read-only probe and the bounded batch selection use the partial
/// `attachment_acquisition_keep_age` index without a table scan or temp
/// B-tree sort, and an empty sweep never opens a write transaction or blocks
/// behind an active writer on a WAL database (mdk#5202).
#[test]
fn empty_keep_media_sweep_uses_keep_age_index_and_skips_write_transaction() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    thread_local! {
        static TRACED_SQL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    fn record_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(stmt, _) = event {
            TRACED_SQL.with_borrow_mut(|sqls| sqls.push(stmt.sql().into_owned()));
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wal-keep-media.sqlite");
    let store =
        SqliteAccountStorage::open_encrypted(&path, &crate::SqlCipherKey::raw([0x5a; 32])).unwrap();
    assert!(store.connection.has_read_only_companion());
    let media = MediaStore::new(
        dir.path().join(MEDIA_DIRECTORY),
        SqliteMediaCatalog::new(store.app_storage()),
    );
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
            [GROUP],
        )
        .unwrap();
    let fixture = Fixture {
        _dir: dir,
        store,
        media,
    };
    let app = fixture.store.app_storage();
    let now = 400 * DAY;
    let cutoff = now - 30 * DAY;

    // Seed recent retained rows (both file-backed and legacy), stale cleaned
    // history rows with no acquisition, and an old unfinished explicit request.
    let recent_file = sized(4_000, 1);
    let recent_file_job = fixture.claimed_in(GROUP, &"a".repeat(64), &recent_file, cutoff);
    fixture.publish_new(&recent_file_job, &recent_file);

    let recent_legacy = sized(2_000, 2);
    let recent_legacy_job = fixture.claimed_in(GROUP, &"b".repeat(64), &recent_legacy, now);
    fixture.legacy(&recent_legacy_job, &recent_legacy);

    let stale_history_body = sized(1_000, 3);
    let _stale_entry = fixture.recorded(&"c".repeat(64), &stale_history_body, 10);

    let old_explicit_body = sized(1_500, 4);
    let old_explicit_entry = fixture.recorded(&"d".repeat(64), &old_explicit_body, 10);
    let AttachmentDemand::Requested(_) = app
        .request_explicit_attachment(GROUP, &old_explicit_entry, digest(&old_explicit_body), 20)
        .unwrap()
    else {
        panic!("explicit request must succeed");
    };

    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();

    // Verify EXPLAIN QUERY PLAN for both probe and select before and after ANALYZE.
    let assert_plans = |conn: &rusqlite::Connection, label: &str| {
        let probe_plan: Vec<String> = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                *keep_media::KEEP_WINDOW_PROBE_SQL
            ))
            .unwrap()
            .query_map(params![now as i64, cutoff as i64], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            probe_plan.iter().any(|line| line.starts_with("SEARCH")
                && line.contains("attachment_acquisition_keep_age")),
            "{label} probe plan must seek attachment_acquisition_keep_age: {probe_plan:?}"
        );
        assert!(
            !probe_plan
                .iter()
                .any(|line| line.contains("SCAN attachment_acquisition")),
            "{label} probe plan must not scan attachment_acquisition: {probe_plan:?}"
        );

        let select_plan: Vec<String> = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                *keep_media::KEEP_WINDOW_SELECT_SQL
            ))
            .unwrap()
            .query_map(
                params![
                    now as i64,
                    cutoff as i64,
                    (ATTACHMENT_REMOVAL_BATCH + 1) as i64
                ],
                |r| r.get(3),
            )
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            select_plan.iter().any(|line| line.starts_with("SEARCH")
                && line.contains("attachment_acquisition_keep_age")),
            "{label} select plan must seek attachment_acquisition_keep_age: {select_plan:?}"
        );
        assert!(
            !select_plan
                .iter()
                .any(|line| line.contains("SCAN attachment_acquisition")
                    || line.contains("USE TEMP B-TREE FOR ORDER BY")),
            "{label} select plan must not scan or sort in a temp B-tree: {select_plan:?}"
        );
    };
    {
        let conn = fixture.store.lock().unwrap();
        assert_plans(&conn, "before ANALYZE");
        conn.execute_batch("ANALYZE;").unwrap();
        assert_plans(&conn, "after ANALYZE");
    }

    // Trace an empty sweep: zero write transactions or DML statements.
    TRACED_SQL.with_borrow_mut(Vec::clear);
    fixture
        .store
        .connection
        .trace_v2_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(record_sql))
        .unwrap();
    let empty = app.clean_attachments_past_keep_window(now).unwrap();
    fixture
        .store
        .connection
        .trace_v2_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert_eq!(empty, AttachmentRemoval::default());
    let sqls = TRACED_SQL.with_borrow_mut(std::mem::take);
    assert!(
        !sqls.iter().any(|s| {
            let u = s.to_ascii_uppercase();
            u.contains("BEGIN IMMEDIATE")
                || u.contains("DELETE ")
                || u.contains("INSERT ")
                || u.contains("UPDATE ")
        }),
        "empty sweep must not open a write transaction or mutate rows: {sqls:?}"
    );

    // Hold the RW write transaction on this thread and verify an empty sweep on
    // another thread completes immediately on the WAL read-only companion.
    // Release the held transaction before joining on timeout so a regression
    // fails promptly instead of hanging.
    let sweep_app = fixture.store.app_storage();
    let (tx, rx) = std::sync::mpsc::channel();
    let (handle, outcome) = fixture
        .store
        .connection
        .with_transaction::<_, StorageError, _>(|| {
            let handle = std::thread::spawn(move || {
                let res = sweep_app.clean_attachments_past_keep_window(now);
                let _ = tx.send(res);
            });
            let outcome = rx.recv_timeout(std::time::Duration::from_secs(10));
            Ok((handle, outcome))
        })
        .unwrap();
    handle.join().unwrap();
    let removal = outcome
        .expect("empty sweep blocked on active write transaction")
        .unwrap();
    assert_eq!(removal, AttachmentRemoval::default());
}

/// Mixed-age acquisitions (legacy inline, file-backed, explicitly re-kept
/// `keep_from`, unfinished automatic, unfinished explicit), stale history rows
/// with no acquisition, Forever early-exit, and >64-row backlogs preserve exact
/// retention rules, oldest-first `(keep_age, group, message, index)` order, and
/// the 64-row batch cap.
#[test]
fn keep_media_sweep_mixed_ages_stale_history_and_backlog_ordering() {
    let fixture = Fixture::new();
    let app = fixture.store.app_storage();
    let now = 400 * DAY;
    let cutoff = now - 30 * DAY;

    // 1. Stale attachment_history rows with no acquisition must be untouched.
    for i in 0..10_u32 {
        let content = sized(500, i as u8);
        let _ = fixture.recorded(&format!("0000{i:060x}"), &content, 5 + u64::from(i));
    }

    // 2. Recent rows (must survive): file-backed at exact cutoff, legacy inline
    //    past cutoff, explicitly re-kept old attachment, and unfinished recent auto.
    let keep_edge_body = sized(1_200, 10);
    let keep_edge_msg = format!("f1{:062x}", 1);
    let keep_edge_job = fixture.claimed_in(GROUP, &keep_edge_msg, &keep_edge_body, cutoff);
    fixture.publish_new(&keep_edge_job, &keep_edge_body);

    let keep_legacy_body = sized(1_200, 11);
    let keep_legacy_msg = format!("f2{:062x}", 2);
    let keep_legacy_job = fixture.claimed_in(GROUP, &keep_legacy_msg, &keep_legacy_body, now);
    fixture.legacy(&keep_legacy_job, &keep_legacy_body);

    let rekept_recent_body = sized(1_200, 12);
    let rekept_recent_msg = format!("f3{:062x}", 3);
    let rekept_recent_entry = fixture.recorded(&rekept_recent_msg, &rekept_recent_body, 10);
    let AttachmentDemand::Requested(rekept_recent_ref) = app
        .request_explicit_attachment(
            GROUP,
            &rekept_recent_entry,
            digest(&rekept_recent_body),
            cutoff,
        )
        .unwrap()
    else {
        panic!("explicit request");
    };
    let rekept_recent_job = app
        .claim_attachment_acquisition(&rekept_recent_ref, cutoff, cutoff + LEASE)
        .unwrap()
        .unwrap();
    fixture.publish_new(&rekept_recent_job, &rekept_recent_body);

    let recent_auto_body = sized(1_200, 13);
    let recent_auto_msg = format!("f4{:062x}", 4);
    let recent_auto_entry = fixture.recorded(&recent_auto_msg, &recent_auto_body, cutoff);
    let AttachmentDemand::Requested(recent_auto_ref) = app
        .request_automatic_acquisition(GROUP, &recent_auto_entry, digest(&recent_auto_body), cutoff)
        .unwrap()
    else {
        panic!("automatic request");
    };

    // 3. Old unfinished explicit request (explicit_request=1 and keep_from<cutoff)
    //    must NOT be removed by the Keep media sweep.
    let old_explicit_body = sized(1_200, 14);
    let old_explicit_msg = format!("f5{:062x}", 5);
    let old_explicit_entry = fixture.recorded(&old_explicit_msg, &old_explicit_body, 5);
    let AttachmentDemand::Requested(old_explicit_ref) = app
        .request_explicit_attachment(GROUP, &old_explicit_entry, digest(&old_explicit_body), 15)
        .unwrap()
    else {
        panic!("explicit request");
    };

    // 4. Expired backlog of 70 mixed rows across distinct keep_ages AND tied
    //    keep_ages:
    //    - 30 file-backed retained rows (keep_age = 1_000..1_029, or tied buckets)
    //    - 30 legacy inline retained rows
    //    - 5 explicitly re-kept rows whose received_at is 1 but keep_from is 5_000+i
    //      (so they must expire AFTER the keep_age < 5_000 rows, ordered by keep_from!)
    //    - 5 unfinished automatic downloads (keep_age = 500 + i, oldest of all!)
    let mut expected_order: Vec<(u64, String)> = Vec::new();
    let mut expected_released = Vec::new();

    for i in 0..5_u64 {
        let body = sized(800, (40 + i) as u8);
        let msg = format!("a0{:062x}", i);
        let entry = fixture.recorded(&msg, &body, 500 + i);
        let AttachmentDemand::Requested(_) = app
            .request_automatic_acquisition(GROUP, &entry, digest(&body), 500 + i)
            .unwrap()
        else {
            panic!("auto request");
        };
        expected_order.push((500 + i, msg));
    }

    for i in 0..30_u64 {
        let keep_age = 1_000 + (i / 3) * 10; // intentional ties of 3 per keep_age
        let body = sized(2_000, (60 + i) as u8);
        // Reverse message hex relative to i so slot order != insert order.
        let msg = format!("b0{:062x}", 100 - i);
        let job = fixture.claimed_in(GROUP, &msg, &body, keep_age);
        let file_id = fixture.publish_new(&job, &body);
        expected_released.push((keep_age, msg.clone(), file_id));
        expected_order.push((keep_age, msg));
    }

    for i in 0..30_u64 {
        let keep_age = 2_000 + (i / 2) * 10;
        let body = sized(900, (120 + i) as u8);
        let msg = format!("c0{:062x}", 100 - i);
        let job = fixture.claimed_in(GROUP, &msg, &body, keep_age);
        fixture.legacy(&job, &body);
        expected_order.push((keep_age, msg));
    }

    for i in 0..5_u64 {
        let keep_from = 5_000 + i;
        let body = sized(1_500, (180 + i) as u8);
        let msg = format!("d0{:062x}", 10 - i);
        let entry = fixture.recorded(&msg, &body, 1);
        let AttachmentDemand::Requested(reference) = app
            .request_explicit_attachment(GROUP, &entry, digest(&body), keep_from)
            .unwrap()
        else {
            panic!("explicit request");
        };
        let job = app
            .claim_attachment_acquisition(&reference, keep_from, keep_from + LEASE)
            .unwrap()
            .unwrap();
        let file_id = fixture.publish_new(&job, &body);
        expected_released.push((keep_from, msg.clone(), file_id));
        expected_order.push((keep_from, msg));
    }

    expected_order.sort();

    // Forever early-exit removes nothing.
    assert_eq!(
        app.clean_attachments_past_keep_window(now).unwrap(),
        AttachmentRemoval::default()
    );

    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();

    // Batch 1 removes exactly the 64 oldest rows in (keep_age, group, message, index) order.
    let first = app.clean_attachments_past_keep_window(now).unwrap();
    assert_eq!(first.removed, ATTACHMENT_REMOVAL_BATCH);
    assert!(first.more);

    for (_, msg) in &expected_order[..ATTACHMENT_REMOVAL_BATCH] {
        assert_eq!(
            fixture.status(GROUP, msg),
            AttachmentTransferState::CleanedBySetting,
            "expected {msg} cleaned in batch 1"
        );
    }
    for (_, msg) in &expected_order[ATTACHMENT_REMOVAL_BATCH..] {
        assert_ne!(
            fixture.status(GROUP, msg),
            AttachmentTransferState::CleanedBySetting,
            "expected {msg} deferred to batch 2"
        );
    }

    // Batch 2 drains the remaining 6 rows (including all 5 re-kept keep_from=5000+i rows).
    let second = app.clean_attachments_past_keep_window(now).unwrap();
    assert_eq!(
        second.removed,
        expected_order.len() - ATTACHMENT_REMOVAL_BATCH
    );
    assert!(!second.more);

    let mut all_released = first.released_files;
    all_released.extend(second.released_files);
    all_released.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut expected_file_ids: Vec<_> =
        expected_released.into_iter().map(|(_, _, id)| id).collect();
    expected_file_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    assert_eq!(all_released, expected_file_ids);

    // Every non-eligible row survived intact.
    assert_eq!(fixture.read(&keep_edge_job).unwrap(), keep_edge_body);
    assert_eq!(fixture.read(&keep_legacy_job).unwrap(), keep_legacy_body);
    assert_eq!(
        fixture.read(&rekept_recent_job).unwrap(),
        rekept_recent_body
    );
    assert!(
        app.claim_attachment_acquisition(&recent_auto_ref, now, now + LEASE)
            .unwrap()
            .is_some()
    );
    assert!(
        app.claim_attachment_acquisition(&old_explicit_ref, now, now + LEASE)
            .unwrap()
            .is_some()
    );
    let stale_history_count: i64 = fixture
        .store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM attachment_history WHERE message_id_hex LIKE '0000%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stale_history_count, 10);
}

/// Concurrent Keep media setting changes (to Forever or a wider window) or
/// explicit keep (`keep_from`) updates that land between the read-only probe
/// and write-time acquisition are honored on re-check inside the write
/// transaction (mdk#5202).
#[test]
fn keep_media_sweep_rechecks_setting_and_keep_from_after_probe() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wal-keep-media-race.sqlite");
    let store =
        SqliteAccountStorage::open_encrypted(&path, &crate::SqlCipherKey::raw([0x6b; 32])).unwrap();
    assert!(store.connection.has_read_only_companion());
    let media = MediaStore::new(
        dir.path().join(MEDIA_DIRECTORY),
        SqliteMediaCatalog::new(store.app_storage()),
    );
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
            [GROUP],
        )
        .unwrap();
    let fixture = Fixture {
        _dir: dir,
        store,
        media,
    };
    let app = fixture.store.app_storage();
    let now = 400 * DAY;
    let sixty_days_ago = now - 60 * DAY;

    let retained_body = sized(4_000, 71);
    let retained_msg = "a".repeat(64);
    let retained_job = fixture.claimed_in(GROUP, &retained_msg, &retained_body, sixty_days_ago);
    fixture.publish_new(&retained_job, &retained_body);

    let queued_body = sized(2_000, 72);
    let queued_msg = "b".repeat(64);
    let queued_entry = fixture.recorded(&queued_msg, &queued_body, sixty_days_ago);
    let AttachmentDemand::Requested(queued_ref) = app
        .request_automatic_acquisition(GROUP, &queued_entry, digest(&queued_body), sixty_days_ago)
        .unwrap()
    else {
        panic!("automatic request");
    };

    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();

    // Helper: hold a RW write transaction while a worker thread runs
    // `clean_attachments_past_keep_window(now)`. Its WAL read-only probe runs
    // without blocking, sees the committed eligible rows, and then parks
    // waiting on the RW write transaction (`transaction_waiters() == 1`). We
    // then run `mutate` inside our RW transaction and commit before joining.
    // Uses a bounded deadline and exits the transaction before joining on
    // failure so a regression never hangs the test runner.
    let race_after_probe = |mutate: &dyn Fn()| -> AttachmentRemoval {
        let sweep_app = fixture.store.app_storage();
        let (handle, parked) = fixture
            .store
            .connection
            .with_transaction::<_, StorageError, _>(|| {
                let handle = std::thread::spawn(move || {
                    sweep_app.clean_attachments_past_keep_window(now).unwrap()
                });
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut parked = false;
                while std::time::Instant::now() < deadline {
                    if fixture.store.connection.transaction_waiters() > 0 {
                        parked = true;
                        break;
                    }
                    if handle.is_finished() {
                        break;
                    }
                    std::thread::yield_now();
                }
                if parked {
                    mutate();
                }
                Ok((handle, parked))
            })
            .unwrap();
        let removal = handle.join().unwrap();
        assert!(
            parked,
            "sweep thread never parked for the write transaction"
        );
        removal
    };

    // Case 1: concurrent switch to Forever before write-time re-check.
    let removed = race_after_probe(&|| {
        app.set_attachment_keep_media(AttachmentKeepMedia::Forever)
            .unwrap();
    });
    assert_eq!(removed, AttachmentRemoval::default());
    assert_eq!(fixture.read(&retained_job).unwrap(), retained_body);

    // Case 2: concurrent widening from 30 days to 1 year (60-day-old items now in window).
    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let removed = race_after_probe(&|| {
        app.set_attachment_keep_media(AttachmentKeepMedia::OneYear)
            .unwrap();
    });
    assert_eq!(removed, AttachmentRemoval::default());
    assert_eq!(fixture.read(&retained_job).unwrap(), retained_body);

    // Case 3: concurrent explicit keep (`keep_from = now`) on both eligible rows.
    app.set_attachment_keep_media(AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let removed = race_after_probe(&|| {
        assert!(app.promote_attachment_demand(&queued_ref, now).unwrap());
        fixture
            .store
            .lock()
            .unwrap()
            .execute(
                "UPDATE attachment_acquisition SET keep_from=?1
                 WHERE group_id_hex=?2 AND message_id_hex=?3 AND attachment_index=0",
                params![now as i64, GROUP, retained_msg],
            )
            .unwrap();
    });
    assert_eq!(removed, AttachmentRemoval::default());
    assert_eq!(fixture.read(&retained_job).unwrap(), retained_body);
    assert!(
        app.claim_attachment_acquisition(&queued_ref, now, now + LEASE)
            .unwrap()
            .is_some(),
        "promoted explicit download must survive the sweep"
    );
}
