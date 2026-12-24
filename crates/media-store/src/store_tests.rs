#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use std::io::{Cursor, Read};
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::*;
use crate::conformance::{self, Harness};
use crate::memory::MemoryCatalog;

const NOW: u64 = 1_000;

struct MemoryHarness {
    dir: tempfile::TempDir,
    catalog: MemoryCatalog,
}

impl MemoryHarness {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            catalog: MemoryCatalog::default(),
        }
    }
}

impl Harness for MemoryHarness {
    type Catalog = MemoryCatalog;

    fn root(&self) -> PathBuf {
        self.dir.path().join(MEDIA_DIRECTORY)
    }

    fn catalog(&self) -> MemoryCatalog {
        self.catalog.clone()
    }

    fn target(&self, slot: u32) -> Box<dyn PublishTarget + '_> {
        Box::new(self.catalog.target(slot))
    }

    fn supersede(&self, slot: u32) {
        self.catalog.supersede(slot);
    }

    fn release(&self, slot: u32) -> Vec<FileId> {
        self.catalog.release(slot)
    }

    fn delete_row(&self, id: FileId) {
        self.catalog.delete_row(id);
    }

    fn reset(&self) {
        self.catalog.reset();
    }

    /// The rows survive; only the process state (in-flight set) is lost,
    /// which a fresh `MediaStore` models.
    fn restart(&mut self) {}

    fn checkpoint(&self, slot: u32) -> Box<dyn CheckpointTarget + '_> {
        Box::new(self.catalog.checkpoint(slot))
    }

    fn supersede_checkpoint(&self, slot: u32) {
        self.catalog.supersede_checkpoint(slot);
    }

    fn end_checkpoint(&self, slot: u32) {
        self.catalog.end_checkpoint(slot);
    }

    fn stage_target(&self, slot: u32) -> Box<dyn StageTarget + '_> {
        Box::new(self.catalog.stage_target(slot))
    }

    fn promote_target(&self, slot: u32) -> Box<dyn PromoteTarget + '_> {
        Box::new(self.catalog.promote_target(slot))
    }

    fn end_stage_owner(&self, slot: u32) {
        self.catalog.end_stage_owner(slot);
    }
}

#[test]
fn the_in_memory_catalog_passes_the_conformance_suite() {
    conformance::run_all(&MemoryHarness::new);
}

fn digest(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

fn fixture() -> (MemoryHarness, MediaStore<MemoryCatalog>) {
    let harness = MemoryHarness::new();
    let store = MediaStore::new(harness.root(), harness.catalog());
    (harness, store)
}

fn publish<C: MediaCatalog>(
    harness: &MemoryHarness,
    store: &MediaStore<C>,
    slot: u32,
    body: &[u8],
    declared: u64,
    expected: [u8; 32],
    cancelled: &dyn Fn() -> bool,
) -> MediaResult<PublishOutcome> {
    store.publish(
        harness.target(slot).as_ref(),
        Category::Retained,
        &mut Cursor::new(body),
        declared,
        expected,
        NOW,
        cancelled,
    )
}

fn published<C: MediaCatalog>(
    harness: &MemoryHarness,
    store: &MediaStore<C>,
    slot: u32,
    body: &[u8],
) -> FileId {
    match publish(
        harness,
        store,
        slot,
        body,
        body.len() as u64,
        digest(body),
        &|| false,
    )
    .unwrap()
    {
        PublishOutcome::Published(id) => id,
        other => panic!("expected a new file, got {other:?}"),
    }
}

fn files(root: &std::path::Path) -> usize {
    std::fs::read_dir(root)
        .map(|shards| {
            shards
                .map(|shard| std::fs::read_dir(shard.unwrap().path()).unwrap().count())
                .sum()
        })
        .unwrap_or(0)
}

#[test]
fn file_names_reveal_nothing_and_bytes_are_encrypted() {
    let (harness, store) = fixture();
    let content: Vec<u8> = (0..70_000_u32).map(|i| (i % 251) as u8).collect();
    let id = published(&harness, &store, 0, &content);
    let path = store.path(&id);
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        hex::encode(id.as_bytes())
    );
    assert!(
        !std::fs::read(&path)
            .unwrap()
            .windows(32)
            .any(|w| w == &content[..32])
    );
}

#[cfg(unix)]
#[test]
fn media_directories_and_files_are_private_at_creation() {
    use std::os::unix::fs::PermissionsExt;
    let (harness, store) = fixture();
    let id = published(&harness, &store, 0, b"private");
    let checkpoint = harness.catalog.checkpoint(1);
    assert!(store.checkpoint_append(&checkpoint, 0, b"wire").unwrap());
    let (wire_id, _) = checkpoint.current().unwrap().unwrap();
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&harness.root()), 0o700);
    assert_eq!(mode(store.path(&id).parent().unwrap()), 0o700);
    assert_eq!(mode(&store.path(&id)), 0o600);
    assert_eq!(mode(&store.wire_path(&wire_id)), 0o600);
}

#[test]
fn rejected_bodies_leave_no_row_and_no_file() {
    let (harness, store) = fixture();
    let content = vec![9; 100_000];
    let mut wrong = content.clone();
    wrong[5] ^= 1;
    let len = content.len() as u64;
    let expected = digest(&content);
    let short = &content[..10];
    for (body, declared, hash, reason) in [
        (&wrong[..], len, expected, "media body digest mismatch"),
        (
            &content[..],
            len - 1,
            expected,
            "media body longer than declared",
        ),
        (
            short,
            len,
            digest(short),
            "media body shorter than declared",
        ),
    ] {
        assert_eq!(
            publish(&harness, &store, 0, body, declared, hash, &|| false),
            Err(MediaError::InvalidBody(reason))
        );
        assert!(harness.catalog.page(None, 10).unwrap().is_empty());
        assert_eq!(files(&harness.root()), 0);
    }
    assert_eq!(
        publish(&harness, &store, 0, &content, len, expected, &|| true),
        Err(MediaError::Cancelled)
    );
    assert!(harness.catalog.page(None, 10).unwrap().is_empty());
    assert_eq!(files(&harness.root()), 0);
}

#[test]
fn closing_the_store_or_its_catalog_stops_all_media_io() {
    for close_catalog in [false, true] {
        let (harness, store) = fixture();
        let id = published(&harness, &store, 0, b"kept");
        let mut reader = store.open_reader(&id).unwrap().unwrap();
        let mut window = [0; 4];
        assert_eq!(reader.read_at(0, &mut window).unwrap(), 4);
        if close_catalog {
            harness.catalog.close();
        } else {
            store.close();
        }
        // An open reader stops too, even for the segment it already decrypted.
        assert_eq!(reader.read_at(0, &mut window), Err(MediaError::Closed));
        assert!(reader.read(&mut window).is_err());
        assert_eq!(store.read_at(&id, 0, &mut window), Err(MediaError::Closed));
        assert_eq!(store.sweep(1), Err(MediaError::Closed));
        assert_eq!(
            publish(&harness, &store, 1, b"x", 1, digest(b"x"), &|| false),
            Err(MediaError::Closed)
        );
    }
}

#[test]
fn a_close_during_the_write_is_reclaimed_by_the_next_store() {
    let (harness, store) = fixture();
    struct CloseMidway<'a>(&'a MediaStore<MemoryCatalog>, Cursor<Vec<u8>>);
    impl Read for CloseMidway<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.1.position() > 0 {
                self.0.close();
            }
            let len = out.len().min(1_000);
            self.1.read(&mut out[..len])
        }
    }
    let content = vec![3; 5_000];
    let result = store.publish(
        harness.target(0).as_ref(),
        Category::Retained,
        &mut CloseMidway(&store, Cursor::new(content.clone())),
        content.len() as u64,
        digest(&content),
        NOW,
        &|| false,
    );
    assert_eq!(result, Err(MediaError::Closed));
    // A fresh store (the next process) reclaims the pending row and file.
    let next = MediaStore::new(harness.root(), harness.catalog());
    let report = next.sweep(100).unwrap();
    assert_eq!((report.pending_removed, report.complete), (1, true));
    assert_eq!(files(&harness.root()), 0);
}

#[test]
fn the_sweep_bounds_its_work_inside_a_single_shard() {
    let (harness, store) = fixture();
    let shard = harness.root().join("ab");
    fs_private::create_dir_all_private(&shard).unwrap();
    for n in 0..25_u32 {
        std::fs::write(shard.join(format!("ab{n:030x}")), b"orphan").unwrap();
    }
    std::fs::write(shard.join("foreign.txt"), b"not ours").unwrap();
    let (mut unlinked, mut visited) = (0, 0);
    for _ in 0..10 {
        let batch = store.sweep(10).unwrap();
        assert!(batch.files_checked <= 10, "{batch:?}");
        unlinked += batch.orphans_unlinked;
        visited += batch.files_checked;
        if batch.complete {
            break;
        }
    }
    assert_eq!(unlinked, 25);
    // Each entry, foreign ones included, is listed once per pass: batches
    // resume the open listing instead of re-reading the shard.
    assert_eq!(visited, 26);
    assert_eq!(files(&harness.root()), 1);
}

fn sweep_counts(store: &MediaStore<MemoryCatalog>, limit: usize) -> SweepReport {
    let mut totals = SweepReport::default();
    loop {
        let batch = store.sweep(limit).unwrap();
        totals.rows_checked += batch.rows_checked;
        totals.files_checked += batch.files_checked;
        totals.pending_removed += batch.pending_removed;
        totals.staged_released += batch.staged_released;
        totals.orphans_unlinked += batch.orphans_unlinked;
        totals.wire_tails_trimmed += batch.wire_tails_trimmed;
        totals.lost_marked += batch.lost_marked;
        if batch.complete {
            totals.complete = true;
            return totals;
        }
    }
}

#[test]
fn the_sweep_ignores_names_it_did_not_create() {
    let (harness, store) = fixture();
    let id = published(&harness, &store, 0, b"kept");
    let shard = store.path(&id).parent().unwrap().to_path_buf();
    std::fs::write(shard.join("notes.txt"), b"foreign").unwrap();
    // A valid id in the wrong shard is not this store's file either.
    let misplaced = if id.as_bytes()[0] == 0 { "01" } else { "00" };
    std::fs::write(shard.join(format!("{misplaced}{}", "0".repeat(30))), b"x").unwrap();
    assert_eq!(sweep_counts(&store, 10).orphans_unlinked, 0);
    assert_eq!(files(&harness.root()), 3);
}

#[test]
fn a_corrupted_file_fails_verification_instead_of_returning_bytes() {
    let (harness, store) = fixture();
    let content = vec![5; 1_000];
    let id = published(&harness, &store, 0, &content);
    let path = store.path(&id);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(matches!(
        store.read_at(&id, 0, &mut [0; 10]),
        Err(MediaError::Corruption(_))
    ));
    // A file that fails verification can never be read: its row is lost, so
    // reuse no longer attaches it and the same bytes publish a new file.
    assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Lost));
    let fresh = published(&harness, &store, 1, &content);
    assert_ne!(fresh, id);

    std::fs::write(store.path(&fresh), b"short").unwrap();
    assert_eq!(
        store.open_reader(&fresh).map(|r| r.is_some()),
        Err(MediaError::Corruption("media file failed verification"))
    );
    assert_eq!(store.file_state(&fresh).unwrap(), Some(FileState::Lost));

    for (slot, delta) in [(2, -1), (3, 1)] {
        let wrong_len = published(&harness, &store, slot, &content);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(store.path(&wrong_len))
            .unwrap();
        let len = file.metadata().unwrap().len();
        file.set_len(len.checked_add_signed(delta).unwrap())
            .unwrap();
        assert_eq!(
            store.open_reader(&wrong_len).map(|r| r.is_some()),
            Err(MediaError::Corruption(
                "media file length differs from its row"
            )),
            "file length delta {delta:+}"
        );
        assert_eq!(store.file_state(&wrong_len).unwrap(), Some(FileState::Lost));
    }
}

#[test]
fn verify_authenticates_the_whole_file_and_loses_one_that_fails() {
    let (harness, store) = fixture();
    let body: Vec<u8> = (0..200_000_u32).map(|i| i as u8).collect();
    let id = published(&harness, &store, 0, &body);
    assert!(store.verify(&id, &digest(&body)).unwrap());
    assert!(
        !store.verify(&id, &[0; 32]).unwrap(),
        "a digest mismatch fails"
    );
    assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Lost));

    // Damaged ciphertext past the header keeps the length, so the file still
    // opens; only reading it all finds the damage.
    let id = published(&harness, &store, 0, &body);
    let path = store.path(&id);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(store.open_reader(&id).unwrap().is_some());
    assert!(!store.verify(&id, &digest(&body)).unwrap());
    assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Lost));
    assert!(!store.verify(&id, &digest(&body)).unwrap(), "no ready file");
}

#[test]
fn consecutive_reads_reuse_one_cached_reader_and_key() {
    let (harness, store) = fixture();
    let content: Vec<u8> = (0..3_000_000_u32).map(|i| (i % 253) as u8).collect();
    let id = published(&harness, &store, 0, &content);
    let mut out = Vec::new();
    let mut window = vec![0; 1024 * 1024];
    while let Some(read) = store.read_at(&id, out.len() as u64, &mut window).unwrap() {
        if read == 0 {
            break;
        }
        out.extend_from_slice(&window[..read]);
    }
    assert_eq!(out, content);
    assert_eq!(
        harness.catalog.key_lookups(),
        1,
        "one key lookup for the whole file"
    );

    // Releasing the file drops its cached reader and key with it.
    harness.catalog.release(0);
    store.unlink_released(&[id]);
    assert_eq!(store.read_at(&id, 0, &mut window).unwrap(), None);
    // Closing drops the cache and refuses reads.
    let other = published(&harness, &store, 0, &content[..10]);
    assert_eq!(store.read_at(&other, 0, &mut window).unwrap(), Some(10));
    store.close();
    assert_eq!(
        store.read_at(&other, 0, &mut window),
        Err(MediaError::Closed)
    );
}

type Hook = Box<dyn FnOnce() + Send>;

/// What a [`Hooked`] target's record answers.
#[derive(Clone, Copy)]
enum Record {
    Pass,
    Refuse,
    Full,
}

/// A memory checkpoint target with hooks, for interleavings and failures
/// the catalog alone cannot produce.
struct Hooked {
    inner: crate::memory::MemoryCheckpoint,
    after_current: Mutex<Option<Hook>>,
    before_record: Mutex<Option<Hook>>,
    record: Record,
}

impl Hooked {
    fn new(inner: crate::memory::MemoryCheckpoint, record: Record) -> Self {
        Self {
            inner,
            after_current: Mutex::new(None),
            before_record: Mutex::new(None),
            record,
        }
    }
}

fn run(hook: &Mutex<Option<Hook>>) {
    if let Some(hook) = hook.lock().unwrap().take() {
        hook();
    }
}

impl CheckpointTarget for Hooked {
    fn key(&self) -> &[u8] {
        self.inner.key()
    }

    fn current(&self) -> CatalogResult<Option<(FileId, u64)>> {
        let current = self.inner.current();
        run(&self.after_current);
        current
    }

    fn begin(&self) -> CatalogResult<Option<crate::catalog::CheckpointStart>> {
        self.inner.begin()
    }

    fn record(&self, wire: FileId, received: u64) -> CatalogResult<bool> {
        run(&self.before_record);
        match self.record {
            Record::Pass => self.inner.record(wire, received),
            Record::Refuse => Ok(false),
            Record::Full => Err(CatalogError::Capacity),
        }
    }

    fn clear(&self) -> CatalogResult<Option<FileId>> {
        self.inner.clear()
    }
}

fn wire_len(store: &MediaStore<MemoryCatalog>, catalog: &MemoryCatalog, slot: u32) -> u64 {
    let (id, _) = catalog.checkpoint(slot).current().unwrap().unwrap();
    std::fs::metadata(store.wire_path(&id)).unwrap().len()
}

fn restored(store: &MediaStore<MemoryCatalog>, target: &dyn CheckpointTarget) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    store
        .checkpoint_restore(target, &mut bytes)
        .unwrap()
        .map(|_| bytes)
}

#[test]
fn refused_or_failed_records_cut_their_appended_bytes_off() {
    for (record, expected) in [
        (Record::Refuse, Ok(false)),
        (Record::Full, Err(MediaError::Capacity)),
    ] {
        let (harness, store) = fixture();
        let catalog = &harness.catalog;
        assert!(
            store
                .checkpoint_append(&catalog.checkpoint(0), 0, b"abc")
                .unwrap()
        );
        let hooked = Hooked::new(catalog.checkpoint(0), record);
        assert_eq!(store.checkpoint_append(&hooked, 3, b"defg"), expected);
        assert_eq!(wire_len(&store, catalog, 0), 3);
        assert_eq!(restored(&store, &catalog.checkpoint(0)).unwrap(), b"abc");
    }
}

#[test]
fn a_short_write_is_cut_off_and_reports_a_full_disk() {
    let (harness, store) = fixture();
    let catalog = &harness.catalog;
    let target = catalog.checkpoint(0);
    store.simulate_full_wire_for_test(true);
    assert_eq!(
        store.checkpoint_append(&target, 0, b"abcd"),
        Err(MediaError::Capacity)
    );
    assert_eq!(
        wire_len(&store, catalog, 0),
        0,
        "the new checkpoint stays empty"
    );
    store.simulate_full_wire_for_test(false);
    assert!(store.checkpoint_append(&target, 0, b"abc").unwrap());
    store.simulate_full_wire_for_test(true);
    assert_eq!(
        store.checkpoint_append(&target, 3, b"defg"),
        Err(MediaError::Capacity)
    );
    assert_eq!(wire_len(&store, catalog, 0), 3);
    store.simulate_full_wire_for_test(false);
    assert!(store.checkpoint_append(&target, 3, b"defg").unwrap());
    assert_eq!(restored(&store, &target).unwrap(), b"abcdefg");
}

#[test]
fn an_oversized_append_is_refused_before_any_write() {
    let (harness, store) = fixture();
    let target = harness.catalog.checkpoint(0);
    let mut bytes = vec![0x5a; CHECKPOINT_APPEND_MAX + 1];
    bytes[CHECKPOINT_APPEND_MAX - 1] = 0xff;
    assert_eq!(
        store.checkpoint_append(&target, 0, &bytes),
        Err(MediaError::InvalidBody("checkpoint append too large"))
    );
    assert_eq!(target.current().unwrap(), None);
    assert_eq!(files(&harness.root()), 0);

    let limit = &bytes[..CHECKPOINT_APPEND_MAX];
    assert!(store.checkpoint_append(&target, 0, limit).unwrap());
    assert_eq!(target.current().unwrap().unwrap().1, limit.len() as u64);
    assert_eq!(restored(&store, &target).unwrap(), limit);
}

/// A stale attempt's operation, held between its row lookup and its file
/// change while a newer attempt takes the job, finishes before the newer
/// attempt's append starts, so it can neither cut nor overwrite the newer
/// attempt's bytes.
#[test]
fn a_stale_checkpoint_operation_finishes_before_a_newer_one_starts() {
    let (harness, store) = fixture();
    let catalog = harness.catalog.clone();
    assert!(
        store
            .checkpoint_append(&catalog.checkpoint(0), 0, b"abc")
            .unwrap()
    );
    let stale = Hooked::new(catalog.checkpoint(0), Record::Pass);
    let (entered, waiting) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel::<()>();
    *stale.after_current.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        resume.recv().unwrap();
    }));
    let stale_store = store.clone();
    let stale = std::thread::spawn(move || stale_store.checkpoint_append(&stale, 3, b"old"));
    waiting.recv().unwrap();
    catalog.supersede_checkpoint(0);
    enum NewerProgress {
        Waiting,
        Finished,
    }
    let (observed, progress) = std::sync::mpsc::channel();
    let completed = observed.clone();
    *store.inner.before_checkpoint_wait_for_test.lock().unwrap() = Some(Box::new(move || {
        observed.send(NewerProgress::Waiting).unwrap();
    }));
    let newer_store = store.clone();
    let newer_catalog = catalog.clone();
    let newer = std::thread::spawn(move || {
        let result = newer_store.checkpoint_append(&newer_catalog.checkpoint(0), 3, b"new");
        completed.send(NewerProgress::Finished).unwrap();
        result
    });
    let progress = progress.recv().unwrap();
    release.send(()).unwrap();
    let stale_result = stale.join().unwrap();
    let newer_result = newer.join().unwrap();
    assert!(
        matches!(progress, NewerProgress::Waiting),
        "the newer append waits for the stale one"
    );
    assert_eq!(stale_result, Ok(false));
    assert_eq!(newer_result, Ok(true));
    assert_eq!(restored(&store, &catalog.checkpoint(0)).unwrap(), b"abcnew");
}

/// A sweep that runs while an append's bytes are synced but not yet recorded
/// leaves them alone: the file is in flight.
#[test]
fn the_sweep_leaves_an_unrecorded_append_in_flight_alone() {
    let (harness, store) = fixture();
    let catalog = &harness.catalog;
    assert!(
        store
            .checkpoint_append(&catalog.checkpoint(0), 0, b"abc")
            .unwrap()
    );
    let hooked = Hooked::new(catalog.checkpoint(0), Record::Pass);
    let sweeper = store.clone();
    *hooked.before_record.lock().unwrap() = Some(Box::new(move || {
        sweep_counts(&sweeper, 64);
    }));
    assert!(store.checkpoint_append(&hooked, 3, b"def").unwrap());
    assert_eq!(restored(&store, &catalog.checkpoint(0)).unwrap(), b"abcdef");
}

fn stage_body(
    store: &MediaStore<MemoryCatalog>,
    slot: u32,
    content: &[u8],
) -> MediaResult<StageOutcome> {
    store.stage(
        &store.catalog().stage_target(slot),
        Category::Retained,
        &mut Cursor::new(content),
        content.len() as u64,
        NOW,
        &|| false,
    )
}

fn staged(store: &MediaStore<MemoryCatalog>, slot: u32, content: &[u8]) -> FileId {
    match stage_body(store, slot, content).unwrap() {
        StageOutcome::Staged { id, .. } => id,
        other => panic!("expected a staged file, got {other:?}"),
    }
}

/// A promotion the domain refuses (the slot was removed) attaches nothing
/// and keeps the staged file for its owner.
#[test]
fn a_refused_promotion_keeps_the_staged_file() {
    let (harness, store) = fixture();
    let catalog = &harness.catalog;
    let id = staged(&store, 0, b"kept");
    catalog.supersede(0);
    assert_eq!(
        store.promote(&catalog.promote_target(0), id).unwrap(),
        PromoteOutcome::Superseded
    );
    assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Staged));
    assert_eq!(files(&harness.root()), 1);
}

/// A full disk or a cancellation while sealing leaves no row and no file.
#[test]
fn a_failed_stage_leaves_nothing() {
    let (harness, store) = fixture();
    let catalog = &harness.catalog;
    store.simulate_full_disk_for_test(true);
    assert_eq!(stage_body(&store, 0, b"full"), Err(MediaError::Capacity));
    store.simulate_full_disk_for_test(false);
    assert_eq!(
        store.stage(
            &catalog.stage_target(0),
            Category::Retained,
            &mut Cursor::new(b"cancelled"),
            9,
            NOW,
            &|| true,
        ),
        Err(MediaError::Cancelled)
    );
    assert_eq!(catalog.page(None, 10).unwrap().len(), 0);
    assert_eq!(files(&harness.root()), 0);
}

/// A staged reader, like a ready one, refuses reads once the store closes.
#[test]
fn closing_the_store_stops_staged_reads() {
    let (_harness, store) = fixture();
    let id = staged(&store, 0, &[7; 200_000]);
    let mut reader = store.open_staged_reader(&id).unwrap().unwrap();
    let mut first = [0; 10];
    reader.read_exact(&mut first).unwrap();
    store.close();
    assert!(reader.read_exact(&mut first).is_err());
    assert!(matches!(
        store.open_staged_reader(&id),
        Err(MediaError::Closed)
    ));
}

/// A best-effort unlink that fails leaves a file only the sweep removes, and
/// the store says so once; a file that is simply absent owes nothing
/// (mdk#2923).
#[test]
fn a_failed_best_effort_unlink_owes_a_sweep_once() {
    let (_harness, store) = fixture();
    let absent = FileId([4; 16]);
    store.unlink_released(&[absent]);
    assert!(
        !store.take_sweep_owed(),
        "nothing was there to leave behind"
    );

    let blocked = FileId([5; 16]);
    // A non-empty directory where the file would be cannot be unlinked.
    std::fs::create_dir_all(store.path(&blocked).join("held")).unwrap();
    store.unlink_released(&[blocked]);
    assert!(store.take_sweep_owed());
    assert!(!store.take_sweep_owed(), "reported once");
}

#[test]
fn dual_checkpoint_readers_keep_wire_file_in_flight_until_last_handle_drops() {
    let (harness, store) = fixture();
    let target = harness.catalog.checkpoint(0);
    assert!(store.checkpoint_append(&target, 0, b"recorded").unwrap());
    let (id, _) = target.current().unwrap().unwrap();

    let first = store.checkpoint_reader(&target).unwrap().unwrap();
    let mut second = store.checkpoint_reader(&target).unwrap().unwrap();

    // The domain deletes the checkpoint row while both readers are open.
    harness.catalog.end_checkpoint(0);

    // Finishing the first reader must not unlink the file beneath the second,
    // nor may a concurrent sweep reclaim it while the second reader is live.
    first.finish().unwrap();
    assert!(
        store.wire_path(&id).exists(),
        "wire file must stay on disk while a second reader is in flight"
    );
    assert_eq!(sweep_counts(&store, 64).orphans_unlinked, 0);
    assert!(store.wire_path(&id).exists());

    let mut bytes = Vec::new();
    second.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"recorded");
    second.finish().unwrap();
    assert!(
        !store.wire_path(&id).exists(),
        "finishing the last reader unlinks the wire file once its row is gone"
    );
}

struct HookCatalog {
    inner: MemoryCatalog,
    on_ready_file: Mutex<Option<Hook>>,
    on_mark_lost: Mutex<Option<Hook>>,
}

impl MediaCatalog for HookCatalog {
    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    fn insert_pending(&self, file: &NewFile) -> CatalogResult<()> {
        self.inner.insert_pending(file)
    }
    fn abandon_pending(&self, id: FileId) -> CatalogResult<bool> {
        self.inner.abandon_pending(id)
    }
    fn ready_file(&self, id: FileId) -> CatalogResult<Option<crate::catalog::ReadyFile>> {
        let row = self.inner.ready_file(id)?;
        run(&self.on_ready_file);
        Ok(row)
    }
    fn file_state(&self, id: FileId) -> CatalogResult<Option<FileState>> {
        self.inner.file_state(id)
    }
    fn mark_lost(&self, id: FileId) -> CatalogResult<bool> {
        run(&self.on_mark_lost);
        self.inner.mark_lost(id)
    }
    fn page(&self, after: Option<FileId>, limit: usize) -> CatalogResult<Vec<(FileId, FileState)>> {
        self.inner.page(after, limit)
    }
    fn wire_partial_received(&self, id: FileId) -> CatalogResult<Option<u64>> {
        self.inner.wire_partial_received(id)
    }
    fn staged_file(&self, id: FileId) -> CatalogResult<Option<crate::catalog::ReadyFile>> {
        self.inner.staged_file(id)
    }
    fn abandon_unowned_staged(&self, id: FileId) -> CatalogResult<bool> {
        self.inner.abandon_unowned_staged(id)
    }
}

fn hook_fixture() -> (MemoryHarness, MediaStore<HookCatalog>) {
    let harness = MemoryHarness::new();
    let catalog = HookCatalog {
        inner: harness.catalog(),
        on_ready_file: Mutex::new(None),
        on_mark_lost: Mutex::new(None),
    };
    let store = MediaStore::new(harness.root(), catalog);
    (harness, store)
}

#[test]
fn read_at_does_not_resurrect_revoked_reader_and_not_found_evicts_cache() {
    // Part 1: open_file_reader hitting NotFound must evict any cached reader.
    let (harness, store) = fixture();
    let id = published(&harness, &store, 0, b"cached-body");
    let mut out = [0; 11];
    assert_eq!(store.read_at(&id, 0, &mut out).unwrap(), Some(11));
    assert_eq!(&out, b"cached-body");
    std::fs::remove_file(store.path(&id)).unwrap();
    assert!(store.open_reader(&id).unwrap().is_none());
    assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Lost));
    assert_eq!(
        store.read_at(&id, 0, &mut out).unwrap(),
        None,
        "NotFound in open_file_reader must evict the cached reader"
    );

    // Part 2: a revocation happening while read_at is in flight outside the
    // reader cache lock must prevent read_at from re-inserting the reader.
    let (harness, store) = hook_fixture();
    let id = published(&harness, &store, 0, b"revoked-mid-read");

    // Simulate release/revocation firing while read_at holds no cache lock.
    let store_for_hook = store.clone();
    let inner_for_hook = harness.catalog();
    *store.catalog().on_ready_file.lock().unwrap() = Some(Box::new(move || {
        inner_for_hook.delete_row(id);
        store_for_hook.forget_reader(&id);
    }));

    let mut first_buf = [0; 16];
    assert_eq!(store.read_at(&id, 0, &mut first_buf).unwrap(), Some(16));
    let mut second_buf = [0; 16];
    assert_eq!(
        store.read_at(&id, 0, &mut second_buf).unwrap(),
        None,
        "revoked reader must not be resurrected in cache"
    );
}

#[cfg(unix)]
fn replace_with_symlink(path: PathBuf, victim: &std::path::Path) {
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(victim, path).unwrap();
}

#[cfg(unix)]
#[test]
fn reopen_paths_refuse_symlinks_without_modifying_victim() {
    let (harness, store) = fixture();
    let victim = harness.dir.path().join("victim.bin");
    let victim_bytes = vec![0xab; 4096];
    std::fs::write(&victim, &victim_bytes).unwrap();

    // 1. open_file_reader refuses a symlinked ready file.
    let ready_id = published(&harness, &store, 0, b"ready-body");
    replace_with_symlink(store.path(&ready_id), &victim);
    assert!(matches!(
        store.open_reader(&ready_id),
        Err(MediaError::Io(_))
    ));

    // 2. open_staged_reader refuses a symlinked staged file.
    let staged_id = staged(&store, 0, b"staged-body");
    replace_with_symlink(store.path(&staged_id), &victim);
    assert!(matches!(
        store.open_staged_reader(&staged_id),
        Err(MediaError::Io(_))
    ));

    // 3. open_wire (append, restore, reader) and trim_wire (sweep) refuse a
    // symlinked wire file without opening or truncating the victim, and
    // restore/reader clear the invalid checkpoint row.
    let target = harness.catalog.checkpoint(0);
    assert!(store.checkpoint_append(&target, 0, b"head").unwrap());
    let (wire_id, _) = target.current().unwrap().unwrap();
    replace_with_symlink(store.wire_path(&wire_id), &victim);

    assert!(!store.checkpoint_append(&target, 4, b"tail").unwrap());
    assert!(!trim_wire(&store.wire_path(&wire_id), 4).unwrap());
    assert_eq!(
        store.checkpoint_restore(&target, &mut Vec::new()).unwrap(),
        None
    );
    assert_eq!(target.current().unwrap(), None);

    assert!(store.checkpoint_append(&target, 0, b"head").unwrap());
    let (wire_id2, _) = target.current().unwrap().unwrap();
    replace_with_symlink(store.wire_path(&wire_id2), &victim);
    assert!(store.checkpoint_reader(&target).unwrap().is_none());
    assert_eq!(target.current().unwrap(), None);

    assert_eq!(
        std::fs::read(&victim).unwrap(),
        victim_bytes,
        "victim file must remain unmodified and untruncated"
    );
}

#[test]
fn wire_append_rejects_length_overflow_without_modifying_file() {
    let (harness, store) = fixture();
    let target = harness.catalog.checkpoint(0);
    assert!(matches!(
        store.checkpoint_append(&target, u64::MAX - 2, b"abcd"),
        Err(MediaError::InvalidBody(_))
    ));
    assert_eq!(target.current().unwrap(), None);

    let id = FileId([0xaa; 16]);
    let mut wire = store.create_wire(&id).unwrap();
    wire.len = u64::MAX - 2;
    assert!(matches!(
        wire.append(b"abcd"),
        Err(MediaError::InvalidBody(_))
    ));
    assert_eq!(wire.len, u64::MAX - 2);
    assert_eq!(std::fs::metadata(store.wire_path(&id)).unwrap().len(), 0);
}

#[cfg(unix)]
#[test]
fn sweep_rows_marks_non_regular_and_truncated_files_lost() {
    let (harness, store) = fixture();
    let victim = harness.dir.path().join("outside.bin");
    std::fs::write(&victim, vec![0x55; 128]).unwrap();

    // Ready file replaced with a symlink.
    let linked_ready = published(&harness, &store, 0, b"ready-link");
    assert_eq!(
        store.read_at(&linked_ready, 0, &mut [0; 4]).unwrap(),
        Some(4)
    );
    replace_with_symlink(store.path(&linked_ready), &victim);

    // Ready file truncated below a valid header + tag (distinct slot so slot 0 stays referenced).
    let truncated_ready = published(&harness, &store, 1, b"ready-short");
    std::fs::write(store.path(&truncated_ready), b"short").unwrap();

    // Owned staged file replaced with a symlink.
    let linked_staged = staged(&store, 2, b"staged-link");
    replace_with_symlink(store.path(&linked_staged), &victim);

    assert_eq!(sweep_counts(&store, 64).lost_marked, 3);
    for id in [linked_ready, truncated_ready, linked_staged] {
        assert_eq!(store.file_state(&id).unwrap(), Some(FileState::Lost));
    }
    assert_eq!(
        store.read_at(&linked_ready, 0, &mut [0; 4]).unwrap(),
        None,
        "sweeping a bad ready file must evict its cached reader"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), vec![0x55; 128]);
}

#[test]
fn read_at_does_not_cache_lost_reader_from_mark_lost_window() {
    let (harness, store) = hook_fixture();

    // Case A: a read starts and finishes after pre-commit forget_reader but
    // before mark_lost commits; post-commit invalidation must evict it.
    let id_a = published(&harness, &store, 0, b"lost-race-body-a");
    let store_a = store.clone();
    *store.catalog().on_mark_lost.lock().unwrap() = Some(Box::new(move || {
        let mut buf = [0u8; 16];
        assert_eq!(store_a.read_at(&id_a, 0, &mut buf).unwrap(), Some(16));
    }));
    store.inner.lose(&id_a);
    assert_eq!(store.file_state(&id_a).unwrap(), Some(FileState::Lost));
    assert_eq!(
        store.read_at(&id_a, 0, &mut [0u8; 16]).unwrap(),
        None,
        "reader cached before mark_lost commit must be evicted once loss commits"
    );

    // Case B: a read starts after pre-commit forget_reader, loads the still-ready
    // row before mark_lost commits, and attempts to cache the reader after
    // mark_lost commits; post-commit generation bump must block re-insertion.
    let id_b = published(&harness, &store, 1, b"lost-race-body-b");
    let (loaded_tx, loaded_rx) = std::sync::mpsc::channel::<()>();
    let (commit_done_tx, commit_done_rx) = std::sync::mpsc::channel::<()>();
    *store.catalog().on_ready_file.lock().unwrap() = Some(Box::new(move || {
        loaded_tx.send(()).unwrap();
        commit_done_rx.recv().unwrap();
    }));
    let store_b = store.clone();
    let reader_thread = Arc::new(Mutex::new(None));
    let reader_thread_for_hook = Arc::clone(&reader_thread);
    *store.catalog().on_mark_lost.lock().unwrap() = Some(Box::new(move || {
        let store_for_reader = store_b.clone();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 16];
            store_for_reader.read_at(&id_b, 0, &mut buf)
        });
        loaded_rx.recv().unwrap();
        *reader_thread_for_hook.lock().unwrap() = Some(handle);
    }));
    store.inner.lose(&id_b);
    commit_done_tx.send(()).unwrap();
    let first_read = reader_thread
        .lock()
        .unwrap()
        .take()
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(first_read.unwrap(), Some(16));
    assert_eq!(store.file_state(&id_b).unwrap(), Some(FileState::Lost));
    assert_eq!(
        store.read_at(&id_b, 0, &mut [0u8; 16]).unwrap(),
        None,
        "in-flight read spanning mark_lost commit must not cache a lost reader"
    );
}

#[cfg(unix)]
#[test]
fn rejected_wire_checkpoint_clears_row_and_sweep_continues_past_it() {
    let (harness, store) = fixture();
    let victim = harness.dir.path().join("victim.bin");
    let victim_bytes = vec![0xcd; 4096];
    std::fs::write(&victim, &victim_bytes).unwrap();

    // 1. A symlinked wire checkpoint is cleared on checkpoint_restore so a
    //    subsequent transfer starts cleanly without opening or modifying victim.
    let target0 = harness.catalog.checkpoint(0);
    assert!(store.checkpoint_append(&target0, 0, b"head").unwrap());
    let (link_wire_id, _) = target0.current().unwrap().unwrap();
    replace_with_symlink(store.wire_path(&link_wire_id), &victim);

    // Before clearing, sweep must skip the bad wire entry without failing or
    // touching victim, and still trim a healthy wire tail and unlink orphans
    // in the same shard and later shards.
    let target_healthy = harness.catalog.checkpoint(1);
    assert!(
        store
            .checkpoint_append(&target_healthy, 0, b"good")
            .unwrap()
    );
    let (healthy_wire_id, _) = target_healthy.current().unwrap().unwrap();
    std::fs::write(store.wire_path(&healthy_wire_id), b"good-unrecorded-tail").unwrap();

    let mut same_shard_orphan = FileId([0xff; 16]);
    same_shard_orphan.0[0] = link_wire_id.0[0];
    same_shard_orphan.0[15] = 0xfe;
    let mut later_shard_orphan = FileId([0; 16]);
    later_shard_orphan.0[0] = link_wire_id.0[0].wrapping_add(1);
    later_shard_orphan.0[1] = 0xee;
    later_shard_orphan.0[15] = 1;
    fs_private::create_dir_all_private(&store.shard_dir(same_shard_orphan.0[0])).unwrap();
    fs_private::create_dir_all_private(&store.shard_dir(later_shard_orphan.0[0])).unwrap();
    std::fs::write(store.path(&same_shard_orphan), b"orphan-1").unwrap();
    std::fs::write(store.path(&later_shard_orphan), b"orphan-2").unwrap();

    let totals = sweep_counts(&store, 64);
    assert_eq!(
        totals.orphans_unlinked, 2,
        "sweep must still unlink later orphans"
    );
    assert_eq!(
        totals.wire_tails_trimmed, 1,
        "sweep must still trim healthy wire files after skipping bad ones"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), victim_bytes);
    assert_eq!(
        std::fs::read(store.wire_path(&healthy_wire_id)).unwrap(),
        b"good"
    );

    // Now checkpoint_restore must clear the invalid symlink checkpoint row and
    // return Ok(None) so recovery can start fresh from offset 0.
    let mut out = Vec::new();
    assert_eq!(store.checkpoint_restore(&target0, &mut out).unwrap(), None);
    assert!(out.is_empty());
    assert_eq!(target0.current().unwrap(), None);
    assert!(
        std::fs::symlink_metadata(store.wire_path(&link_wire_id)).is_err(),
        "symlink wire entry itself is unlinked on clear"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), victim_bytes);
    assert!(store.checkpoint_append(&target0, 0, b"recovered").unwrap());
    assert_eq!(restored(&store, &target0).unwrap(), b"recovered");

    // 2. A directory planted at a wire path is skipped by trim_wire and cleared
    //    by checkpoint_reader without opening it or failing recovery.
    let target2 = harness.catalog.checkpoint(2);
    assert!(store.checkpoint_append(&target2, 0, b"dir!").unwrap());
    let (dir_wire_id, _) = target2.current().unwrap().unwrap();
    let dir_wire_path = store.wire_path(&dir_wire_id);
    std::fs::remove_file(&dir_wire_path).unwrap();
    std::fs::create_dir(&dir_wire_path).unwrap();

    assert!(!trim_wire(&dir_wire_path, 4).unwrap());
    assert!(store.checkpoint_reader(&target2).unwrap().is_none());
    assert_eq!(target2.current().unwrap(), None);
    // The directory could not be unlinked by remove_file, so sweep_owed records it
    // while recovery can already start a fresh checkpoint cleanly.
    assert!(store.take_sweep_owed());
    assert!(store.checkpoint_append(&target2, 0, b"fresh").unwrap());
    assert_eq!(restored(&store, &target2).unwrap(), b"fresh");
}
