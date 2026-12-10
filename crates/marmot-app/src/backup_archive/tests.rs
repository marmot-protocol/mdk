use std::collections::BTreeMap;

use cgka_engine::recovery_key::{
    RECOVERY_V1_ENTROPY_LEN, RECOVERY_V2_ENTROPY_LEN, RecoveryKeyHpkeSuite,
    derive_recovery_key_pair_v1, open_with_recovery_key_v1, open_with_recovery_key_v2,
    recovery_v2_tagged_public_key,
};
use cgka_traits::MarmotAppEvent;
use cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN;
use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
use openmls_rust_crypto::RustCrypto;
use storage_sqlite::{ReadPosition, SmallStateValue, SmallStateVersion};

use super::*;
use crate::history_bundle::BundledEvent;

/// A change that makes an index invalid.
type Break = fn(&mut BackupIndex);

/// A listed blob's `(from, expires)`.
type Stretch = (u64, Option<u64>);

const V1_WORDS: [u8; RECOVERY_V1_ENTROPY_LEN] = [7; RECOVERY_V1_ENTROPY_LEN];
const V1_OTHER_WORDS: [u8; RECOVERY_V1_ENTROPY_LEN] = [8; RECOVERY_V1_ENTROPY_LEN];
const V2_WORDS: [u8; RECOVERY_V2_ENTROPY_LEN] = [7; RECOVERY_V2_ENTROPY_LEN];
const V2_OTHER_WORDS: [u8; RECOVERY_V2_ENTROPY_LEN] = [8; RECOVERY_V2_ENTROPY_LEN];
const WRITER: DeviceSlotId = [0x33; 32];
const SERVER: &str = "https://blossom.example/";
const BOOK_CLUB: [u8; 16] = [0x5a; 16];
const FAMILY: [u8; 16] = [0x6b; 16];

fn public_half_v1(entropy: &[u8; RECOVERY_V1_ENTROPY_LEN]) -> Vec<u8> {
    derive_recovery_key_pair_v1(&RustCrypto::default(), entropy)
        .unwrap()
        .public
}

fn public_half_v2(entropy: &[u8; RECOVERY_V2_ENTROPY_LEN]) -> Vec<u8> {
    recovery_v2_tagged_public_key(
        &RustCrypto::default(),
        entropy,
        RecoveryKeyHpkeSuite::DEFAULT_V2,
    )
    .unwrap()
}

fn bundled(epoch: u64, at: u64, retention: Option<u64>) -> BundledEvent {
    BundledEvent {
        event: MarmotAppEvent::new(
            "bb".repeat(32),
            at,
            MARMOT_APP_EVENT_KIND_CHAT,
            Vec::new(),
            format!("message {at}"),
        ),
        epoch,
        retention,
        grant: None,
        keys: None,
    }
}

fn bundle(chat: &[u8], events: Vec<BundledEvent>) -> HistoryBundle {
    let at = |event: &BundledEvent| ChatPosition::of(&event.event, event.epoch);
    let mut bundle = HistoryBundle::new(
        chat,
        &[],
        at(events.first().unwrap()),
        at(events.last().unwrap()),
    );
    bundle.events = events;
    bundle
}

fn items() -> Vec<SmallStateItem> {
    vec![
        SmallStateItem {
            group_id_hex: hex::encode(BOOK_CLUB),
            value: SmallStateValue::Pin(true),
            version: Some(SmallStateVersion {
                version: 3,
                change_id: [9; 16],
            }),
        },
        SmallStateItem {
            group_id_hex: hex::encode(FAMILY),
            value: SmallStateValue::Read(ReadPosition {
                epoch: 2,
                at: 20,
                message_id_hex: "cc".repeat(32),
            }),
            version: None,
        },
    ]
}

/// A written backup: its head's bytes and its blobs by SHA-256.
struct Written {
    head: Vec<u8>,
    blobs: BTreeMap<String, Vec<u8>>,
}

impl Written {
    fn blob(&self, locator: &BlobLocator) -> &[u8] {
        &self.blobs[&locator.sha256]
    }
}

/// A backup of `chats`' bundles and `items`, sealed to `recovery_public_key`.
fn write_with_public_key(
    version: RecoveryKeyVersion,
    recovery_public_key: &[u8],
    chats: &[(&[u8], Vec<HistoryBundle>)],
    items: &[SmallStateItem],
) -> Written {
    let archive_key = ArchiveKey::generate(version);
    let mut index = BackupIndex::new(1_700_000_000, &WRITER);
    let mut blobs = BTreeMap::new();
    for (chat, bundles) in chats {
        for bundle in bundles {
            let number = index.next_blob_number().unwrap();
            let sealed = seal_backup_bundle(&archive_key, number, bundle).unwrap();
            index
                .push_blob(chat, IndexBlob::new(bundle, &sealed, SERVER.into()))
                .unwrap();
            blobs.insert(hex::encode(sealed.sha256), sealed.ciphertext);
        }
    }
    if !items.is_empty() {
        let sealed = seal_backup_small_state(&archive_key, items).unwrap();
        index.small_state = Some(BlobLocator::new(&sealed, SERVER.into()));
        blobs.insert(hex::encode(sealed.sha256), sealed.ciphertext);
    }
    let head = BackupHead::seal(new_backup_id(), &archive_key, recovery_public_key, &index)
        .unwrap()
        .encode();
    Written { head, blobs }
}

fn write_v1(
    words: &[u8; RECOVERY_V1_ENTROPY_LEN],
    chats: &[(&[u8], Vec<HistoryBundle>)],
    items: &[SmallStateItem],
) -> Written {
    write_with_public_key(RecoveryKeyVersion::V1, &public_half_v1(words), chats, items)
}

fn write_v2(
    words: &[u8; RECOVERY_V2_ENTROPY_LEN],
    chats: &[(&[u8], Vec<HistoryBundle>)],
    items: &[SmallStateItem],
) -> Written {
    write_with_public_key(RecoveryKeyVersion::V2, &public_half_v2(words), chats, items)
}

fn open_archive_key_v1(
    head: &BackupHead,
    words: &[u8; RECOVERY_V1_ENTROPY_LEN],
) -> Option<ArchiveKey> {
    let (context, sealed) = head.sealed_archive_key();
    open_with_recovery_key_v1(&RustCrypto::default(), words, &context, sealed)
        .unwrap()
        .and_then(|opened| ArchiveKey::from_opened(head.version, &opened))
}

fn open_archive_key_v2(
    head: &BackupHead,
    words: &[u8; RECOVERY_V2_ENTROPY_LEN],
) -> Option<ArchiveKey> {
    let (context, sealed) = head.sealed_archive_key();
    open_with_recovery_key_v2(
        &RustCrypto::default(),
        words,
        RecoveryKeyHpkeSuite::DEFAULT_V2,
        &context,
        sealed,
    )
    .unwrap()
    .and_then(|opened| ArchiveKey::from_opened(head.version, &opened))
}

fn refusal<T: fmt::Debug>(result: Result<T, AppError>) -> &'static str {
    match result {
        Err(AppError::DeviceGroupRefused(reason)) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn book_club_history() -> Vec<HistoryBundle> {
    vec![
        bundle(&BOOK_CLUB, vec![bundled(1, 10, None), bundled(1, 11, None)]),
        bundle(&BOOK_CLUB, vec![bundled(2, 12, Some(60))]),
    ]
}

fn assert_backup_round_trip(
    head: &BackupHead,
    index: &BackupIndex,
    archive_key: &ArchiveKey,
    written: &Written,
    book_club: &[HistoryBundle],
    family: &[HistoryBundle],
) {
    assert_eq!(index.v, 1);
    assert_eq!(index.written_at, 1_700_000_000);
    assert_eq!(index.writer, hex::encode(WRITER));
    assert_eq!(
        head.encode().starts_with(br#"{"v":2,"#),
        head.version == RecoveryKeyVersion::V2
    );

    let mut opened = BTreeMap::<String, Vec<HistoryBundle>>::new();
    for (number, chat, blob) in index.blobs() {
        let bundle = open_backup_bundle(
            archive_key,
            number,
            chat,
            blob,
            written.blob(&blob.locator()),
        )
        .unwrap();
        opened.entry(chat.chat.clone()).or_default().push(bundle);
    }
    assert_eq!(
        opened,
        BTreeMap::from([
            (hex::encode(BOOK_CLUB), book_club.to_vec()),
            (hex::encode(FAMILY), family.to_vec()),
        ])
    );
    let small_state = index.small_state.as_ref().unwrap();
    assert_eq!(
        open_backup_small_state(archive_key, small_state, written.blob(small_state)).unwrap(),
        items()
    );
}

/// C1: what a writer wrote is what the words open, blob for blob, in both
/// Recovery Key v2 (head v=2, index v=1) and legacy v1 (head v=1, index v=1).
#[test]
fn a_backup_opens_with_its_words_to_exactly_what_was_written() {
    let book_club = book_club_history();
    let family = vec![bundle(&FAMILY, vec![bundled(5, 50, Some(0))])];

    let v2_written = write_v2(
        &V2_WORDS,
        &[(&BOOK_CLUB, book_club.clone()), (&FAMILY, family.clone())],
        &items(),
    );
    let v2_head = BackupHead::decode(&v2_written.head).unwrap();
    assert_eq!(v2_head.version, RecoveryKeyVersion::V2);
    let v2_index = v2_head.open_index(&public_half_v2(&V2_WORDS)).unwrap();
    let v2_archive_key =
        open_archive_key_v2(&v2_head, &V2_WORDS).expect("v2 words open the archive key");
    assert_backup_round_trip(
        &v2_head,
        &v2_index,
        &v2_archive_key,
        &v2_written,
        &book_club,
        &family,
    );

    let v1_written = write_v1(
        &V1_WORDS,
        &[(&BOOK_CLUB, book_club.clone()), (&FAMILY, family.clone())],
        &items(),
    );
    let v1_head = BackupHead::decode(&v1_written.head).unwrap();
    assert_eq!(v1_head.version, RecoveryKeyVersion::V1);
    let v1_index = v1_head.open_index(&public_half_v1(&V1_WORDS)).unwrap();
    let v1_archive_key =
        open_archive_key_v1(&v1_head, &V1_WORDS).expect("v1 words open the archive key");
    assert_backup_round_trip(
        &v1_head,
        &v1_index,
        &v1_archive_key,
        &v1_written,
        &book_club,
        &family,
    );
}

/// C1: the account's devices read what a backup holds with the public half
/// alone; only the words open its content, and cross-version public keys are
/// rejected at version check before decrypt.
#[test]
fn the_public_half_reads_the_index_but_only_the_words_open_the_archive_key() {
    let written = write_v2(&V2_WORDS, &[(&BOOK_CLUB, book_club_history())], &[]);
    let head = BackupHead::decode(&written.head).unwrap();

    let index = head.open_index(&public_half_v2(&V2_WORDS)).unwrap();
    let stretches = index
        .blobs()
        .map(|(number, chat, blob)| (number, chat.chat.clone(), blob.from.at, blob.to.at))
        .collect::<Vec<_>>();
    assert_eq!(
        stretches,
        vec![
            (0, hex::encode(BOOK_CLUB), 10, 11),
            (1, hex::encode(BOOK_CLUB), 12, 12),
        ]
    );
    assert_eq!(index.small_state, None);
    assert_eq!(
        refusal(head.open_index(&public_half_v2(&V2_OTHER_WORDS))),
        "backup_decrypt"
    );
    assert_eq!(
        refusal(head.open_index(&public_half_v1(&V1_WORDS))),
        "backup_format"
    );
    assert!(open_archive_key_v2(&head, &V2_OTHER_WORDS).is_none());
    assert!(open_archive_key_v2(&head, &V2_WORDS).is_some());

    let v1_written = write_v1(&V1_WORDS, &[(&BOOK_CLUB, book_club_history())], &[]);
    let v1_head = BackupHead::decode(&v1_written.head).unwrap();
    assert_eq!(
        refusal(v1_head.open_index(&public_half_v2(&V2_WORDS))),
        "backup_format"
    );
    assert_eq!(
        refusal(v1_head.open_index(&public_half_v1(&V1_OTHER_WORDS))),
        "backup_decrypt"
    );
}

/// C2: a holder of the public half can write an index, but not one the
/// archive key opens with: the seal binds the index ciphertext and the id.
#[test]
fn an_altered_or_moved_index_leaves_the_archive_key_sealed() {
    let first =
        BackupHead::decode(&write_v2(&V2_WORDS, &[(&BOOK_CLUB, book_club_history())], &[]).head)
            .unwrap();
    let mut altered_index = first.open_index(&public_half_v2(&V2_WORDS)).unwrap();
    altered_index.chats[0].blobs.pop();
    let altered = BackupHead {
        index: cipher(&index_key(
            RecoveryKeyVersion::V2,
            &public_half_v2(&V2_WORDS),
            &first.id,
        ))
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: &altered_index.encode().unwrap(),
                aad: INDEX_AAD,
            },
        )
        .unwrap(),
        ..first.clone()
    };
    assert_eq!(
        altered.open_index(&public_half_v2(&V2_WORDS)).unwrap(),
        altered_index
    );
    assert!(open_archive_key_v2(&altered, &V2_WORDS).is_none());

    let second =
        BackupHead::decode(&write_v2(&V2_WORDS, &[(&BOOK_CLUB, book_club_history())], &[]).head)
            .unwrap();
    let moved = BackupHead {
        index: second.index.clone(),
        ..first.clone()
    };
    assert!(open_archive_key_v2(&moved, &V2_WORDS).is_none());
    let renamed = BackupHead {
        id: second.id,
        ..first
    };
    assert!(open_archive_key_v2(&renamed, &V2_WORDS).is_none());
}

/// C2: a blob opens only as the blob its index entry names: another blob,
/// the right blob under another number, or one of another backup is
/// refused, as is a bundle whose chat or stretch is not the entry's.
#[test]
fn a_blob_opens_only_as_the_blob_its_index_entry_names() {
    let written = write_v2(&V2_WORDS, &[(&BOOK_CLUB, book_club_history())], &items());
    let head = BackupHead::decode(&written.head).unwrap();
    let index = head.open_index(&public_half_v2(&V2_WORDS)).unwrap();
    let archive_key = open_archive_key_v2(&head, &V2_WORDS).unwrap();
    let chat = &index.chats[0];
    let (first, second) = (&chat.blobs[0], &chat.blobs[1]);
    let first_blob = written.blob(&first.locator());

    assert_eq!(
        refusal(open_backup_bundle(
            &archive_key,
            1,
            chat,
            second,
            first_blob
        )),
        "backup_blob_hash"
    );
    assert_eq!(
        refusal(open_backup_bundle(&archive_key, 1, chat, first, first_blob)),
        "history_bundle_decrypt"
    );
    let other = write_v2(&V2_WORDS, &[(&BOOK_CLUB, book_club_history())], &[]);
    let other_head = BackupHead::decode(&other.head).unwrap();
    let other_index = other_head.open_index(&public_half_v2(&V2_WORDS)).unwrap();
    let other_first = &other_index.chats[0].blobs[0];
    assert_eq!(
        refusal(open_backup_bundle(
            &archive_key,
            0,
            &other_index.chats[0],
            other_first,
            other.blob(&other_first.locator()),
        )),
        "history_bundle_decrypt"
    );

    let elsewhere = IndexChat {
        chat: hex::encode(FAMILY),
        blobs: chat.blobs.clone(),
    };
    assert_eq!(
        refusal(open_backup_bundle(
            &archive_key,
            0,
            &elsewhere,
            first,
            first_blob
        )),
        "backup_blob_mismatch"
    );
    let shorter = IndexBlob {
        to: first.from.clone(),
        ..first.clone()
    };
    assert_eq!(
        refusal(open_backup_bundle(
            &archive_key,
            0,
            chat,
            &shorter,
            first_blob
        )),
        "backup_blob_mismatch"
    );

    let small_state = index.small_state.as_ref().unwrap();
    assert_eq!(
        refusal(open_backup_small_state(
            &archive_key,
            small_state,
            first_blob
        )),
        "backup_blob_hash"
    );
    let other_key = ArchiveKey::generate(RecoveryKeyVersion::V2);
    assert_eq!(
        refusal(open_backup_small_state(
            &other_key,
            small_state,
            written.blob(small_state)
        )),
        "backup_decrypt"
    );
}

/// C3: the derivations for both v2 (`HKDF-SHA384`) and legacy v1 (`HKDF-SHA256`),
/// shared with the spec (`marmot#545`): archive key `01` × 32, backup id `02` × 16,
/// nonce `03` × 32, and all-zero entropy.
#[test]
fn the_keys_derive_as_the_published_vectors() {
    // Recovery Key v2 vectors (HKDF-SHA384)
    let v2_archive_key = ArchiveKey {
        version: RecoveryKeyVersion::V2,
        bytes: Zeroizing::new([1; 32]),
    };
    let v2_tagged = public_half_v2(&[0; RECOVERY_V2_ENTROPY_LEN]);
    assert_eq!(
        hex::encode(Sha256::digest(&v2_tagged)),
        "9f94c4bcdedd802be34a04fe5d2995eb6e370850b868a95a5555d7aaddcc5994"
    );
    for (key, expected) in [
        (
            v2_archive_key.blob_key(0),
            "b09cf74af599bad05cb8929d06443f8cc6e75207e76c30790e6a044887f5dfa9",
        ),
        (
            v2_archive_key.blob_key(1),
            "a7ccd8df15de74ce86f5c0a40674a84b6e1624ddd4df4b413aefe851d76ba04a",
        ),
        (
            v2_archive_key.small_state_key(),
            "e82fc16ed215907ffc31a7539f159ee8fd33a122d52cb35dae582512151338c2",
        ),
        (
            index_key(RecoveryKeyVersion::V2, &v2_tagged, &[2; BACKUP_ID_LEN]),
            "8602d6a2d6010ffb8c847d0379a77f2bd89e946e295fcbcdd33eb85df59a0aea",
        ),
        (
            pointer_key(RecoveryKeyVersion::V2, &v2_tagged, &[3; POINTER_NONCE_LEN]),
            "b306030d7f5a82d3233e497307eee49e9f8992801819c47fb53d527543aac42f",
        ),
    ] {
        assert_eq!(hex::encode(*key), expected);
    }
    assert_eq!(
        backup_address(&v2_tagged).unwrap(),
        "4ff30d6dcba5289cbd25164f85e1fdde10eea202c4281b15e264db0dcb15c3b9"
    );

    // Legacy v1 vectors (HKDF-SHA256)
    let v1_archive_key = ArchiveKey {
        version: RecoveryKeyVersion::V1,
        bytes: Zeroizing::new([1; 32]),
    };
    let v1_public_key =
        hex::decode("aed5608fc1960f7992decafb36786d19508dce48e02288785cf24e557d58a368").unwrap();
    assert_eq!(v1_public_key, public_half_v1(&[0; RECOVERY_V1_ENTROPY_LEN]));
    for (key, expected) in [
        (
            v1_archive_key.blob_key(0),
            "b3491be68bcd1393f68892cf51e46650f231cd91bf118e0a62a7cfa974e51a73",
        ),
        (
            v1_archive_key.blob_key(1),
            "7ffee8e8a3c2e1546c3a652dc8244be7410707500f706d808461372c2e51f0f7",
        ),
        (
            v1_archive_key.small_state_key(),
            "3f775330af21efc398c027d0fbc8775c6a0d521293c1be67bd73e1febb9dfc54",
        ),
        (
            index_key(RecoveryKeyVersion::V1, &v1_public_key, &[2; BACKUP_ID_LEN]),
            "18da5e74bcd81f43d7e6639dfcc464515f380d6ce016496e07597f2a78ff6ffa",
        ),
        (
            pointer_key(
                RecoveryKeyVersion::V1,
                &v1_public_key,
                &[3; POINTER_NONCE_LEN],
            ),
            "6ff7b6daf27f4a3077211f77a649015e7b970dd3a181880df03248fffbb2829b",
        ),
    ] {
        assert_eq!(hex::encode(*key), expected);
    }
    assert_eq!(
        backup_address(&v1_public_key).unwrap(),
        "ca91082df78442521072c16b0ac389d309233ec3aaca978e900e0077f06c7c58"
    );
}

#[test]
fn a_head_is_written_compact_and_decodes_to_itself() {
    for (version, wire_v) in [(RecoveryKeyVersion::V1, 1), (RecoveryKeyVersion::V2, 2)] {
        let head = BackupHead {
            version,
            id: [0xab; BACKUP_ID_LEN],
            sealed_key: vec![1, 2, 3],
            index: vec![4, 5],
        };
        let encoded = head.encode();
        assert_eq!(
            String::from_utf8(encoded.clone()).unwrap(),
            format!(
                r#"{{"v":{wire_v},"id":"{}","key":"AQID","index":"BAU="}}"#,
                "ab".repeat(16)
            )
        );
        assert_eq!(BackupHead::decode(&encoded).unwrap(), head);
    }
}

#[test]
fn a_head_that_breaks_the_format_is_refused() {
    let id = "ab".repeat(16);
    for head in [
        format!(r#"{{"v":0,"id":"{id}","key":"AQID","index":"BAU="}}"#),
        format!(r#"{{"v":3,"id":"{id}","key":"AQID","index":"BAU="}}"#),
        format!(
            r#"{{"v":1,"id":"{}","key":"AQID","index":"BAU="}}"#,
            "AB".repeat(16)
        ),
        format!(
            r#"{{"v":2,"id":"{}","key":"AQID","index":"BAU="}}"#,
            "ab".repeat(15)
        ),
        format!(r#"{{"v":1,"id":"{id}","key":"","index":"BAU="}}"#),
        format!(r#"{{"v":2,"id":"{id}","key":"AQID","index":"not base64"}}"#),
        format!(r#"{{"v":1,"id":"{id}","key":"AQID"}}"#),
        format!(r#"{{"v":1,"id":"{id}","key":"AQID","index":"BAU=","extra":1}}"#),
        format!(r#"{{"v":1,"id":"{id}","key":"AQID","key":"AQID","index":"BAU="}}"#),
        format!(r#"{{"v":1,"id":"{id}","key":null,"index":"BAU="}}"#),
    ] {
        assert_eq!(
            refusal(BackupHead::decode(head.as_bytes())),
            "backup_format",
            "{head}"
        );
    }
    assert_eq!(
        refusal(BackupHead::decode(&vec![b' '; MAX_BACKUP_HEAD_BYTES + 1])),
        "backup_too_large"
    );
}

#[test]
fn an_index_that_breaks_the_format_is_refused_whole() {
    let mut index = BackupIndex::new(10, &WRITER);
    let book_club = book_club_history();
    for bundle in &book_club {
        let sealed = SealedBlob {
            ciphertext: vec![0; 32],
            sha256: [0x11; 32],
        };
        index
            .push_blob(&BOOK_CLUB, IndexBlob::new(bundle, &sealed, SERVER.into()))
            .unwrap();
    }
    assert_eq!(
        BackupIndex::decode(&index.encode().unwrap()).unwrap(),
        index
    );

    let broken: [(&str, Break); 10] = [
        ("version", |index| index.v = 2),
        ("writer", |index| index.writer = "33".repeat(31)),
        ("chat named twice", |index| {
            let again = index.chats[0].clone();
            index.chats.push(again);
        }),
        ("chat with no blobs", |index| index.chats[0].blobs.clear()),
        ("chat not hex", |index| {
            index.chats[0].chat = "5A".repeat(16)
        }),
        ("stretch backwards", |index| {
            let blob = &mut index.chats[0].blobs[0];
            std::mem::swap(&mut blob.from, &mut blob.to);
        }),
        ("empty blob", |index| index.chats[0].blobs[0].size = 0),
        ("oversized blob", |index| {
            index.chats[0].blobs[0].size = MAX_BACKUP_BLOB_BYTES + 1
        }),
        ("server not normalized", |index| {
            index.chats[0].blobs[0].server = "https://Blossom.example/".into()
        }),
        ("small-state hash", |index| {
            index.small_state = Some(BlobLocator {
                sha256: "11".repeat(31),
                size: 1,
                server: SERVER.into(),
            })
        }),
    ];
    for (case, break_it) in broken {
        let mut broken = index.clone();
        break_it(&mut broken);
        assert_eq!(
            refusal(BackupIndex::decode(&broken.encode().unwrap())),
            "backup_format",
            "{case}"
        );
    }
    let null_expiry = String::from_utf8(index.encode().unwrap())
        .unwrap()
        .replacen(r#""sha256""#, r#""expires":null,"sha256""#, 1);
    assert_eq!(
        refusal(BackupIndex::decode(null_expiry.as_bytes())),
        "backup_format"
    );
}

/// An index records the writer's `ReInit` links only as `v: 2`, and is
/// refused whole when they do not form chains.
#[test]
fn an_index_carries_reinit_lineage_only_as_v2_and_refuses_broken_chains() {
    let link = |predecessor: &str, successor: &str| ReInitLink {
        predecessor: predecessor.into(),
        successor: successor.into(),
        old_epoch: 4,
        ciphersuite: 0x0021,
    };
    let (g1, g2, g3, g4) = (
        "a1".repeat(16),
        "b2".repeat(16),
        "c3".repeat(16),
        "d4".repeat(16),
    );
    let mut index = BackupIndex::new(10, &WRITER);
    index.set_lineage(Vec::new());
    assert!(
        !String::from_utf8(index.encode().unwrap())
            .unwrap()
            .contains("lineage"),
        "an account without ReInits writes the v1 index it always did"
    );
    assert_eq!(index.v, 1);
    index.set_lineage(vec![link(&g1, &g2), link(&g2, &g3), link(&g4, &g1)]);
    assert_eq!(index.v, 2);
    assert_eq!(
        BackupIndex::decode(&index.encode().unwrap()).unwrap(),
        index
    );

    let broken: [(&str, u64, Option<Vec<ReInitLink>>); 8] = [
        ("v1 with lineage", 1, Some(vec![link(&g1, &g2)])),
        ("v2 without lineage", 2, None),
        ("v2 with no links", 2, Some(Vec::new())),
        ("cycle", 2, Some(vec![link(&g1, &g2), link(&g2, &g1)])),
        (
            "a chain into a cycle",
            2,
            Some(vec![link(&g1, &g2), link(&g2, &g3), link(&g3, &g2)]),
        ),
        (
            "a group replaced twice",
            2,
            Some(vec![link(&g1, &g2), link(&g1, &g3)]),
        ),
        (
            "a group replacing two",
            2,
            Some(vec![link(&g1, &g3), link(&g2, &g3)]),
        ),
        ("replaces itself", 2, Some(vec![link(&g1, &g1)])),
    ];
    for (case, v, lineage) in broken {
        let mut broken = index.clone();
        broken.v = v;
        broken.lineage = lineage;
        assert_eq!(
            refusal(BackupIndex::decode(&broken.encode().unwrap())),
            "backup_format",
            "{case}"
        );
    }
}

#[test]
fn a_chats_blobs_are_numbered_in_index_order_and_added_together() {
    let mut index = BackupIndex::new(10, &WRITER);
    let blob = |bundle: &HistoryBundle| {
        IndexBlob::new(
            bundle,
            &SealedBlob {
                ciphertext: vec![0; 32],
                sha256: [0x11; 32],
            },
            SERVER.into(),
        )
    };
    let book_club = book_club_history();
    let family = bundle(&FAMILY, vec![bundled(5, 50, None)]);
    index.push_blob(&BOOK_CLUB, blob(&book_club[0])).unwrap();
    index.push_blob(&BOOK_CLUB, blob(&book_club[1])).unwrap();
    index.push_blob(&FAMILY, blob(&family)).unwrap();
    assert_eq!(index.next_blob_number().unwrap(), 3);
    assert_eq!(
        index
            .blobs()
            .map(|(number, chat, blob)| (number, chat.chat.clone(), blob.from.at))
            .collect::<Vec<_>>(),
        vec![
            (0, hex::encode(BOOK_CLUB), 10),
            (1, hex::encode(BOOK_CLUB), 12),
            (2, hex::encode(FAMILY), 50),
        ]
    );
    assert_eq!(
        refusal(index.push_blob(&BOOK_CLUB, blob(&book_club[1]))),
        "backup_chat_order"
    );
}

/// A blob expires when its last event does, never while one of its events
/// has no retention or a retention of 0.
#[test]
fn a_blob_expires_once_everything_in_it_has() {
    let expires = |events| bundle_expires(&bundle(&BOOK_CLUB, events));
    assert_eq!(
        expires(vec![bundled(1, 10, Some(60)), bundled(1, 20, Some(5))]),
        Some(70)
    );
    assert_eq!(
        expires(vec![bundled(1, 10, Some(60)), bundled(1, 20, None)]),
        None
    );
    assert_eq!(
        expires(vec![bundled(1, 10, Some(0)), bundled(1, 20, Some(5))]),
        None
    );
    assert_eq!(
        expires(vec![bundled(1, MAX_INTEGER, Some(MAX_INTEGER))]),
        Some(MAX_INTEGER)
    );
    let mut empty = bundle(&BOOK_CLUB, vec![bundled(1, 10, None)]);
    empty.events.clear();
    assert_eq!(bundle_expires(&empty), Some(0));
}

fn entry(id: u8, written_at: u64, server: &str) -> PointerEntry {
    PointerEntry::new(
        &[id; BACKUP_ID_LEN],
        written_at,
        BlobLocator {
            sha256: hex::encode([id; 32]),
            size: 1_000,
            server: server.into(),
        },
    )
}

/// A pointer's content holding `plaintext` sealed under `version` and `aad`.
fn sealed_pointer_with(
    version: RecoveryKeyVersion,
    aad: &[u8],
    plaintext: &[u8],
    recovery_public_key: &[u8],
) -> String {
    let nonce = [3; POINTER_NONCE_LEN];
    let ciphertext = cipher(&pointer_key(version, recovery_public_key, &nonce))
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap();
    BASE64_STANDARD.encode([nonce.as_slice(), &ciphertext].concat())
}

/// C4: a pointer listing as many backups as it may, each head on a server
/// with the longest URL a locator takes, opens to itself and stays well
/// under the 64 KiB a relay with default limits takes. Only the public
/// half it was sealed to opens it, in both v1 and v2.
#[test]
fn a_full_pointer_opens_to_itself_and_fits_a_default_relay() {
    let server = format!(
        "https://blossom.example/{}",
        "p".repeat(ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN - 24)
    );
    assert!(blossom_server_is_valid(&server));

    for (version, public_key, other_key) in [
        (
            RecoveryKeyVersion::V2,
            public_half_v2(&V2_WORDS),
            public_half_v2(&V2_OTHER_WORDS),
        ),
        (
            RecoveryKeyVersion::V1,
            public_half_v1(&V1_WORDS),
            public_half_v1(&V1_OTHER_WORDS),
        ),
    ] {
        let pointer = BackupPointer::new(
            version,
            (0..MAX_POINTER_BACKUPS as u8)
                .map(|id| entry(id, u64::from(id), &server))
                .collect(),
        );
        assert_eq!(
            pointer.backups[0].written_at,
            MAX_POINTER_BACKUPS as u64 - 1
        );

        let content = pointer.seal(&public_key).unwrap();
        assert!(content.len() < 64 * 1024 - 1024, "{}", content.len());
        assert_eq!(BackupPointer::open(&content, &public_key).unwrap(), pointer);
        assert_eq!(
            refusal(BackupPointer::open(&content, &other_key)),
            "backup_decrypt"
        );
        let mut over = pointer.backups.clone();
        over.push(entry(0xff, 0, SERVER));
        assert_eq!(
            refusal(BackupPointer::new(version, over).seal(&public_key)),
            "backup_too_large"
        );
    }
}

#[test]
fn a_pointer_that_breaks_the_format_is_refused_whole() {
    let v2_key = public_half_v2(&V2_WORDS);
    let listing_v = |v: u64, entries: Vec<PointerEntry>| {
        serde_json::to_string(&BackupPointer {
            v,
            backups: entries,
        })
        .unwrap()
    };
    let fine = listing_v(2, vec![entry(2, 20, SERVER), entry(1, 10, SERVER)]);
    assert!(
        BackupPointer::open(
            &sealed_pointer_with(
                RecoveryKeyVersion::V2,
                POINTER_AAD_V2,
                fine.as_bytes(),
                &v2_key
            ),
            &v2_key
        )
        .is_ok()
    );
    // Pointer sealed with v1 AAD under a v2 key must not open.
    assert_eq!(
        refusal(BackupPointer::open(
            &sealed_pointer_with(
                RecoveryKeyVersion::V2,
                POINTER_AAD_V1,
                fine.as_bytes(),
                &v2_key
            ),
            &v2_key
        )),
        "backup_decrypt"
    );

    let mut upper = entry(0xab, 20, SERVER);
    upper.id = upper.id.to_uppercase();
    let mut short = entry(2, 20, SERVER);
    short.id.truncate(30);
    let mut oversized = entry(3, 20, SERVER);
    oversized.head.size = MAX_BACKUP_HEAD_BYTES as u64 + 1;
    for broken in [
        fine.replacen(r#""v":2"#, r#""v":1"#, 1),
        fine.replacen(r#""v":2"#, r#""v":3"#, 1),
        fine.replacen(r#""v":2,"#, "", 1),
        fine.replacen(r#""v":2"#, r#""v":2,"more":1"#, 1),
        listing_v(2, vec![entry(1, 10, SERVER), entry(2, 20, SERVER)]),
        listing_v(2, vec![entry(1, 20, SERVER), entry(1, 10, SERVER)]),
        listing_v(2, vec![upper]),
        listing_v(2, vec![short]),
        listing_v(2, vec![oversized]),
        listing_v(2, vec![entry(1, MAX_INTEGER + 1, SERVER)]),
        listing_v(2, vec![entry(1, 10, "https://blossom.example")]),
        listing_v(
            2,
            (0..=MAX_POINTER_BACKUPS as u8)
                .map(|id| entry(id, 0, SERVER))
                .collect(),
        ),
    ] {
        assert_eq!(
            refusal(BackupPointer::open(
                &sealed_pointer_with(
                    RecoveryKeyVersion::V2,
                    POINTER_AAD_V2,
                    broken.as_bytes(),
                    &v2_key
                ),
                &v2_key
            )),
            "backup_format",
            "{broken}"
        );
    }

    // Legacy v1 rejects "v": 2 inside a v1 pointer.
    let v1_key = public_half_v1(&V1_WORDS);
    let v1_with_v2 = listing_v(2, vec![entry(1, 10, SERVER)]);
    assert_eq!(
        refusal(BackupPointer::open(
            &sealed_pointer_with(
                RecoveryKeyVersion::V1,
                POINTER_AAD_V1,
                v1_with_v2.as_bytes(),
                &v1_key
            ),
            &v1_key
        )),
        "backup_format"
    );

    assert_eq!(
        refusal(BackupPointer::open("not base64", &v2_key)),
        "backup_format"
    );
    assert_eq!(
        refusal(BackupPointer::open(
            &sealed_pointer_with(
                RecoveryKeyVersion::V2,
                POINTER_AAD_V2,
                fine.as_bytes(),
                &v2_key
            ),
            &[0x04; 33]
        )),
        "backup_recovery_key"
    );
    assert_eq!(refusal(backup_address(&[0x04; 33])), "backup_recovery_key");
}

fn position(at: u64) -> ChatPosition {
    ChatPosition {
        epoch: 1,
        at,
        id: format!("{at:064x}"),
    }
}

/// A listed backup `id`, written at `written_at`, holding for each chat
/// one blob per `(from, expires)`.
fn listed(id: u8, written_at: u64, chats: &[(&[u8], &[Stretch])]) -> ListedBackup {
    let mut index = BackupIndex::new(written_at, &WRITER);
    for (chat, blobs) in chats {
        for (from, expires) in *blobs {
            let blob = IndexBlob {
                from: position(*from),
                to: position(from + 1),
                expires: *expires,
                sha256: hex::encode([id; 32]),
                size: 1,
                server: SERVER.into(),
            };
            index.push_blob(chat, blob).unwrap();
        }
    }
    ListedBackup {
        entry: entry(id, written_at, SERVER),
        index: Some(index),
    }
}

fn ids(backups: &[ListedBackup]) -> Vec<u8> {
    backups
        .iter()
        .map(|backup| hex::decode(&backup.entry.id).unwrap()[0])
        .collect()
}

/// C5: a pointer keeps the newest two backups, and an older one only
/// while it is the last to hold some of a chat's history: an unexpired
/// stretch that starts before every newer kept backup's for that chat, or
/// a chat none of them holds. A backup whose head was not read is kept.
#[test]
fn a_pointer_keeps_the_newest_two_and_each_last_holder() {
    const NOW: u64 = 100;
    let x: &[u8] = &BOOK_CLUB;
    let y: &[u8] = &FAMILY;
    let newest = || {
        vec![
            listed(9, 90, &[(x, &[(10, None)])]),
            listed(8, 80, &[(x, &[(10, None)])]),
        ]
    };
    let unread = |id, written_at| ListedBackup {
        entry: entry(id, written_at, SERVER),
        index: None,
    };
    for (case, older, kept, dropped) in [
        (
            "covered",
            vec![listed(1, 10, &[(x, &[(10, None), (20, None)])])],
            vec![9, 8],
            vec![1],
        ),
        (
            "an earlier stretch",
            vec![listed(1, 10, &[(x, &[(5, None)])])],
            vec![9, 8, 1],
            vec![],
        ),
        (
            "an earlier stretch since expired",
            vec![listed(1, 10, &[(x, &[(5, Some(NOW)), (10, None)])])],
            vec![9, 8],
            vec![1],
        ),
        (
            "an earlier stretch not yet expired",
            vec![listed(1, 10, &[(x, &[(5, Some(NOW + 1))])])],
            vec![9, 8, 1],
            vec![],
        ),
        (
            "a chat no newer backup holds",
            vec![listed(1, 10, &[(x, &[(10, None)]), (y, &[(50, None)])])],
            vec![9, 8, 1],
            vec![],
        ),
        (
            "covered by an older kept backup",
            vec![
                listed(2, 20, &[(x, &[(5, None)])]),
                listed(1, 10, &[(x, &[(5, None)])]),
            ],
            vec![9, 8, 2],
            vec![1],
        ),
        (
            "unread, and not covering",
            vec![unread(2, 20), listed(1, 10, &[(x, &[(5, None)])])],
            vec![9, 8, 2, 1],
            vec![],
        ),
    ] {
        let mut listing = newest();
        listing.extend(older);
        listing.reverse();
        let (kept_now, dropped_now) = retain(listing, NOW);
        assert_eq!(
            (ids(&kept_now), ids(&dropped_now)),
            (kept, dropped),
            "{case}"
        );
    }

    // Past the cap the oldest go, even an unread one.
    let mut listing = vec![unread(0, 0)];
    listing.extend((1..=MAX_POINTER_BACKUPS as u8).map(|id| {
        let chat = [id; 16];
        listed(id, u64::from(id), &[(&chat, &[(1, None)])])
    }));
    let (kept, dropped) = retain(listing, NOW);
    assert_eq!(
        ids(&kept),
        (1..=MAX_POINTER_BACKUPS as u8).rev().collect::<Vec<_>>()
    );
    assert_eq!(ids(&dropped), vec![0]);
}
