//! Local attachment discovery and opaque process-local cursor/version ownership.
use crate::commands::{deliver, deliver_opt, try_arg};
use crate::macros::{c_enum, c_mirror};
use crate::memory::{
    CFree, boxed, boxed_opt, free_boxed, free_guard, free_vec, owned_vec, required_str,
};
use crate::types::media::MarmotMediaAttachmentOutcome;
use crate::{MarmotClient, MarmotStatus, check_out, client_ref, ffi_guard, preflight_out_ptr};
use marmot_uniffi::conversions::*;
use std::{ffi::c_char, sync::Arc};

pub struct MarmotAttachmentHistoryCursor {
    inner: Arc<AttachmentHistoryCursor>,
}
pub struct MarmotAttachmentHistoryVersion {
    inner: Arc<AttachmentHistoryVersion>,
}
impl From<Arc<AttachmentHistoryCursor>> for MarmotAttachmentHistoryCursor {
    fn from(inner: Arc<AttachmentHistoryCursor>) -> Self {
        Self { inner }
    }
}
impl From<Arc<AttachmentHistoryVersion>> for MarmotAttachmentHistoryVersion {
    fn from(inner: Arc<AttachmentHistoryVersion>) -> Self {
        Self { inner }
    }
}
impl CFree for MarmotAttachmentHistoryCursor {
    unsafe fn free_in_place(&mut self) {}
}
impl CFree for MarmotAttachmentHistoryVersion {
    unsafe fn free_in_place(&mut self) {}
}
c_enum! { MarmotAttachmentCategory from AttachmentCategoryFfi { Image, Video, Audio, File, Rejected, } }
c_enum! { MarmotAttachmentRole from AttachmentRoleFfi { Shared, InlineEmoji, } }
c_enum! { MarmotAttachmentHistoryChange from AttachmentHistoryChangeFfi { Unchanged, Additions, RestartRequired, } }
c_mirror! { MarmotAttachmentEntry from AttachmentEntryFfi,
free marmot_attachment_entry_free {
    str message_id_hex,
    str source_message_id_hex,
    str sender,
    copy timeline_at: u64,
    copy received_at: u64,
    opt_copy has_source_epoch/source_epoch: u64,
    copy category: MarmotAttachmentCategory,
    copy role: MarmotAttachmentRole,
    rec attachment: MarmotMediaAttachmentOutcome,
} }
/// Resolve one active custom-emoji reaction's encrypted artwork without network work.
/// Writes NULL with MARMOT_STATUS_OK when no eligible matching artwork is available.
/// Use the returned original source slot with attachment acquisition and local reads.
/// Free a non-NULL result with marmot_attachment_entry_free. Blocking: call off the UI thread.
/// # Safety
/// Client and strings must be live; out must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_reaction_attachment(
    client: *const MarmotClient,
    account_ref: *const c_char,
    group_id_hex: *const c_char,
    reaction_message_id_hex: *const c_char,
    out: *mut *mut MarmotAttachmentEntry,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let group = try_arg!(unsafe { required_str(group_id_hex) });
        let reaction = try_arg!(unsafe { required_str(reaction_message_id_hex) });
        unsafe {
            deliver_opt(
                client.block_on(client.marmot.reaction_attachment(account, group, reaction)),
                out,
            )
        }
    })
}
/// All fields, including opaque handles, are owned by this page's result.
/// Keep that result live while borrowing its cursor/version; do not free fields separately.
#[repr(C)]
pub struct MarmotAttachmentPage {
    pub entries: *mut MarmotAttachmentEntry,
    pub entries_len: usize,
    pub version: *mut MarmotAttachmentHistoryVersion,
    pub next_cursor: *mut MarmotAttachmentHistoryCursor,
    pub has_more: bool,
}
impl From<AttachmentPageFfi> for MarmotAttachmentPage {
    fn from(value: AttachmentPageFfi) -> Self {
        let (entries, entries_len) = owned_vec(value.entries.into_iter().map(Into::into).collect());
        Self {
            entries,
            entries_len,
            version: boxed(value.version.into()),
            next_cursor: boxed_opt(value.next_cursor.map(Into::into)),
            has_more: value.has_more,
        }
    }
}
impl CFree for MarmotAttachmentPage {
    unsafe fn free_in_place(&mut self) {
        unsafe {
            free_vec(self.entries, self.entries_len);
            free_boxed(self.version);
            free_boxed(self.next_cursor);
        }
    }
}
#[repr(C)]
pub enum MarmotAttachmentPageRead {
    Page { page: MarmotAttachmentPage },
    RestartRequired,
    CursorMismatch,
    InvalidLimit,
}
impl From<AttachmentPageReadFfi> for MarmotAttachmentPageRead {
    fn from(value: AttachmentPageReadFfi) -> Self {
        match value {
            AttachmentPageReadFfi::Page { page } => Self::Page { page: page.into() },
            AttachmentPageReadFfi::RestartRequired => Self::RestartRequired,
            AttachmentPageReadFfi::CursorMismatch => Self::CursorMismatch,
            AttachmentPageReadFfi::InvalidLimit => Self::InvalidLimit,
        }
    }
}
impl CFree for MarmotAttachmentPageRead {
    unsafe fn free_in_place(&mut self) {
        if let Self::Page { page } = self {
            unsafe { page.free_in_place() };
        }
    }
}
/// Deep-free a page result and its cursor/version. NULL is a no-op.
/// # Safety
/// Value must be NULL or an owned result, not freed or borrowed by an active call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_page_read_free(value: *mut MarmotAttachmentPageRead) {
    free_guard(|| unsafe { free_boxed(value) });
}
/// Free a standalone version returned by a version read or clone, not a page field.
/// # Safety
/// Value must be NULL or a standalone owned version, with no active borrows.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_history_version_free(
    value: *mut MarmotAttachmentHistoryVersion,
) {
    free_guard(|| unsafe { free_boxed(value) });
}
/// Retain a standalone baseline version without retaining its owning page.
/// Free the result with marmot_attachment_history_version_free.
/// # Safety
/// Value must be a live standalone version or borrowed page field; out must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_history_version_clone(
    value: *const MarmotAttachmentHistoryVersion,
    out: *mut *mut MarmotAttachmentHistoryVersion,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let Some(value) = (unsafe { value.as_ref() }) else {
            return MarmotStatus::NullPointer;
        };
        unsafe { *out = boxed(value.inner.clone().into()) };
        MarmotStatus::Ok
    })
}
/// Blocking local read. Call off the UI thread; limit is 1..=100 slots.
/// NULL cursor starts at the head. Cursor is borrowed for this call; no network work starts.
/// # Safety
/// Client and strings must be live; cursor must be NULL or live; out must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_history_page(
    client: *const MarmotClient,
    account_ref: *const c_char,
    group_id_hex: *const c_char,
    limit: u32,
    cursor: *const MarmotAttachmentHistoryCursor,
    out: *mut *mut MarmotAttachmentPageRead,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let group = try_arg!(unsafe { required_str(group_id_hex) });
        let cursor = unsafe { cursor.as_ref() }.map(|c| c.inner.clone());
        unsafe {
            deliver(
                client.block_on(
                    client
                        .marmot
                        .attachment_history_page(account, group, limit, cursor),
                ),
                out,
            )
        }
    })
}
/// Blocking local revision read, including after exhaustion. Free the standalone result.
/// # Safety
/// Client/strings must be live and out writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_history_version(
    client: *const MarmotClient,
    account_ref: *const c_char,
    group_id_hex: *const c_char,
    out: *mut *mut MarmotAttachmentHistoryVersion,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { preflight_out_ptr(out) });
        let client = try_arg!(unsafe { client_ref(client) });
        let account = try_arg!(unsafe { required_str(account_ref) });
        let group = try_arg!(unsafe { required_str(group_id_hex) });
        unsafe {
            deliver(
                client.block_on(client.marmot.attachment_history_version(account, group)),
                out,
            )
        }
    })
}
/// Compare a current version with the retained baseline. Output is a MarmotAttachmentHistoryChange discriminant.
/// # Safety
/// Both versions must be live (standalone or borrowed page fields); out must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_attachment_history_version_change_since(
    current: *const MarmotAttachmentHistoryVersion,
    previous: *const MarmotAttachmentHistoryVersion,
    out: *mut u32,
) -> MarmotStatus {
    ffi_guard(|| {
        try_arg!(unsafe { check_out(out) });
        let Some(current) = (unsafe { current.as_ref() }) else {
            return MarmotStatus::NullPointer;
        };
        let Some(previous) = (unsafe { previous.as_ref() }) else {
            return MarmotStatus::NullPointer;
        };
        let value: MarmotAttachmentHistoryChange =
            current.inner.change_since(previous.inner.clone()).into();
        unsafe {
            *out = value as u32;
        }
        MarmotStatus::Ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use marmot_uniffi::{Marmot, MarmotKitError, SecretStore};
    use std::{collections::HashMap, ffi::CString, ptr, sync::Mutex};
    #[derive(Default)]
    struct Store(Mutex<HashMap<String, String>>);
    impl SecretStore for Store {
        fn has_secret_for_label(&self, label: String) -> Result<bool, MarmotKitError> {
            Ok(self.0.lock().unwrap().contains_key(&label))
        }
        fn has_secret_for_account_id(&self, _: String) -> Result<bool, MarmotKitError> {
            Ok(false)
        }
        fn write_secret(
            &self,
            label: String,
            _: String,
            key: String,
        ) -> Result<(), MarmotKitError> {
            self.0.lock().unwrap().insert(label, key);
            Ok(())
        }
        fn load_secret(&self, label: String, _: String) -> Result<String, MarmotKitError> {
            self.0
                .lock()
                .unwrap()
                .get(&label)
                .cloned()
                .ok_or(MarmotKitError::SecretNotFound {
                    details: "test".into(),
                })
        }
        fn remove_secret(&self, label: String, _: String) -> Result<(), MarmotKitError> {
            self.0.lock().unwrap().remove(&label);
            Ok(())
        }
    }
    // A real upload supplies the local provenance that an outbound reference needs.
    async fn upload_sink() -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let base = url.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let base = base.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0; 4096];
                    let end = loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        assert_ne!(n, 0);
                        request.extend_from_slice(&buf[..n]);
                        if let Some(end) = request.windows(4).position(|x| x == b"\r\n\r\n") {
                            break end + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&request[..end]);
                    assert!(headers.starts_with("PUT /upload "));
                    let header = |name: &str| {
                        headers
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(key, _)| key.eq_ignore_ascii_case(name))
                            .unwrap()
                            .1
                            .trim()
                            .to_owned()
                    };
                    let len: usize = header("content-length").parse().unwrap();
                    let hash = header("x-sha-256");
                    while request.len() < end + len {
                        let n = socket.read(&mut buf).await.unwrap();
                        assert_ne!(n, 0);
                        request.extend_from_slice(&buf[..n]);
                    }
                    let body = serde_json::json!({"url": format!("{base}/{hash}"), "sha256": hash,
                        "size": len, "type": "application/octet-stream", "uploaded": 1})
                    .to_string();
                    let response = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                });
            }
        });
        (url, task)
    }
    /// C results preserve slot metadata while page and cloned-version ownership remain independent.
    #[test]
    fn attachment_c_handles_preflight_borrowing_and_deep_free() {
        let _guard = crate::memory::audit::test_lock();
        #[cfg(feature = "alloc-audit")]
        let before = crate::memory::audit::live_allocations();
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let relay = rt
            .block_on(nostr_sdk::local_relay::MockRelay::run())
            .unwrap();
        let url = rt.block_on(relay.url()).to_string();
        let kit = Marmot::new_with_options(
            dir.path().to_str().unwrap().into(),
            vec![url.clone()],
            marmot_uniffi::RelayPolicyFfi::AllowLoopbackRelaysAndBlobs,
            Some(Arc::new(Store::default())),
            marmot_uniffi::marmot_deployment_white_noise(),
        )
        .unwrap();
        let client = MarmotClient {
            runtime: rt,
            marmot: kit,
        };
        let account = client
            .block_on(
                client
                    .marmot
                    .create_identity(vec![url.clone()], vec![url], Vec::new()),
            )
            .unwrap()
            .account_id_hex;
        let group = client
            .block_on(client.marmot.create_group(
                account.clone(),
                "C attachments".into(),
                vec![],
                None,
            ))
            .unwrap()
            .group_id_hex
            .expect("selected members create a group");
        let (server, upload_task) = client.block_on(upload_sink());
        let uploaded = client
            .block_on(client.marmot.upload_media(
                account.clone(),
                group.clone(),
                MediaUploadRequestFfi {
                    attachments: vec![MediaUploadAttachmentRequestFfi {
                        file_name: "image.png".into(),
                        media_type: "image/png".into(),
                        plaintext: b"C attachment fixture".to_vec(),
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: false,
                    blossom_server: Some(server),
                    message_tags: Vec::new(),
                },
            ))
            .unwrap();
        let reference = uploaded.attachments.into_iter().next().unwrap().reference;
        assert!(
            reference.source_epoch_identity.is_some(),
            "upload must carry local provenance"
        );
        // Exercise the C input conversion and deep free with a populated identity.
        let mut mirrored =
            crate::types::media::MarmotMediaAttachmentReference::from(reference.clone());
        let restored = unsafe { mirrored.to_ffi() }.unwrap();
        assert_eq!(
            restored.source_epoch_identity,
            reference.source_epoch_identity
        );
        unsafe { mirrored.free_in_place() };
        let sent = client
            .block_on(client.marmot.send_media_attachments(
                account.clone(),
                group.clone(),
                vec![reference.clone(), reference.clone()],
                None,
            ))
            .unwrap();
        // Exercise the account-level ABI on populated data, including borrowed continuation
        // and a cloned baseline that outlives both root page results.
        {
            use crate::account_attachment_history::*;
            let account_ref = CString::new(account.clone()).unwrap();
            let query = MarmotAccountAttachmentQuery {
                groups: ptr::null(),
                groups_len: 0,
                senders: ptr::null(),
                senders_len: 0,
                has_min_timeline_at: 0,
                min_timeline_at: 0,
                has_max_timeline_at: 0,
                max_timeline_at: 0,
            };
            unsafe {
                let mut first = ptr::null_mut();
                assert_eq!(
                    marmot_account_attachment_history_page(
                        &client,
                        account_ref.as_ptr(),
                        &query,
                        1,
                        ptr::null(),
                        &mut first
                    ),
                    MarmotStatus::Ok
                );
                let MarmotAccountAttachmentPageRead::Page { page } = &*first else {
                    panic!("account page");
                };
                assert_eq!(page.entries_len, 1);
                assert!(!page.next_cursor.is_null());
                assert_eq!(
                    std::ffi::CStr::from_ptr((*page.entries).group_id_hex)
                        .to_str()
                        .unwrap(),
                    group
                );
                let mut baseline = ptr::null_mut();
                assert_eq!(
                    marmot_account_attachment_version_clone(page.version, &mut baseline),
                    MarmotStatus::Ok
                );
                let mut second = ptr::null_mut();
                assert_eq!(
                    marmot_account_attachment_history_page(
                        &client,
                        account_ref.as_ptr(),
                        &query,
                        1,
                        page.next_cursor,
                        &mut second
                    ),
                    MarmotStatus::Ok
                );
                marmot_account_attachment_page_read_free(first);
                let MarmotAccountAttachmentPageRead::Page { page } = &*second else {
                    panic!("account continuation");
                };
                assert_eq!(page.entries_len, 1);
                assert!(page.next_cursor.is_null());
                let mut change = u32::MAX;
                assert_eq!(
                    marmot_account_attachment_version_change_since(
                        page.version,
                        baseline,
                        &mut change
                    ),
                    MarmotStatus::Ok
                );
                assert_eq!(change, MarmotAttachmentHistoryChange::Unchanged as u32);
                marmot_account_attachment_page_read_free(second);
                let mut current = ptr::null_mut();
                assert_eq!(
                    marmot_account_attachment_history_version(
                        &client,
                        account_ref.as_ptr(),
                        &mut current
                    ),
                    MarmotStatus::Ok
                );
                assert_eq!(
                    marmot_account_attachment_version_change_since(current, baseline, &mut change),
                    MarmotStatus::Ok
                );
                assert_eq!(change, MarmotAttachmentHistoryChange::Unchanged as u32);
                marmot_account_attachment_version_free(current);
                marmot_account_attachment_version_free(baseline);
                // Typed non-page results own no page allocations; freeing each is harmless.
                for result in [
                    AccountAttachmentPageReadFfi::RestartRequired,
                    AccountAttachmentPageReadFfi::CursorMismatch,
                    AccountAttachmentPageReadFfi::InvalidQuery,
                    AccountAttachmentPageReadFfi::InvalidLimit,
                ] {
                    marmot_account_attachment_page_read_free(boxed(
                        MarmotAccountAttachmentPageRead::from(result),
                    ));
                }
            }
        }
        let account = CString::new(account).unwrap();
        let group = CString::new(group).unwrap();
        unsafe {
            let reaction = CString::new("aa".repeat(32)).unwrap();
            let mut artwork = ptr::dangling_mut();
            assert_eq!(
                marmot_reaction_attachment(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    ptr::null(),
                    &mut artwork,
                ),
                MarmotStatus::NullPointer
            );
            assert!(artwork.is_null());
            assert_eq!(
                marmot_reaction_attachment(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    reaction.as_ptr(),
                    ptr::null_mut(),
                ),
                MarmotStatus::NullPointer
            );
            // An unknown reaction has no standalone result or image allocation.
            artwork = ptr::dangling_mut();
            assert_eq!(
                marmot_reaction_attachment(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    reaction.as_ptr(),
                    &mut artwork,
                ),
                MarmotStatus::Ok
            );
            assert!(artwork.is_null());
            marmot_attachment_entry_free(artwork);
            assert_eq!(
                marmot_attachment_history_page(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    1,
                    ptr::null(),
                    ptr::null_mut()
                ),
                MarmotStatus::NullPointer
            );
            let mut first = ptr::null_mut();
            assert_eq!(
                marmot_attachment_history_page(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    1,
                    ptr::null(),
                    &mut first
                ),
                MarmotStatus::Ok
            );
            let MarmotAttachmentPageRead::Page { page } = &*first else {
                panic!("page")
            };
            assert_eq!(page.entries_len, 1);
            assert!(page.has_more);
            assert!(!page.next_cursor.is_null());
            let mut second = ptr::null_mut();
            assert_eq!(
                marmot_attachment_history_page(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    1,
                    page.next_cursor,
                    &mut second
                ),
                MarmotStatus::Ok
            );
            let mut version = ptr::null_mut();
            assert_eq!(
                marmot_attachment_history_version(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    &mut version
                ),
                MarmotStatus::Ok
            );
            let mut change = u32::MAX;
            assert_eq!(
                marmot_attachment_history_version_change_since(version, page.version, &mut change),
                MarmotStatus::Ok
            );
            assert_eq!(change, MarmotAttachmentHistoryChange::Unchanged as u32);
            // Failure must not synthesize Unchanged (zero) into an enum output.
            for (current, previous) in [
                (ptr::null(), page.version.cast_const()),
                (version.cast_const(), ptr::null()),
            ] {
                change = u32::MAX;
                assert_eq!(
                    marmot_attachment_history_version_change_since(current, previous, &mut change),
                    MarmotStatus::NullPointer
                );
                assert_eq!(change, u32::MAX);
            }
            assert_eq!(
                marmot_attachment_history_version_change_since(
                    version,
                    page.version,
                    ptr::null_mut()
                ),
                MarmotStatus::NullPointer
            );
            let mut baseline = ptr::null_mut();
            assert_eq!(
                marmot_attachment_history_version_clone(page.version, &mut baseline),
                MarmotStatus::Ok
            );
            assert_eq!(
                marmot_attachment_history_version_clone(page.version, ptr::null_mut()),
                MarmotStatus::NullPointer
            );
            let mut invalid = baseline;
            assert_eq!(
                marmot_attachment_history_version_clone(ptr::null(), &mut invalid),
                MarmotStatus::NullPointer
            );
            assert!(invalid.is_null());
            marmot_attachment_history_version_free(version);
            // Child cursor/version are released with the page; the next result is independent.
            marmot_attachment_page_read_free(first);
            let MarmotAttachmentPageRead::Page { page } = &*second else {
                panic!("page")
            };
            assert_eq!(
                marmot_attachment_history_version_change_since(page.version, baseline, &mut change),
                MarmotStatus::Ok
            );
            assert_eq!(change, MarmotAttachmentHistoryChange::Unchanged as u32);
            marmot_attachment_history_version_free(baseline);
            assert!(!page.has_more);
            assert!(page.next_cursor.is_null());
            marmot_attachment_page_read_free(second);
            for result in [
                AttachmentPageReadFfi::RestartRequired,
                AttachmentPageReadFfi::CursorMismatch,
                AttachmentPageReadFfi::InvalidLimit,
            ] {
                marmot_attachment_page_read_free(boxed(MarmotAttachmentPageRead::from(result)));
            }
            // Exercise a non-NULL standalone result through both binding layers.
            let reacted = client
                .block_on(client.marmot.react_with_media(
                    account.to_str().unwrap().into(),
                    group.to_str().unwrap().into(),
                    sent.message_ids[0].clone(),
                    ":c_art:".into(),
                    vec![vec![
                        "emoji".into(),
                        "c_art".into(),
                        reference.locators[0].value.clone(),
                    ]],
                    vec![reference],
                ))
                .unwrap();
            let reaction = CString::new(reacted.message_ids[0].clone()).unwrap();
            let mut artwork = ptr::null_mut();
            assert_eq!(
                marmot_reaction_attachment(
                    &client,
                    account.as_ptr(),
                    group.as_ptr(),
                    reaction.as_ptr(),
                    &mut artwork,
                ),
                MarmotStatus::Ok
            );
            assert!(!artwork.is_null());
            assert_eq!(
                std::ffi::CStr::from_ptr((*artwork).message_id_hex)
                    .to_str()
                    .unwrap(),
                reacted.message_ids[0]
            );
            assert_eq!((*artwork).role, MarmotAttachmentRole::InlineEmoji);
            assert!(matches!(
                (*artwork).attachment,
                MarmotMediaAttachmentOutcome::Accepted {
                    attachment_index: 0,
                    ..
                }
            ));
            marmot_attachment_entry_free(artwork);
            let rejected = MarmotAttachmentEntry::from(AttachmentEntryFfi {
                message_id_hex: "m".into(),
                source_message_id_hex: "s".into(),
                sender: "author".into(),
                timeline_at: 1,
                received_at: 2,
                source_epoch: None,
                category: AttachmentCategoryFfi::Rejected,
                role: AttachmentRoleFfi::Shared,
                attachment: MediaAttachmentOutcomeFfi::Rejected {
                    attachment_index: 3,
                    rejection: MediaAttachmentRejectionFfi {
                        kind: MediaAttachmentRejectionKindFfi::UnsupportedFormat,
                        detail: "unsupported".into(),
                    },
                },
            });
            marmot_attachment_entry_free(boxed(rejected));
        }
        upload_task.abort();
        client.block_on(client.marmot.shutdown_and_close()).unwrap();
        #[cfg(feature = "alloc-audit")]
        assert_eq!(crate::memory::audit::live_allocations(), before);
    }
}
