//! `media` command namespace handlers and media-attachment helpers.

use std::path::{Path, PathBuf};

use cgka_traits::GroupId;
use marmot_account::AccountHome;
use marmot_app::{
    AppBlobEndpoint, AppError, AppMessageQuery, AppMessageRecord, MarmotApp, MarmotAppRuntime,
    MediaAttachmentReference, MediaLocator, MediaUploadAttachmentRequest, MediaUploadRequest,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    CommandOutput, MediaCommand, WnError, ensure_signing_capable, ensure_signing_ready,
    normalize_group_id_hex, npub_for_account_id, resolve_account, terminal_safe_text,
    write_private_output_file,
};

pub(crate) async fn media_command(
    account_home: &AccountHome,
    app: &MarmotApp,
    command: MediaCommand,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    let runtime = app.runtime();
    let result =
        media_command_with_runtime(account_home, app, &runtime, command, account_flag).await;
    // Shut down before the process exits: a recovery request the exit cut
    // would settle as the relay's unreachable verdict for the next process.
    runtime.shutdown().await;
    result
}

pub(crate) async fn media_command_with_runtime(
    account_home: &AccountHome,
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    command: MediaCommand,
    account_flag: Option<String>,
) -> Result<CommandOutput, WnError> {
    match command {
        MediaCommand::Upload {
            group,
            file_paths,
            send,
            message,
            media_type,
            server,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id_hex = normalize_group_id_hex(&group)?;
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            // Every file in one request so `--send` publishes a single kind-9
            // message whose `imeta` tags keep the command-line order.
            let mut attachments = Vec::with_capacity(file_paths.len());
            for file_path in &file_paths {
                let path = PathBuf::from(file_path);
                let plaintext = std::fs::read(&path)?;
                let file_name = media_file_name(&path)?;
                let media_type = media_type
                    .clone()
                    .unwrap_or_else(|| guess_media_type(&path).to_owned());
                attachments.push(MediaUploadAttachmentRequest {
                    file_name,
                    media_type,
                    plaintext,
                    dim: None,
                    thumbhash: None,
                });
            }
            let upload = runtime
                .upload_media(
                    &account.account_id_hex,
                    &group_id,
                    MediaUploadRequest {
                        message_tags: Vec::new(),
                        attachments,
                        caption: message,
                        send,
                        blossom_server: server,
                    },
                )
                .await?;
            let first = upload.attachments.first().ok_or_else(|| {
                WnError::InvalidMediaAttachment("upload returned no attachments".to_owned())
            })?;
            let uploaded_names = upload
                .attachments
                .iter()
                .map(|attachment| terminal_safe_text(&attachment.reference.file_name))
                .collect::<Vec<_>>()
                .join(", ");
            Ok(CommandOutput {
                plain: if upload.sent.is_some() {
                    format!("uploaded and sent {uploaded_names}")
                } else {
                    format!(
                        "uploaded {}",
                        if upload.attachments.len() == 1 {
                            terminal_safe_text(&first.reference.file_name)
                        } else {
                            uploaded_names
                        }
                    )
                },
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "attachments": upload.attachments.iter().map(media_upload_attachment_json).collect::<Vec<_>>(),
                    "sent": upload.sent.map(send_summary_json),
                }),
            })
        }
        MediaCommand::Download {
            group,
            file_hash,
            output,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id_hex = normalize_group_id_hex(&group)?;
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            let file_hash_hex = normalize_sha256_hex(&file_hash)?;
            let messages = runtime.messages_with_query(
                &account.account_id_hex,
                AppMessageQuery {
                    group_id_hex: Some(group_id_hex.clone()),
                    kinds: None,
                    limit: None,
                },
            )?;
            let (message_id_hex, reference) = media_message_attachment_for_hash(
                messages,
                &file_hash_hex,
                app.allow_loopback_blob_endpoints(),
            )?;
            let output_path = media_output_path(output, &reference.file_name);
            let download = runtime
                .download_media(
                    &account.account_id_hex,
                    &group_id,
                    Some(&message_id_hex),
                    reference.clone(),
                )
                .await?;
            write_private_output_file(&output_path, &download.plaintext)?;
            Ok(CommandOutput {
                plain: terminal_safe_text(&output_path.display().to_string()),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "media": media_attachment_json(&reference),
                    "output_path": output_path.display().to_string(),
                    "size_bytes": download.size_bytes,
                }),
            })
        }
        MediaCommand::List { group } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_capable(&account)?;
            app.status(&account.label)?;
            let group_id_hex = normalize_group_id_hex(&group)?;
            let messages = runtime.messages_with_query(
                &account.account_id_hex,
                AppMessageQuery {
                    group_id_hex: Some(group_id_hex.clone()),
                    kinds: None,
                    limit: None,
                },
            )?;
            let media = media_records_json(messages, app.allow_loopback_blob_endpoints());
            media_list_output(&account.account_id_hex, &group_id_hex, media)
        }
        MediaCommand::Send {
            group,
            attachments,
            message,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id_hex = normalize_group_id_hex(&group)?;
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            let allow_loopback = app.allow_loopback_blob_endpoints();
            // Projected references are looked up lazily so a pure
            // upload-output send never reads the whole group history.
            let mut projected: Option<Vec<AppMessageRecord>> = None;
            let mut references = Vec::with_capacity(attachments.len());
            for attachment in &attachments {
                let reference = match normalize_sha256_hex(attachment) {
                    Ok(file_hash_hex) => {
                        let messages = match projected.as_ref() {
                            Some(messages) => messages,
                            None => projected.insert(runtime.messages_with_query(
                                &account.account_id_hex,
                                AppMessageQuery {
                                    group_id_hex: Some(group_id_hex.clone()),
                                    kinds: None,
                                    limit: None,
                                },
                            )?),
                        };
                        media_attachment_for_hash(messages.clone(), &file_hash_hex, allow_loopback)?
                    }
                    Err(_) => parse_media_reference_json(attachment)?,
                };
                references.push(reference);
            }
            // The wire `imeta` tag carries no epoch, so recipients derive the
            // media secret from the epoch of the message that carries it. A
            // reference encrypted under an earlier epoch cannot be re-sent; it
            // has to be uploaded again. The runtime enforces the same rule
            // atomically inside the worker; this read gives the caller a typed
            // answer with both epochs before anything is attempted.
            let current_epoch = runtime
                .group_mls_state(&account.label, &group_id)
                .await?
                .epoch;
            if let Some(stale) = references
                .iter()
                .find(|reference| reference.source_epoch != current_epoch)
            {
                return Err(AppError::MediaReferenceStaleEpoch {
                    source_epoch: stale.source_epoch,
                    current_epoch,
                }
                .into());
            }
            // The runtime re-validates every reference against the group's
            // media profile, locator policy, and version.
            let summary = runtime
                .send_media_attachments(
                    &account.account_id_hex,
                    &group_id,
                    references.clone(),
                    message,
                )
                .await?;
            Ok(CommandOutput {
                plain: format!(
                    "sent {} attachment(s) published={}",
                    references.len(),
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "attachments": references.iter().map(media_attachment_json).collect::<Vec<_>>(),
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
        MediaCommand::SetEndpoints {
            group,
            urls,
            locator_kind,
        } => {
            let account = resolve_account(account_home, account_flag)?;
            ensure_signing_ready(runtime, &account).await?;
            app.status(&account.label)?;
            let group_id_hex = normalize_group_id_hex(&group)?;
            let group_id = GroupId::new(hex::decode(&group_id_hex)?);
            let endpoints = urls
                .iter()
                .map(|url| AppBlobEndpoint {
                    locator_kind: locator_kind.clone(),
                    base_url: url.clone(),
                })
                .collect::<Vec<_>>();
            let summary = runtime
                .replace_encrypted_media_blob_endpoints(
                    &account.account_id_hex,
                    &group_id,
                    endpoints,
                )
                .await?;
            let group = app
                .group(&account.label, &group_id_hex)?
                .ok_or_else(|| AppError::UnknownGroup(group_id_hex.clone()))?;
            Ok(CommandOutput {
                plain: format!(
                    "replaced {} encrypted-media endpoint(s) for group {group_id_hex} published={}",
                    group.encrypted_media.default_blob_endpoints.len(),
                    summary.published
                ),
                json: json!({
                    "account_id": account.account_id_hex,
                    "npub": npub_for_account_id(&account.account_id_hex)?,
                    "group_id": group_id_hex,
                    "encrypted_media": group.encrypted_media,
                    "published": summary.published,
                    "message_ids": summary.message_ids,
                    "maintenance_disposition": summary.maintenance_disposition,
                }),
            })
        }
    }
}

/// The `media` object emitted by `media upload` / `media list`, accepted back
/// as a `media send` attachment. Unknown keys are ignored so scripts can pass
/// a whole list row too.
#[derive(Deserialize)]
struct MediaReferenceInput {
    locators: Vec<MediaLocatorInput>,
    ciphertext_sha256: String,
    plaintext_sha256: String,
    nonce_hex: String,
    file_name: String,
    media_type: String,
    version: String,
    source_epoch: u64,
    #[serde(default)]
    source_epoch_identity: Option<String>,
    #[serde(default)]
    dim: Option<String>,
    #[serde(default)]
    thumbhash: Option<String>,
}

#[derive(Deserialize)]
struct MediaLocatorInput {
    kind: String,
    value: String,
}

fn media_list_output(
    account_id: &str,
    group_id: &str,
    media: Vec<Value>,
) -> Result<CommandOutput, WnError> {
    Ok(CommandOutput {
        plain: if media.is_empty() {
            "no media".to_owned()
        } else {
            media
                .iter()
                .filter_map(|item| item.get("file_name").and_then(Value::as_str))
                .map(terminal_safe_text)
                .collect::<Vec<_>>()
                .join("\n")
        },
        json: json!({
            "account_id": account_id,
            "npub": npub_for_account_id(account_id)?,
            "group_id": group_id,
            "media": media,
        }),
    })
}

fn parse_media_reference_json(raw: &str) -> Result<MediaAttachmentReference, WnError> {
    let input: MediaReferenceInput = serde_json::from_str(raw).map_err(|error| {
        WnError::InvalidMediaAttachment(format!(
            "attachment must be a plaintext SHA-256 hex or a `media` JSON object: {error}"
        ))
    })?;
    Ok(MediaAttachmentReference {
        locators: input
            .locators
            .into_iter()
            .map(|locator| MediaLocator {
                kind: locator.kind,
                value: locator.value,
            })
            .collect(),
        ciphertext_sha256: input.ciphertext_sha256,
        plaintext_sha256: input.plaintext_sha256,
        nonce_hex: input.nonce_hex,
        file_name: input.file_name,
        media_type: input.media_type,
        version: input.version,
        source_epoch: input.source_epoch,
        source_epoch_identity: input.source_epoch_identity,
        dim: input.dim,
        thumbhash: input.thumbhash,
    })
}

fn media_records_json(messages: Vec<AppMessageRecord>, allow_loopback_http: bool) -> Vec<Value> {
    let mut records = Vec::new();
    for message in messages {
        let caption = (!message.plaintext.is_empty()).then(|| message.plaintext.clone());
        for (attachment_index, reference) in
            media_attachments_from_message(&message, allow_loopback_http)
                .into_iter()
                .enumerate()
        {
            records.push(json!({
                "message_id": message.message_id_hex,
                "attachment_index": attachment_index,
                "direction": message.direction,
                "group_id": message.group_id_hex,
                "from": message.sender,
                "media": media_attachment_json(&reference),
                "locators": media_locators_json(&reference.locators),
                "ciphertext_sha256": reference.ciphertext_sha256,
                "plaintext_sha256": reference.plaintext_sha256,
                "file_name": reference.file_name,
                "nonce_hex": reference.nonce_hex,
                "version": reference.version,
                "media_type": reference.media_type,
                "source_epoch": reference.source_epoch,
                "source_epoch_identity": reference.source_epoch_identity,
                "dim": reference.dim,
                "thumbhash": reference.thumbhash,
                "caption": caption,
                "recorded_at": message.recorded_at,
                "received_at": message.received_at,
            }));
        }
    }
    records
}

fn media_upload_attachment_json(attachment: &marmot_app::MediaUploadAttachmentResult) -> Value {
    json!({
        "media": media_attachment_json(&attachment.reference),
        "encrypted_size_bytes": attachment.encrypted_size_bytes,
    })
}

fn media_attachment_json(reference: &MediaAttachmentReference) -> Value {
    json!({
        "locators": media_locators_json(&reference.locators),
        "ciphertext_sha256": reference.ciphertext_sha256,
        "plaintext_sha256": reference.plaintext_sha256,
        "file_name": reference.file_name,
        "nonce_hex": reference.nonce_hex,
        "version": reference.version,
        "media_type": reference.media_type,
        "source_epoch": reference.source_epoch,
                "source_epoch_identity": reference.source_epoch_identity,
        "dim": reference.dim,
        "thumbhash": reference.thumbhash,
    })
}

fn media_locators_json(locators: &[MediaLocator]) -> Vec<Value> {
    locators
        .iter()
        .map(|locator| {
            json!({
                "kind": locator.kind,
                "value": locator.value,
            })
        })
        .collect()
}

fn send_summary_json(summary: marmot_app::SendSummary) -> Value {
    json!({
        "published": summary.published,
        "message_ids": summary.message_ids,
        "maintenance_disposition": summary.maintenance_disposition,
    })
}

fn media_attachment_for_hash(
    messages: Vec<AppMessageRecord>,
    file_hash_hex: &str,
    allow_loopback_http: bool,
) -> Result<MediaAttachmentReference, WnError> {
    media_message_attachment_for_hash(messages, file_hash_hex, allow_loopback_http)
        .map(|(_, reference)| reference)
}

/// [`media_attachment_for_hash`] plus the id of the message carrying the
/// chosen reference, which `download_media` checks against the block list
/// right before it dials.
fn media_message_attachment_for_hash(
    messages: Vec<AppMessageRecord>,
    file_hash_hex: &str,
    allow_loopback_http: bool,
) -> Result<(String, MediaAttachmentReference), WnError> {
    // The plaintext hash is content-addressed, so re-uploading a file after
    // the group moved on is a second reference with the same hash and a newer
    // `source_epoch`. Projection order is oldest-first; the newest reference
    // is the one the sender can still deliver, and the one whose epoch a
    // stale-epoch refusal should report. Ties keep the later row.
    let mut newest: Option<(String, MediaAttachmentReference)> = None;
    for message in messages {
        for reference in media_attachments_from_message(&message, allow_loopback_http) {
            if reference.plaintext_sha256 != file_hash_hex {
                continue;
            }
            if newest
                .as_ref()
                .is_none_or(|(_, current)| reference.source_epoch >= current.source_epoch)
            {
                newest = Some((message.message_id_hex.clone(), reference));
            }
        }
    }
    newest.ok_or_else(|| WnError::MediaAttachmentNotFound(file_hash_hex.to_owned()))
}

fn media_attachments_from_message(
    message: &AppMessageRecord,
    allow_loopback_http: bool,
) -> Vec<MediaAttachmentReference> {
    // Rejection is attachment-local: a malformed sibling must not abort list or
    // download before a later valid reference is considered. Match the UniFFI
    // `list_media` / timeline projection path, which uses `filter_map`.
    message
        .tags
        .iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .filter_map(|tag| {
            media_attachment_from_imeta_tag(tag, message.source_epoch, allow_loopback_http).ok()
        })
        .collect()
}

fn media_attachment_from_imeta_tag(
    tag: &[String],
    source_epoch: Option<u64>,
    allow_loopback_http: bool,
) -> Result<MediaAttachmentReference, WnError> {
    let source_epoch =
        source_epoch.ok_or_else(|| WnError::InvalidMediaAttachment("source_epoch".to_owned()))?;
    marmot_app::media_attachment_from_imeta_tag(tag, Some(source_epoch), allow_loopback_http)
        .map_err(|error| WnError::InvalidMediaAttachment(error.to_string()))
}

fn normalize_sha256_hex(value: &str) -> Result<String, WnError> {
    let decoded = hex::decode(value)?;
    if decoded.len() != 32 {
        return Err(WnError::InvalidMediaAttachment(
            "file hash must be 32 bytes".to_owned(),
        ));
    }
    Ok(hex::encode(decoded))
}

pub(crate) fn media_file_name(path: &Path) -> Result<String, WnError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| WnError::InvalidMediaAttachment("file name".to_owned()))
}

/// `--output` names the file to write, or an existing directory to write the
/// attachment's own file name into. Without it the file lands in the current
/// directory (the caller's directory when forwarded through `wnd`, because the
/// client resolves paths before forwarding).
fn media_output_path(output: Option<String>, file_name: &str) -> PathBuf {
    let default_name = Path::new(file_name)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("media.bin")
        .to_owned();
    match output {
        Some(output) if Path::new(&output).is_dir() => Path::new(&output).join(default_name),
        Some(output) => PathBuf::from(output),
        None => PathBuf::from(default_name),
    }
}

pub(crate) fn guess_media_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase())
        .as_deref()
    {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("heic") => "image/heic",
        Some("mp4") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("wav") => "audio/wav",
        Some("ogg") => "audio/ogg",
        Some("txt") => "text/plain",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared golden imeta fixtures also drive marmot-app and marmot-uniffi
    /// agreement tests.
    fn shared_media_fixture_cases(file: &str) -> Vec<Value> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/encrypted-media")
            .join(file);
        let doc: Value = serde_json::from_str(
            &std::fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("read media fixture {}: {err}", path.display())),
        )
        .expect("media fixture file is valid JSON");
        doc["cases"].as_array().expect("fixture cases").clone()
    }

    /// The CLI resolves inbound `imeta` tags through the same Rust parser as
    /// app-core and the bindings; this locks the agreement on the shared
    /// fixtures so a divergent CLI-side wrapper (the pre-#1080 hand-written
    /// parser regressing) fails loudly.
    #[test]
    fn cli_media_validation_agrees_with_shared_golden_fixtures() {
        for file in ["imeta-v1.json", "imeta-v2.json"] {
            for case in shared_media_fixture_cases(file) {
                let name = case["name"].as_str().expect("fixture case name");
                let tag: Vec<String> = case["tag"]
                    .as_array()
                    .expect("fixture tag")
                    .iter()
                    .map(|field| field.as_str().expect("fixture tag field").to_owned())
                    .collect();
                let source_epoch = case["source_epoch"].as_u64().expect("fixture source_epoch");
                let valid = case["valid"].as_bool().expect("fixture valid flag");
                let result = media_attachment_from_imeta_tag(&tag, Some(source_epoch), false);
                match result {
                    Ok(reference) => {
                        assert!(valid, "{file}/{name}: CLI accepted a rejection fixture");
                        let expected = &case["expected"];
                        assert_eq!(
                            reference.version,
                            expected["version"].as_str().unwrap(),
                            "{file}/{name} version"
                        );
                        assert_eq!(
                            reference.source_epoch, source_epoch,
                            "{file}/{name} source_epoch"
                        );
                    }
                    Err(err) => {
                        assert!(
                            !valid,
                            "{file}/{name}: CLI rejected a golden fixture: {err}"
                        );
                        let needle = case["error_contains"].as_str().expect("error_contains");
                        assert!(
                            err.to_string().contains(needle),
                            "{file}/{name} error must mention {needle:?}, got: {err}"
                        );
                    }
                }
            }
        }
    }

    fn sample_message(tags: Vec<Vec<String>>) -> AppMessageRecord {
        AppMessageRecord {
            authority: None,
            message_id_hex: "aa".repeat(32),
            direction: "incoming".to_owned(),
            group_id_hex: "bb".repeat(32),
            sender: "alice".to_owned(),
            plaintext: "caption".to_owned(),
            kind: 9,
            tags,
            source_epoch: Some(7),
            retention: None,
            recorded_at: 10,
            received_at: 11,
            insert_order: 0,
            invalidated: false,
            moderation_grant: false,
            sender_signature_key: None,
        }
    }

    fn valid_cli_imeta_tag(byte: u8, file_name: &str) -> Vec<String> {
        vec![
            "imeta".to_owned(),
            "v encrypted-media-v1".to_owned(),
            format!(
                "locator blossom-v1 https://media.example/{}.bin",
                hex::encode([byte; 32])
            ),
            format!("ciphertext_sha256 {}", hex::encode([byte; 32])),
            format!(
                "plaintext_sha256 {}",
                hex::encode([byte.wrapping_add(1); 32])
            ),
            format!("nonce {}", hex::encode([byte; 12])),
            "m image/png".to_owned(),
            format!("filename {file_name}"),
        ]
    }

    #[test]
    fn cli_media_upload_reference_json_preserves_local_provenance() {
        let mut reference = media_attachment_from_imeta_tag(
            &valid_cli_imeta_tag(0x11, "uploaded.png"),
            Some(7),
            false,
        )
        .unwrap();
        reference.source_epoch_identity = Some("ab".repeat(32));
        let uploaded = marmot_app::MediaUploadAttachmentResult {
            reference,
            encrypted_size_bytes: 32,
        };
        let json = media_upload_attachment_json(&uploaded);
        let restored = parse_media_reference_json(&json["media"].to_string()).unwrap();
        assert_eq!(restored.source_epoch, 7);
        assert_eq!(restored.source_epoch_identity, Some("ab".repeat(32)));
    }

    #[test]
    fn cli_media_list_keeps_valid_siblings_when_one_imeta_is_malformed() {
        let malformed = vec!["imeta".to_owned(), "v encrypted-media-v1".to_owned()];
        let message = sample_message(vec![
            valid_cli_imeta_tag(0x11, "ok.png"),
            malformed,
            valid_cli_imeta_tag(0x22, "also-ok.png"),
        ]);

        let references = media_attachments_from_message(&message, false);
        assert_eq!(
            references
                .iter()
                .map(|reference| reference.file_name.as_str())
                .collect::<Vec<_>>(),
            ["ok.png", "also-ok.png"]
        );

        let later = media_attachment_for_hash(vec![message], &hex::encode([0x23; 32]), false)
            .expect("download lookup must reach the later valid sibling");
        assert_eq!(later.file_name, "also-ok.png");
    }

    #[test]
    fn cli_media_hash_lookup_prefers_the_newest_epoch_for_a_re_uploaded_file() {
        // Same plaintext hash uploaded under epoch 3, then again under epoch 5
        // after the group advanced. Projection is oldest-first, so a
        // first-match lookup would bind the reference the sender can no
        // longer deliver.
        let mut older = sample_message(vec![valid_cli_imeta_tag(0x11, "old.png")]);
        older.source_epoch = Some(3);
        let mut newer = sample_message(vec![valid_cli_imeta_tag(0x11, "new.png")]);
        newer.source_epoch = Some(5);
        let hash = hex::encode([0x12; 32]);

        let chosen = media_attachment_for_hash(vec![older.clone(), newer.clone()], &hash, false)
            .expect("hash lookup");
        assert_eq!(chosen.source_epoch, 5);
        assert_eq!(chosen.file_name, "new.png");

        // Order-insensitive: the newest epoch still wins if projection order
        // ever changes.
        let chosen =
            media_attachment_for_hash(vec![newer, older], &hash, false).expect("hash lookup");
        assert_eq!(chosen.source_epoch, 5);
    }

    #[test]
    fn media_list_plain_sanitizes_file_names_and_keeps_row_separators() {
        let message = sample_message(vec![
            valid_cli_imeta_tag(0x11, "ok\u{1b}[2J.png"),
            valid_cli_imeta_tag(0x22, "also\nforged\u{202e}.png"),
        ]);
        let media = media_records_json(vec![message], false);
        let output = media_list_output(&"11".repeat(32), &"22".repeat(16), media)
            .expect("render media list");
        assert_eq!(output.plain, "ok[2J.png\nalsoforged.png");
        assert_eq!(output.json["media"].as_array().unwrap().len(), 2);
        assert_eq!(output.json["media"][0]["file_name"], "ok\u{1b}[2J.png");
        assert_eq!(
            output.json["media"][1]["file_name"],
            "also\nforged\u{202e}.png"
        );
    }
}
