### Breaking changes

- `Marmot::send_message_draft` and `Marmot::send_message_draft_with_client_token` now require each prepared attachment reference's `plaintext_sha256` to match the selected draft revision's stored bytes, failing with `InvalidMessageDraft` and leaving the draft intact on mismatch (#2430). Hosts that transcode a draft attachment before uploading must save the final upload bytes as a new draft revision before uploading.
