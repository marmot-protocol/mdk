### Breaking changes

- Changed `push_token_fingerprint` to require `(group_id, member_id_hex, platform, token_bytes)` and return `Result<String, AppError>`, removing the legacy unsalted 2-argument helper; added `local_push_token_fingerprint` for local account registrations.

### Security

- Derived wire `token_fingerprint` per `(group_id, member_id)` on both `marmot-push-v1` and `marmot-push-v2` token shares and kind `449` removals, preventing cross-group and cross-account device correlation while preserving within-group same-member reinstall deduplication (`#4430`, `marmot#569`).
- Randomized `kind 446` push rumor `created_at` timestamps across the 48-hour NIP-59 past window in `build_notification_gift_wrap` and `build_notification_rumor_v2` (`#4430`).
