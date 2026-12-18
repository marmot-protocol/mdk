### Breaking changes

- Replaced the unsalted `marmot_app::push_token_fingerprint(platform, token_bytes)` helper with `(group_id, member_id_hex)`-salted `push_token_fingerprint(group_id, member_id_hex, platform, token_bytes) -> Result<String, AppError>` and added account-salted `local_push_token_fingerprint(member_id_hex, platform, token_bytes)` for local registration handles. UniFFI and C ABI surfaces are unchanged.

### Security

- Scoped wire push `token_fingerprint` values per `(group_id, member_id)` (for both `marmot-push-v1` and `marmot-push-v2` updates and removals, `#4430`, `marmot#569`) and local `push_registration.token_fingerprint` values per `member_id`, eliminating cross-group, cross-account, and offline unsalted push-token correlation. Existing accounts re-share their salted fingerprints to active joined groups automatically via SQLite migration `0261`. Same-member duplicate-leaf deduplication applies between leaves sharing the same fingerprint scheme (a stale pre-upgrade leaf left behind by an earlier reinstall will not deduplicate against an upgraded salted leaf until the stale leaf is removed).
- Randomized inner `kind 446` push notification rumor `created_at` timestamps within the 48-hour NIP-59 past window for both `marmot-push-v1` and `marmot-push-v2` triggers so decrypted triggers do not stamp the exact send second of the companion `kind 445` group message (`#4430`).
