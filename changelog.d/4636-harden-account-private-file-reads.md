### Security

- `marmot-account`: `read_private_json` / `read_private_json_bounded` now open records through
  `fs_private::open_existing_regular_nofollow` (`O_NOFOLLOW | O_NONBLOCK` on Unix, `FILE_FLAG_OPEN_REPARSE_POINT`
  on Windows), rejecting planted FIFOs and non-regular files immediately instead of blocking under the account
  mutation lock (`#4636`).
- `marmot-account`: `AccountHome::external_database_secret` now reads legacy `.external-sqlcipher-secret` files
  through the hardened linked-secret reader (`O_NOFOLLOW | O_NONBLOCK`, regular-file check, `0600` mode check,
  64 KiB cap, and zeroized buffer) rather than raw `fs::read_to_string`; legacy files with permissive modes such as
  `0644` are now rejected with `PermissionDenied` until restricted to `0600` (`#4636`).
