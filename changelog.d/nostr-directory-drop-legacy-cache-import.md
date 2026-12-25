### Breaking changes

- `nostr-directory`: removed `DirectoryCache::open_legacy_plaintext`. `DirectoryCache::{entry, entries, put}`, `hydrate_directory_record` and `public_directory_user_record` are no longer part of the public API. Outside the crate, only the import of the directory cache from before 0.9.0 used them.
