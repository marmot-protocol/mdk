### Breaking changes

- `cgka_traits::storage::StoredKeyPackageBundle<B>` is now generic over the decoded OpenMLS KeyPackage entity (`bundle: Option<B>` + `lookup_key_package_ref: Option<Vec<u8>>`) instead of exposing raw serialized JSON bytes (`value: Zeroizing<Vec<u8>>`), and `KeyPackageBundleStorage` now takes a generic `stored_key_package_bundles<B>` plus `has_stored_key_package_bundles`.
