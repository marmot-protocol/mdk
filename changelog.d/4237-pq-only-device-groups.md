### Breaking changes

- `DeviceLinkPromptState`, `DeviceLinkPromptStateFfi` and C `MarmotDeviceLinkPromptState` gain `UpdateNewDevice` and `UpdateThisDevice`. `DeviceLinkEndReason`, `DeviceLinkEndReasonFfi` and C `MarmotDeviceLinkEndReason` gain `UpdateOtherDevice`. The C variants are appended, so rebuild C hosts against the matching header and library. Exhaustive `match`, `when` and `switch` callers must handle them (#4237).

### Changed

- **Device groups are founded post-quantum only once post-quantum is enabled** (#4237). A device whose `supported_ciphersuites` include `0x0020` (which needs `pq-ciphersuites-experimental`) founds its device group at `0x0020` and nothing else. The group requires the v3 account proof (`0x8011`), account-devices (`0x800d`) and the roster (`0x800e`).
  - **Classical-only sign-in:** a device that offers only a `0x0001` KeyPackage is refused before anything is created or consumed. The prompt shows `UpdateNewDevice`, and the new device ends with `CannotLink`.
  - **No classical retry:** a post-quantum sign-in no longer falls back to its classical KeyPackage. If the other device refuses it before answering, the new device ends with `UpdateOtherDevice`.
  - **Device without `0x0020`:** a device asked to link with a post-quantum suite it lacks shows `UpdateThisDevice` instead of `CannotLink { missing: ["mls_ciphersuite:0x0020"] }`.
  - **Existing classical device groups** keep linking classical-only devices. They refuse post-quantum sign-ins until they are reset and relinked (marmot#562).
  - **Classical-only configuration:** a device explicitly configured with only `0x0001` in `supported_ciphersuites` (post-quantum is on by default; see #3973) founds device groups at `0x0001` as before.
