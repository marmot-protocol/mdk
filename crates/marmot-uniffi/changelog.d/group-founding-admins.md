### Added

- Kotlin and Swift hosts can set initial group admins when they create a group.
  Omitting the option leaves the creator as the sole admin.

### Breaking changes

- `CreateGroupOptionsFfi` now includes `initialAdmins`. Update generated Swift or Kotlin bindings and the
  MarmotKit native library together, even if your app omits the new field.
