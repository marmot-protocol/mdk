### Breaking changes

- `cgka-traits`: `CreateGroupOptions` says how to create a group: its ciphersuite, app components that it does not
  require of members, the account's other devices, and an id chosen beforehand (`ChosenGroup`), which can carry what a
  device link asks for (`FoundingLink`). The trait method `CgkaEngine::create_group_with_optional_app_components` is gone
  (mdk#4936).
- `cgka-engine`: `create_group_with_options` takes these options in place of a method for each combination, such as
  `create_group_with_ciphersuite`, `create_group_with_siblings_and_audit_context` or
  `create_group_with_chosen_id_and_audit_context`. The methods that measure, validate or prepare a new group with an
  external ratchet tree take the options too (mdk#4936).
- `marmot-session`: `AccountDeviceRuntime` creates every group, with `prepare_create_group` for these options and
  `create_group` without them. `AccountDeviceSession` creates none by itself, except in tests (mdk#4936).
- `marmot-session`: `AccountDeviceRuntime` checks the size of a new group's Welcomes before it creates the group, and
  gives them the proof of work that their relays ask for before it sends them. `create_group` and the group of a device
  link did neither; `create_group_with_audit_context`, which did both, is gone (mdk#4936).
