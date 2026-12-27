### Breaking changes

- `cgka-traits`: `CreateGroupOptions` says how to create a group: its ciphersuite, app components that it does not
  require of members, the account's other devices, and an id chosen beforehand (`ChosenGroup`), which can carry what a
  device link asks for (`FoundingLink`). The trait method `CgkaEngine::create_group_with_optional_app_components` is gone
  (mdk#4936).
- `cgka-engine` and `marmot-session`: `create_group_with_options` takes these options in place of a method for each
  combination, such as `create_group_with_ciphersuite`, `create_group_with_siblings_and_audit_context` or
  `create_group_with_chosen_id_and_audit_context`. On `AccountDeviceRuntime` it is `prepare_create_group`. The methods
  that measure, validate or prepare a new group with an external ratchet tree take the options too (mdk#4936).
- `marmot-session`: `AccountDeviceRuntime::create_group` checks the size of each Welcome before it creates the group, and
  does the proof of work that the relays ask for, as `create_group_with_audit_context` did, which is gone (mdk#4936).
