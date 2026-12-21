### Breaking changes

- `AppMessageRecord` adds `sender_signature_key` (the signature key of the MLS leaf that sent a received message, omitted from JSON when absent) and `UnrecognizedSignIn` adds `leaf_signature_key` (the key of the leaf its newest KeyPackage builds; `None` until the slot publishes again), so a message from an unapproved sign-in can be matched to the entry the user is asked about (mdk#3682). Hosts no longer receive `sender_signature_key` on `GroupEvent::MessageReceived`, as with `sender_leaf_index`.

### Added

- Added `SenderDevice` and `classify_sender_device`, which read a stored leaf key against this device's keys and the trusted device group's roster to tell this device, a linked device, another sign-in and another account apart. A device linked later reclassifies its earlier messages.
