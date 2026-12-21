### Breaking changes

- Added `AppMessageRecordFfi.sender_signature_key_hex` and `UnrecognizedSignInFfi.signature_key_hex`, the lowercase-hex signature key of the leaf that sent a message and of the leaf a sign-in's KeyPackage builds. A message from an unapproved sign-in names the key of the entry the user is asked about (mdk#3682). Both are `None` for a message this device sent and for rows recorded before the key was kept.
