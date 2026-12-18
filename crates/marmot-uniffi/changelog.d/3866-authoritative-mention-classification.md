### Breaking changes

- Added `ConversationMessageReferencesFfi.mentions_viewer` (Swift/Kotlin `mentionsViewer`) to expose MDK's authoritative active-account mention classification on prepared conversation rows independently of bounded display references (#3866). Regenerate Swift/Kotlin bindings and pair them with the matching native library.
