### Breaking changes

- Added `ConversationMessageReferences.mentions_viewer` to expose MDK's authoritative, active-account mention classification (protocol `p` tags and bounded inline mentions, evaluated over the original message body for edited rows) independently of the bounded `mentions` display list and scan limit (#3866).
