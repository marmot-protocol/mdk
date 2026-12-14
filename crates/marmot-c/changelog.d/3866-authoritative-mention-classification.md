### Breaking changes

- Added `mentions_viewer` to `MarmotConversationMessageReferences`, changing its C struct layout and that of enclosing `MarmotConversationMessage` (#3866). Regenerate `marmot.h` and use the matching library.
