### Added

- Bare `ws://` and `wss://` URLs in messages are now recognized as autolinks by `marmot-markdown` and classified as `LinkDestinationKind::Web`, so clients can highlight and copy complete relay addresses (`#4137`).
