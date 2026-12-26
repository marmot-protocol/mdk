### Breaking changes

- `transport-nostr-adapter`: removed `NostrSdkRelayClient::is_multi_account`. The relay plane always holds one client
  per account, so nothing needs to ask any more (mdk#4936).
