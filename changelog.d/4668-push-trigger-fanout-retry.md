### Fixed

- Fan out `kind 446` push notification triggers across both stored token `relay_hint`s (prioritized first) and the push server's `kind 10050` NIP-17 inbox relays (with opportunistic bounded background `kind 10050` discovery), and add short bounded off-lane retries with exponential backoff and freshness expiry for transient publish failures without blocking sends or retrying permanent or unlinked errors (`#4668`).
