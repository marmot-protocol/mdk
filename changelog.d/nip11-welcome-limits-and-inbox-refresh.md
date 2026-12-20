### Fixed

- Honor NIP-11 `limitation.max_content_length` and exclude `auth_required` relays from unauthenticated Welcome size admission across preflight and publish checks.
- Trigger a paced refresh-only `kind 10050` inbox-route lookup when a Welcome publish fails across all cached recipient relays so stale inbox lists recover without discarding existing routes.
