### Fixed

- Stop discarding clean authenticated sweep pages and issuing a third identical `REQ` in `transport-nostr-adapter` when a pre-AUTH refusal returned zero events.
- Bound NIP-77 over-budget narrowing in `transport-nostr-adapter` using strided timestamp-guidance probes, Zeno-tail early stops, and direct uncertified fallback at the narrowing cap so clustered bursts no longer trigger binary-search request storms while preserving `NoFalseCertification`.
