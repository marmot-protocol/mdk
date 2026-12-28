### Breaking changes

- `RecoveryUnitOutcome` gains `Narrowed`: the relay answered without covering anything, and the next request asks for less: at most half the span, or only the events this one did not bring. The attempt stays charged, but it is not a no-progress strike and waits out no backoff. Exhaustive matches need the new variant (`#5118`).
