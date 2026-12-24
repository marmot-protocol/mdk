### Fixed

- Throttled background `ReadState` rebuilds during startup group hydration after publishing the first batches immediately, while still publishing before commands, emitted events, and hydration completion so accounts with many groups avoid `O(N)` rebuilds every four groups (`#4851`).
