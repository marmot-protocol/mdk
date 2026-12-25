### Fixed

- `marmot-app`: encrypted attachment uploads no longer fail at once when Blossom servers have brief HTTP or connection errors. When no server takes the body, the upload retries those servers after pauses of 1, 3, and 8 seconds.
