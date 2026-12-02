### Fixed

- `fs-private` and the Hermes plugin diagnostics socket now use compact `.s.<...>` staging paths when binding private Unix domain sockets, avoiding `sun_path` length errors on macOS and under long `TMPDIR` or home directories.
