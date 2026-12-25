### Removed

- MDK no longer imports `accounts/<label>/app.sqlite3`, the app database of development builds from before 0.9.0. No release wrote that file, so upgrading from a release is unaffected. 0.9.12 is now the oldest version that must upgrade directly.
