### Removed

- MDK no longer imports two files of development builds from before 0.9.0: the app database `accounts/<label>/app.sqlite3` and the plaintext directory cache `app-cache.sqlite3` in the root directory. No release wrote either file, so upgrading from a release is unaffected. 0.9.12 is now the oldest version that must upgrade directly.
