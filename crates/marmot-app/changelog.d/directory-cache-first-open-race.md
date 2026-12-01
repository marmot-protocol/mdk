### Fixed

- Opening directory caches from several threads on an app root's first start (a new install, or the first start of a
  build that cleans up future-dated caches) no longer deletes a cache another thread had just opened (mdk#3895). That
  cache then failed with `SQLITE_READONLY_DBMOVED` until the app restarted. The one-time cleanup now finishes before
  any cache opens.
