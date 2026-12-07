### Fixed

- Fixed a 100% CPU spin loop in background convergence when an expired undecryptable message had already been retried in a later epoch, ensuring expired rows are evicted cleanly and unattempted expired rows still get one peel attempt before eviction. Also added exponential backoff for repeated zero-progress `Ready` wakes and skipped post-tick invite and recovery scans on no-op or continuation-only scheduled convergence ticks (#4079).
