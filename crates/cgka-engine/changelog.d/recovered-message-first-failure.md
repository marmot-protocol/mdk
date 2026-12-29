### Fixed

- The audit row of a message that only an earlier epoch's state could open names in `error_kind` what the first attempt
  failed with: `decrypt_failed` or `stale_epoch`. Until now that was lost on the way into the audit log.
