### Fixed

- When an account was removed, or an unfinished or failed setup was undone, another call reading that account at the same moment could reopen its database just before the files were deleted, and MDK kept using the deleted file. If the account was then added again without a restart, settings and other data saved to it were lost at the next start. The other call now waits and reports an unknown account (#4484).
