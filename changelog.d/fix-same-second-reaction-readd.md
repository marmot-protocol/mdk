### Fixed

- Fixed re-adding a reaction emoji within the same second after removing it: `marmot-app` now advances the new reaction's `created_at` past any already-recorded reaction event id in the group instead of minting the retracted id and leaving the re-added reaction hidden.
