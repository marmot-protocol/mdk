### Fixed

- Skipped unfinished setup, signed-out, and non-signing accounts during background block-list reconciliation and live mute-list event ingestion so background directory sync no longer creates `session.sqlite` for pre-local-ready or inactive accounts.
