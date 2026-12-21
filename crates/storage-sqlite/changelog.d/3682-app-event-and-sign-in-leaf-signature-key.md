### Breaking changes

- Account SQLite schema migrations `0268_app_event_sender_signature_key` and `0269_sign_in_leaf_signature_key` add nullable `app_events.sender_signature_key` and `account_sign_ins.leaf_signature_key` columns, advancing the account database schema version from `267` to `269` (older binaries cannot open a migrated database). Rows recorded before the migration read as `NULL`; a sign-in takes its key when its slot publishes again (mdk#3682).
- `StoredAppEvent` and `StoredAppMessageRecord` add `sender_signature_key`, `ObservedSignIn` adds `leaf_signature_key` and `SignInRecord` adds `leaf_signature_key`. A later record of the same message never erases a stored key.
