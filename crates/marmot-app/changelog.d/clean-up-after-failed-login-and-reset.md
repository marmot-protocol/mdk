### Fixed

- A login with a host signer that fails no longer leaves the signer registered for an account that the rollback removed or
  made public-only again.
- `reset_incomplete_account_setup` cleans up all that removing an account does. A host that followed the account's setup did
  not see its update stream end.
- Removing an account that is deleted, but leaves a secret behind that could not be deleted, still fails, but no longer
  keeps the account's host signer and the update stream of its setup.
