### Fixed

- **A removed account's folder no longer comes back (`marmot-account`)**: four writers of account files did not wait for
  a removal under way. One that had already found the account could write after the removal and create the deleted folder
  again, with an onboarding, relay-list or key-handling file in it. They now wait, then report the account as unknown
  (mdk#4936).
