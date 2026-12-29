### Fixed

- A relay that puts its refusal behind `error:`, as in `ERROR: restricted: members only`, counts as refusing. The inbox
  relay check now reports that it refused the account's login, and the user directory no longer treats a relay that asks
  for a login as one that sends it updates.
- Changing a group's picture asks for an audit upload, like every other group change.
