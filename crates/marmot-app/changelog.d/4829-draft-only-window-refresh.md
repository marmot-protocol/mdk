### Fixed

- Saving a draft no longer makes the open conversation window re-read its messages through the account worker. If nothing
  else changed, it reads only the draft, so typing stays cheap (#4829).
- A message that arrived just before a jump to a missing message no longer stays hidden in the open conversation window
  until something else changes (#4829).
