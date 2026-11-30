### Fixed

- Prioritize open conversations (fenced open conversations first, then unfenced open conversations and the account inbox) ahead of background fenced groups in the history recovery runner so a batched group live-REQ fence cannot starve the active chat or incoming Welcomes.
