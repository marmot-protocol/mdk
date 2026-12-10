### Fixed

- A message sent while catch-up held the account worker now goes out once the commands queued ahead of it have run.
  Before, it waited until the worker's command queue was empty, so a conversation window re-reading after every
  incoming message could hold it back until the incoming traffic stopped.
