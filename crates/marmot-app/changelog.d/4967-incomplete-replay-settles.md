### Fixed

- Catching up no longer waits longer than it needs to. After a relay's history reply was cut short, each check for new messages waited a full 250 ms, or 750 ms at first, until that relay reconnected, instead of about 100 ms; and new messages that had to wait, for older history or for a relay that was still answering, kept a check running for as long as they arrived. Missed history is still fetched as before (`#4967`).
