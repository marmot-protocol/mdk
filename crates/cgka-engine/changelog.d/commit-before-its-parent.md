### Fixed

- A commit that arrives before its parent on a side branch now waits for the parent instead of being rejected for good, so devices that received the same commits in a different order end on the same branch. This needs a transport that lets a device read a commit before its parent; the Nostr transport seals each commit with its parent's key and was not affected. A commit that its own parent refuses is still rejected at once, and one whose parent never arrives expires with the rewind horizon.
