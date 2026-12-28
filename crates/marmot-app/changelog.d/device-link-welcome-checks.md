### Fixed

- Linking a device checks, as other new groups do, whether the new device's relays take an event as large as its
  invitation, and does the proof of work they ask for before it sends one. An invitation that is too large ends the link
  at once and no longer leaves a device group that the new device cannot join (mdk#4936).
