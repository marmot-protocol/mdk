### Fixed

- A chat whose relays refuse a newly linked device no longer uses up the private KeyPackages every other chat needs to add
  that device. Each failed try used one: one a minute for the first week, then one every ten minutes. The wait between
  tries now doubles from a minute up to a day, so such a chat can take up to a day to get the device after its relays
  accept it again. Restarting the app starts the waits over (`#5405`).
