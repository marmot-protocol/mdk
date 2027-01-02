### Fixed

- Leaving a group now works even if every relay refuses the request at first. Before, the device stopped trying without
  a word until someone else changed the group. It now tries again after 30 seconds and then after growing waits of up to
  an hour, also after a restart, until a relay accepts it. When the group changes meanwhile, it tries again at once.
