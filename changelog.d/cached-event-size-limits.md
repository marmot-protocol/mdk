### Changed

- Creating a group, inviting members, and draining a queued invite look up the relays' event size limits before the change starts, not while it runs, so the change itself never waits on a relay information document (mdk#3499). A lookup that fails leaves the limit unknown, which admits the event as before; publishing still refuses it at each relay over a known limit.
