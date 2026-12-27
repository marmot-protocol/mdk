### Fixed

- Setting something a group already has, such as making an admin an admin again, no longer sends a commit that every
  member has to process. Nothing is published, and `wn` reports `published=0`.
