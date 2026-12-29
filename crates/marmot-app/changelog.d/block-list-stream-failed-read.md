### Fixed

- A block-list subscription stays open when reading the list fails, and delivers the change once a read succeeds. It
  used to end as if the runtime had stopped.
