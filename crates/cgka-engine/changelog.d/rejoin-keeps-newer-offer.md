### Fixed

- A device that was removed and added again twice while it was offline no longer ends up outside the group. Joining
  through the first invitation discarded the newer one, which the second removal then needed; an automatic rejoin now
  keeps the offers for a later epoch. Confirming an invitation still settles all of them.
- Confirming a new invitation withdraws an earlier, unfinished request to leave the same group, also one that still waits
  in the queue. Before, the old request survived the rejoin, blocked sending, and took the member out again.
