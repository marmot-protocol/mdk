### Fixed

- After concurrent commits, a client comparing the resulting branches in slices no longer re-reads and re-hashes all retained group state on every slice. In a 50-member race this cut the group's CPU time by about a quarter.
