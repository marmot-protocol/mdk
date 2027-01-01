### Fixed

- Key `RecoveryRunner` housekeeping caching on routed-group committed write generations instead of whole-database write
  counts and remove the post-turn write-count overwrite so a same-connection group rejoin write landing during a debt
  turn is never swallowed by the cache and always settles and announces its notice on the next turn.
