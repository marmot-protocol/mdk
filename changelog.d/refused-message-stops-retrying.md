### Fixed

- A message that every relay refuses is now reported as failed even when an earlier attempt had timed out. Before, it was
  sent again for good, stayed shown as sending, and held back the later messages of its chat.
