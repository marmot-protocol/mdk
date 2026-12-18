### Fixed

- Each `ReInit` stitch retires the predecessor's push state and queues the head's push-registration share in its own transaction, so a crash before the app layer's post-stitch pass can neither lose the head's share nor leave one owed to a hop an earlier edge of the same pass made head. `stitch_all_pending_reinit_continuity` finds the edges it may still have work for in one query instead of re-validating every edge at each checkpoint (#4181).
