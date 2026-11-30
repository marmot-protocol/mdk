### Changed

- Skip a duplicate outbox relay-list read when discovery already got a complete reply from that relay, even if another relay stalled. KeyPackage reads still follow route selection.
