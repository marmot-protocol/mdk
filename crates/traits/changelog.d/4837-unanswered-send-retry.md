### Changed

- `OutboundFanout`'s retry wait after an unanswered send (30 seconds, doubling to one hour) previously counted all prior
  attempts, so ten failed connections before one unanswered send pushed the wait to one hour. While a message still
  needs an acknowledgement, it now counts only consecutive unanswered sends. This includes
  the first Welcome of a new group, which such a record also carries. Once enough relays have accepted the message, the
  wait for its remaining copies grows from that count again, no longer from every attempt before it. (mdk#4837)
