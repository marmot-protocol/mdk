### Fixed

- An account could stop sending and receiving after a send met its acknowledgement quorum while a second relay was
  still answering: that relay's send, set aside to finish in the background, was not polled until the account worker
  finished its current work, yet it kept its place in a lock the relay plane shares with every later publish and with
  incoming routing. The next publish in the same work waited behind it for good. A relay send set aside this way
  now runs as a task of its own from that moment.
