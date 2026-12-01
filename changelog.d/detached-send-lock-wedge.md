### Fixed

- An account could stop sending and receiving after a send met its acknowledgement quorum while a second relay was
  still answering: that relay's send, set aside to finish in the background, was not polled until the account worker
  finished its current work, yet it kept its place in a lock the relay plane shares with every later publish and with
  incoming routing. The next publish in the same work waited behind it for good. Background relay sends now run as
  tasks of their own from the start.
