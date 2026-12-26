### Fixed

- The engine now checks every commit it creates against the same rules the other members check it against, before publishing it. A commit they would refuse is refused with an error, instead of leaving this device alone on its own branch. If it is the automatic commit of a member's departure, the departure waits and other sends go on.
