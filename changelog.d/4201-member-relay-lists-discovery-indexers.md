### Fixed

- Inviting someone whose relay lists are on the deployment's discovery indexers but not on the app's relays no longer
  fails with `MissingMemberInboxRoute`. When the app's relays leave a member without an inbox route, member
  resolution now also reads the member's relay lists on the discovery indexers. A member whose inbox list is on the
  app's relays costs no extra read. An indexer read that does not finish leaves the lookup retryable.
