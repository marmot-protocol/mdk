### Fixed

- Inviting someone whose relay lists are on the deployment's discovery indexers but not on the app's relays no longer
  fails with `MissingMemberInboxRoute`. When the app's relays and the member's outboxes leave a member without an
  inbox route, member resolution also reads the member's relay lists on the discovery indexers. The indexers only add
  routes: a member whose inbox list is on the app's relays costs no extra read, an indexer that does not answer
  changes no verdict, and an app on a loopback relay never reads them.
