### Changed

- During group creation and member adds, fresh KeyPackage lookups batch evidence writes from multi-author replies before checking each author separately. Replies with future-dated evidence still check timestamps per author. Evidence retention, relay queries, and final freshness checks are unchanged.
