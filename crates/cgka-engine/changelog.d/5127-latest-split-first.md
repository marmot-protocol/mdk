### Fixed

- Members with the same late fork now settle on the same branch. Branch selection settles the latest split first and counts commit depth and app-message votes from that split. Before, app messages sent before the branches parted could count as votes, and members whose replay started at different epochs could stay on different branches and not read each other's messages until a later commit. Until every member has this version, such a fork can still leave updated and older members on different branches (`#5127`, marmot#575).
