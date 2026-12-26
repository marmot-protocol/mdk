### Fixed

- A saved profile, follow list or relay list is now dated after the newest version seen from another device or app. Before, a save made right after a change elsewhere, or while the other device's clock ran ahead, could be refused by relays or lose to the older version.
- Following or unfollowing someone no longer undoes a newer change that this device has already seen from another device or app, for example when a relay still answers with an older follow list. The edit then fails as "follow list unavailable" and can be tried again.
