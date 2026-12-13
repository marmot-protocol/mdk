### Fixed

- **Post-quantum device links are checked on both sides** (#4292, marmot#565).
  - **New device:** a new device whose confirmed KeyPackage is `0x0020` joins a device group only if the group requires the v3 account proof (`0x8011`) and account-devices (`0x800d`), even when every leaf advertises them. A refused Welcome leaves the KeyPackage and the link's wait in place for the right one.
  - **Approver:** an existing post-quantum device group that lacks either requirement takes no new link. Its prompt shows `CannotLink` with a `device_group:` entry naming each missing requirement.
  - **Both slots:** a link request is refused when the user rejected either the secondary slot it was published in or its primary slot, on this device or on a sibling through the roster. The approver checks at Answer, at Confirm, and again just before the commit, so a rejection that arrives in between stops the link.
  - Stored groups load and reopen as before.
