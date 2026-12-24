### Fixed

- A relay that starts delivering live messages again after an outage is asked for missed history again soon after, no sooner than two minutes after the last try. Before, new messages in the affected groups could be held back for up to an hour while the same relay delivered messages to other groups (`#4908`).
