### Fixed
- Schedule a prompt retry when sending owed sibling Welcomes (`kind:461`) hits an epoch mismatch or unsettled epoch, include sendable outbound sibling Welcomes in `device_group_due` (respecting epoch-gap holds and in-flight carriers), and back off relay-refused `kind:461` sends instead of retrying every 15 seconds. (#5231)
