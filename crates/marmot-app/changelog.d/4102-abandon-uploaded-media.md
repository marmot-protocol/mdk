### Added

- `MarmotAppRuntime::abandon_uploaded_media` releases the staging rows of uploaded references a host will not admit, such as a `send = false` upload whose send was cancelled or refused for good, so those uploads no longer hold one of the account's 256 staging slots for seven days. References a pending or engine-owned message owns keep their staging (`#4102`).
