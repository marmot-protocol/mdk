### Fixed

- Background history recovery could delay sends and attachment downloads in unrelated chats on the same account. The worker now services pending sends and downloads while recovery continues (#4091).
