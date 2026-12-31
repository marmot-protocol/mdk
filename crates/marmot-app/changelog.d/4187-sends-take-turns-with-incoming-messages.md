### Fixed

- A message you send no longer waits until a backlog of incoming messages or group updates is processed. It now takes turns with that work, though a single long step can still delay it (`#4187`).
