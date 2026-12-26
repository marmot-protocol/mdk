### Added

- Add Windows support for `wn` and `wnd` (`wn-cli`) using local-only Windows Named Pipes with an explicit owner-only protected DACL (`O:<sid>D:P(A;;GA;;;<sid>)`), client-side pipe owner SID verification before sending requests, shared Windows root runtime leases, and `OpenProcess`/`WaitForSingleObject` daemon liveness checks (`#5010`).
