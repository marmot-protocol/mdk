### Changed

- Apps with several accounts start faster because accounts now open in parallel: preparing account state (KeyPackage cutover and projection) uses a per-account lock instead of one shared lock (`#5140`).
