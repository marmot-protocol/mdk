### Fixed

- Permitted automatic attachment downloads no longer stay paused for up to an hour after a permission change during a running attempt that records no result. Lease-expiry passes and repeated `request_automatic_attachment` calls now release them, waking the worker on repeated requests while keeping retry delays and attempt limits (`#5002`).
