### Fixed

- Healthy idle write-only publish relays now sleep directly until their idle expiration deadline instead of polling every second, while still waking immediately on relay disconnects, status changes, and lease cleanup (`#5212`).
