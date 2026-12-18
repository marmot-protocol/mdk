### Fixed

- Allow v5 `welcome_unwrapped` records with `result: "validated"` to carry `key_package_event_ref: null` when a valid Welcome targets an unpublished ReInit KeyPackage or a rotated-away KeyPackage publication, preventing the v5 audit recorder from dropping them as `recording_capture_loss` (`#4518`).
