### Changed

- Fresh account databases now apply the checked-in `baseline.sql` schema through migration `0264` instead of `0227`, skipping 37 post-baseline migrations on first open while leaving existing databases and final schema state unchanged (`#2758`).
