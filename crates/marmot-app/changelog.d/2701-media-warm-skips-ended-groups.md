### Fixed

- A sync no longer tries, fails and warns about encrypted media keys for every group this device has left, such as a declined invite. The remaining warnings now carry a privacy-safe `error_kind` (`#2701`).
