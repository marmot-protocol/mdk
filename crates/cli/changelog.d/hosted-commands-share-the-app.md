### Changed

- Commands that `wnd` runs on its own app runtime read through the databases that the daemon already has open. Until now each of them opened the databases again first, which took most of the time of a quick one such as `wn groups list`. Commands that do not use that runtime, such as `wn whoami` and `wn login`, still open them (mdk#4936).
