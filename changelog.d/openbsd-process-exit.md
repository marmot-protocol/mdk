### Fixed

- **Terminal harness:** Detect backend-process exit on OpenBSD without relying on the platform's broken `libc::siginfo_t::si_pid()` accessor, so completed backends no longer surface as spurious backend timeouts.
