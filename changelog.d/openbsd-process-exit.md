### Fixed

- **Terminal harness:** Detect backend-process exit on OpenBSD without relying on the platform's broken `libc::siginfo_t::si_pid()` accessor, so completed backends no longer surface as spurious backend timeouts.
- **Terminal harness:** Stop a blocked prompt write when the backend's direct child exits. OpenBSD delivers no kqueue write readiness for a full pipe whose reader has closed, so the writer otherwise waited for the post-exit drain deadline.
