### Fixed

- **`marmot-session`**: `AccountDeviceRuntime::schedule_manual_self_update` now promotes an existing open `Periodic` maintenance obligation (such as a background leaf refresh queued after upgrade or reopen) to `Manual` priority and manual contention jitter (capping non-oversized `Jitter` deadlines to the manual window without delaying an already-earlier deadline), instead of leaving explicit manual self-updates waiting behind a 15-minute periodic delay. `PostJoin` obligations and `event_too_large` retry backoffs remain untouched.
