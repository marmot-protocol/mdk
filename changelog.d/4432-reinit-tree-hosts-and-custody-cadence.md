### Breaking changes

- `cgka-engine`: `RatchetTreeFetchInspection::Ready` gained `reinit_predecessor_blob_endpoints`, carrying the predecessor
  group's authenticated `encrypted-media.v2` `blossom-v1` `default_blob_endpoints` preserved on its settled `ReInit`
  tombstone (#4432).

### Security

- Automatic pre-verification external ratchet-tree fetches for `ReInit` Welcomes now dial only deployment-trusted
  Blossom servers (`MarmotDeployment::new_group_media_endpoints`) plus an accepted predecessor group's
  already-authenticated `encrypted-media.v2` `default_blob_endpoints`, and `ReInit` Phase 2 creators now upload to
  those same tombstone endpoints first (falling back to the creator's deployment servers if upload fails) so
  cross-deployment members still migrate automatically without stranding groups whose predecessor server is down.
  Unknown third-party locators are held for explicit user consent without issuing a zero-click `GET` before
  `GroupInfo.signer` is verified (#4432).
- Replaced fixed 6-hour (`21,600` s) sender-side Blossom `HEAD` custody polling over the 30-day retention window with
  low-frequency checks (a one-time early jittered check in 2–8 hours while an invitee remains unjoined, followed by
  7–14 day device-local jittered steady-state checks) that run only while at least one invitee still lacks MLS
  completion evidence, capped failed-check quick retries per scheduled slot (re-probing only failed locators within
  the full-check TTL before waiting for the next 7–14 day jittered slot), and extended receiver fetch retry backoff to
  daily long-tail attempts across the 30-day hold window so recipients recover from both early and mid-window blob
  loss without another Welcome (#4432).
