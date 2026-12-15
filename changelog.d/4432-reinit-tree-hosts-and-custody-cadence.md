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
  low-frequency checks (7-day default minimum interval with device-local jitter across 7–14 days, anchored at upload
  time) that run only while at least one invitee still lacks MLS completion evidence, and capped failed-check quick
  retries per scheduled slot (re-probing only failed locators before waiting for the next 7–14 day jittered slot),
  eliminating both periodic healthy and hourly failure uploader beacons while preserving availability repair and
  end-of-window deletion (#4432).
