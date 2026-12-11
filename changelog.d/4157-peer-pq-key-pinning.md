### Breaking changes

- `AppError` and `MarmotKitError` gain `PeerPqKeyUnconfirmed` (C `MARMOT_STATUS_PEER_PQ_KEY_UNCONFIRMED = 138`), and `MarmotAppEvent` and `MarmotEventFfi` gain `PeerPqKeyAlertsChanged` (C `MARMOT_EVENT_PEER_PQ_KEY_ALERTS_CHANGED`). Handle them in exhaustive matches (#4157).
- Added account database migration `0254_peer_pq_key_pins` (`peer_pq_key_pins`, `peer_pq_key_alerts`, `group_leaf_pq_keys`, `group_pq_key_scans`), advancing the SQLite schema version to 254; older binaries reject upgraded account databases (`StorageError::UnsupportedSchemaVersion`).

### Added

- Peer post-quantum key pinning (closes #4157): each device pins every peer account to the first `ML-DSA-44` key it verifies for it, from a KeyPackage it invites or a leaf of a group it joins. A KeyPackage with another key, or without `0x8011` while pinned, is not used to invite (an account left with none reports `InvalidKeyPackage`); an invite whose group holds such a leaf stays pending, and `accept_group_invite` fails with `PeerPqKeyUnconfirmed`, until the user confirms the key; a Commit that adds or replaces such a leaf applies and raises an alert. `peer_pq_key_alerts`, `confirm_peer_pq_key` and `dismiss_peer_pq_key_alert` (UniFFI and C too) list and answer the alerts. A peer's devices share one key once linked over a post-quantum device group (#4174); a device that never links, or links over a classical one, keeps its own key and counts as a key change: its KeyPackages are left out of invites and its leaves raise alerts.
