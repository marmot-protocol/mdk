### Added

- Read published incoming device link requests with `marmot_device_link_activity`. Free returned lists with `marmot_device_link_attempt_list_free`. Refresh them on `MARMOT_EVENT_DEVICE_LINK_ACTIVITY_CHANGED`.

### Breaking changes

- `MarmotEvent` gains the tag `MARMOT_EVENT_DEVICE_LINK_ACTIVITY_CHANGED`, appended after the existing tags so their values are unchanged. Update exhaustive event switches and rebuild clients with the matching header and library.
