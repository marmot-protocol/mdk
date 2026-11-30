### Breaking changes

- `chats_closed_to_linked_devices` (MarmotKit and C `marmot_chats_closed_to_linked_devices`) now lists the chats that
  can't take any device of this account instead of counting them. Each entry carries the chat's `group_id_hex`, a
  `reason` (`AccountDevicesOff`, `ChatRelays` or `DeviceLimitReached`) and the chat's group reason from
  `account_devices_activation` as `activation`, so Settings → Devices can group them into chats this account can turn
  on, chats waiting on an admin or on member updates, and chats at the device limit. Hosts that showed the count read
  the list's length; C hosts free it with `marmot_chat_closed_to_linked_devices_list_free`.
- The kind 477 post-link chat inventory carries a required `closed` count. Devices on earlier builds with device
  groups turned on drop pages from upgraded approvers, and upgraded devices drop theirs, so link progress shows as
  unavailable until both devices update.
- `account_devices_activation` (MarmotKit and C `marmot_account_devices_activation`) returns a readiness record instead
  of the bare reason: `activation` (the group's reason, the same for every member), `own_account` (set when this
  account's own devices hold activation back: `NeedsUpdate`, `NeedsReplacement` or `DeviceLimitExceeded`) and
  `blocking_accounts` (each account that holds it back with one reason, filled only for an active admin, so the admin
  knows whom to ask). Read `activation` where the bare reason was read; C hosts free the record with
  `marmot_account_devices_readiness_free`.
- `disbanding_blockers` (in `AppGroupMlsState`, MarmotKit `AppGroupMlsStateFfi` and `GroupManagementStateFfi`, and
  their C mirrors) now lists accounts only for an active admin; it is empty for other members. New
  `has_disbanding_blockers` and `own_account_blocks_disbanding` tell every member whether disbanding waits on member
  updates and whether this account's own devices are among them. Hosts that tested `disbanding_blockers` for
  emptiness read `has_disbanding_blockers`.

### Changed

- `account_devices_activation` gives every member, admin or not, the group-wide reason account-devices can't be
  turned on yet, so hosts can show a readiness screen to everyone while a group waits. `NotAdmin` now means every
  device is ready and the group waits only on an admin. No answer says which of an account's devices hold activation
  back, or how many. A non-admin's `enable_account_devices` in a group that something else holds back now fails with
  `AccountDevicesActivationRefused` and that reason instead of `NotGroupAdmin`.

### Added

- Link progress (`LinkChatProgress`, MarmotKit `LinkChatProgressFfi`, C `MarmotLinkChatProgress`) carries `closed`:
  how many of the approver's chats take no device of this account and are left out of `total`, on both the approver
  and the new device, so the new device can show "2 chats synced · 14 not ready yet". A closed chat that already
  holds the new device is not counted.
