### Breaking changes

- `chats_closed_to_linked_devices` (MarmotKit and C `marmot_chats_closed_to_linked_devices`) now lists the chats that
  can't take any device of this account instead of counting them. Each entry carries the chat's `group_id_hex`, a
  `reason` (`AccountDevicesOff`, `ChatRelays` or `DeviceLimitReached`) and the chat's `account_devices_activation`
  answer, so Settings → Devices can group them into chats this account can turn on, chats waiting on an admin or on
  member updates, and chats at the device limit. Hosts that showed the count read the list's length; C hosts free it
  with `marmot_chat_closed_to_linked_devices_list_free`.
- The kind 477 post-link chat inventory carries a required `closed` count. Devices on earlier builds with device
  groups turned on drop pages from upgraded approvers, and upgraded devices drop theirs, so link progress shows as
  unavailable until both devices update.

### Changed

- `account_devices_activation` gives every member, admin or not, the group-wide reason account-devices can't be
  turned on yet, so hosts can show a readiness screen to everyone while a group waits. `NotAdmin` now means every
  device is ready and the group waits only on an admin. The answer still names no member or device. A non-admin's
  `enable_account_devices` in a group that something else holds back now fails with
  `AccountDevicesActivationRefused` and that reason instead of `NotGroupAdmin`.

### Added

- Link progress (`LinkChatProgress`, MarmotKit `LinkChatProgressFfi`, C `MarmotLinkChatProgress`) carries `closed`:
  how many of the approver's chats take no device of this account and are left out of `total`, on both the approver
  and the new device, so the new device can show "2 chats synced · 14 not ready yet".
