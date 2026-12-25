### Breaking changes

- `wn --json` no longer reports `command_failed` (#4936). `error.code` now names what went wrong, for example `user_blocked` or `external_signer_rejected`, and a refused device-group request has its reason as the code, such as `device_group_busy`. The messages and all other codes are unchanged. **A script that checks for `command_failed` has to check for the codes it means instead.**
