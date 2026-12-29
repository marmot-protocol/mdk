### Fixed

- `pause_maintenance` also holds back what a linked device still owes the account's device group: taking over the backups
  from a device that is gone, removing a device, and making a lost rename again. Each could send a commit from an app in
  the background. They run after `resume_maintenance` now, as the other device-group work does. Removing a device
  yourself still works during a pause.
