### Changed

- Starting a chat, creating a group or inviting members no longer waits out a stalled relay once another relay has answered. A member's relay-list and KeyPackage reads stop one second after the first relay that returned records. The relay that did not answer counts as an incomplete read, never as proof that a KeyPackage is absent.
