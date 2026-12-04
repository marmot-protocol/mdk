### Changed

- Starting a chat, creating a group or inviting no longer asks a stalled relay for the member's relay list a second time. A relay that stalled during discovery and also appears in the member's relay list used to hold the lookup for another three seconds. The lookup still reports that read as incomplete.
