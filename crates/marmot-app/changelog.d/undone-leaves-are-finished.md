### Fixed

- **Someone who left a group stays out of it (`marmot-app`)**: when two changes to a group crossed, a member could show as left on their own device and still be a member for everyone else. An admin's app now finishes the leave by itself the next time it syncs. The chat then says that the admin removed the member.
