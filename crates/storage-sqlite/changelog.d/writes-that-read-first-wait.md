### Fixed

- Some saves no longer fail at once with "database is locked" while another part of MDK writes to the same account; they now wait their turn like every other write. This affected device groups, invite plans, sign-in checks, post-quantum key checks and the compromise warning, and also reading a cached avatar (#4936).
