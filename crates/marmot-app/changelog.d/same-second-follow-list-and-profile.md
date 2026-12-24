### Fixed

- When two versions of a follow list or profile were signed in the same second, MDK read the one with the higher event id, while Nostr keeps the lower one. A follow or unfollow then built on the dropped version and overwrote the list other apps show. MDK now reads the version Nostr keeps (#4936).
