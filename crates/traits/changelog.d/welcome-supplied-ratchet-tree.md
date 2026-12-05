### Breaking changes

- Added `EngineError::WelcomeRatchetTreeUnavailable` to non-`#[non_exhaustive]` `cgka_traits::error::EngineError` as a distinct non-terminal variant (`privacy_safe_kind() == "welcome_ratchet_tree_unavailable"`, `is_transient() == false`) for Welcomes whose external ratchet tree could not be fetched yet.
