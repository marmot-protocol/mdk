### Breaking changes

- Added `reinit_welcome_verified: bool` (`#[serde(default, skip_serializing_if = "std::ops::Not::not")]`) to `cgka_traits::group::GroupReInitLineage` so downstream callers can distinguish authenticated `ReInit` / linked-sibling Welcomes from subsequent ordinary `Delivery` re-invites (`Part of #3976`).
