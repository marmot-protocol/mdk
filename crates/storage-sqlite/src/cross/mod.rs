//! Code that touches both the protocol and the app side, in one transaction
//! because both live in one database file. Each function is one named
//! crossing; `base::boundary_tests` lets only this folder name both sides.
//! The crossings still to move are listed in `allow-list.txt`; see `README.md`.

pub(crate) mod authority;
#[cfg(test)]
mod group_delete_tests;
pub(crate) mod group_state;
pub(crate) mod group_writes;
pub(crate) mod groups;
pub(crate) mod handles;
pub(crate) mod media_cleanup;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod migrated_template;
pub(crate) mod outbound;
pub(crate) mod projection;
pub(crate) mod reinit_lineage;
pub(crate) mod release;
pub(crate) mod routes;
pub(crate) mod storage_work;
#[cfg(test)]
mod tests;
pub(crate) mod trusted_rosters;
pub(crate) mod views;
mod wipe;

pub(crate) mod sibling_welcome_resends;

pub(crate) mod device_group_moves;
