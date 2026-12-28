//! The connection, codec, migrations and open progress both sides build on.

pub(crate) mod agent_threads;
#[cfg(test)]
pub(crate) mod boundary_tests;
pub(crate) mod codec;
pub(crate) mod connection;
pub(crate) mod event_version;
pub(crate) mod migrations;
pub(crate) mod open_progress;
pub(crate) mod polls;
pub(crate) mod process_setup;
#[cfg(test)]
pub(crate) mod query_work_test_support;
#[cfg(test)]
pub(crate) mod sqlcipher_provider_tests;
#[cfg(test)]
pub(crate) mod table_owners;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod text_search;
