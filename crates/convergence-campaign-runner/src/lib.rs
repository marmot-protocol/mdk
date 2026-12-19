//! Distributed convergence campaigns above the in-process/process simulator.

use std::fmt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

pub mod evidence;
pub mod failure_corpus;
pub mod lane;
pub mod lane_observation;
pub mod manifest;
pub mod plan;
mod relay_file_control;
pub mod release_evidence;
pub mod runner;

pub use evidence::*;
pub use failure_corpus::*;
pub use lane::*;
pub use lane_observation::*;
pub use manifest::*;
pub use plan::*;
pub use relay_file_control::*;
pub use release_evidence::*;
pub use runner::*;

/// Runner-owned DNS alias attached only to the campaign relay container.
pub const ISOLATED_RELAY_NETWORK_ALIAS: &str = "marmot-campaign-relay";
pub const ISOLATED_RELAY_PORT: u16 = 8080;
pub const ISOLATED_BLOSSOM_PORT: u16 = 8081;

#[derive(Debug)]
pub struct RunnerError {
    pub code: String,
    pub message: String,
}

impl RunnerError {
    pub(crate) fn validation(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub(crate) fn environment(code: impl Into<String>, error: impl fmt::Display) -> Self {
        Self::validation(code, error.to_string())
    }
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RunnerError {}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn artifact_digest(mut reader: impl std::io::Read, code: &str) -> Result<String, RunnerError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| RunnerError::environment(code, error))?;
        if read == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buffer[..read]);
    }
}

fn sorted_step_paths(dir: &Path, code: &str) -> Result<Vec<PathBuf>, RunnerError> {
    let mut paths = std::fs::read_dir(dir)
        .map_err(|error| RunnerError::environment(code, error))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| RunnerError::environment(code, error))?;
    paths.sort();
    Ok(paths)
}

pub fn load_manifest(path: &Path) -> Result<DistributedCampaignManifestV1, RunnerError> {
    let bytes =
        std::fs::read(path).map_err(|error| RunnerError::environment("manifest_read", error))?;
    let extension = path.extension().and_then(|value| value.to_str());
    if extension
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
    {
        serde_yaml_ng::from_slice(&bytes)
            .map_err(|error| RunnerError::environment("manifest_parse", error))
    } else {
        serde_json::from_slice(&bytes)
            .map_err(|error| RunnerError::environment("manifest_parse", error))
    }
}

pub fn verify_manifest_inputs(
    manifest: &DistributedCampaignManifestV1,
) -> Result<Vec<u8>, RunnerError> {
    manifest.validate()?;
    let scenario = std::fs::read(&manifest.scenario.path)
        .map_err(|error| RunnerError::environment("scenario_read", error))?;
    let actual = hex::encode(sha2::Sha256::digest(&scenario));
    if !actual.eq_ignore_ascii_case(&manifest.scenario.sha256) {
        return Err(RunnerError::validation(
            "scenario_digest_mismatch",
            "scenario bytes do not match the manifest digest",
        ));
    }
    Ok(scenario)
}

// The binaries' unit tests run in this library's test binary, so they need no test
// harness of their own (`test = false` in Cargo.toml); `extern crate self` lets
// their `convergence_campaign_runner::` paths resolve here.
#[cfg(test)]
extern crate self as convergence_campaign_runner;
#[cfg(test)]
#[expect(
    dead_code,
    reason = "the binary's `main` and helpers are unused when it is compiled as a test module"
)]
#[path = "main.rs"]
mod distributed_campaign_bin;
#[cfg(test)]
#[expect(
    dead_code,
    reason = "the binary's `main` and helpers are unused when it is compiled as a test module"
)]
#[path = "bin/cgka-conformance-node.rs"]
mod node_bin;
#[cfg(test)]
#[expect(
    dead_code,
    reason = "the binary's `main` and helpers are unused when it is compiled as a test module"
)]
#[path = "bin/cgka-conformance-relay.rs"]
mod relay_bin;
