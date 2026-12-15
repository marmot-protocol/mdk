//! Public app participant and local relay child for scenario harnesses.
//! The default stdio mode retains the canonical process-orchestrator protocol;
//! `--app-harness` selects the shared public app harness service.

use std::process::ExitCode;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let [mode, role] = args.as_slice()
        && mode == "--app-harness"
    {
        return match cgka_conformance_simulator::app_runtime::run_app_process_stdio(role).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let mut config = cgka_conformance_simulator::node_protocol::NodeConfig::default();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--blossom-url" if idx + 1 < args.len() => {
                config.default_blossom_endpoints.push(args[idx + 1].clone());
                idx += 2;
            }
            "--classical-only" => {
                if config.supported_ciphersuites.is_some() {
                    return ExitCode::FAILURE;
                }
                config.supported_ciphersuites = Some(vec![cgka_traits::DEFAULT_CIPHERSUITE_ID]);
                idx += 1;
            }
            "--supported-ciphersuites" if idx + 1 < args.len() => {
                if config.supported_ciphersuites.is_some() {
                    return ExitCode::FAILURE;
                }
                match cgka_conformance_simulator::node_protocol::parse_ciphersuites_csv(
                    &args[idx + 1],
                ) {
                    Ok(suites) => config.supported_ciphersuites = Some(suites),
                    Err(_) => return ExitCode::FAILURE,
                }
                idx += 2;
            }
            "--immediate-maintenance" => {
                if !cgka_conformance_simulator::node_protocol::honors_immediate_maintenance_override(
                ) {
                    return ExitCode::FAILURE;
                }
                config.immediate_maintenance = true;
                idx += 1;
            }
            _ => return ExitCode::FAILURE,
        }
    }
    match cgka_conformance_simulator::node_protocol::run_node_stdio_with_config(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
