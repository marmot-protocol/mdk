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
    let mut blossom_endpoints = Vec::new();
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "--blossom-url" && idx + 1 < args.len() {
            blossom_endpoints.push(args[idx + 1].clone());
            idx += 2;
        } else {
            return ExitCode::FAILURE;
        }
    }
    match cgka_conformance_simulator::node_protocol::run_node_stdio_with_blossom(blossom_endpoints)
        .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
