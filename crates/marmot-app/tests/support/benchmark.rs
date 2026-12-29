//! Run just the timed case without the integration-test read-state oracle.
//! Its package check is cached process-wide, and cargo test can run unrelated
//! cases concurrently. Start a fresh copy before fixture setup so every worker
//! sees the same environment, without changing the parent or any sibling.

use std::process::{Command, Stdio};

pub(crate) fn run(body: impl FnOnce()) {
    const COMPLETE: &str = "benchmark complete with zero read-state oracle checks";
    if std::env::var_os("CARGO_PKG_NAME").is_none() {
        body();
        assert_eq!(marmot_app::read_state_oracle_checks(), 0);
        println!("{COMPLETE}");
        return;
    }

    let thread = std::thread::current();
    let test = thread.name().expect("named libtest thread");
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--include-ignored", "--nocapture"])
        .env_remove("CARGO_PKG_NAME")
        .stderr(Stdio::inherit())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{stdout}");
    // libtest also exits successfully when an exact filter matches no tests.
    assert!(
        output.status.success() && stdout.contains(COMPLETE),
        "benchmark {test} did not complete ({})",
        output.status
    );
}
