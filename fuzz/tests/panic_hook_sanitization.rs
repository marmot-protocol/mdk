//! Dedicated integration test binary verifying that
//! `marmot_fuzz::install_sanitized_panic_hook` suppresses panic payloads,
//! compared values, keys, and secrets from stderr/stdout on both caught and
//! uncaught panics.

use std::process::Command;

use marmot_fuzz::install_sanitized_panic_hook;
use marmot_fuzz::privacy::classify_panic_payload;

const CHILD_ENV: &str = "MARMOT_FUZZ_PANIC_TEST_CHILD";
const CANARY_PAYLOAD: &str = "canary-secret-payload-999";
const CANARY_NSEC: &str = "nsec1canarymarker";

fn spawn_self_child(test_name: &str) -> std::process::Output {
    let exe = std::env::current_exe().expect("resolve current test executable");
    Command::new(exe)
        .args(["--exact", test_name, "--nocapture", "--ignored"])
        .env(CHILD_ENV, "1")
        .output()
        .expect("spawn child test process")
}

fn assert_no_canary_output(output: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains(CANARY_PAYLOAD) && !stdout.contains(CANARY_NSEC),
        "stdout leaked panic canary bytes"
    );
    assert!(
        !stderr.contains(CANARY_PAYLOAD) && !stderr.contains(CANARY_NSEC),
        "stderr leaked panic canary bytes"
    );
}

#[test]
fn caught_panic_suppresses_payload_from_stderr_and_stdout() {
    let output = spawn_self_child("caught_panic_child");
    assert!(
        output.status.success(),
        "caught panic child failed with status {:?}",
        output.status.code()
    );
    assert_no_canary_output(&output);
}

#[test]
fn uncaught_panic_suppresses_payload_from_stderr_and_stdout() {
    let output = spawn_self_child("uncaught_panic_child");
    assert!(
        !output.status.success(),
        "uncaught panic child unexpectedly exited cleanly"
    );
    assert_no_canary_output(&output);
}

#[test]
#[ignore = "invoked in isolated child subprocess by parent tests"]
fn caught_panic_child() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    install_sanitized_panic_hook();
    let result = std::panic::catch_unwind(|| {
        panic!("assertion failed: {CANARY_PAYLOAD} {CANARY_NSEC}");
    });
    let payload = result.expect_err("panic must be caught by catch_unwind");
    assert_eq!(
        classify_panic_payload(&*payload),
        "panic_invariant_assertion"
    );
}

#[test]
#[ignore = "invoked in isolated child subprocess by parent tests"]
fn uncaught_panic_child() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    install_sanitized_panic_hook();
    panic!("{CANARY_PAYLOAD} {CANARY_NSEC}");
}
