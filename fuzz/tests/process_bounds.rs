//! Subprocess resource-bound, killable timeout, and CLI contract tests for
//! `marmot-fuzz`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fs_private::write_private;
use marmot_fuzz::TargetId;
use marmot_fuzz::minimize::minimize_with_command;
use marmot_fuzz::runner::{FuzzConfig, run_fuzz_campaign_with_exe, run_fuzz_campaign_with_spawn};

const CHILD_ENV: &str = "MARMOT_FUZZ_BOUNDS_CHILD";
const INFLIGHT_ENV: &str = "MARMOT_FUZZ_INFLIGHT";
const PROBE_ENV: &str = "MARMOT_FUZZ_PROBE";
const PROBE_MODE_ENV: &str = "MARMOT_FUZZ_PROBE_MODE";

fn block_until_killed() -> ! {
    let (_tx, rx) = std::sync::mpsc::channel::<()>();
    let _ = rx.recv();
    std::process::exit(0);
}

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus")
}

#[test]
fn supervisor_kills_hanging_worker_and_saves_inflight_timeout_artifact() {
    let artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-timeout-artifacts-")
        .tempdir()
        .expect("create artifact tempdir");
    let exe = std::env::current_exe().expect("resolve current test exe");

    let cfg = FuzzConfig {
        target: TargetId::NostrPeeler,
        corpus_dir: corpus_dir(),
        artifact_dir: artifact_dir.path().to_path_buf(),
        iterations: 100,
        max_seconds: 1,
        workers: 2,
        seed: 1476,
    };

    let started = Instant::now();
    let (report, crash_path) = run_fuzz_campaign_with_spawn(&cfg, |spec| {
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "hanging_worker_child",
            "--nocapture",
            "--ignored",
        ])
        .env(CHILD_ENV, "1")
        .env(INFLIGHT_ENV, &spec.inflight_path);
        cmd
    })
    .expect("supervisor cleanly terminates hanging workers");

    assert!(
        started.elapsed() < Duration::from_secs(5),
        "supervisor took too long to kill hanging workers: {:?}",
        started.elapsed()
    );
    assert_eq!(report.status, "failed");
    let failure = report
        .failure
        .as_ref()
        .expect("timeout failure must be populated");
    assert_eq!(failure.error_class, "timeout");
    let artifact = crash_path.expect("timeout crash artifact must be saved");
    let saved_bytes = std::fs::read(&artifact).expect("read timeout crash artifact");
    assert_eq!(saved_bytes, b"inflight-hang-candidate");
    assert_eq!(failure.input_len, saved_bytes.len());
}

#[test]
fn minimizer_kills_hanging_probe_and_treats_timeout_as_reproduced() {
    let exe = std::env::current_exe().expect("resolve current test exe");
    let minimized = minimize_with_command(
        b"xxHANGyy",
        32,
        Duration::from_millis(500),
        Duration::from_secs(10),
        |probe_path| {
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "hang_on_token");
            cmd
        },
    )
    .expect("minimizer shrinks hanging token reproducer");

    assert_eq!(minimized, b"HANG");
}

#[test]
fn minimizer_stops_at_overall_budget_before_exhausting_evals() {
    let exe = std::env::current_exe().expect("resolve current test exe");
    let spawns = AtomicUsize::new(0);
    let started = Instant::now();

    let minimized = minimize_with_command(
        b"0123456789abcdef",
        64,
        Duration::from_millis(300),
        Duration::from_millis(800),
        |probe_path| {
            spawns.fetch_add(1, Ordering::Relaxed);
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "always_hang");
            cmd
        },
    )
    .expect("minimizer exits cleanly when overall budget expires");

    assert!(
        started.elapsed() < Duration::from_secs(4),
        "minimizer exceeded overall time budget: {:?}",
        started.elapsed()
    );
    assert!(
        spawns.load(Ordering::Relaxed) < 10,
        "overall time cap should halt before exhausting 64 evals (ran {})",
        spawns.load(Ordering::Relaxed)
    );
    assert!(!minimized.is_empty());
}

#[test]
fn cli_rejects_report_out_with_target_all() {
    let tmp = tempfile::Builder::new()
        .prefix("marmot-fuzz-cli-report-")
        .tempdir()
        .expect("tempdir");
    let report_path = tmp.path().join("out.json");
    let bin = env!("CARGO_BIN_EXE_marmot-fuzz");

    for subcommand in ["replay", "fuzz"] {
        let output = Command::new(bin)
            .args([subcommand, "--target", "all", "--report-out"])
            .arg(&report_path)
            .output()
            .expect("invoke marmot-fuzz CLI");
        assert!(
            !output.status.success(),
            "{subcommand} --target all --report-out must fail closed"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--report-out"),
            "unexpected stderr for {subcommand}: {stderr}"
        );
    }
}

#[test]
fn cli_fuzz_subprocess_campaign_completes_within_iteration_and_worker_bounds() {
    let artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-subproc-")
        .tempdir()
        .expect("create artifact dir");
    let cfg = FuzzConfig {
        target: TargetId::MarmotMediaEvents,
        corpus_dir: corpus_dir(),
        artifact_dir: artifact_dir.path().to_path_buf(),
        iterations: 16,
        max_seconds: 15,
        workers: 2,
        seed: 1476,
    };

    let (report, crash_path) =
        run_fuzz_campaign_with_exe(&cfg, Path::new(env!("CARGO_BIN_EXE_marmot-fuzz")))
            .expect("2-worker fuzz subprocess campaign succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected crash: {:?}",
        report.failure
    );
    assert!(crash_path.is_none());
    assert_eq!(report.workers, 2);
    assert_eq!(report.iterations, 16);
}

#[test]
#[ignore = "invoked in isolated child subprocess by parent timeout tests"]
fn hanging_worker_child() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    let inflight = PathBuf::from(std::env::var_os(INFLIGHT_ENV).expect("inflight path env"));
    write_private(&inflight, b"inflight-hang-candidate").expect("write inflight candidate");
    block_until_killed();
}

#[test]
#[ignore = "invoked in isolated child subprocess by parent timeout tests"]
fn hanging_probe_child() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    let probe_path = PathBuf::from(std::env::var_os(PROBE_ENV).expect("probe path env"));
    let mode = std::env::var(PROBE_MODE_ENV).expect("probe mode env");
    match mode.as_str() {
        "always_hang" => block_until_killed(),
        "hang_on_token" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes.windows(4).any(|w| w == b"HANG") {
                block_until_killed();
            }
        }
        other => panic!("unexpected probe mode {other}"),
    }
}
