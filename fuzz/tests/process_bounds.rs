//! Subprocess resource-bound, killable timeout, and CLI contract tests for
//! `marmot-fuzz`.

#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fs_private::write_private;
use marmot_fuzz::minimize::minimize_with_command;
use marmot_fuzz::privacy::sha256_hex;
use marmot_fuzz::runner::{
    FuzzConfig, ReplayOneOutcome, run_fuzz_campaign_with_exe, run_fuzz_campaign_with_spawn,
    run_fuzz_campaign_with_spawn_and_hang_window, run_replay_one_bounded, write_inflight_input,
    write_progress_record, write_worker_progress_file,
};
use marmot_fuzz::{
    EXIT_CODE_CLI_OR_IO_ERROR, EXIT_CODE_OK, EXIT_CODE_TARGET_FAILURE, EXIT_CODE_TIMEOUT, TargetId,
};

const CHILD_ENV: &str = "MARMOT_FUZZ_BOUNDS_CHILD";
const INFLIGHT_ENV: &str = "MARMOT_FUZZ_INFLIGHT";
const PROGRESS_ENV: &str = "MARMOT_FUZZ_PROGRESS";
const RESULT_ENV: &str = "MARMOT_FUZZ_RESULT";
const WORKER_MODE_ENV: &str = "MARMOT_FUZZ_WORKER_MODE";
const PROBE_ENV: &str = "MARMOT_FUZZ_PROBE";
const PROBE_MODE_ENV: &str = "MARMOT_FUZZ_PROBE_MODE";
const PROBE_LOG_ENV: &str = "MARMOT_FUZZ_PROBE_LOG";
const WRAPPER_ARGS_ENV: &str = "MARMOT_FUZZ_ARGS_FILE";
const WRAPPER_EXE_ENV: &str = "MARMOT_FUZZ_TEST_EXE";
const WRAPPER_REAL_BIN_ENV: &str = "MARMOT_FUZZ_REAL_BIN";
const FORCE_REPLAY_EXIT2_ENV: &str = "MARMOT_FUZZ_FORCE_REPLAY_EXIT2";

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
        max_seconds: 5,
        workers: 2,
        seed: 1476,
    };

    let started = Instant::now();
    let (report, crash_path) =
        run_fuzz_campaign_with_spawn_and_hang_window(&cfg, Duration::from_secs(1), |spec| {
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
        started.elapsed() < Duration::from_secs(30),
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
        b"xH",
        16,
        Duration::from_secs(5),
        Duration::from_secs(30),
        |probe_path| {
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "hang_initial_xh");
            cmd
        },
    )
    .expect("minimizer shrinks hanging token reproducer");

    assert_eq!(minimized, b"H");
}

#[test]
fn minimizer_stops_at_overall_budget_before_exhausting_evals() {
    let exe = std::env::current_exe().expect("resolve current test exe");
    let spawns = AtomicUsize::new(0);
    let started = Instant::now();

    let minimized = minimize_with_command(
        b"0123456789abcdef",
        64,
        Duration::from_secs(2),
        Duration::from_secs(6),
        |probe_path| {
            spawns.fetch_add(1, Ordering::Relaxed);
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "fail_full_16_hang_smaller");
            cmd
        },
    )
    .expect("minimizer exits cleanly with confirmed final verification");

    assert_eq!(minimized, b"0123456789abcdef");
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "minimizer exceeded overall time budget: {:?}",
        started.elapsed()
    );
    assert!(
        spawns.load(Ordering::Relaxed) < 10,
        "overall time cap should halt before exhausting 64 evals (ran {})",
        spawns.load(Ordering::Relaxed)
    );
}

#[test]
fn minimizer_returns_error_when_budget_expires_before_final_verification() {
    let exe = std::env::current_exe().expect("resolve current test exe");
    let spawns = AtomicUsize::new(0);

    let err = minimize_with_command(
        b"0123456789abcdef",
        64,
        Duration::from_secs(10),
        Duration::from_secs(2),
        |probe_path| {
            let call = spawns.fetch_add(1, Ordering::Relaxed);
            let mode = if call == 0 {
                "fail_immediately"
            } else {
                "always_hang"
            };
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, mode);
            cmd
        },
    )
    .expect_err("expired final verification budget must return Err");

    assert_eq!(
        spawns.load(Ordering::Relaxed),
        2,
        "expected initial probe plus final verification probe"
    );
    assert!(
        err.contains("final verification"),
        "expected final verification expiry error, got: {err}"
    );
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
fn supervisor_cleanly_stops_multi_input_campaign_at_max_seconds_with_ok() {
    let artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-clean-deadline-")
        .tempdir()
        .expect("create artifact dir");
    let bin = Path::new(env!("CARGO_BIN_EXE_marmot-fuzz"));
    let warmup = Command::new(bin)
        .arg("--help")
        .output()
        .expect("warm up marmot-fuzz binary");
    assert!(warmup.status.success(), "marmot-fuzz --help warmup failed");

    let cfg = FuzzConfig {
        target: TargetId::NostrPeeler,
        corpus_dir: corpus_dir(),
        artifact_dir: artifact_dir.path().to_path_buf(),
        iterations: 50_000_000,
        max_seconds: 2,
        workers: 2,
        seed: 1476,
    };

    let (report, crash_path) = run_fuzz_campaign_with_exe(&cfg, bin)
        .expect("multi-input campaign stops cleanly at soft deadline");
    assert_eq!(
        report.status, "ok",
        "reaching --max-seconds after progressing through inputs must succeed cleanly: {:?}",
        report.failure
    );
    assert!(report.failure.is_none());
    assert!(crash_path.is_none());
    assert!(
        report.iterations > 0,
        "campaign should execute multiple iterations before deadline"
    );

    // Also verify supervisor hard-deadline shutdown when workers continue advancing
    // per-input progress past soft_deadline_ms without stalling on one input.
    let hard_cfg = FuzzConfig {
        max_seconds: 1,
        ..cfg
    };
    let exe = std::env::current_exe().expect("resolve current test exe");
    let (hard_report, hard_crash) =
        run_fuzz_campaign_with_spawn_and_hang_window(&hard_cfg, Duration::from_secs(1), |spec| {
            let mut cmd = Command::new(&exe);
            cmd.args([
                "--exact",
                "progress_worker_child",
                "--nocapture",
                "--ignored",
            ])
            .env(CHILD_ENV, "1")
            .env(INFLIGHT_ENV, &spec.inflight_path)
            .env(PROGRESS_ENV, &spec.progress_path)
            .env(WORKER_MODE_ENV, "progressing");
            cmd
        })
        .expect("supervisor cleanly stops progressing workers at hard deadline");
    assert_eq!(
        hard_report.status, "ok",
        "progressing workers at hard deadline must stop with status=ok, got {:?}",
        hard_report.failure
    );
    assert!(hard_report.failure.is_none());
    assert!(hard_crash.is_none());
    assert!(hard_report.iterations > 0);
}

#[test]
fn supervisor_kills_mid_campaign_single_input_stall_before_max_seconds() {
    let artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-mid-stall-")
        .tempdir()
        .expect("create artifact dir");
    let exe = std::env::current_exe().expect("resolve current test exe");
    let cfg = FuzzConfig {
        target: TargetId::NostrPeeler,
        corpus_dir: corpus_dir(),
        artifact_dir: artifact_dir.path().to_path_buf(),
        iterations: 100,
        max_seconds: 20,
        workers: 1,
        seed: 1476,
    };

    let started = Instant::now();
    let (report, crash_path) =
        run_fuzz_campaign_with_spawn_and_hang_window(&cfg, Duration::from_secs(3), |spec| {
            let mut cmd = Command::new(&exe);
            cmd.args([
                "--exact",
                "progress_worker_child",
                "--nocapture",
                "--ignored",
            ])
            .env(CHILD_ENV, "1")
            .env(INFLIGHT_ENV, &spec.inflight_path)
            .env(PROGRESS_ENV, &spec.progress_path)
            .env(WORKER_MODE_ENV, "stall_after_three");
            cmd
        })
        .expect("supervisor terminates stalled worker");

    assert!(
        started.elapsed() < Duration::from_secs(15),
        "single-input stall should trigger per-input hang window before 20s max_seconds (took {:?})",
        started.elapsed()
    );
    assert_eq!(report.status, "failed");
    let failure = report.failure.expect("stalled worker reports failure");
    assert_eq!(failure.error_class, "timeout");
    let artifact = crash_path.expect("stalled worker saves crash artifact");
    assert_eq!(
        std::fs::read(artifact).expect("read stalled artifact"),
        b"stalled-on-4th-input"
    );
    assert!(report.iterations >= 3);
}

#[test]
fn minimizer_rejects_cli_io_exit_code_2() {
    let exe = std::env::current_exe().expect("resolve current test exe");

    let initial_err = minimize_with_command(
        b"xxHANGyy",
        16,
        Duration::from_secs(2),
        Duration::from_secs(5),
        |probe_path| {
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "always_exit2");
            cmd
        },
    )
    .expect_err("exit code 2 on initial probe must be rejected as CLI/IO error");
    assert!(
        initial_err.contains("CLI/IO error"),
        "unexpected error message: {initial_err}"
    );

    let candidate_err = minimize_with_command(
        b"INITIAL_FAIL_ONLY",
        16,
        Duration::from_secs(2),
        Duration::from_secs(5),
        |probe_path| {
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "initial_fail_then_exit2");
            cmd
        },
    )
    .expect_err("exit code 2 on candidate probe must abort minimization");
    assert!(
        candidate_err.contains("CLI/IO error"),
        "unexpected candidate error message: {candidate_err}"
    );
}

#[test]
fn minimizer_preserves_initial_failure_class_and_exit_code() {
    let exe = std::env::current_exe().expect("resolve current test exe");
    let minimized = minimize_with_command(
        b"xxA1_B2yy",
        64,
        Duration::from_secs(2),
        Duration::from_secs(10),
        |probe_path| {
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "signature_match");
            cmd
        },
    )
    .expect("minimizer keeps exact initial failure class and exit code");

    assert_eq!(minimized, b"A1B2");
}

#[test]
fn replay_one_cli_timeout_and_exit_codes() {
    let bin = Path::new(env!("CARGO_BIN_EXE_marmot-fuzz"));
    let valid_seed = corpus_dir().join("nostr_peeler/seeds/01_mode0_raw_group_event.bin");

    let ok_out = Command::new(bin)
        .args(["replay-one", "--target", "nostr_peeler", "--input"])
        .arg(&valid_seed)
        .args(["--timeout-seconds", "5"])
        .output()
        .expect("run replay-one on valid seed");
    assert_eq!(ok_out.status.code(), Some(i32::from(EXIT_CODE_OK)));

    let bad_target = Command::new(bin)
        .args(["replay-one", "--target", "does_not_exist", "--input"])
        .arg(&valid_seed)
        .output()
        .expect("run replay-one with invalid target");
    assert_eq!(
        bad_target.status.code(),
        Some(i32::from(EXIT_CODE_CLI_OR_IO_ERROR))
    );

    let missing_file = Command::new(bin)
        .args([
            "replay-one",
            "--target",
            "nostr_peeler",
            "--input",
            "/nonexistent/marmot-fuzz-missing.bin",
            "--timeout-seconds",
            "5",
        ])
        .output()
        .expect("run replay-one on missing file");
    assert_eq!(
        missing_file.status.code(),
        Some(i32::from(EXIT_CODE_CLI_OR_IO_ERROR))
    );

    let zero_timeout = Command::new(bin)
        .args(["replay-one", "--target", "nostr_peeler", "--input"])
        .arg(&valid_seed)
        .args(["--timeout-seconds", "0"])
        .output()
        .expect("run replay-one with zero timeout");
    assert_eq!(
        zero_timeout.status.code(),
        Some(i32::from(EXIT_CODE_CLI_OR_IO_ERROR))
    );

    let exe = std::env::current_exe().expect("resolve current test exe");
    let mut hang_cmd = Command::new(&exe);
    hang_cmd
        .args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
        .env(CHILD_ENV, "1")
        .env(PROBE_ENV, &valid_seed)
        .env(PROBE_MODE_ENV, "always_hang");
    let started = Instant::now();
    let timeout_outcome =
        run_replay_one_bounded(hang_cmd, Duration::from_secs(1)).expect("bounded replay");
    assert_eq!(timeout_outcome, ReplayOneOutcome::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(30));

    let mut exit2_cmd = Command::new(&exe);
    exit2_cmd
        .args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
        .env(CHILD_ENV, "1")
        .env(PROBE_ENV, &valid_seed)
        .env(PROBE_MODE_ENV, "always_exit2");
    let cli_err_outcome =
        run_replay_one_bounded(exit2_cmd, Duration::from_secs(2)).expect("exit 2 outcome");
    assert!(matches!(
        cli_err_outcome,
        ReplayOneOutcome::CliOrIoError { exit_code: 2, .. }
    ));
}

#[cfg(unix)]
#[test]
fn triage_script_handles_hanging_reproducer_and_rejects_cli_error() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::Builder::new()
        .prefix("marmot-fuzz-triage-test-")
        .tempdir()
        .expect("create triage tempdir");
    let staging = temp.path().join("staging");
    let crash_file = temp.path().join("hang-crash.bin");
    let args_file = temp.path().join("wrapper-args.bin");
    let wrapper = temp.path().join("marmot-fuzz-wrapper.sh");

    write_private(&crash_file, b"xxHANGyy").expect("write crash file");
    let script_body = "#!/usr/bin/env bash\n\
set -euo pipefail\n\
case \"${1:-}\" in\n\
  minimize|replay-one)\n\
    printf '%s\\0' \"$@\" > \"$MARMOT_FUZZ_ARGS_FILE\"\n\
    exec \"$MARMOT_FUZZ_TEST_EXE\" --exact triage_script_child --nocapture --ignored\n\
    ;;\n\
  *)\n\
    exec \"$MARMOT_FUZZ_REAL_BIN\" \"$@\"\n\
    ;;\n\
esac\n";
    write_private(&wrapper, script_body.as_bytes()).expect("write wrapper script");
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700))
        .expect("chmod wrapper executable");

    let triage_sh = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/triage.sh");
    let test_exe = std::env::current_exe().expect("resolve current test exe");
    let real_bin = env!("CARGO_BIN_EXE_marmot-fuzz");

    let ok_out = Command::new(&triage_sh)
        .args(["nostr_peeler"])
        .arg(&crash_file)
        .arg("hang-test")
        .env("MARMOT_FUZZ_BIN", &wrapper)
        .env("MARMOT_FUZZ_STAGING_DIR", &staging)
        .env(WRAPPER_ARGS_ENV, &args_file)
        .env(WRAPPER_EXE_ENV, &test_exe)
        .env(WRAPPER_REAL_BIN_ENV, real_bin)
        .env("MARMOT_FUZZ_PROBE_TIMEOUT_SECONDS", "5")
        .env("MARMOT_FUZZ_REPLAY_TIMEOUT_SECONDS", "5")
        .env("MARMOT_FUZZ_MINIMIZE_MAX_SECONDS", "30")
        .env("MARMOT_FUZZ_MINIMIZE_MAX_EVALS", "64")
        .output()
        .expect("run triage.sh on hanging reproducer");
    assert!(
        ok_out.status.success(),
        "triage.sh failed on hanging reproducer: status={:?}\nstdout={}\nstderr={}",
        ok_out.status.code(),
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        stdout.contains("confirmed reproduction (exit code 124)"),
        "expected timeout confirmation in stdout, got: {stdout}"
    );
    let minimized = std::fs::read(staging.join("nostr_peeler-hang-test.min.bin"))
        .expect("read minimized staged artifact");
    assert_eq!(minimized, b"HANG");

    let exit2_out = Command::new(&triage_sh)
        .args(["nostr_peeler"])
        .arg(&crash_file)
        .arg("hang-exit2")
        .env("MARMOT_FUZZ_BIN", &wrapper)
        .env("MARMOT_FUZZ_STAGING_DIR", &staging)
        .env(WRAPPER_ARGS_ENV, &args_file)
        .env(WRAPPER_EXE_ENV, &test_exe)
        .env(WRAPPER_REAL_BIN_ENV, real_bin)
        .env("MARMOT_FUZZ_PROBE_TIMEOUT_SECONDS", "5")
        .env("MARMOT_FUZZ_REPLAY_TIMEOUT_SECONDS", "5")
        .env("MARMOT_FUZZ_MINIMIZE_MAX_SECONDS", "30")
        .env("MARMOT_FUZZ_MINIMIZE_MAX_EVALS", "64")
        .env(FORCE_REPLAY_EXIT2_ENV, "1")
        .output()
        .expect("run triage.sh when replay-one exits 2");
    assert_eq!(
        exit2_out.status.code(),
        Some(i32::from(EXIT_CODE_CLI_OR_IO_ERROR)),
        "triage.sh must reject replay-one CLI/IO exit 2 instead of confirming reproduction; stderr={}",
        String::from_utf8_lossy(&exit2_out.stderr)
    );
}

#[test]
fn worker_cli_error_returns_err_without_saving_crash_artifact() {
    let artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-cli-error-")
        .tempdir()
        .expect("create artifact dir");
    let exe = std::env::current_exe().expect("resolve current test exe");
    let cfg = FuzzConfig {
        target: TargetId::NostrPeeler,
        corpus_dir: corpus_dir(),
        artifact_dir: artifact_dir.path().to_path_buf(),
        iterations: 10,
        max_seconds: 5,
        workers: 1,
        seed: 1476,
    };

    let err = run_fuzz_campaign_with_spawn(&cfg, |spec| {
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "progress_worker_child",
            "--nocapture",
            "--ignored",
        ])
        .env(CHILD_ENV, "1")
        .env(INFLIGHT_ENV, &spec.inflight_path)
        .env(PROGRESS_ENV, &spec.progress_path)
        .env(WORKER_MODE_ENV, "cli_error");
        cmd
    })
    .expect_err("worker CLI/IO error exit must return Err instead of saving a crash artifact");

    assert!(
        err.contains("CLI/IO error"),
        "expected CLI/IO error diagnostic, got: {err}"
    );
    assert_eq!(
        std::fs::read_dir(artifact_dir.path())
            .expect("read artifact dir")
            .count(),
        0,
        "CLI/IO worker error must not write crash artifacts"
    );
}

#[test]
fn supervisor_preserves_failure_recorded_during_hard_deadline_cleanup() {
    let artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-deadline-failure-")
        .tempdir()
        .expect("create artifact dir");
    let exe = std::env::current_exe().expect("resolve current test exe");
    let cfg = FuzzConfig {
        target: TargetId::NostrPeeler,
        corpus_dir: corpus_dir(),
        artifact_dir: artifact_dir.path().to_path_buf(),
        iterations: 10,
        max_seconds: 1,
        workers: 1,
        seed: 1476,
    };

    let (report, crash_path) = run_fuzz_campaign_with_spawn(&cfg, |spec| {
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "progress_worker_child",
            "--nocapture",
            "--ignored",
        ])
        .env(CHILD_ENV, "1")
        .env(INFLIGHT_ENV, &spec.inflight_path)
        .env(PROGRESS_ENV, &spec.progress_path)
        .env(RESULT_ENV, &spec.result_path)
        .env(WORKER_MODE_ENV, "failure_then_linger");
        cmd
    })
    .expect("supervisor preserves late worker failure during hard-deadline cleanup");

    assert_eq!(report.status, "failed");
    let failure = report
        .failure
        .as_ref()
        .expect("late failure must be preserved on report");
    assert_eq!(failure.error_class, "panic_runtime");
    let artifact = crash_path.expect("crash artifact must be saved for late failure");
    let saved = std::fs::read(&artifact).expect("read late-failure artifact");
    assert_eq!(saved, b"late-crash-candidate");
}

#[test]
fn inflight_write_error_propagates_without_invoking_target() {
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-inflight-ro-")
        .tempdir()
        .expect("create tempdir");
    let inflight_path = dir.path().join("inflight.bin");
    write_private(&inflight_path, b"stale-input-A").expect("seed initial inflight");

    let mut read_only = std::fs::File::open(&inflight_path).expect("open read-only inflight");
    let err = write_inflight_input(&mut read_only, b"fresh-input-B", &inflight_path)
        .expect_err("read-only handle must fail write_inflight_input");
    assert!(
        err.contains("write private inflight file"),
        "expected inflight write failure message, got: {err}"
    );
    assert_eq!(
        std::fs::read(&inflight_path).expect("read unchanged inflight"),
        b"stale-input-A"
    );
}

#[test]
fn minimizer_reuses_verified_baseline_without_reprobing_original() {
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-min-reuse-")
        .tempdir()
        .expect("create tempdir");
    let probe_log = dir.path().join("probes.log");
    let exe = std::env::current_exe().expect("resolve current test exe");

    let minimized = minimize_with_command(
        b"xxHANGyy",
        32,
        Duration::from_secs(2),
        Duration::from_secs(10),
        |probe_path| {
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "fail_on_hang_token")
                .env(PROBE_LOG_ENV, &probe_log);
            cmd
        },
    )
    .expect("minimizer shrinks baseline without re-probing original input");

    assert_eq!(minimized, b"HANG");
    let logged = std::fs::read_to_string(&probe_log).expect("read probe log");
    let probes: Vec<&str> = logged.lines().collect();
    assert!(
        probes.len() >= 2,
        "expected at least 2 probe calls, got {probes:?}"
    );
    assert_eq!(probes[0], "xxHANGyy");
    assert!(
        probes[1].len() < "xxHANGyy".len(),
        "second probe must test a strictly smaller candidate rather than re-probing baseline: {:?}",
        probes
    );
}

#[test]
fn bounded_stderr_drains_verbose_child_and_preserves_error_class() {
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-verbose-stderr-")
        .tempdir()
        .expect("create tempdir");
    let probe_file = dir.path().join("hang.bin");
    write_private(&probe_file, b"xxHANGyy").expect("write probe file");
    let exe = std::env::current_exe().expect("resolve current test exe");

    let mut cmd = Command::new(&exe);
    cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
        .env(CHILD_ENV, "1")
        .env(PROBE_ENV, &probe_file)
        .env(PROBE_MODE_ENV, "verbose_signature_match");
    let outcome =
        run_replay_one_bounded(cmd, Duration::from_secs(5)).expect("bounded replay finishes");
    match outcome {
        ReplayOneOutcome::TargetFailure { exit_code, stderr } => {
            assert_eq!(exit_code, Some(i32::from(EXIT_CODE_TARGET_FAILURE)));
            assert!(
                stderr.len() <= 4096,
                "captured stderr exceeded 4096 bytes ({})",
                stderr.len()
            );
            assert!(
                stderr.contains("class=panic_bounds_check"),
                "preserved diagnostic line missing from truncated stderr: {stderr}"
            );
        }
        other => panic!("expected TargetFailure, got {other:?}"),
    }

    let minimized = minimize_with_command(
        b"xxHANGyy",
        32,
        Duration::from_secs(5),
        Duration::from_secs(10),
        |probe_path| {
            let mut c = Command::new(&exe);
            c.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, probe_path)
                .env(PROBE_MODE_ENV, "verbose_signature_match");
            c
        },
    )
    .expect("minimization preserves class across verbose stderr output");
    assert_eq!(minimized, b"HANG");
}

#[test]
fn progress_write_error_propagates_without_modifying_file() {
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-progress-ro-")
        .tempdir()
        .expect("create tempdir");
    let progress_path = dir.path().join("progress.bin");
    write_private(&progress_path, b"0123456789abcdef").expect("seed initial progress");

    let mut read_only = std::fs::File::open(&progress_path).expect("open read-only progress");
    let err = write_progress_record(&mut read_only, 2, 1, &progress_path)
        .expect_err("read-only handle must fail write_progress_record");
    assert!(
        err.contains("write worker progress file"),
        "expected progress write error message, got: {err}"
    );
    assert_eq!(
        std::fs::read(&progress_path).expect("read unchanged progress"),
        b"0123456789abcdef"
    );
}

#[test]
fn worker_exit_zero_requires_valid_result_and_distinguishes_host_io_error() {
    let exe = std::env::current_exe().expect("resolve current test exe");

    for (mode, expected_substr) in [
        ("exit_zero_no_result", "without writing a result file"),
        ("exit_zero_invalid_result", "invalid result file"),
    ] {
        let artifact_dir = tempfile::Builder::new()
            .prefix("marmot-fuzz-exit0-bad-")
            .tempdir()
            .expect("create artifact dir");
        let cfg = FuzzConfig {
            target: TargetId::NostrPeeler,
            corpus_dir: corpus_dir(),
            artifact_dir: artifact_dir.path().to_path_buf(),
            iterations: 10,
            max_seconds: 5,
            workers: 1,
            seed: 1476,
        };
        let err = run_fuzz_campaign_with_spawn(&cfg, |spec| {
            let mut cmd = Command::new(&exe);
            cmd.args([
                "--exact",
                "progress_worker_child",
                "--nocapture",
                "--ignored",
            ])
            .env(CHILD_ENV, "1")
            .env(INFLIGHT_ENV, &spec.inflight_path)
            .env(PROGRESS_ENV, &spec.progress_path)
            .env(RESULT_ENV, &spec.result_path)
            .env(WORKER_MODE_ENV, mode);
            cmd
        })
        .expect_err("worker exiting 0 without valid result must fail");
        assert!(
            err.contains(expected_substr),
            "mode={mode}: expected substring '{expected_substr}' in error '{err}'"
        );
        assert_eq!(
            std::fs::read_dir(artifact_dir.path())
                .expect("read artifact dir")
                .count(),
            0,
            "mode={mode} must not save crash artifacts"
        );
    }

    let host_io_artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-host-io-")
        .tempdir()
        .expect("create artifact dir");
    let host_io_cfg = FuzzConfig {
        target: TargetId::NostrPeeler,
        corpus_dir: corpus_dir(),
        artifact_dir: host_io_artifact_dir.path().to_path_buf(),
        iterations: 10,
        max_seconds: 5,
        workers: 1,
        seed: 1476,
    };
    let host_err = run_fuzz_campaign_with_spawn(&host_io_cfg, |spec| {
        std::fs::create_dir_all(&spec.result_path).expect("pre-create dir at result_path");
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "progress_worker_child",
            "--nocapture",
            "--ignored",
        ])
        .env(CHILD_ENV, "1")
        .env(INFLIGHT_ENV, &spec.inflight_path)
        .env(PROGRESS_ENV, &spec.progress_path)
        .env(RESULT_ENV, &spec.result_path)
        .env(WORKER_MODE_ENV, "exit_zero_no_result");
        cmd
    })
    .expect_err("unreadable result directory must fail as host I/O error");
    assert!(
        host_err.contains("host I/O error"),
        "expected host I/O error diagnostic, got: {host_err}"
    );
    assert_eq!(
        std::fs::read_dir(host_io_artifact_dir.path())
            .expect("read artifact dir")
            .count(),
        0
    );
}

#[test]
fn supervisor_distinguishes_startup_cutoff_from_zero_byte_input_timeout() {
    let exe = std::env::current_exe().expect("resolve current test exe");

    for startup_mode in [
        "startup_no_inflight",
        "startup_zero_progress_no_inflight",
        "hang_on_zero_byte_input",
    ] {
        let artifact_dir = tempfile::Builder::new()
            .prefix("marmot-fuzz-startup-cutoff-")
            .tempdir()
            .expect("create artifact dir");
        let cfg = FuzzConfig {
            target: TargetId::NostrPeeler,
            corpus_dir: corpus_dir(),
            artifact_dir: artifact_dir.path().to_path_buf(),
            iterations: 10,
            max_seconds: 1,
            workers: 1,
            seed: 1476,
        };
        let (report, crash_path) = run_fuzz_campaign_with_spawn(&cfg, |spec| {
            let mut cmd = Command::new(&exe);
            cmd.args([
                "--exact",
                "progress_worker_child",
                "--nocapture",
                "--ignored",
            ])
            .env(CHILD_ENV, "1")
            .env(INFLIGHT_ENV, &spec.inflight_path)
            .env(PROGRESS_ENV, &spec.progress_path)
            .env(WORKER_MODE_ENV, startup_mode);
            cmd
        })
        .expect("cutoff before per-input hang window returns clean report");
        assert_eq!(
            report.status, "ok",
            "mode {startup_mode} must not report failure before per_input_timeout: {:?}",
            report.failure
        );
        assert!(report.failure.is_none());
        assert!(crash_path.is_none());
        assert_eq!(
            std::fs::read_dir(artifact_dir.path())
                .expect("read artifact dir")
                .count(),
            0
        );
    }

    let zero_byte_artifact_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-zero-byte-timeout-")
        .tempdir()
        .expect("create artifact dir");
    let zero_cfg = FuzzConfig {
        target: TargetId::NostrPeeler,
        corpus_dir: corpus_dir(),
        artifact_dir: zero_byte_artifact_dir.path().to_path_buf(),
        iterations: 10,
        max_seconds: 5,
        workers: 1,
        seed: 1476,
    };
    let (report, crash_path) =
        run_fuzz_campaign_with_spawn_and_hang_window(&zero_cfg, Duration::from_secs(1), |spec| {
            let mut cmd = Command::new(&exe);
            cmd.args([
                "--exact",
                "progress_worker_child",
                "--nocapture",
                "--ignored",
            ])
            .env(CHILD_ENV, "1")
            .env(INFLIGHT_ENV, &spec.inflight_path)
            .env(PROGRESS_ENV, &spec.progress_path)
            .env(WORKER_MODE_ENV, "hang_on_zero_byte_input");
            cmd
        })
        .expect("zero-byte active candidate exceeding hang window saves reproducer");
    assert_eq!(report.status, "failed");
    let failure = report
        .failure
        .as_ref()
        .expect("zero-byte timeout populates failure");
    assert_eq!(failure.error_class, "timeout");
    assert_eq!(failure.input_len, 0);
    let artifact = crash_path.expect("zero-byte timeout crash artifact must be saved");
    assert_eq!(
        std::fs::read(&artifact).expect("read zero-byte crash artifact"),
        b""
    );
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
#[ignore = "invoked in isolated child subprocess by progress/stall tests"]
fn progress_worker_child() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    let inflight = PathBuf::from(std::env::var_os(INFLIGHT_ENV).expect("inflight path env"));
    let progress = PathBuf::from(std::env::var_os(PROGRESS_ENV).expect("progress path env"));
    let mode = std::env::var(WORKER_MODE_ENV).expect("worker mode env");
    match mode.as_str() {
        "progressing" => {
            let mut step = 1_u64;
            let mut next_tick = Instant::now();
            loop {
                if Instant::now() >= next_tick {
                    write_private(&inflight, format!("iter-{step}").as_bytes())
                        .expect("write progressing inflight");
                    write_worker_progress_file(&progress, step, step)
                        .expect("write progressing step");
                    step = step.saturating_add(1);
                    next_tick = Instant::now() + Duration::from_millis(25);
                }
                std::thread::yield_now();
            }
        }
        "stall_after_three" => {
            write_worker_progress_file(&progress, 0, 0).expect("init progress");
            for step in 1_u64..=3 {
                write_private(&inflight, format!("ok-step-{step}").as_bytes())
                    .expect("write step inflight");
                write_worker_progress_file(&progress, step, step).expect("write completed step");
            }
            write_private(&inflight, b"stalled-on-4th-input").expect("write stalled inflight");
            write_worker_progress_file(&progress, 4, 3).expect("write stalled in-progress step");
            block_until_killed();
        }
        "failure_then_linger" => {
            let payload = b"late-crash-candidate";
            write_private(&inflight, payload).expect("write late failure inflight");
            write_worker_progress_file(&progress, 1, 1).expect("write completed progress step");
            let result_path = PathBuf::from(std::env::var_os(RESULT_ENV).expect("result path env"));
            let outcome_json = serde_json::json!({
                "iterations": 1,
                "failure": {
                    "input_sha256": sha256_hex(payload),
                    "input_len": payload.len(),
                    "error_class": "panic_runtime",
                }
            })
            .to_string();
            write_private(&result_path, outcome_json.as_bytes())
                .expect("write late worker outcome");
            block_until_killed();
        }
        "cli_error" => std::process::exit(i32::from(EXIT_CODE_CLI_OR_IO_ERROR)),
        "exit_zero_no_result" => std::process::exit(0),
        "exit_zero_invalid_result" => {
            let result_path = PathBuf::from(std::env::var_os(RESULT_ENV).expect("result path env"));
            write_private(&result_path, b"{not-valid-json").expect("write invalid worker outcome");
            std::process::exit(0);
        }
        "startup_no_inflight" => block_until_killed(),
        "startup_zero_progress_no_inflight" => {
            write_worker_progress_file(&progress, 0, 0).expect("write startup zero progress");
            block_until_killed();
        }
        "hang_on_zero_byte_input" => {
            write_private(&inflight, b"").expect("write zero-byte inflight");
            write_worker_progress_file(&progress, 1, 0).expect("write zero-byte in-progress step");
            block_until_killed();
        }
        other => panic!("unexpected worker mode {other}"),
    }
}

#[test]
#[ignore = "invoked in isolated child subprocess by parent timeout tests"]
fn hanging_probe_child() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    let probe_path = PathBuf::from(std::env::var_os(PROBE_ENV).expect("probe path env"));
    let mode = std::env::var(PROBE_MODE_ENV).expect("probe mode env");
    if let Some(log_path) = std::env::var_os(PROBE_LOG_ENV) {
        use std::io::Write as _;
        let bytes = std::fs::read(&probe_path).expect("read probe bytes for log");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .expect("open probe log");
        writeln!(file, "{}", String::from_utf8_lossy(&bytes)).expect("append probe log");
    }
    match mode.as_str() {
        "always_hang" => block_until_killed(),
        "fail_immediately" => {
            eprintln!("replay-one failed: target=nostr_peeler class=panic_runtime");
            std::process::exit(i32::from(EXIT_CODE_TARGET_FAILURE));
        }
        "fail_full_16_hang_smaller" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes == b"0123456789abcdef" {
                eprintln!("replay-one failed: target=nostr_peeler class=panic_runtime");
                std::process::exit(i32::from(EXIT_CODE_TARGET_FAILURE));
            }
            block_until_killed();
        }
        "hang_on_token" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes.windows(4).any(|w| w == b"HANG") {
                block_until_killed();
            }
        }
        "hang_initial_xh" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes == b"xH" {
                block_until_killed();
            }
            if bytes.contains(&b'H') {
                std::process::exit(i32::from(EXIT_CODE_TIMEOUT));
            }
        }
        "hang_initial_hang_token" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes == b"xxHANGyy" {
                block_until_killed();
            }
            if bytes.windows(4).any(|w| w == b"HANG") {
                std::process::exit(i32::from(EXIT_CODE_TIMEOUT));
            }
        }
        "fail_on_hang_token" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes.windows(4).any(|w| w == b"HANG") {
                eprintln!("replay-one failed: target=nostr_peeler class=panic_bounds_check");
                std::process::exit(i32::from(EXIT_CODE_TARGET_FAILURE));
            }
        }
        "verbose_signature_match" => {
            use std::io::Write as _;
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes.windows(4).any(|w| w == b"HANG") {
                let mut err = std::io::stderr().lock();
                for idx in 0..2400 {
                    let _ = writeln!(err, "verbose-pre-filler-{idx:04}-0123456789abcdef");
                }
                let _ = writeln!(
                    err,
                    "replay-one failed: target=nostr_peeler class=panic_bounds_check"
                );
                for idx in 0..2400 {
                    let _ = writeln!(err, "verbose-post-filler-{idx:04}-0123456789abcdef");
                }
                let _ = err.flush();
                std::process::exit(i32::from(EXIT_CODE_TARGET_FAILURE));
            }
        }
        "always_exit2" => std::process::exit(i32::from(EXIT_CODE_CLI_OR_IO_ERROR)),
        "initial_fail_then_exit2" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            if bytes == b"INITIAL_FAIL_ONLY" {
                eprintln!("replay-one failed: target=nostr_peeler class=panic_runtime");
                std::process::exit(i32::from(EXIT_CODE_TARGET_FAILURE));
            }
            std::process::exit(i32::from(EXIT_CODE_CLI_OR_IO_ERROR));
        }
        "signature_match" => {
            let bytes = std::fs::read(&probe_path).expect("read probe bytes");
            let has_a = bytes.windows(2).any(|w| w == b"A1");
            let has_b = bytes.windows(2).any(|w| w == b"B2");
            match (has_a, has_b) {
                (true, true) => {
                    eprintln!("replay-one failed: target=nostr_peeler class=panic_bounds_check");
                    std::process::exit(i32::from(EXIT_CODE_TARGET_FAILURE));
                }
                (false, true) => {
                    eprintln!("replay-one failed: target=nostr_peeler class=panic_unwrap");
                    std::process::exit(i32::from(EXIT_CODE_TARGET_FAILURE));
                }
                (true, false) => {
                    eprintln!("replay-one failed: target=nostr_peeler class=panic_bounds_check");
                    std::process::exit(3);
                }
                (false, false) => {}
            }
        }
        other => panic!("unexpected probe mode {other}"),
    }
}

#[test]
#[ignore = "invoked by wrapper script in triage_script_handles_hanging_reproducer_and_rejects_cli_error"]
fn triage_script_child() {
    let Some(args_file) = std::env::var_os(WRAPPER_ARGS_ENV) else {
        return;
    };
    let raw = std::fs::read(args_file).expect("read wrapper args file");
    let args: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let flag_value = |name: &str| -> String {
        args.windows(2)
            .find(|w| w[0] == name)
            .unwrap_or_else(|| panic!("missing required flag {name} in wrapper args {args:?}"))[1]
            .clone()
    };

    let exe = std::env::current_exe().expect("resolve current test exe");
    match args.first().map(String::as_str) {
        Some("minimize") => {
            let input_path = PathBuf::from(flag_value("--input"));
            let output_path = PathBuf::from(flag_value("--output"));
            let max_evals: usize = flag_value("--max-evals").parse().expect("max-evals");
            let max_secs: u64 = flag_value("--max-seconds").parse().expect("max-seconds");
            let probe_secs: u64 = flag_value("--probe-timeout-seconds")
                .parse()
                .expect("probe-timeout-seconds");
            let input = std::fs::read(&input_path).expect("read triage input");
            let minimized = minimize_with_command(
                &input,
                max_evals,
                Duration::from_secs(probe_secs),
                Duration::from_secs(max_secs),
                |probe_path| {
                    let mut cmd = Command::new(&exe);
                    cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                        .env(CHILD_ENV, "1")
                        .env(PROBE_ENV, probe_path)
                        .env(PROBE_MODE_ENV, "hang_initial_hang_token");
                    cmd
                },
            )
            .expect("triage minimize succeeds");
            write_private(&output_path, &minimized).expect("write minimized triage output");
        }
        Some("replay-one") => {
            let input_path = PathBuf::from(flag_value("--input"));
            let timeout_secs: u64 = flag_value("--timeout-seconds")
                .parse()
                .expect("timeout-seconds");
            if std::env::var(FORCE_REPLAY_EXIT2_ENV).as_deref() == Ok("1") {
                eprintln!("forced replay-one CLI error");
                std::process::exit(i32::from(EXIT_CODE_CLI_OR_IO_ERROR));
            }
            let mut cmd = Command::new(&exe);
            cmd.args(["--exact", "hanging_probe_child", "--nocapture", "--ignored"])
                .env(CHILD_ENV, "1")
                .env(PROBE_ENV, &input_path)
                .env(PROBE_MODE_ENV, "hang_on_token");
            match run_replay_one_bounded(cmd, Duration::from_secs(timeout_secs))
                .expect("bounded replay-one succeeds")
            {
                ReplayOneOutcome::Passed => std::process::exit(i32::from(EXIT_CODE_OK)),
                ReplayOneOutcome::TargetFailure { exit_code, stderr } => {
                    eprintln!("{stderr}");
                    std::process::exit(exit_code.unwrap_or(i32::from(EXIT_CODE_TARGET_FAILURE)));
                }
                ReplayOneOutcome::TimedOut => {
                    eprintln!("replay-one timed out: class=timeout");
                    std::process::exit(i32::from(EXIT_CODE_TIMEOUT));
                }
                ReplayOneOutcome::CliOrIoError { exit_code, stderr } => {
                    eprintln!("{stderr}");
                    std::process::exit(exit_code);
                }
            }
        }
        other => panic!("unexpected triage wrapper subcommand: {other:?}"),
    }
}
