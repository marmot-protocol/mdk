//! Bounded corpus replay and killable subprocess multi-worker mutating fuzz runner.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fs_private::{create_dir_all_private, set_private_file_mode, write_private};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::privacy::{SanitizedFailure, SanitizedReport, is_ignored_corpus_file, sha256_hex};
use crate::{
    MAX_INPUT_BYTES, MAX_SECONDS_PER_TARGET, MAX_WORKERS, TargetId, engine_version,
    install_sanitized_panic_hook,
};

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Configuration for a bounded mutation fuzzing campaign.
#[derive(Clone, Debug)]
pub struct FuzzConfig {
    pub target: TargetId,
    pub corpus_dir: PathBuf,
    pub artifact_dir: PathBuf,
    pub iterations: u64,
    pub max_seconds: u64,
    pub workers: usize,
    pub seed: u64,
}

/// Parameters passed to a killable `fuzz-worker` child subprocess.
#[derive(Clone, Debug)]
pub struct WorkerLaunchSpec {
    pub target: TargetId,
    pub corpus_dir: PathBuf,
    pub iterations: u64,
    pub soft_deadline_ms: u64,
    pub seed: u64,
    pub inflight_path: PathBuf,
    pub result_path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WorkerOutcome {
    iterations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<SanitizedFailure>,
}

/// Replay all checked-in seeds and regressions for `target` under `corpus_root`.
pub fn replay_corpus(target: TargetId, corpus_root: &Path) -> Result<SanitizedReport, String> {
    install_sanitized_panic_hook();
    let files = collect_corpus_files(corpus_root, target)?;
    if files.is_empty() {
        return Err(format!(
            "no seed files found under {}/{}/seeds",
            corpus_root.display(),
            target.as_str()
        ));
    }

    let started = Instant::now();
    let mut failure: Option<SanitizedFailure> = None;
    let mut replayed = 0_u64;

    for path in &files {
        let bytes = fs::read(path)
            .map_err(|err| format!("failed reading seed {}: {err}", path.display()))?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(format!(
                "corpus file {} ({} bytes) exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})",
                path.display(),
                bytes.len()
            ));
        }
        replayed += 1;
        if let Err(err) = target.run_caught(&bytes) {
            failure = Some(err);
            break;
        }
    }

    Ok(SanitizedReport {
        schema_version: 1,
        mode: "replay".to_owned(),
        target: target.as_str().to_owned(),
        engine_version: engine_version().to_owned(),
        seed: 0,
        workers: 1,
        corpus_seeds: files.len(),
        iterations: replayed,
        elapsed_ms: started.elapsed().as_millis() as u64,
        status: if failure.is_some() {
            "failed".to_owned()
        } else {
            "ok".to_owned()
        },
        failure,
    })
}

/// Execute a bounded, deterministic multi-worker fuzzing run for `config.target`
/// using `std::env::current_exe()` (`marmot-fuzz`) as the worker subprocess binary.
pub fn run_fuzz_campaign(
    config: &FuzzConfig,
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    let exe = std::env::current_exe()
        .map_err(|err| format!("resolve current executable path for fuzz worker: {err}"))?;
    run_fuzz_campaign_with_exe(config, &exe)
}

/// Execute a bounded fuzzing campaign using an explicit `worker_exe` path to
/// `marmot-fuzz`.
pub fn run_fuzz_campaign_with_exe(
    config: &FuzzConfig,
    worker_exe: &Path,
) -> Result<(SanitizedReport, Option<PathBuf>), String> {
    run_fuzz_campaign_with_spawn(config, |spec| default_worker_command(worker_exe, spec))
}

/// Execute a bounded fuzzing campaign with a custom worker command builder,
/// enforcing `--max-seconds` by polling `try_wait()` and killing any hung workers.
pub fn run_fuzz_campaign_with_spawn<F>(
    config: &FuzzConfig,
    mut build_command: F,
) -> Result<(SanitizedReport, Option<PathBuf>), String>
where
    F: FnMut(&WorkerLaunchSpec) -> Command,
{
    install_sanitized_panic_hook();
    let seed_files = collect_corpus_files(&config.corpus_dir, config.target)?;
    if seed_files.is_empty() {
        return Err(format!(
            "no seed inputs loaded for target {} under {}",
            config.target.as_str(),
            config.corpus_dir.display()
        ));
    }

    let corpus_seeds = seed_files.len();
    let workers = config.workers.clamp(1, MAX_WORKERS);
    let max_seconds = config.max_seconds.clamp(1, MAX_SECONDS_PER_TARGET);
    let per_worker_iters = divide_iterations(config.iterations.max(1), workers);
    let grace_ms = if max_seconds >= 5 { 2_000 } else { 150 };
    let soft_deadline_ms = max_seconds
        .saturating_mul(1_000)
        .saturating_sub(grace_ms)
        .max(1);

    let supervisor_dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-workers-")
        .tempdir()
        .map_err(|err| format!("create private worker supervisor dir: {err}"))?;

    let started = Instant::now();
    let hard_deadline = started + Duration::from_secs(max_seconds);

    struct ActiveWorker {
        child: Option<Child>,
        inflight_path: PathBuf,
        result_path: PathBuf,
        iterations: u64,
    }

    let mut active_workers: Vec<ActiveWorker> = Vec::with_capacity(per_worker_iters.len());
    for (worker_idx, iter_budget) in per_worker_iters.into_iter().enumerate() {
        let worker_seed =
            config.seed ^ ((worker_idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let inflight_path = supervisor_dir
            .path()
            .join(format!("worker-{worker_idx}-inflight.bin"));
        let result_path = supervisor_dir
            .path()
            .join(format!("worker-{worker_idx}-result.json"));
        let spec = WorkerLaunchSpec {
            target: config.target,
            corpus_dir: config.corpus_dir.clone(),
            iterations: iter_budget,
            soft_deadline_ms,
            seed: worker_seed,
            inflight_path: inflight_path.clone(),
            result_path: result_path.clone(),
        };
        let mut command = build_command(&spec);
        let child = command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                kill_all_active(&mut active_workers, |w| w.child.as_mut());
                format!("spawn fuzz worker {worker_idx}: {err}")
            })?;
        active_workers.push(ActiveWorker {
            child: Some(child),
            inflight_path,
            result_path,
            iterations: 0,
        });
    }

    loop {
        let mut first_failure: Option<(SanitizedFailure, Vec<u8>)> = None;
        let mut any_running = false;

        for idx in 0..active_workers.len() {
            let Some(child) = active_workers[idx].child.as_mut() else {
                continue;
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    active_workers[idx].child = None;
                    let outcome = read_worker_outcome(&active_workers[idx].result_path);
                    if let Some(ref parsed) = outcome {
                        active_workers[idx].iterations = parsed.iterations;
                    }
                    let failed_outcome = outcome.as_ref().and_then(|o| o.failure.clone());
                    if failed_outcome.is_some() || !status.success() {
                        let bytes = read_bounded_inflight(&active_workers[idx].inflight_path);
                        let failure = failed_outcome.unwrap_or_else(|| SanitizedFailure {
                            input_sha256: sha256_hex(&bytes),
                            input_len: bytes.len(),
                            error_class: "worker_aborted".to_owned(),
                        });
                        first_failure = Some((failure, bytes));
                        break;
                    }
                }
                Ok(None) => {
                    any_running = true;
                }
                Err(err) => {
                    kill_all_active(&mut active_workers, |w| w.child.as_mut());
                    return Err(format!("poll fuzz worker process: {err}"));
                }
            }
        }

        if let Some((failure, bytes)) = first_failure {
            kill_all_active(&mut active_workers, |w| w.child.as_mut());
            let total_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
            let crash_path =
                save_crash_artifact(&config.artifact_dir, config.target, &failure, &bytes)?;
            let report = SanitizedReport {
                schema_version: 1,
                mode: "fuzz".to_owned(),
                target: config.target.as_str().to_owned(),
                engine_version: engine_version().to_owned(),
                seed: config.seed,
                workers,
                corpus_seeds,
                iterations: total_iterations.max(1),
                elapsed_ms: started.elapsed().as_millis() as u64,
                status: "failed".to_owned(),
                failure: Some(failure),
            };
            return Ok((report, Some(crash_path)));
        }

        if !any_running {
            let total_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
            let report = SanitizedReport {
                schema_version: 1,
                mode: "fuzz".to_owned(),
                target: config.target.as_str().to_owned(),
                engine_version: engine_version().to_owned(),
                seed: config.seed,
                workers,
                corpus_seeds,
                iterations: total_iterations,
                elapsed_ms: started.elapsed().as_millis() as u64,
                status: "ok".to_owned(),
                failure: None,
            };
            return Ok((report, None));
        }

        let now = Instant::now();
        if now >= hard_deadline {
            let mut timed_out_inflight: Option<PathBuf> = None;
            for worker in &mut active_workers {
                if let Some(mut child) = worker.child.take() {
                    if timed_out_inflight.is_none() {
                        timed_out_inflight = Some(worker.inflight_path.clone());
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            let bytes = timed_out_inflight
                .as_deref()
                .map(read_bounded_inflight)
                .unwrap_or_default();
            let failure = SanitizedFailure {
                input_sha256: sha256_hex(&bytes),
                input_len: bytes.len(),
                error_class: "timeout".to_owned(),
            };
            let crash_path =
                save_crash_artifact(&config.artifact_dir, config.target, &failure, &bytes)?;
            let finished_iterations: u64 = active_workers.iter().map(|w| w.iterations).sum();
            let report = SanitizedReport {
                schema_version: 1,
                mode: "fuzz".to_owned(),
                target: config.target.as_str().to_owned(),
                engine_version: engine_version().to_owned(),
                seed: config.seed,
                workers,
                corpus_seeds,
                iterations: finished_iterations.max(1),
                elapsed_ms: started.elapsed().as_millis() as u64,
                status: "failed".to_owned(),
                failure: Some(failure),
            };
            return Ok((report, Some(crash_path)));
        }

        let remaining = hard_deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(POLL_INTERVAL));
    }
}

/// Entrypoint executed inside each killable child `fuzz-worker` subprocess.
/// Returns `Ok(true)` when completed without failure, or `Ok(false)` when a
/// panic/assertion failure was caught (having written `spec.result_path`).
pub fn run_fuzz_worker(spec: &WorkerLaunchSpec) -> Result<bool, String> {
    install_sanitized_panic_hook();
    let seed_inputs = load_seed_buffers(&spec.corpus_dir, spec.target)?;
    if seed_inputs.is_empty() {
        return Err(format!(
            "no seed inputs loaded for target {} under {}",
            spec.target.as_str(),
            spec.corpus_dir.display()
        ));
    }

    ensure_private_parent(&spec.inflight_path)?;
    ensure_private_parent(&spec.result_path)?;

    let mut inflight_opts = OpenOptions::new();
    inflight_opts.write(true).create(true).truncate(true);
    set_private_file_mode(&mut inflight_opts);
    let mut inflight_file = inflight_opts.open(&spec.inflight_path).map_err(|err| {
        format!(
            "open private inflight file {}: {err}",
            spec.inflight_path.display()
        )
    })?;

    let deadline = Instant::now() + Duration::from_millis(spec.soft_deadline_ms.max(1));
    let mut rng = StdRng::seed_from_u64(spec.seed);
    let mut buf = Vec::with_capacity(4096);
    let tokens = seam_tokens(spec.target);
    let mut executed = 0_u64;
    let mut failure: Option<SanitizedFailure> = None;

    for step in 0..spec.iterations {
        if Instant::now() >= deadline {
            break;
        }
        buf.clear();
        if (step as usize) < seed_inputs.len() {
            buf.extend_from_slice(&seed_inputs[step as usize]);
        } else {
            let base = &seed_inputs[rng.gen_range(0..seed_inputs.len())];
            buf.extend_from_slice(base);
            let passes = rng.gen_range(1..=4);
            for _ in 0..passes {
                mutate_buffer(&mut buf, &seed_inputs, tokens, &mut rng);
            }
        }
        if buf.len() > MAX_INPUT_BYTES {
            buf.truncate(MAX_INPUT_BYTES);
        }

        let _ = inflight_file.seek(SeekFrom::Start(0));
        let _ = inflight_file.write_all(&buf);
        let _ = inflight_file.set_len(buf.len() as u64);
        let _ = inflight_file.flush();

        executed += 1;
        if let Err(err) = spec.target.run_caught(&buf) {
            failure = Some(err);
            break;
        }
    }

    let outcome = WorkerOutcome {
        iterations: executed,
        failure: failure.clone(),
    };
    let encoded = serde_json::to_vec(&outcome)
        .map_err(|err| format!("serialize worker outcome JSON: {err}"))?;
    write_private(&spec.result_path, &encoded)
        .map_err(|err| format!("write worker outcome {}: {err}", spec.result_path.display()))?;

    Ok(failure.is_none())
}

fn default_worker_command(worker_exe: &Path, spec: &WorkerLaunchSpec) -> Command {
    let mut cmd = Command::new(worker_exe);
    cmd.args([
        "fuzz-worker",
        "--target",
        spec.target.as_str(),
        "--corpus-dir",
    ])
    .arg(&spec.corpus_dir)
    .args([
        "--iterations",
        &spec.iterations.to_string(),
        "--soft-deadline-ms",
        &spec.soft_deadline_ms.to_string(),
        "--seed",
        &spec.seed.to_string(),
        "--inflight-path",
    ])
    .arg(&spec.inflight_path)
    .arg("--result-path")
    .arg(&spec.result_path);
    cmd
}

fn kill_all_active<T, F>(workers: &mut [T], mut child_of: F)
where
    F: FnMut(&mut T) -> Option<&mut Child>,
{
    for worker in workers {
        if let Some(child) = child_of(worker) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_worker_outcome(path: &Path) -> Option<WorkerOutcome> {
    let raw = fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn read_bounded_inflight(path: &Path) -> Vec<u8> {
    let mut bytes = fs::read(path).unwrap_or_default();
    if bytes.len() > MAX_INPUT_BYTES {
        bytes.truncate(MAX_INPUT_BYTES);
    }
    bytes
}

fn save_crash_artifact(
    artifact_dir: &Path,
    target: TargetId,
    failure: &SanitizedFailure,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    create_dir_all_private(artifact_dir).map_err(|err| {
        format!(
            "create private artifact dir {}: {err}",
            artifact_dir.display()
        )
    })?;
    let path = artifact_dir.join(format!(
        "crash-{}-{}.bin",
        target.as_str(),
        &failure.input_sha256[..16]
    ));
    write_private(&path, bytes)
        .map_err(|err| format!("write crash artifact {}: {err}", path.display()))?;
    Ok(path)
}

fn ensure_private_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_dir_all_private(parent)
            .map_err(|err| format!("create private parent dir {}: {err}", parent.display()))?;
    }
    Ok(())
}

fn divide_iterations(total: u64, workers: usize) -> Vec<u64> {
    let w = workers as u64;
    let base = total / w;
    let rem = total % w;
    (0..w)
        .map(|idx| base + u64::from(idx < rem))
        .filter(|count| *count > 0)
        .collect()
}

fn collect_corpus_files(corpus_root: &Path, target: TargetId) -> Result<Vec<PathBuf>, String> {
    let target_dir = corpus_root.join(target.as_str());
    let mut files = Vec::new();
    for subdir in ["seeds", "regressions"] {
        let dir = target_dir.join(subdir);
        if !dir.exists() {
            continue;
        }
        let mut entries = fs::read_dir(&dir)
            .map_err(|err| format!("read corpus dir {}: {err}", dir.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file() && !is_ignored_corpus_file(path))
            .collect::<Vec<_>>();
        entries.sort();
        files.extend(entries);
    }
    Ok(files)
}

fn load_seed_buffers(corpus_root: &Path, target: TargetId) -> Result<Vec<Vec<u8>>, String> {
    let files = collect_corpus_files(corpus_root, target)?;
    let mut out = Vec::with_capacity(files.len());
    for path in files {
        let mut bytes = fs::read(&path)
            .map_err(|err| format!("failed reading seed {}: {err}", path.display()))?;
        if bytes.len() > MAX_INPUT_BYTES {
            bytes.truncate(MAX_INPUT_BYTES);
        }
        out.push(bytes);
    }
    Ok(out)
}

fn mutate_buffer(buf: &mut Vec<u8>, seeds: &[Vec<u8>], tokens: &[&[u8]], rng: &mut StdRng) {
    if buf.is_empty() {
        let sample = if rng.gen_bool(0.5) && !tokens.is_empty() {
            tokens[rng.gen_range(0..tokens.len())]
        } else {
            b"\x00\x01{}\"\""
        };
        buf.extend_from_slice(sample);
        return;
    }

    match rng.gen_range(0..8) {
        0 => {
            // Single bit flip.
            let pos = rng.gen_range(0..buf.len());
            buf[pos] ^= 1_u8 << rng.gen_range(0..8);
        }
        1 => {
            // Interesting byte value overwrite.
            const INTERESTING: [u8; 8] = [0x00, 0x01, 0x20, 0x22, 0x5b, 0x7b, 0x7f, 0xff];
            let pos = rng.gen_range(0..buf.len());
            buf[pos] = if rng.gen_bool(0.5) {
                INTERESTING[rng.gen_range(0..INTERESTING.len())]
            } else {
                rng.r#gen()
            };
        }
        2 => {
            // Delete a bounded slice while avoiding shrinking completely on every step.
            if buf.len() > 2 {
                let start = rng.gen_range(0..buf.len());
                let max_del = (buf.len() - start).clamp(1, 64);
                let del_len = rng.gen_range(1..=max_del);
                buf.drain(start..(start + del_len).min(buf.len()));
            }
        }
        3 => {
            // Insert small random or token slice.
            let pos = rng.gen_range(0..=buf.len());
            if !tokens.is_empty() && rng.gen_bool(0.6) {
                let tok = tokens[rng.gen_range(0..tokens.len())];
                let room = MAX_INPUT_BYTES.saturating_sub(buf.len());
                let insert_len = tok.len().min(room);
                buf.splice(pos..pos, tok[..insert_len].iter().copied());
            } else {
                let count = rng
                    .gen_range(1..=16)
                    .min(MAX_INPUT_BYTES.saturating_sub(buf.len()));
                let extra: Vec<u8> = (0..count).map(|_| rng.r#gen()).collect();
                buf.splice(pos..pos, extra);
            }
        }
        4 => {
            // Duplicate a short sub-slice (stresses duplicate tag / repeated element handling).
            let max_chunk = buf.len().min(64);
            let chunk_len = rng.gen_range(1..=max_chunk);
            let src = rng.gen_range(0..=(buf.len() - chunk_len));
            let slice = buf[src..src + chunk_len].to_vec();
            let dst = rng.gen_range(0..=buf.len());
            let room = MAX_INPUT_BYTES.saturating_sub(buf.len());
            let insert_len = slice.len().min(room);
            buf.splice(dst..dst, slice[..insert_len].iter().copied());
        }
        5 => {
            // Splice from another seed in corpus.
            if seeds.len() > 1 {
                let other = &seeds[rng.gen_range(0..seeds.len())];
                if !other.is_empty() {
                    let src_start = rng.gen_range(0..other.len());
                    let src_len = rng.gen_range(1..=(other.len() - src_start).min(128));
                    let dst = rng.gen_range(0..=buf.len());
                    let room = MAX_INPUT_BYTES.saturating_sub(buf.len());
                    let take = src_len.min(room);
                    buf.splice(dst..dst, other[src_start..src_start + take].iter().copied());
                }
            }
        }
        6 => {
            // Overwrite small slice with seam-specific token.
            if !tokens.is_empty() {
                let tok = tokens[rng.gen_range(0..tokens.len())];
                let pos = rng.gen_range(0..buf.len());
                let copy_len = tok.len().min(buf.len() - pos);
                buf[pos..pos + copy_len].copy_from_slice(&tok[..copy_len]);
            }
        }
        _ => {
            // Mutate leading sub-mode byte without breaking seed tail structure.
            buf[0] = rng.r#gen();
        }
    }
}

fn seam_tokens(target: TargetId) -> &'static [&'static [u8]] {
    match target {
        TargetId::NostrPeeler => &[
            b"\"kind\":445",
            b"\"kind\":1059",
            b"\"kind\":444",
            b"\"kind\":1159",
            b"[\"h\",\"",
            b"[\"p\",\"",
            b"[\"e\",\"",
            b"[\"relays\",\"wss://relay.example\"]",
            b"[\"expiration\",\"1700000000\"]",
            b"wss://relay.example",
            b"https://relay.example",
            b"\"sig\":null",
        ],
        TargetId::MlsIngest => &[
            b"MDKMP",
            b"OpenMlsWire",
            b"RawTransport",
            b"\x00\x01\x00\x02",
        ],
        TargetId::MarmotMediaEvents | TargetId::UniffiMedia => &[
            b"imeta",
            b"v encrypted-media-v1",
            b"v encrypted-media-v2",
            b"v mip04-v2",
            b"locator blossom-v1 https://media.example/",
            b"ciphertext_sha256 ",
            b"plaintext_sha256 ",
            b"nonce ",
            b"m image/png",
            b"filename diagram.png",
            b"blurhash LEHV6nWB2yk8pyo0adR*.7kCMdnj",
            b"\"kind\":9",
            b"\"kind\":1111",
        ],
    }
}
