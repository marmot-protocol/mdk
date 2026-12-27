//! Shared real-process `SIGKILL` child orchestration for `marmot-app` crash
//! recovery tests (mdk#3809).
//!
//! Uses a piped stdout ready line (or a real server barrier such as
//! `BlossomHttpHold`) and a piped stdin kept open by the parent so the child
//! stays blocked until `child.kill()` terminates it without running Rust
//! destructors, `atexit` handlers, or SQLite close hooks — with zero sleeps.

use std::future::Future;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const READY_PREFIX: &str = "MDK_APP_SIGKILL_READY:";
const READY_TIMEOUT: Duration = Duration::from_secs(120);

/// Signal the parent that the exact crash boundary has been reached, flush
/// stdout, and block until the parent terminates this process with `SIGKILL`.
pub(crate) fn signal_ready_and_block(payload: &str) -> ! {
    let mut stdout = std::io::stdout().lock();
    // Leading newline ensures the marker starts on its own line even when
    // libtest runs single-threaded (`test <name> ... ` has no newline).
    writeln!(stdout, "\n{READY_PREFIX}{payload}").expect("write sigkill ready marker");
    stdout.flush().expect("flush sigkill ready marker");
    drop(stdout);
    // Block on piped stdin kept open by parent until OS SIGKILL arrives.
    // If stdin hits EOF (parent died), exit immediately so no orphan lingers.
    let mut buf = [0_u8; 1];
    let _ = std::io::stdin().read(&mut buf);
    std::process::exit(99);
}

pub(crate) struct SigkillChild {
    label: String,
    child: Option<Child>,
    // Kept alive until after `child.kill()` so the child's stdin read stays
    // blocked instead of observing premature EOF.
    _stdin: ChildStdin,
    lines: mpsc::Receiver<std::io::Result<String>>,
    stdout_closed: Option<tokio::sync::oneshot::Receiver<Vec<String>>>,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<String>>,
}

impl Drop for SigkillChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.stdout_reader.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_reader.take() {
            let _ = handle.join();
        }
    }
}

impl SigkillChild {
    pub(crate) fn spawn(test_name: &str, envs: &[(&str, &str)]) -> Self {
        let mut child = Command::new(std::env::current_exe().expect("current test executable"))
            .args(["--ignored", "--exact", test_name, "--nocapture"])
            .envs(envs.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sigkill crash child");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = child.stdout.take().expect("child stdout");
        let (line_tx, lines) = mpsc::channel();
        let (closed_tx, stdout_closed) = tokio::sync::oneshot::channel();
        let stdout_reader = std::thread::spawn(move || {
            let mut buffered = Vec::new();
            for line in BufReader::new(stdout).lines() {
                if let Ok(ref text) = line {
                    buffered.push(text.clone());
                }
                let _ = line_tx.send(line);
            }
            let _ = closed_tx.send(buffered);
        });
        let mut stderr = child.stderr.take().expect("child stderr");
        let stderr_reader = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            text
        });
        Self {
            label: test_name.to_owned(),
            child: Some(child),
            _stdin: stdin,
            lines,
            stdout_closed: Some(stdout_closed),
            stdout_reader: Some(stdout_reader),
            stderr_reader: Some(stderr_reader),
        }
    }

    /// Wait for the child's `MDK_APP_SIGKILL_READY:<payload>` stdout line,
    /// send `SIGKILL`, reap the process, and return `<payload>`.
    pub(crate) fn kill_when_ready(mut self) -> String {
        let deadline = Instant::now() + READY_TIMEOUT;
        let mut seen_stdout = Vec::new();
        let result = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(remaining) {
                Ok(Ok(line)) => {
                    if let Some(payload) = line.strip_prefix(READY_PREFIX) {
                        break Ok(payload.to_owned());
                    }
                    seen_stdout.push(line);
                }
                Ok(Err(error)) => break Err(format!("reading child stdout failed: {error}")),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err("child closed stdout before signalling ready".to_owned());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    break Err(format!(
                        "timed out after {READY_TIMEOUT:?} waiting for ready"
                    ));
                }
            }
        };
        let mut child = self.child.take().expect("child live");
        let stdout_reader = self.stdout_reader.take().expect("stdout reader");
        let stderr_reader = self.stderr_reader.take().expect("stderr reader");
        match result {
            Ok(payload) => {
                kill_and_assert_signal(&self.label, &mut child);
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                payload
            }
            Err(reason) => {
                let _ = child.kill();
                let status = child.wait();
                let _ = stdout_reader.join();
                let stderr = stderr_reader.join().unwrap_or_default();
                panic!(
                    "sigkill child ({}) failed: {reason}\nstatus: {status:?}\nstdout:\n{}\nstderr:\n{stderr}",
                    self.label,
                    seen_stdout.join("\n")
                );
            }
        }
    }

    /// Wait until an external async barrier (such as an in-flight Blossom HTTP
    /// request reaching the parent server) fires, failing immediately if the
    /// child exits first, then send `SIGKILL` and reap the process.
    pub(crate) async fn kill_when_notified(mut self, ready: impl Future<Output = ()>) {
        let mut stdout_closed = self.stdout_closed.take().expect("stdout_closed");
        let arrived = tokio::time::timeout(READY_TIMEOUT, async {
            tokio::select! {
                () = ready => Ok(()),
                stdout = &mut stdout_closed => Err(stdout.unwrap_or_default()),
            }
        })
        .await;
        let mut child = self.child.take().expect("child live");
        let stdout_reader = self.stdout_reader.take().expect("stdout reader");
        let stderr_reader = self.stderr_reader.take().expect("stderr reader");
        match arrived {
            Ok(Ok(())) => {
                kill_and_assert_signal(&self.label, &mut child);
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
            }
            Ok(Err(seen_stdout)) => {
                let _ = child.kill();
                let status = child.wait();
                let _ = stdout_reader.join();
                let stderr = stderr_reader.join().unwrap_or_default();
                panic!(
                    "sigkill child ({}) exited before reaching barrier\nstatus: {status:?}\nstdout:\n{}\nstderr:\n{stderr}",
                    self.label,
                    seen_stdout.join("\n")
                );
            }
            Err(_) => {
                let _ = child.kill();
                let status = child.wait();
                let _ = stdout_reader.join();
                let stderr = stderr_reader.join().unwrap_or_default();
                panic!(
                    "sigkill child ({}) timed out after {READY_TIMEOUT:?}\nstatus: {status:?}\nstderr:\n{stderr}",
                    self.label
                );
            }
        }
    }
}

fn kill_and_assert_signal(label: &str, child: &mut Child) {
    child.kill().expect("SIGKILL child process");
    let status = child.wait().expect("reap killed child");
    assert!(
        !status.success(),
        "{label}: killed child must not exit cleanly: {status:?}"
    );
    #[cfg(unix)]
    assert!(
        status.code().is_none(),
        "{label}: expected signal termination (SIGKILL), got {status:?}"
    );
}
