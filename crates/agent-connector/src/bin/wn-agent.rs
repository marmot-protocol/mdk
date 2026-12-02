use std::future::Future;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

use agent_connector::{
    AgentConnectorConfig, BootstrapOptions, BootstrapResult, ConnectorError,
    DEFAULT_BOOTSTRAP_LABEL, DoctorOptions, GroupProfileToolConfig, MAX_CONTROL_CONNECTIONS,
    MAX_IDENTITY_BYTES, default_socket_path, import_existing_identity_file,
    import_existing_identity_secret, read_bootstrap_auth_token, resolve_bootstrap_home,
    resolve_bootstrap_socket, resolve_relays, run_bootstrap, run_doctor, run_group_profile_tool,
    serve_socket,
};
use agent_control::AgentControlInvitePolicy;
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "wn-agent",
    version,
    about = "Marmot local agent connector for Hermes and OpenClaw gateways"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Update the current group's name/description from a JSON object on stdin.
    /// Requires current group admin authority; never retries an uncertain update.
    GroupProfile,
    /// Inspect or change the local Share usage and diagnostics permission.
    UsageDiagnostics {
        #[command(subcommand)]
        command: UsageCommand,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create or reuse a local agent account and print phone bootstrap details
    Bootstrap(BootstrapArgs),
    /// Securely import an existing local-signing Nostr identity
    ImportIdentity(ImportIdentityArgs),
    /// Check this connector's setup without changing anything; exits nonzero when a check fails
    Doctor(DoctorArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    #[arg(
        long,
        value_name = "PATH",
        help = "Use this White Noise data directory"
    )]
    home: Option<PathBuf>,
    #[arg(long, value_name = "PATH", help = "Listen on this Unix socket")]
    socket: Option<PathBuf>,
    #[arg(
        long,
        value_name = "URL",
        value_delimiter = ',',
        help = "Relay URL for hosted app runtime state; may be repeated \
                (default: MARMOT_RELAYS, then the White Noise relays)"
    )]
    relay: Vec<String>,
    #[arg(
        long,
        help = "Offline/test only: run with no relays unless --relay or MARMOT_RELAYS names some"
    )]
    no_default_relays: bool,
    #[arg(
        long,
        help = "Dev/test only: accept invites from any authenticated welcomer; requires --debug-controls and loopback relays (--allow-loopback-relays) or --no-default-relays"
    )]
    dev_allow_any_invites: bool,
    #[arg(
        long,
        value_name = "PATH",
        help = "Require this full-control local bearer token file for every request"
    )]
    auth_token_file: Option<PathBuf>,
    #[arg(
        long = "media-allowed-root",
        value_name = "PATH",
        help = "Allow outbound media reads beneath this directory; may be repeated (default: deny all)"
    )]
    media_allowed_roots: Vec<PathBuf>,
    #[arg(
        long,
        value_name = "OCTAL",
        default_value = "0700",
        help = "Mode for the parent directory of the Unix control socket"
    )]
    socket_dir_mode: String,
    #[arg(
        long,
        value_name = "OCTAL",
        default_value = "0600",
        help = "Mode for the Unix control socket"
    )]
    socket_mode: String,
    #[arg(
        long,
        hide = true,
        help = "Enable debug-only local control requests; requires loopback relays (--allow-loopback-relays) or --no-default-relays"
    )]
    debug_controls: bool,
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = MAX_CONTROL_CONNECTIONS,
        help = "Maximum concurrently served control connections"
    )]
    max_connections: usize,
    #[arg(
        long,
        help = "Dev/test only: allow relay connections to loopback endpoints (loopback only; private/link-local/CGNAT stay rejected)"
    )]
    allow_loopback_relays: bool,
}

#[derive(Debug, Args)]
struct BootstrapArgs {
    #[arg(
        long,
        value_name = "PATH",
        help = "Use this Marmot agent home directory"
    )]
    home: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Connect to this wn-agent Unix control socket"
    )]
    socket: Option<PathBuf>,
    #[arg(
        long,
        value_name = "LABEL",
        default_value = DEFAULT_BOOTSTRAP_LABEL,
        help = "Agent account label to create or reuse"
    )]
    label: String,
    #[arg(
        long,
        value_name = "HEX",
        help = "Reuse this local signing account instead of selecting by label"
    )]
    account_id_hex: Option<String>,
    #[arg(long, value_name = "TOKEN", help = "Full-control bearer token")]
    auth_token: Option<String>,
    #[arg(long, value_name = "PATH", help = "Full-control bearer token file")]
    auth_token_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "URL",
        value_delimiter = ',',
        help = "Public Nostr relay used for invite output; may be repeated"
    )]
    relay: Vec<String>,
    // Accepted and ignored. Live previews over QUIC were removed, but installers
    // released before that pass `--no-quic` on every bootstrap; keep accepting
    // it so a stale installer does not fail. Hidden from `--help`.
    #[arg(long = "no-quic", hide = true)]
    _no_quic: bool,
    #[arg(
        long,
        help = "Fail instead of creating an account when none exists locally"
    )]
    no_create: bool,
    #[arg(long, help = "Skip KeyPackage publish or repair during bootstrap")]
    no_publish_key_package: bool,
    #[arg(
        long,
        value_name = "NPUB_OR_HEX",
        help = "Add this welcomer/inviter public key to the agent allowlist; may be repeated"
    )]
    allow_welcomer: Vec<String>,
    #[arg(
        long,
        value_name = "POLICY",
        help = "Set invite policy: deny, allowlist, any-authenticated-direct, or any-authenticated"
    )]
    invite_policy: Option<AgentControlInvitePolicy>,
    #[arg(long, help = "Render invite URI as a terminal QR code using qrencode")]
    qr: bool,
    #[arg(long, help = "Print machine-readable JSON only")]
    json: bool,
    #[arg(
        long,
        value_name = "SECS",
        default_value = "15",
        help = "Seconds to wait for wn-agent control socket"
    )]
    wait_for_socket: f64,
    #[arg(
        long,
        value_name = "SECS",
        default_value = "30",
        help = "Seconds per control socket request"
    )]
    request_timeout: f64,
}

#[derive(Debug, Args)]
struct ImportIdentityArgs {
    #[arg(
        long,
        value_name = "PATH",
        help = "Use this Marmot agent home directory"
    )]
    home: Option<PathBuf>,
    #[arg(
        long,
        value_name = "LABEL",
        default_value = DEFAULT_BOOTSTRAP_LABEL,
        help = "Label for the imported local-signing account"
    )]
    label: String,
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with = "prompt",
        help = "Read the identity from this owner-only regular file"
    )]
    identity_file: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "identity_file",
        help = "Read the identity with echo disabled from /dev/tty"
    )]
    prompt: bool,
    #[arg(
        long,
        value_name = "NPUB_OR_HEX",
        help = "Fail unless the imported key matches this public identity"
    )]
    expected_identity: Option<String>,
    #[arg(long, help = "Print machine-readable JSON only")]
    json: bool,
}

/// Read-only setup checks. Mirrors the `serve` flags those checks evaluate.
#[derive(Debug, Args)]
struct DoctorArgs {
    #[arg(
        long,
        value_name = "PATH",
        help = "Use this Marmot agent home directory"
    )]
    home: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Check this wn-agent Unix control socket"
    )]
    socket: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Check this full-control bearer token file"
    )]
    auth_token_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "URL",
        value_delimiter = ',',
        help = "Relay URLs wn-agent is started with; may be repeated"
    )]
    relay: Vec<String>,
    #[arg(long, help = "wn-agent is started with --no-default-relays")]
    no_default_relays: bool,
    #[arg(
        long,
        value_name = "OCTAL",
        default_value = "0700",
        help = "Socket directory mode wn-agent is started with"
    )]
    socket_dir_mode: String,
    #[arg(long, help = "Print machine-readable JSON only")]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::UsageDiagnostics {
            command,
            home,
            json,
        }) => run_async(async move {
            let home = resolve_bootstrap_home(home);
            let command = match command {
                UsageCommand::Show => agent_connector::UsageDiagnosticsCommand::Show,
                UsageCommand::Enable => agent_connector::UsageDiagnosticsCommand::Enable,
                UsageCommand::Disable => agent_connector::UsageDiagnosticsCommand::Disable,
            };
            match agent_connector::manage_usage_diagnostics(&home, command).await {
                Ok(report) => {
                    if json {
                        println!("{}", serde_json::to_string(&report).unwrap_or_default());
                    } else {
                        println!(
                            "Saved usage and diagnostics permission: {:?}\nOTLP: {:?}\nProduct analytics: {:?}\n{}",
                            report.settings.decision,
                            report.status.telemetry,
                            report.status.product_analytics,
                            report.disclosure
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(_) => {
                    if json {
                        println!("{{\"ok\":false,\"error\":\"usage_diagnostics_failed\"}}");
                    } else {
                        eprintln!("Could not read or save usage and diagnostics consent");
                    }
                    ExitCode::FAILURE
                }
            }
        }),
        Some(Commands::GroupProfile) => run_async(run_group_profile_command()),
        Some(Commands::Bootstrap(args)) => run_async(run_bootstrap_command(args)),
        Some(Commands::ImportIdentity(args)) => run_import_identity_command(args),
        Some(Commands::Doctor(args)) => run_async(run_doctor_command(args)),
        None => run_async(run_serve_command(cli.serve)),
    }
}

async fn run_group_profile_command() -> ExitCode {
    let home = resolve_bootstrap_home(None);
    let mut input = Vec::new();
    let config = (|| {
        std::io::stdin().take(8193).read_to_end(&mut input).ok()?;
        let timeout = std::env::var("MARMOT_GROUP_PROFILE_TIMEOUT_SECS")
            .unwrap_or_else(|_| "30".into())
            .parse::<u64>()
            .ok()?;
        if !(1..=300).contains(&timeout) {
            return None;
        }
        Some(GroupProfileToolConfig {
            // Require the turn's explicit socket; do not guess a different home.
            socket: PathBuf::from(std::env::var_os("MARMOT_AGENT_SOCKET")?),
            auth_token: read_bootstrap_auth_token(None, None, &home).ok()?,
            account_id_hex: std::env::var("MARMOT_ACCOUNT_ID_HEX").ok()?,
            group_id_hex: std::env::var("MARMOT_GROUP_ID_HEX").ok()?,
            request_timeout: Duration::from_secs(timeout),
        })
    })();
    let result = match config {
        Some(config) => run_group_profile_tool(config, &input).await,
        None => serde_json::json!({"ok": false, "error": "group_profile_configuration_invalid"}),
    };
    println!("{result}");
    if result["ok"] == true {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_async(future: impl Future<Output = ExitCode>) -> ExitCode {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(future),
        Err(error) => {
            eprintln!("wn-agent: startup failed code=runtime_init detail={error}");
            ExitCode::FAILURE
        }
    }
}

fn run_import_identity_command(args: ImportIdentityArgs) -> ExitCode {
    let home = resolve_bootstrap_home(args.home);
    let expected_identity = args.expected_identity.as_deref();
    let result = match (args.identity_file.as_deref(), args.prompt) {
        (Some(identity_file), false) => {
            import_existing_identity_file(&home, &args.label, identity_file, expected_identity)
        }
        (None, true) => match read_identity_from_tty() {
            Ok(secret) => import_existing_identity_secret(
                &home,
                &args.label,
                secret.as_str(),
                expected_identity,
            ),
            Err(message) => {
                eprintln!("error: {message}");
                return ExitCode::FAILURE;
            }
        },
        (None, false) => {
            eprintln!("error: pass exactly one of --identity-file or --prompt");
            return ExitCode::FAILURE;
        }
        (Some(_), true) => unreachable!("clap rejects conflicting identity sources"),
    };

    match result {
        Ok(imported) => {
            if args.json {
                match serde_json::to_string_pretty(&imported) {
                    Ok(json) => println!("{json}"),
                    Err(error) => {
                        eprintln!("error: failed to encode import result: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!("Existing Marmot identity imported");
                println!("Agent label: {}", imported.label);
                println!("Agent account hex: {}", imported.account_id_hex);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn read_identity_from_tty() -> Result<Zeroizing<String>, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    static PROMPT_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    extern "C" fn record_prompt_signal(signal: libc::c_int) {
        PROMPT_SIGNAL.store(signal, std::sync::atomic::Ordering::Relaxed);
    }

    struct JobControlMaskGuard {
        previous: libc::sigset_t,
    }
    impl JobControlMaskGuard {
        fn block() -> Result<Self, String> {
            let mut blocked = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
            let mut previous = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
            unsafe {
                libc::sigemptyset(blocked.as_mut_ptr());
                let blocked = blocked.assume_init_mut();
                libc::sigaddset(blocked, libc::SIGTTIN);
                libc::sigaddset(blocked, libc::SIGTTOU);
                if libc::pthread_sigmask(libc::SIG_BLOCK, blocked, previous.as_mut_ptr()) != 0 {
                    return Err("could not protect masked /dev/tty prompt".to_owned());
                }
                Ok(Self {
                    previous: previous.assume_init(),
                })
            }
        }
    }
    impl Drop for JobControlMaskGuard {
        fn drop(&mut self) {
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut());
            }
        }
    }

    struct SignalHandlerGuard {
        previous: Vec<(libc::c_int, libc::sigaction)>,
    }
    impl SignalHandlerGuard {
        fn install() -> Result<Self, String> {
            PROMPT_SIGNAL.store(0, std::sync::atomic::Ordering::Relaxed);
            let mut guard = Self {
                previous: Vec::new(),
            };
            for signal in [
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGTSTP,
            ] {
                let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
                action.sa_sigaction = record_prompt_signal as *const () as libc::sighandler_t;
                unsafe { libc::sigemptyset(&mut action.sa_mask) };
                let mut previous = std::mem::MaybeUninit::<libc::sigaction>::uninit();
                if unsafe { libc::sigaction(signal, &action, previous.as_mut_ptr()) } != 0 {
                    return Err("could not protect masked /dev/tty prompt".to_owned());
                }
                guard
                    .previous
                    .push((signal, unsafe { previous.assume_init() }));
            }
            Ok(guard)
        }
    }
    impl Drop for SignalHandlerGuard {
        fn drop(&mut self) {
            for (signal, previous) in self.previous.iter().rev() {
                unsafe { libc::sigaction(*signal, previous, std::ptr::null_mut()) };
            }
            let signal = PROMPT_SIGNAL.swap(0, std::sync::atomic::Ordering::Relaxed);
            if signal != 0 {
                unsafe { libc::raise(signal) };
            }
        }
    }

    // Blocking the job-control signals lets a backgrounded process restore
    // termios instead of stopping with echo disabled. Other terminal interrupts
    // become an interrupted read and are re-raised after echo is restored.
    let job_control_guard = JobControlMaskGuard::block()?;
    let signal_guard = SignalHandlerGuard::install()?;

    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut tty = options
        .open("/dev/tty")
        .map_err(|error| format!("could not open /dev/tty ({:?})", error.kind()))?;
    let fd = tty.as_raw_fd();
    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
        return Err("could not inspect /dev/tty settings".to_owned());
    }
    // SAFETY: tcgetattr succeeded and initialized `original`.
    let original = unsafe { original.assume_init() };
    let mut hidden = original;
    hidden.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
        return Err("could not disable /dev/tty echo".to_owned());
    }
    struct EchoGuard {
        fd: libc::c_int,
        original: libc::termios,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.original);
            }
        }
    }
    let guard = EchoGuard { fd, original };

    tty.write_all(b"Existing Nostr identity (nsec or raw hex): ")
        .map_err(|_| "could not write prompt to /dev/tty".to_owned())?;
    tty.flush()
        .map_err(|_| "could not flush /dev/tty prompt".to_owned())?;

    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_IDENTITY_BYTES as usize + 1));
    let mut byte = [0u8; 1];
    let read_result = loop {
        if PROMPT_SIGNAL.load(std::sync::atomic::Ordering::Relaxed) != 0 {
            break Err("identity prompt interrupted".to_owned());
        }
        match tty.read(&mut byte) {
            Ok(0) => break Ok(()),
            Ok(_) if byte[0] == b'\n' => break Ok(()),
            Ok(_) if byte[0] == b'\r' => {}
            Ok(_) if bytes.len() as u64 == MAX_IDENTITY_BYTES => {
                break Err(format!("identity input exceeds {MAX_IDENTITY_BYTES} bytes"));
            }
            Ok(_) => bytes.push(byte[0]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                break Err(format!(
                    "could not read identity from /dev/tty ({:?})",
                    error.kind()
                ));
            }
        }
    };
    byte.fill(0);
    drop(guard);
    let _ = tty.write_all(b"\n");
    drop(signal_guard);
    drop(job_control_guard);
    read_result?;

    std::str::from_utf8(bytes.as_slice())
        .map_err(|_| "identity input is not valid UTF-8".to_owned())?;
    let bytes = std::mem::take(&mut *bytes);
    // SAFETY: UTF-8 validity was checked immediately above.
    Ok(Zeroizing::new(unsafe {
        String::from_utf8_unchecked(bytes)
    }))
}

#[cfg(not(unix))]
fn read_identity_from_tty() -> Result<Zeroizing<String>, String> {
    Err("masked identity prompts require a Unix /dev/tty".to_owned())
}

async fn run_serve_command(args: ServeArgs) -> ExitCode {
    let Some(home) = args.home else {
        eprintln!("wn-agent: startup failed code=missing_home detail=--home is required");
        return ExitCode::FAILURE;
    };
    let socket = args.socket.unwrap_or_else(|| default_socket_path(&home));
    let socket_dir_mode = match fs_private::parse_octal_mode(&args.socket_dir_mode) {
        Ok(mode) => mode,
        Err(message) => {
            eprintln!("wn-agent: startup failed code=invalid_socket_mode detail={message}");
            return ExitCode::FAILURE;
        }
    };
    let socket_mode = match fs_private::parse_octal_mode(&args.socket_mode) {
        Ok(mode) => mode,
        Err(message) => {
            eprintln!("wn-agent: startup failed code=invalid_socket_mode detail={message}");
            return ExitCode::FAILURE;
        }
    };
    let auth_token = match read_auth_token(args.auth_token_file.as_ref()) {
        Ok(token) => token,
        Err(message) => {
            eprintln!("wn-agent: startup failed code=auth_token_file detail={message}");
            return ExitCode::FAILURE;
        }
    };
    let config = AgentConnectorConfig {
        home,
        socket,
        socket_dir_mode,
        socket_mode,
        relays: resolve_relays(args.relay, !args.no_default_relays).relays,
        dev_allow_any_invites: args.dev_allow_any_invites,
        debug_controls: args.debug_controls,
        auth_token,
        media_allowed_roots: args.media_allowed_roots,
        max_connections: args.max_connections,
        allow_loopback_relays: args.allow_loopback_relays,
    };
    if config.dev_allow_any_invites && config.debug_controls {
        eprintln!(
            "wn-agent: WARNING dev allow-any invite policy enabled; authenticated welcomers bypass the allowlist"
        );
    }
    match serve_socket(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("wn-agent: {}", safe_error_message(&err));
            ExitCode::FAILURE
        }
    }
}

async fn run_doctor_command(args: DoctorArgs) -> ExitCode {
    let socket_dir_mode = match fs_private::parse_octal_mode(&args.socket_dir_mode) {
        Ok(mode) => mode,
        // The parse error echoes its input; keep doctor output free of it.
        Err(_) => {
            eprintln!("error: --socket-dir-mode must be an octal mode such as 0700");
            return ExitCode::FAILURE;
        }
    };
    let options = DoctorOptions::resolve(
        args.home,
        args.socket,
        args.auth_token_file,
        args.relay,
        !args.no_default_relays,
        socket_dir_mode,
    );
    let report = run_doctor(&options).await;
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("error: failed to encode doctor report: {error}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", report.render_text());
    }
    if report.has_failures() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn run_bootstrap_command(args: BootstrapArgs) -> ExitCode {
    let home = resolve_bootstrap_home(args.home);
    let socket = resolve_bootstrap_socket(&home, args.socket);
    let auth_token = match read_bootstrap_auth_token(args.auth_token, args.auth_token_file, &home) {
        Ok(token) => token,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let relays = resolve_relays(args.relay, true).relays;
    let options = BootstrapOptions {
        home,
        socket,
        label: args.label,
        account_id_hex: args.account_id_hex,
        auth_token,
        relays,
        allow_welcomers: args.allow_welcomer,
        invite_policy: args.invite_policy,
        create_if_missing: !args.no_create,
        publish_key_package: !args.no_publish_key_package,
        wait_for_socket: Duration::from_secs_f64(args.wait_for_socket.max(0.0)),
        request_timeout: Duration::from_secs_f64(args.request_timeout.max(0.0)),
    };
    match run_bootstrap(options).await {
        Ok(result) => match write_bootstrap_output(&result, args.json, args.qr) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn write_bootstrap_output(
    result: &BootstrapResult,
    json_output: bool,
    render_qr: bool,
) -> Result<(), String> {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(result).map_err(|err| err.to_string())?
        );
        return Ok(());
    }

    let action = if result.created { "created" } else { "reused" };
    println!("Marmot agent bootstrap complete");
    println!("Status: {action}");
    println!("Agent label: {}", result.label);
    println!("Agent account hex: {}", result.account_id_hex);
    println!("Agent npub: {}", result.npub);
    println!("Agent nprofile: {}", result.nprofile);
    println!("Relay(s): {}", result.relays.join(", "));
    println!(
        "Welcomer allowlist: {} entr{}",
        result.welcomer_account_ids_hex.len(),
        if result.welcomer_account_ids_hex.len() == 1 {
            "y"
        } else {
            "ies"
        }
    );
    if let Some(invite_policy) = result.invite_policy {
        println!("Invite policy: {invite_policy}");
    }
    if result.key_package_published {
        println!("KeyPackage: published or repaired");
    } else {
        println!("KeyPackage: skipped");
    }
    println!("QR payload: {}", result.qr_payload);

    if render_qr {
        render_bootstrap_qr(&result.qr_payload)?;
    }
    Ok(())
}

fn render_bootstrap_qr(payload: &str) -> Result<(), String> {
    println!();
    let Some(qrencode) = which_qrencode() else {
        println!("QR code: qrencode is not installed; use the QR payload above.");
        return Ok(());
    };
    println!("QR code:");
    let status = Command::new(qrencode)
        .args(["-t", "ANSIUTF8", payload])
        .status()
        .map_err(|err| format!("failed to run qrencode: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("qrencode failed".to_owned())
    }
}

fn which_qrencode() -> Option<String> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let candidate = dir.join("qrencode");
            candidate.is_file().then(|| candidate.display().to_string())
        })
    })
}

/// One startup failure line. `client_message` and the reasons below are fixed
/// text the connector writes, so the line carries no path, account id or relay
/// URL even though it names the cause.
fn safe_error_message(err: &ConnectorError) -> String {
    let mut message = format!(
        "startup failed code={} detail={}",
        err.privacy_safe_code(),
        err.client_message()
    );
    match err {
        ConnectorError::Io(io) => message.push_str(&format!(" io_kind={:?}", io.kind())),
        ConnectorError::UnsafeControlPlaneConfig(reason)
        | ConnectorError::InvalidRelayUrl(reason) => {
            message.push_str(&format!(" reason={reason}"));
        }
        _ => {}
    }
    message
}

fn read_auth_token(path: Option<&PathBuf>) -> Result<Option<String>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    // Fixed text only: this lands on the startup line, which never names a path.
    let token = std::fs::read_to_string(path)
        .map_err(|err| format!("could not read the auth token file ({:?})", err.kind()))?;
    let token = token.trim().to_owned();
    if token.is_empty() {
        return Err("the auth token file is empty".to_owned());
    }
    Ok(Some(token))
}

#[derive(Debug, Subcommand)]
enum UsageCommand {
    Show,
    Enable,
    Disable,
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::{Cli, Commands};

    #[test]
    fn bootstrap_accepts_the_retired_no_quic_flag_without_advertising_it() {
        let cli = Cli::try_parse_from(["wn-agent", "bootstrap", "--no-quic"])
            .expect("installers released before the QUIC removal pass --no-quic");
        assert!(matches!(cli.command, Some(Commands::Bootstrap(_))));

        let mut command = Cli::command();
        let help = command
            .find_subcommand_mut("bootstrap")
            .expect("bootstrap subcommand")
            .render_long_help()
            .to_string();
        assert!(!help.contains("quic"), "retired flag must stay hidden");
    }
}
