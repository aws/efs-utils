// musl targets keep the libc allocator, which returns freed memory to the OS.
#[cfg(not(target_env = "musl"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// jemalloc options, read when jemalloc initializes before `main` and before
/// `thp::disable_transparent_huge_pages` can run. `thp:never` keeps the arenas
/// set up at that point off huge pages. `_RJEM_MALLOC_CONF` still overrides it.
#[cfg(not(target_env = "musl"))]
#[export_name = "_rjem_malloc_conf"]
static JEMALLOC_CONF: Option<&'static std::ffi::c_char> =
    // SAFETY: points at a NUL-terminated string literal with static lifetime.
    Some(unsafe { &*c"thp:never".as_ptr() });

use clap::Parser;
use efs_proxy::aws::cw_publisher::{self, CloudWatchClient, CW_NAMESPACE_EFS};
use efs_proxy::aws::s3_client::S3ClientStandardBuilder;
use efs_proxy::awsfile_rpc::AwsFileRpcClient;
use efs_proxy::config_parser::ProxyConfig;
use efs_proxy::connections::{PlainTextPartitionFinder, TlsPartitionFinder};
use efs_proxy::controller::Controller;
use efs_proxy::inherited_listener::listener_for;
use efs_proxy::listen_socket_handoff;
use efs_proxy::logger;
use efs_proxy::read_bypass;
use efs_proxy::shutdown::ShutdownReason;
use efs_proxy::status_reporter;
use efs_proxy::thp;
use efs_proxy::tls::get_tls_config;
use efs_proxy::tls::TlsConfig;
use efs_proxy::utils::is_running_on_lambda;
use log::{debug, error, info, warn};
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::runtime;
use tokio::signal;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

// The AWS-file XDR protocol is generated in and exported by the efs-proxy lib
// crate (which re-exports it from amzn-efs-client-core). Re-use it here instead
// of regenerating from OUT_DIR.
#[allow(unused_imports)]
use efs_proxy::awsfile_prot;

/// Reject a worker count the process does not have the parallelism to use.
///
/// This bound lives here rather than in the mount helper because this is the
/// only place the number is exact. `available` comes from
/// `std::thread::available_parallelism()`, which is the same call Tokio's
/// default sizing goes through (`Builder::worker_threads` unset ->
/// `loom::sys::num_cpus` -> `available_parallelism`), so the ceiling *is* the
/// count this runtime would have chosen on its own. On Linux that is
/// `min(sched_getaffinity mask, cgroup CPU quota)` -- and the quota half is why
/// the mount helper cannot compute it: reproducing it in Python means
/// hand-copying ~200 lines of cgroup v1/v2 `/proc` parsing out of Rust std,
/// which would drift the moment std changes. The helper therefore validates
/// only what a config file can settle on its own (integer syntax, and >= 1).
///
/// Above the available parallelism the extra workers each cost a thread stack
/// and scheduling overhead while adding none, since the proxy's work is async
/// I/O plus TLS crypto and genuinely blocking work goes to Tokio's separate
/// `spawn_blocking` pool.
///
/// `available` is a parameter rather than read inside so the bound is testable
/// without the test host's own CPU count deciding the outcome. `None` for
/// either argument means there is no bound to apply: nothing was configured, or
/// the platform could not report its parallelism, and refusing to start on an
/// unknown count would be worse than honoring the operator's number.
fn validate_worker_threads(
    requested: Option<NonZeroUsize>,
    available: Option<NonZeroUsize>,
) -> Result<(), String> {
    let (Some(requested), Some(available)) = (requested, available) else {
        return Ok(());
    };

    if requested <= available {
        return Ok(());
    }

    Err(format!(
        "--worker-threads {requested} exceeds the {available} CPUs available to this process. \
         Set [mount] efs_proxy_worker_threads in efs-utils.conf to a value between 1 and \
         {available}, or remove it to use one worker thread per available CPU. A worker count \
         above the available CPUs adds a thread stack and scheduling overhead per worker \
         without adding parallelism."
    ))
}

/// Build the Tokio runtime the proxy runs on.
///
/// Split out of `main` so the worker-count wiring is reachable from a test:
/// `main` is the process entry point and is never executed by the unit test
/// binary, so anything inlined there can only be tested by restating it.
fn build_runtime(worker_threads: Option<NonZeroUsize>) -> runtime::Runtime {
    let mut builder = runtime::Builder::new_multi_thread();
    builder.enable_all();
    if let Some(worker_threads) = worker_threads {
        // An explicit value also takes precedence over TOKIO_WORKER_THREADS:
        // Tokio only consults that variable when the builder leaves the worker
        // count unset.
        builder.worker_threads(worker_threads.get());
    }

    builder
        .build()
        .expect("Failed to build efs-proxy Tokio runtime")
}

/// Build the Tokio runtime, then run the proxy on it.
///
/// The runtime is built here rather than by `#[tokio::main]` because its worker
/// count is an argument: `#[tokio::main]` expands to a runtime constructed
/// before the function body runs, so `Args::parse()` would not have happened
/// yet and `--worker-threads` could not reach the builder.
///
/// Excluded from coverage: this is the process entry point, so the unit-test
/// binary never executes it. Every statement delegates to code that IS covered
/// -- `validate_worker_threads` and `build_runtime` by their own tests, `run` by
/// the integration tests -- so the only way to score these lines would be to
/// restate them in a test, which is what the exclusion exists to avoid. The
/// marker names are the ones this package's grcov invocation passes as
/// `--excl-start` / `--excl-stop`.
// GRCOV_STOP_COVERAGE
fn main() {
    // Before the runtime and its worker threads exist, so their memory is never
    // backed by huge pages.
    let thp_disable_result = thp::disable_transparent_huge_pages();

    let args = Args::parse();

    // Written to stderr, which the mount helper captures and embeds in the
    // mount.log entry for a failed proxy start, so the message above reaches
    // whoever set the config item.
    if let Err(message) = validate_worker_threads(
        args.worker_threads,
        std::thread::available_parallelism().ok(),
    ) {
        eprintln!("{message}");
        std::process::exit(1);
    }

    let exit_code = build_runtime(args.worker_threads).block_on(run(args, thp_disable_result));
    if let Some(code) = exit_code {
        log::logger().flush();
        std::process::exit(code);
    }
}
// GRCOV_BEGIN_COVERAGE

/// Log the worker count the runtime actually built.
///
/// The count is read back off the live runtime rather than echoed from the
/// argument, so the log reports what Tokio really built -- including the
/// per-available-CPU count it chose when no override was given. Split out of
/// `run` so it is reachable from a test without standing up a whole proxy.
///
/// Both values are bound before the `info!` call rather than passed as macro
/// arguments: `info!` expands to a level check around its argument list, so
/// with no logger installed -- which is every unit test -- the arguments are
/// never evaluated, and a test calling this function would exercise nothing.
fn log_worker_threads(worker_threads: Option<NonZeroUsize>) {
    let num_workers = runtime::Handle::current().metrics().num_workers();
    let source = match worker_threads {
        Some(_) => "--worker-threads",
        None => "Tokio default",
    };

    info!("Tokio runtime using {num_workers} worker threads ({source})");
}

/// Turns read bypass off in `config` when `--no-direct-s3-read` is passed (it takes precedence
/// over read_bypass_requested in the config file) or when this build has no read bypass
/// (`read_bypass_available` is false). Returns true when the config requests read bypass that
/// the build cannot provide.
fn apply_read_bypass_overrides(
    config: &mut ProxyConfig,
    no_direct_s3_read: bool,
    read_bypass_available: bool,
) -> bool {
    let read_bypass_config = &mut config.nested_config.read_bypass_config;
    let requested_but_unavailable =
        read_bypass_config.requested && !no_direct_s3_read && !read_bypass_available;
    if no_direct_s3_read || !read_bypass_available {
        read_bypass_config.requested = false;
        read_bypass_config.enabled = false;
    }
    requested_but_unavailable
}

/// Log the outcome of `thp::disable_transparent_huge_pages`, which runs before
/// the logger exists.
fn log_thp_disable_result(result: &io::Result<()>) {
    match result {
        Ok(()) => debug!("Transparent huge pages disabled for efs-proxy"),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
        Err(e) => warn!(
            "Failed to disable transparent huge pages; memory use may be higher on hosts with THP set to always. {}",
            e
        ),
    }
}

/// Exit code when the controller gave up after `max_reconnect_attempts` (EX_TEMPFAIL). efs-proxy
/// uses it for nothing else, so a supervisor can tell this exit from a crash.
pub const RECONNECT_ATTEMPTS_EXHAUSTED_EXIT_CODE: i32 = 75;

/// The process exit code for how the controller ended; `None` exits 0.
fn exit_code_for(
    controller_result: &Result<Option<ShutdownReason>, tokio::task::JoinError>,
) -> Option<i32> {
    match controller_result {
        Ok(Some(ShutdownReason::ReconnectAttemptsExhausted)) => {
            Some(RECONNECT_ATTEMPTS_EXHAUSTED_EXIT_CODE)
        }
        _ => None,
    }
}

/// Runs the proxy until the controller ends or SIGTERM arrives, and returns the exit code.
async fn run(args: Args, thp_disable_result: io::Result<()>) -> Option<i32> {
    let read_bypass_unavailable;
    let proxy_config = match ProxyConfig::from_path(Path::new(&args.proxy_config_path)) {
        Ok(mut config) => {
            read_bypass_unavailable = apply_read_bypass_overrides(
                &mut config,
                args.no_direct_s3_read,
                read_bypass::AVAILABLE,
            );
            config
        }
        Err(e) => panic!("Failed to read configuration. {}", e),
    };

    logger::init(&proxy_config);
    if read_bypass_unavailable {
        // Expected where the config defaults read bypass on for a build without it (Lambda).
        info!("Read bypass is requested but this efs-proxy is built without it; continuing without read bypass");
    }

    log_thp_disable_result(&thp_disable_result);
    log_worker_threads(args.worker_threads);

    info!("Running with configuration: {:?}", proxy_config);

    let pid_file_path = Path::new(&proxy_config.pid_file_path);
    let _ = write_pid_file(pid_file_path).await;

    // This "status reporter" is currently only used in tests
    let (_status_requester, status_reporter) = status_reporter::create_status_channel();

    let sigterm_cancellation_token = CancellationToken::new();
    let mut sigterm_listener = match signal::unix::signal(signal::unix::SignalKind::terminate()) {
        Ok(listener) => listener,
        Err(e) => panic!("Failed to create SIGTERM listener. {}", e),
    };

    // Build a shared CloudWatch metric publisher for NFS reachability metrics.
    // Only needed when read bypass is requested — the publisher at this level is only used for
    // NFSConnectionAccessible metric in Controller::emit_nfs_reachability, which is a read-bypass feature.
    // Skipping it when RBP is off avoids ~9 MiB of memory from AWS SDK/credentials/HTTP pool init.
    let telemetry = &proxy_config.nested_config.telemetry_config;
    let cw_publisher: Option<Arc<dyn CloudWatchClient>> = if is_running_on_lambda() {
        info!("Running on Lambda, skipping CloudWatch publisher initialization");
        None
    } else if !proxy_config.nested_config.read_bypass_config.requested {
        info!("Read bypass not requested, skipping CloudWatch publisher initialization");
        None
    } else if !telemetry.cloud_watch_metrics_enabled && !telemetry.cloud_watch_logs_enabled {
        info!("CloudWatch metrics and logs both disabled, skipping CloudWatch publisher initialization");
        None
    } else {
        cw_publisher::new_publisher(&proxy_config, CW_NAMESPACE_EFS).await
    };

    let listener = listener_for(args.listen_fd, &proxy_config.nested_config.listen_addr).await;
    // Keeps the watchdog holding this listening socket across watchdog restarts, so the port
    // stays bound if this proxy exits. Started before the listener moves into the Controller.
    let _listen_socket_handoff = listen_socket_handoff::spawn(
        Path::new(&args.proxy_config_path),
        &listener,
        sigterm_cancellation_token.clone(),
    );

    let controller_handle = if args.tls {
        let tls_config = match get_tls_config(
            &proxy_config,
            &proxy_config.nested_config.mount_target_addr,
            None,
        )
        .await
        {
            Ok(config) => Arc::new(Mutex::new(config)),
            Err(e) => panic!("Failed to obtain TLS config:{}", e),
        };

        run_sighup_handler(proxy_config.clone(), tls_config.clone());

        let controller = Controller::with_listener(
            listener,
            proxy_config.clone(),
            Arc::new(TlsPartitionFinder::new(tls_config.clone())),
            status_reporter,
            cw_publisher.clone(),
        );
        tokio::spawn(controller.run(
            sigterm_cancellation_token.clone(),
            AwsFileRpcClient,
            S3ClientStandardBuilder,
            Some(tls_config),
        ))
    } else {
        let controller = Controller::with_listener(
            listener,
            proxy_config.clone(),
            Arc::new(PlainTextPartitionFinder {
                mount_target_addr: proxy_config.nested_config.mount_target_addr.clone(),
            }),
            status_reporter,
            cw_publisher.clone(),
        );
        tokio::spawn(controller.run(
            sigterm_cancellation_token.clone(),
            AwsFileRpcClient,
            S3ClientStandardBuilder,
            None,
        ))
    };

    let exit_code = tokio::select! {
        shutdown_reason = controller_handle => {
            error!("Shutting down. {:?}", shutdown_reason);
            exit_code_for(&shutdown_reason)
        },
        _ = sigterm_listener.recv() => {
            info!("Received SIGTERM");
            sigterm_cancellation_token.cancel();
            None
        },
    };
    if pid_file_path.exists() {
        match tokio::fs::remove_file(&pid_file_path).await {
            Ok(()) => info!("Removed pid file"),
            Err(e) => error!("Unable to remove pid_file: {e}"),
        }
    }
    exit_code
}

async fn write_pid_file(pid_file_path: &Path) -> Result<(), anyhow::Error> {
    let mut pid_file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(pid_file_path)
        .await?;
    pid_file
        .write_all(std::process::id().to_string().as_bytes())
        .await?;
    pid_file.write_u8(b'\x0A').await?;
    pid_file.flush().await?;
    Ok(())
}

fn run_sighup_handler(proxy_config: ProxyConfig, tls_config: Arc<Mutex<TlsConfig>>) {
    tokio::spawn(async move {
        let mut sighup_listener = match signal::unix::signal(signal::unix::SignalKind::hangup()) {
            Ok(listener) => listener,
            Err(e) => panic!("Failed to create SIGHUP listener. {}", e),
        };

        loop {
            sighup_listener
                .recv()
                .await
                .expect("SIGHUP listener stream is closed");

            debug!("Received SIGHUP");
            if let Err(e) = reload_tls_config(&proxy_config, &tls_config).await {
                error!(
                    "Failed to reload TLS config, keeping the current one until the next SIGHUP: {:#}",
                    e
                );
            }
        }
    });
}

/// Replace the shared TLS config with one read from the files named in `proxy_config`.
///
/// On error the shared config is left unchanged, so new connections keep using the
/// certificate from the last successful load.
async fn reload_tls_config(
    proxy_config: &ProxyConfig,
    tls_config: &Mutex<TlsConfig>,
) -> Result<(), anyhow::Error> {
    let mut locked_config = tls_config.lock().await;
    let mount_address = locked_config.remote_addr.clone();
    let mount_token = locked_config.endpoint_mount_token.clone();
    *locked_config = get_tls_config(proxy_config, &mount_address, mount_token).await?;
    Ok(())
}

#[derive(Parser, Debug, Clone)]
pub struct Args {
    pub proxy_config_path: String,

    #[arg(long, default_value_t = false)]
    pub tls: bool,

    #[arg(long, default_value_t = false)]
    pub no_direct_s3_read: bool,

    /// Number of Tokio worker threads to run. Unset keeps Tokio's own default of
    /// one worker per available CPU.
    ///
    /// `NonZeroUsize` makes clap reject 0 -- and every negative or malformed
    /// value -- during parsing, so an unusable worker count fails the mount with
    /// a message naming the option instead of starting a proxy that cannot make
    /// progress. The mount helper rejects those same values earlier, from the
    /// config file, where it can name the item and file; this is the guard for
    /// anyone invoking efs-proxy directly.
    ///
    /// The upper bound is checked here rather than by the mount helper, because
    /// this process is the only one that can ask for the exact number: see
    /// `validate_worker_threads`. Values above the available parallelism are
    /// refused before the runtime is built.
    #[arg(long, value_name = "N")]
    pub worker_threads: Option<NonZeroUsize>,

    /// File descriptor of a TCP socket, already bound to the configured listen
    /// address, that the mount helper hands to this process. The proxy listens on
    /// it instead of binding the address again, so the port is never free between
    /// the helper choosing it and the proxy serving it. Unset binds the address.
    #[arg(long, value_name = "FD")]
    pub listen_fd: Option<RawFd>,
}

#[cfg(test)]
pub mod tests {

    use super::*;

    #[tokio::test]
    async fn exit_code_is_75_only_when_reconnect_attempts_ran_out() {
        assert_eq!(
            exit_code_for(&Ok(Some(ShutdownReason::ReconnectAttemptsExhausted))),
            Some(75)
        );
        assert_eq!(
            exit_code_for(&Ok(Some(ShutdownReason::UnexpectedError))),
            None
        );
        assert_eq!(exit_code_for(&Ok(None)), None);

        let panicked = tokio::spawn(async { panic!("controller panicked") }).await;
        assert_eq!(exit_code_for(&panicked.map(|()| None)), None);
    }

    /// Build the runtime through the same function `main` uses, and report the
    /// worker count the runtime actually ended up with. Calling `build_runtime`
    /// rather than restating its body is what makes these assertions a test of
    /// the production wiring instead of a restatement of the parsed value.
    fn built_worker_count(argv: &[&str]) -> usize {
        let args = Args::parse_from(argv);
        build_runtime(args.worker_threads).metrics().num_workers()
    }

    #[test]
    fn test_worker_threads_absent_by_default() {
        let args = Args::parse_from(["efs-proxy", "proxy-config"]);
        assert_eq!(None, args.worker_threads);
    }

    #[test]
    fn test_worker_threads_parsed() {
        let args = Args::parse_from(["efs-proxy", "proxy-config", "--worker-threads", "4"]);
        assert_eq!(Some(NonZeroUsize::new(4).unwrap()), args.worker_threads);
    }

    #[test]
    fn test_listen_fd_absent_by_default() {
        let args = Args::parse_from(["efs-proxy", "proxy-config"]);
        assert_eq!(None, args.listen_fd);
    }

    #[test]
    fn test_listen_fd_parsed_with_other_options() {
        let args = Args::parse_from([
            "efs-proxy",
            "proxy-config",
            "--tls",
            "--no-direct-s3-read",
            "--listen-fd",
            "5",
        ]);
        assert_eq!("proxy-config", args.proxy_config_path);
        assert!(args.tls);
        assert_eq!(Some(5), args.listen_fd);
    }

    #[test]
    fn test_listen_fd_rejects_malformed_value() {
        assert!(
            Args::try_parse_from(["efs-proxy", "proxy-config", "--listen-fd", "five"]).is_err()
        );
    }

    #[test]
    fn test_worker_threads_coexists_with_other_options() {
        let args = Args::parse_from([
            "efs-proxy",
            "proxy-config",
            "--tls",
            "--no-direct-s3-read",
            "--worker-threads",
            "2",
        ]);
        assert_eq!("proxy-config", args.proxy_config_path);
        assert!(args.tls);
        assert!(args.no_direct_s3_read);
        assert_eq!(Some(NonZeroUsize::new(2).unwrap()), args.worker_threads);
    }

    #[test]
    fn test_worker_threads_rejects_unusable_values() {
        // Zero, negative and malformed values must fail parsing rather than
        // silently degrade to a default: a caller who asked for a specific
        // worker count would otherwise run with the unbounded per-CPU one.
        for unusable in ["0", "-1", "eight", "4.5", ""] {
            assert!(
                Args::try_parse_from(["efs-proxy", "proxy-config", "--worker-threads", unusable])
                    .is_err(),
                "--worker-threads {unusable} should be rejected"
            );
        }
    }

    fn nz(n: usize) -> Option<NonZeroUsize> {
        NonZeroUsize::new(n)
    }

    #[test]
    fn test_validate_worker_threads_accepts_at_or_below_available() {
        // The boundary is inclusive: asking for exactly the available
        // parallelism is what Tokio would have chosen unprompted.
        for (requested, available) in [(1, 1), (1, 16), (8, 16), (15, 16), (16, 16)] {
            assert_eq!(
                Ok(()),
                validate_worker_threads(nz(requested), nz(available)),
                "--worker-threads {requested} should be accepted on {available} CPUs"
            );
        }
    }

    #[test]
    fn test_validate_worker_threads_rejects_above_available() {
        for (requested, available) in [(2, 1), (17, 16), (1000, 16), (usize::MAX, 96)] {
            assert!(
                validate_worker_threads(nz(requested), nz(available)).is_err(),
                "--worker-threads {requested} should be rejected on {available} CPUs"
            );
        }
    }

    #[test]
    fn test_validate_worker_threads_error_is_actionable() {
        // The text reaches the operator through mount.log, so it has to name the
        // config item and both ends of the accepted range -- not just "invalid".
        let message = validate_worker_threads(nz(64), nz(8)).expect_err("64 > 8 must be rejected");

        assert!(
            message.contains("64"),
            "names the requested count: {message}"
        );
        assert!(
            message.contains('8'),
            "names the available count: {message}"
        );
        assert!(
            message.contains("efs_proxy_worker_threads"),
            "names the config item so mount.log is actionable: {message}"
        );
        assert!(
            message.contains("between 1 and 8"),
            "names the accepted range: {message}"
        );
    }

    #[test]
    fn test_validate_worker_threads_unset_is_always_ok() {
        // Nothing configured means Tokio picks the count itself, so there is
        // nothing to bound -- including when parallelism is unknown.
        assert_eq!(Ok(()), validate_worker_threads(None, nz(16)));
        assert_eq!(Ok(()), validate_worker_threads(None, None));
    }

    #[test]
    fn test_validate_worker_threads_skips_the_bound_when_parallelism_is_unknown() {
        // `available_parallelism()` can fail (sandboxed /proc, exotic platform).
        // Honor the operator's count rather than refusing to start, and rather
        // than falling back to 1, which would reject every value above 1.
        for requested in [1, 8, 4096] {
            assert_eq!(
                Ok(()),
                validate_worker_threads(nz(requested), None),
                "--worker-threads {requested} should be allowed when parallelism is unknown"
            );
        }
    }

    #[test]
    fn test_validate_worker_threads_agrees_with_the_runtime_default() {
        // The claim the bound rests on: the ceiling equals the worker count
        // Tokio builds when nothing is configured. Asserting it against the
        // live runtime means a future change to either side breaks this test
        // rather than silently letting the two drift apart.
        // The ceiling is `available_parallelism()`, which is what Tokio defaults
        // to only when TOKIO_WORKER_THREADS is absent. Skip when a developer's
        // own shell has that variable set, since the invariant genuinely does not
        // hold under an override. Nothing in this suite sets it, so there is no
        // in-process writer to race.
        if std::env::var_os("TOKIO_WORKER_THREADS").is_some() {
            return;
        }

        let available = std::thread::available_parallelism()
            .expect("this test host must be able to report its parallelism");
        let default_workers = built_worker_count(&["efs-proxy", "proxy-config"]);

        assert_eq!(available.get(), default_workers);
        assert_eq!(
            Ok(()),
            validate_worker_threads(Some(available), Some(available))
        );
        assert!(validate_worker_threads(nz(available.get() + 1), Some(available)).is_err());
    }

    #[test]
    fn test_unset_is_indistinguishable_from_a_vanilla_tokio_runtime() {
        // The compatibility guarantee, and the precedence rule, asserted without
        // touching any environment variable.
        //
        // Precedence over TOKIO_WORKER_THREADS is a consequence of two facts.
        // First, `test_runtime_uses_configured_worker_count` shows an explicit
        // count yields exactly that many workers -- so nothing else, the
        // environment included, can influence the count on that path. Second,
        // this test shows the unset path is byte-for-byte the builder state bare
        // `#[tokio::main]` produced, so whatever Tokio resolves from the
        // environment it resolves identically before and after this change.
        //
        // Comparing against a locally built vanilla runtime rather than against
        // `available_parallelism()` is what makes this hermetic: both runtimes
        // read the same ambient environment, so they agree whatever it says, and
        // the test neither mutates a process-global nor skips.
        let vanilla = runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("vanilla multi-thread runtime must build")
            .metrics()
            .num_workers();

        assert_eq!(
            vanilla,
            built_worker_count(&["efs-proxy", "proxy-config"]),
            "omitting --worker-threads must leave exactly the builder state \
             #[tokio::main] used"
        );
    }

    #[test]
    fn test_runtime_uses_configured_worker_count() {
        for requested in [1, 2, 4, 8, 16] {
            let count = built_worker_count(&[
                "efs-proxy",
                "proxy-config",
                "--worker-threads",
                &requested.to_string(),
            ]);
            assert_eq!(requested, count);
        }
    }

    #[test]
    fn test_runtime_defaults_to_available_parallelism() {
        // With the option unset the runtime keeps Tokio's own default. That
        // default is `TOKIO_WORKER_THREADS` when set and `available_parallelism`
        // otherwise -- the rule in `loom::sys::num_cpus` -- so deriving the
        // expectation the same way keeps this test correct in any environment
        // instead of failing, or silently skipping, when the variable is set.
        let expected = std::env::var("TOKIO_WORKER_THREADS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(NonZeroUsize::get)
                    .unwrap_or(1)
            });

        assert_eq!(expected, built_worker_count(&["efs-proxy", "proxy-config"]));
    }

    #[test]
    fn test_log_worker_threads_reads_the_live_runtime() {
        // `log_worker_threads` reads `Handle::current()`, so it has to run on a
        // runtime. Driving it through `build_runtime` covers both the override
        // and the default arm of the message it formats.
        for worker_threads in [NonZeroUsize::new(2), None] {
            build_runtime(worker_threads).block_on(async move {
                log_worker_threads(worker_threads);
            });
        }
    }

    fn read_bypass_config_after_overrides(
        requested: bool,
        no_direct_s3_read: bool,
        read_bypass_available: bool,
    ) -> (bool, bool, bool) {
        let mut config = ProxyConfig::default();
        config.nested_config.read_bypass_config.requested = requested;
        config.nested_config.read_bypass_config.enabled = requested;
        let unavailable =
            apply_read_bypass_overrides(&mut config, no_direct_s3_read, read_bypass_available);
        let read_bypass_config = &config.nested_config.read_bypass_config;
        (
            read_bypass_config.requested,
            read_bypass_config.enabled,
            unavailable,
        )
    }

    #[test]
    fn test_read_bypass_kept_when_requested_and_available() {
        assert_eq!(
            (true, true, false),
            read_bypass_config_after_overrides(true, false, true)
        );
    }

    #[test]
    fn test_no_direct_s3_read_turns_read_bypass_off() {
        assert_eq!(
            (false, false, false),
            read_bypass_config_after_overrides(true, true, true)
        );
        // The opt-out is not reported as unavailability, even in a build without read bypass.
        assert_eq!(
            (false, false, false),
            read_bypass_config_after_overrides(true, true, false)
        );
    }

    #[test]
    fn test_build_without_read_bypass_turns_requested_read_bypass_off() {
        assert_eq!(
            (false, false, true),
            read_bypass_config_after_overrides(true, false, false)
        );
    }

    #[test]
    fn test_unrequested_read_bypass_stays_off() {
        for (no_direct_s3_read, read_bypass_available) in
            [(false, true), (true, true), (false, false), (true, false)]
        {
            assert_eq!(
                (false, false, false),
                read_bypass_config_after_overrides(false, no_direct_s3_read, read_bypass_available)
            );
        }
    }

    #[tokio::test]
    async fn test_write_pid_file() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pid_file = tempfile::NamedTempFile::new()?;
        let pid_file_path = pid_file.path();

        write_pid_file(pid_file_path).await?;

        let expected_pid = std::process::id().to_string();
        let read_pid = tokio::fs::read_to_string(pid_file_path).await?;
        assert_eq!(expected_pid + "\n", read_pid);
        Ok(())
    }

    /// The test certificate files copied into a temporary directory, and a proxy config
    /// that points at the copies, so a test can remove and restore them.
    struct ReloadFixture {
        _dir: tempfile::TempDir,
        cert_path: std::path::PathBuf,
        proxy_config: ProxyConfig,
    }

    fn reload_fixture() -> ReloadFixture {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::copy("tests/certs/cert.pem", &cert_path).unwrap();
        std::fs::copy("tests/certs/key.pem", &key_path).unwrap();
        let mut proxy_config = efs_proxy::test_utils::get_test_config();
        proxy_config.nested_config.ca_file = cert_path.to_str().unwrap().to_string();
        proxy_config.nested_config.client_cert_pem_file = cert_path.to_str().unwrap().to_string();
        proxy_config.nested_config.client_private_key_pem_file =
            key_path.to_str().unwrap().to_string();
        ReloadFixture {
            _dir: dir,
            cert_path,
            proxy_config,
        }
    }

    /// A loaded TLS config whose client certificate is replaced by a marker, so a test can
    /// tell whether a reload replaced it.
    async fn marked_tls_config(proxy_config: &ProxyConfig) -> Arc<Mutex<TlsConfig>> {
        let mut tls_config = get_tls_config(
            proxy_config,
            &proxy_config.nested_config.mount_target_addr,
            None,
        )
        .await
        .unwrap();
        tls_config.client_cert = zeroize::Zeroizing::new(b"marker".to_vec());
        Arc::new(Mutex::new(tls_config))
    }

    async fn client_cert(tls_config: &Mutex<TlsConfig>) -> Vec<u8> {
        tls_config.lock().await.client_cert.to_vec()
    }

    #[tokio::test]
    async fn test_failed_reload_keeps_current_tls_config() {
        let fixture = reload_fixture();
        let tls_config = marked_tls_config(&fixture.proxy_config).await;
        std::fs::remove_file(&fixture.cert_path).unwrap();

        let result = reload_tls_config(&fixture.proxy_config, &tls_config).await;

        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("Unable to the CA File"),
            "unexpected error: {error}"
        );
        assert_eq!(b"marker".to_vec(), client_cert(&tls_config).await);
    }

    #[tokio::test]
    async fn test_successful_reload_replaces_tls_config() {
        let fixture = reload_fixture();
        let tls_config = marked_tls_config(&fixture.proxy_config).await;

        reload_tls_config(&fixture.proxy_config, &tls_config)
            .await
            .unwrap();

        assert_ne!(b"marker".to_vec(), client_cert(&tls_config).await);
    }

    /// Sends SIGHUP to this test process. The handler under test, and the guard listener
    /// the test installs first, replace the default action, which would end the process.
    fn send_sighup() {
        // SAFETY: kill(2) with this process's own pid and a valid signal number.
        assert_eq!(0, unsafe { libc::kill(libc::getpid(), libc::SIGHUP) });
    }

    async fn wait_for_client_cert_change(tls_config: &Mutex<TlsConfig>) -> bool {
        for _ in 0..100 {
            if client_cert(tls_config).await != b"marker".to_vec() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    #[tokio::test]
    #[serial_test::serial(sighup)]
    async fn test_sighup_handler_reloads_after_a_failed_reload() {
        let _guard = signal::unix::signal(signal::unix::SignalKind::hangup()).unwrap();
        let fixture = reload_fixture();
        let tls_config = marked_tls_config(&fixture.proxy_config).await;
        let cert_contents = std::fs::read(&fixture.cert_path).unwrap();
        run_sighup_handler(fixture.proxy_config.clone(), tls_config.clone());
        // Let the handler task register its listener before the first signal.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        std::fs::remove_file(&fixture.cert_path).unwrap();
        send_sighup();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(b"marker".to_vec(), client_cert(&tls_config).await);

        std::fs::write(&fixture.cert_path, cert_contents).unwrap();
        send_sighup();
        assert!(
            wait_for_client_cert_change(&tls_config).await,
            "the SIGHUP after the failed reload did not reload the TLS config"
        );
    }
}
