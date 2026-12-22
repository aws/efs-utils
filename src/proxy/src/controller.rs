use crate::{
    aws::{
        cw_publisher::{CloudWatchClient, LogLevel},
        s3_client::S3ClientBuilder,
    },
    awsfile_prot::{
        AwsFileChannelInitArgs, AwsFileReadBypassConfigArgsV2, ChannelConfigArgs, ScaleUpConfig,
    },
    awsfile_rpc::{PartitionId, RpcClient},
    config::channel_init_config::ChannelInitConfig,
    config_parser::{ProxyConfig, ENDPOINT_MODE},
    connections::{configure_stream, PartitionFinder, ProxyStream},
    error::{ConnectError, RpcError},
    live_handoff::{self, BundleInfo, HandoffReport},
    proxy::Proxy,
    proxy_builder::ProxyBuilder,
    proxy_identifier::ProxyIdentifier,
    proxy_task::PerformanceStats,
    rpc::rpc::{reject_call, CallRejection},
    shutdown::{ShutdownHandle, ShutdownReason},
    status_reporter::{self, StatusReporter},
    tls::TlsConfig,
    utils::create_deadline,
};
use log::{debug, error, info, warn};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{mpsc, Mutex},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

pub const METRICS_EMISSION_PERIOD: Duration = Duration::from_secs(60);

// Max time to wait for the NFS client's first byte after we accept a reconnect. A connection that
// is accepted but never sends data would otherwise block peek() forever and wedge the mount; on
// timeout we drop it and return to accept().
pub const PEEK_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(2);

pub const AWSFILE_CHANNEL_INIT_MINOR_VERSION: u32 = 2;

pub const DEFAULT_SCALE_UP_BACKOFF: Duration = Duration::from_secs(300);

// Reconnect backoff: bounds the failed-reconnect loop so an unreachable EFS can't spin
// it at hundreds of iterations/sec. First failure waits the base only.
pub const DEFAULT_RECONNECT_BACKOFF_BASE: Duration = Duration::from_secs(1);
pub const DEFAULT_RECONNECT_BACKOFF_CAP: Duration = Duration::from_secs(60);

// An incarnation that ends sooner than this counts as a failed connect, so a connection that is
// accepted and then immediately fails still backs off.
pub const MIN_HEALTHY_INCARNATION: Duration = Duration::from_secs(10);

/// `base * 2^failures`, capped. `failures` is the count before the current attempt.
fn reconnect_backoff_ceiling(failures: u32) -> Duration {
    let base = DEFAULT_RECONNECT_BACKOFF_BASE;
    let cap = DEFAULT_RECONNECT_BACKOFF_CAP;
    // Saturating shift so a large count can't overflow.
    match base.checked_mul(1u32.checked_shl(failures).unwrap_or(u32::MAX)) {
        Some(d) if d < cap => d,
        _ => cap,
    }
}

/// Run `verifier` off the async worker. Rejects if the listen address cannot be
/// read or the verifier task fails.
async fn verify_peer(
    verifier: fn(std::net::SocketAddr, std::net::SocketAddr) -> crate::peer_owner::PeerVerdict,
    peer: std::net::SocketAddr,
    listen: std::io::Result<std::net::SocketAddr>,
) -> crate::peer_owner::PeerVerdict {
    let listen = match listen {
        Ok(addr) => addr,
        Err(e) => {
            return crate::peer_owner::PeerVerdict::Reject(format!(
                "cannot read the proxy listen address: {e}"
            ))
        }
    };
    tokio::task::spawn_blocking(move || verifier(peer, listen))
        .await
        .unwrap_or_else(|e| {
            crate::peer_owner::PeerVerdict::Reject(format!("peer-owner check task failed: {e}"))
        })
}

/// Equal jitter over `reconnect_backoff_ceiling`: uniform in [ceiling/2, ceiling]. Clients that
/// failed in the same second (e.g. throttled CreateMountSession) otherwise retry in lockstep.
fn reconnect_backoff(failures: u32) -> Duration {
    use rand::Rng;
    let ceiling = reconnect_backoff_ceiling(failures);
    rand::thread_rng().gen_range(ceiling / 2..=ceiling)
}

pub const DEFAULT_SCALE_UP_CONFIG: ScaleUpConfig = ScaleUpConfig {
    max_multiplexed_connections: 5,
    scale_up_bytes_per_sec_threshold: 300 * 1024 * 1024,
    scale_up_threshold_breached_duration_sec: 1,
    scale_up_lookback_window_size_sec: 1,
};

#[derive(Debug)]
pub enum Event<S> {
    ProxyUpdate(PerformanceStats),
    ConnectionSuccess(Option<PartitionId>, Vec<S>, ScaleUpConfig),
    ConnectionFail(Option<ScaleUpConfig>),
    /// A live handoff ended, committed or not.
    HandoffEnded(HandoffReport),
}

enum EventResult<S> {
    Restart((Option<PartitionId>, Vec<S>, Option<ScaleUpConfig>)),
    Ok,
}

/// Result of the proxy status loop, used to communicate back to the outer incarnation loop.
pub(crate) enum StatusLoopResult<S> {
    /// The proxy should restart with pre-established connections.
    RestartWithConnections((Option<PartitionId>, Vec<S>, Option<ScaleUpConfig>)),
    /// The proxy status loop exited normally (shutdown or error).
    Break,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ConnectionSearchState {
    SearchingAdditional(Option<PartitionId>),
    Stop(Instant),
    Idle,
}

pub(crate) struct IncarnationState<S: ProxyStream> {
    pub proxy_id: ProxyIdentifier,
    pub last_proxy_update: Option<(Instant, PerformanceStats)>,
    pub partition_id: Option<PartitionId>,
    connection_state: ConnectionSearchState,
    pub num_connections: u16,
    events_tx: mpsc::Sender<Event<S>>,
    // The identity the scale-up in progress binds its connections as. A live handoff changes
    // `proxy_id`, after which those connections belong to a binding no longer in use.
    scale_up_proxy_id: Option<ProxyIdentifier>,
}

impl<S: ProxyStream> IncarnationState<S> {
    fn new(
        proxy_id: ProxyIdentifier,
        partition_id: Option<PartitionId>,
        events_tx: mpsc::Sender<Event<S>>,
        num_connections: u16,
    ) -> Self {
        Self {
            proxy_id,
            last_proxy_update: None,
            partition_id,
            connection_state: ConnectionSearchState::Idle,
            num_connections,
            events_tx,
            scale_up_proxy_id: None,
        }
    }
}

pub struct Controller<S: ProxyStream> {
    pub listener: TcpListener,
    pub partition_finder: Arc<dyn PartitionFinder<S> + Sync + Send>,
    pub proxy_id: ProxyIdentifier,
    pub scale_up_attempt_count: u64,
    pub restart_count: u64,
    pub scale_up_config: ScaleUpConfig,
    pub status_reporter: StatusReporter,
    pub proxy_config: ProxyConfig,
    pub cw_publisher: Option<Arc<dyn CloudWatchClient>>,
    // Reachability emission rate limiting: emit only on a value change or once per
    // period, instead of once per reconnect attempt.
    pub last_reachability_emitted: Option<bool>,
    pub last_reachability_emit_at: Option<Instant>,
    pub reachability_emit_period: Duration,
    // Consecutive failed connects, driving reconnect_backoff.
    pub consecutive_connect_failures: u32,
    // Incarnations in a row whose HELLO(SOURCE) got no reply. At MAX_UNANSWERED_HELLOS,
    // incarnations say no HELLO until efs-proxy restarts.
    pub unanswered_hellos: u32,
    // Set once an upstream connection is established; arms max_reconnect_attempts.
    pub has_connected: bool,
    // Decides whether a loopback peer is the kernel NFS client.
    pub peer_verifier:
        fn(std::net::SocketAddr, std::net::SocketAddr) -> crate::peer_owner::PeerVerdict,
}

impl<S: ProxyStream> Controller<S> {
    pub async fn new(
        listen_addr: &str,
        proxy_config: ProxyConfig,
        partition_finder: Arc<impl PartitionFinder<S> + Sync + Send + 'static>,
        status_reporter: StatusReporter,
        cw_publisher: Option<Arc<dyn CloudWatchClient>>,
    ) -> Self {
        let Ok(listener) = TcpListener::bind(listen_addr).await else {
            panic!("Failed to bind {}", listen_addr);
        };
        Self::with_listener(
            listener,
            proxy_config,
            partition_finder,
            status_reporter,
            cw_publisher,
        )
    }

    /// Build a controller around a listener the caller already holds, such as a
    /// socket inherited from the mount helper (see `inherited_listener`).
    pub fn with_listener(
        listener: TcpListener,
        proxy_config: ProxyConfig,
        partition_finder: Arc<impl PartitionFinder<S> + Sync + Send + 'static>,
        status_reporter: StatusReporter,
        cw_publisher: Option<Arc<dyn CloudWatchClient>>,
    ) -> Self {
        Self {
            listener,
            partition_finder,
            proxy_id: ProxyIdentifier::new(),
            scale_up_attempt_count: 0,
            restart_count: 0,
            scale_up_config: DEFAULT_SCALE_UP_CONFIG,
            status_reporter,
            proxy_config,
            cw_publisher,
            last_reachability_emitted: None,
            last_reachability_emit_at: None,
            reachability_emit_period: METRICS_EMISSION_PERIOD,
            consecutive_connect_failures: 0,
            unanswered_hellos: 0,
            has_connected: false,
            peer_verifier: crate::peer_owner::verify_loopback_peer,
        }
    }

    pub async fn run<T: RpcClient, V: S3ClientBuilder>(
        mut self,
        token: CancellationToken,
        rpc_client: T,
        s3_client_builder: V,
        tls_config: Option<Arc<Mutex<TlsConfig>>>,
    ) -> Option<ShutdownReason> {
        let mut ready_connections = None;

        // Main Proxy incarnation management loop
        loop {
            info!("Starting new incarnation of proxy");
            let (mut nfs_client, peer_addr) = match self.listener.accept().await {
                Ok((client, socket_addr)) => {
                    self.proxy_id.increment();
                    info!(
                        "Accepted new connection {:?}, {:?} ",
                        socket_addr, self.proxy_id
                    );
                    // Loopback to the kernel NFS client — liveness is the NFS client's timeo/retrans job.
                    (configure_stream(client, false), socket_addr)
                }
                Err(e) => {
                    error!("Failed to establish connection to NFS client. {e}");
                    continue;
                }
            };

            let peek_result =
                tokio::time::timeout(PEEK_FIRST_BYTE_TIMEOUT, nfs_client.peek(&mut [0; 1])).await;
            match peek_result {
                Ok(Ok(0)) => {
                    // efs-utils performs a test in which it checks if a connection to the proxy
                    // port can be established. This connection is never used and is immediately
                    // closed. When this behavior is detected, this loop should be restarted so
                    // that another connection to the port can be established.
                    debug!("Connection to nfs client was closed before any data was sent to the proxy. This is expected. Restarting controller");
                    continue;
                }
                Ok(Err(e)) => {
                    error!("Failed to check if data was sent by the NFS client. {}", e);
                    return Some(ShutdownReason::UnexpectedError);
                }
                Err(_elapsed) => {
                    // The accepted connection sent no data within the timeout. A silent
                    // connection (e.g. a non-NFS local process that connected to the loopback
                    // listen port) would otherwise block here indefinitely and wedge the mount.
                    warn!(
                        "Accepted connection sent no data within {:?}; dropping it and re-accepting",
                        PEEK_FIRST_BYTE_TIMEOUT
                    );
                    // Explicitly close the idle socket (sends FIN) before returning to accept().
                    drop(nfs_client);
                    continue;
                }
                Ok(Ok(_)) => {
                    // The NFS client sent data; proceed to establish the upstream connection.
                }
            }

            // With `peer_owner_check`, admit only the kernel NFS client before forwarding any
            // data: a trusted peer address, or a peer that passes the loopback peer check.
            let trusted = self
                .proxy_config
                .nested_config
                .trusted_peer_addrs
                .contains(&peer_addr.ip());
            if self.proxy_config.nested_config.peer_owner_check && !trusted {
                let verdict =
                    verify_peer(self.peer_verifier, peer_addr, self.listener.local_addr()).await;
                if let crate::peer_owner::PeerVerdict::Reject(why) = verdict {
                    warn!("Rejecting connection on the loopback port from {peer_addr}: {why}");
                    drop(nfs_client);
                    continue;
                }
            }

            // Set init_deadline to be 1 second less than the `proxy_init_timeout_sec`, as we
            // expect this proxy to be killed if the initial NFS mount did not succeed when the full
            // `proxy_init_timeout_sec` has elapsed.
            // Set after accept so the timeout budget is not consumed by time spent waiting for
            // the NFS client to reconnect.
            let init_deadline = create_deadline(Duration::from_secs(
                self.proxy_config
                    .nested_config
                    .proxy_init_timeout_sec
                    .saturating_sub(1),
            ));

            // Create Status Notifications channel, to be used by Proxy's status_reporter for notifying controller about Proxy status
            let (status_events_tx, mut status_events_rx) = mpsc::channel(1024);
            let (shutdown, mut waiter) = ShutdownHandle::new(token.child_token());

            let used_reused_connections = ready_connections.is_some();
            let (partition_id, mut partition_servers, scale_up_config) = match ready_connections {
                Some(connections) => {
                    ready_connections = None;
                    connections
                }
                None => {
                    let result = if self.proxy_config.nested_config.endpoint_mode == ENDPOINT_MODE {
                        if let Some(config) = &tls_config {
                            self.connect_endpoint_with_retry(config, &token, init_deadline)
                                .await
                        } else {
                            panic!("Missing TLS configuration in endpoint mode");
                        }
                    } else {
                        self.partition_finder
                            .establish_connection(init_deadline, self.proxy_id)
                            .await
                    };

                    // Cloned: emit_nfs_reachability borrows self mutably.
                    let fs_id = self.proxy_config.nested_config.fs_id.clone();
                    self.emit_nfs_reachability(result.is_ok(), &fs_id).await;

                    match result {
                        Ok((s, partition_id, scale_up_config)) => {
                            self.has_connected = true;
                            (partition_id, vec![s], scale_up_config)
                        }
                        Err(e) => {
                            if let Some(rejection) = Self::call_rejection(&e) {
                                self.reject_nfs_client(&mut nfs_client, rejection, init_deadline)
                                    .await;
                            }
                            // Back off before retrying, else an unreachable EFS spins the loop.
                            let backoff = reconnect_backoff(self.consecutive_connect_failures);
                            self.consecutive_connect_failures =
                                self.consecutive_connect_failures.saturating_add(1);
                            warn!(
                                "conn={} event=all_endpoints_unreachable fsId={} Failed to establish an initial connection to EFS. Error: {e}. \
                                 Backing off {backoff:?} (consecutive failures: {})",
                                self.partition_finder.conn_id().await,
                                self.proxy_config.nested_config.fs_id,
                                self.consecutive_connect_failures
                            );
                            if self.reconnect_attempts_exhausted() {
                                return Some(self.exit_reconnect_attempts_exhausted().await);
                            }
                            // Race the backoff against shutdown so a cancel isn't blocked by it.
                            tokio::select! {
                                _ = tokio::time::sleep(backoff) => continue,
                                _ = token.cancelled() => return None,
                            }
                        }
                    }
                }
            };

            match partition_id {
                Some(id) => debug!("Established initial connection with PartitionId: {id:?}"),
                None => debug!("Established initial connection without a PartitionId"),
            }

            // Skip channel init if read bypass is not requested
            let channel_configs = if self.proxy_config.nested_config.read_bypass_config.requested {
                vec![ChannelConfigArgs::AWSFILE_READ_BYPASS_V2(
                    AwsFileReadBypassConfigArgsV2 {
                        enabled: self.proxy_config.nested_config.read_bypass_config.enabled,
                        efs_utils_version: self
                            .proxy_config
                            .nested_config
                            .efs_utils_version
                            .as_bytes()
                            .to_vec(),
                    },
                )]
            } else {
                Vec::new()
            };
            let channel_init_config = if channel_configs.is_empty() {
                ChannelInitConfig::default()
            } else {
                let channel_init_args = AwsFileChannelInitArgs {
                    minor_version: AWSFILE_CHANNEL_INIT_MINOR_VERSION,
                    configs: channel_configs.clone(),
                };

                match rpc_client
                    .channel_init(
                        init_deadline,
                        &channel_init_args,
                        partition_servers
                            .get_mut(0)
                            .expect("No awsfile server connections exist"),
                    )
                    .await
                {
                    Ok(config) => {
                        debug!("ChannelInitConfig: {:#?}", config);
                        config
                    }
                    Err(e) => {
                        warn!("{e}");
                        if used_reused_connections && matches!(&e, RpcError::ChannelInitTimeout) {
                            warn!("channel_init timed out on reused connections, restarting with fresh connections");
                            ready_connections = None;
                            continue;
                        }
                        ChannelInitConfig::default()
                    }
                }
            };

            self.scale_up_config = scale_up_config.unwrap_or(self.scale_up_config);
            debug!("ScaleUpConfig: {:#?}", self.scale_up_config);

            let s3_client = match channel_init_config.read_bypass_config.enabled
                && self.proxy_config.nested_config.read_bypass_config.enabled
            {
                true => {
                    let s3_bucket = channel_init_config.read_bypass_config.bucket_name.clone();
                    let s3_prefix = channel_init_config.read_bypass_config.prefix.clone();
                    s3_client_builder
                        .build(&s3_bucket, &s3_prefix, &self.proxy_config)
                        .await
                }
                false => None,
            };

            let mut state = IncarnationState::new(
                self.proxy_id,
                partition_id,
                status_events_tx.clone(),
                partition_servers.len() as u16,
            );

            // With live handoff enabled, and every negotiated channel-config arm one whose client
            // side survives a handoff, every connection says HELLO; the incarnation runs on the
            // handoff data path only if all of them can be handed off.
            let read_bypass_active = ProxyBuilder::<S>::read_bypass_active(
                &self.proxy_config,
                &channel_init_config,
                s3_client.is_some(),
            );
            let handoff_source = if self.proxy_config.nested_config.live_handoff_enabled
                && self.unanswered_hellos < live_handoff::MAX_UNANSWERED_HELLOS
                && live_handoff::may_say_hello(&channel_configs, read_bypass_active)
            {
                match live_handoff::probe_source(&mut partition_servers).await {
                    live_handoff::SourceProbe::Capable(probe) => {
                        self.unanswered_hellos = 0;
                        Some(probe)
                    }
                    live_handoff::SourceProbe::NotCapable => {
                        self.unanswered_hellos = 0;
                        None
                    }
                    live_handoff::SourceProbe::Unanswered => {
                        // As after a channel init that timed out on reused connections: the NFS
                        // client reconnects, and its next incarnation dials fresh connections.
                        self.unanswered_hellos += 1;
                        let hello_off =
                            self.unanswered_hellos >= live_handoff::MAX_UNANSWERED_HELLOS;
                        warn!(
                            "event=live_handoff_hello_unanswered unanswered={} helloOffUntilRestart={hello_off} A connection may hold part of a reply; closing it and starting again",
                            self.unanswered_hellos
                        );
                        ready_connections = None;
                        continue;
                    }
                }
            } else {
                None
            };

            let mut proxy = match handoff_source {
                None => {
                    ProxyBuilder::build_proxy(
                        nfs_client,
                        partition_servers,
                        status_events_tx,
                        shutdown.clone(),
                        self.proxy_config.clone(),
                        channel_init_config,
                        s3_client,
                    )
                    .await
                }
                Some(probe) => {
                    let source = BundleInfo {
                        proxy_id: self.proxy_id,
                        partition_id,
                        scale_up_config: Some(self.scale_up_config),
                        server_id: probe.server_id,
                        state_format_versions: probe.state_format_versions,
                        target: self.partition_finder.current_target().await,
                    };
                    let proxy = ProxyBuilder::build_handoff_proxy(
                        nfs_client,
                        partition_servers,
                        status_events_tx.clone(),
                        shutdown.clone(),
                        self.proxy_config.clone(),
                        channel_init_config,
                        s3_client,
                        source,
                    )
                    .await;
                    if let Some(runtime) = proxy.handoff() {
                        live_handoff::spawn_coordinator(
                            runtime.clone(),
                            self.partition_finder.clone(),
                            self.proxy_config.clone(),
                            status_events_tx,
                        );
                    }
                    proxy
                }
            };

            let incarnation_start = Instant::now();
            let status_loop_result = self
                .run_proxy_status_loop(
                    &mut proxy,
                    &mut state,
                    &mut status_events_rx,
                    shutdown.clone(),
                    METRICS_EMISSION_PERIOD,
                )
                .await;

            // A handoff that ended this incarnation may have bound identities after the status
            // loop stopped listening for its HandoffEnded event.
            if let Some(bound) = proxy.handoff().and_then(|h| h.board.highest_bound()) {
                self.skip_incarnations_up_to(bound);
            }
            let handed_over = match status_loop_result {
                StatusLoopResult::RestartWithConnections(connections) => {
                    ready_connections = Some(connections);
                    shutdown.exit(Some(ShutdownReason::NeedsRestart)).await;
                    true
                }
                StatusLoopResult::Break => false,
            };
            let backoff = self.on_incarnation_end(incarnation_start.elapsed(), handed_over);

            if let Some(count) = self.restart_count.checked_add(1) {
                self.restart_count = count;
            }
            // The old status loop has exited; publish the bumped restart count
            // so waiters can synchronize on the restart before the next accept().
            self.status_reporter.publish_restart(self.restart_count);
            info!(
                "Proxy incarnation restarted, restart_count={}",
                self.restart_count
            );

            // Ensure that connection(s) to EFS is closed. If we can't successfully stop the proxy,
            // then exit from this process and allow the watchdog to restart the efs-proxy program.
            //
            if let Err(e) = proxy.shutdown().await {
                error!("Proxy shutdown failed. {}", e);
                return Some(ShutdownReason::UnexpectedError);
            };

            let shutdown_reason = waiter.recv().await;
            match shutdown_reason {
                Some(ShutdownReason::NeedsRestart) => {
                    debug!("Proxy restarting with ShutdownReason::NeedsRestart")
                }
                Some(ShutdownReason::Unmount) => {
                    debug!("Proxy restarting with ShutdownReason::Unmount")
                }
                reason => return reason,
            }

            if backoff.is_some() && self.reconnect_attempts_exhausted() {
                return Some(self.exit_reconnect_attempts_exhausted().await);
            }

            if let Some(backoff) = backoff {
                let conn = self.partition_finder.conn_id().await;
                let fs_id = &self.proxy_config.nested_config.fs_id;
                let failures = self.consecutive_connect_failures;
                if backoff.is_zero() {
                    info!(
                        "conn={conn} event=incarnation_short_lived fsId={fs_id} Incarnation ended within {MIN_HEALTHY_INCARNATION:?}. \
                         Reconnecting immediately (consecutive failures: {failures})"
                    );
                } else {
                    warn!(
                        "conn={conn} event=incarnation_short_lived fsId={fs_id} Incarnation ended within {MIN_HEALTHY_INCARNATION:?}. \
                         Backing off {backoff:?} (consecutive failures: {failures})"
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = token.cancelled() => return None,
                    }
                }
            }
        }
    }

    /// Keeps a reconnect from reusing an incarnation value a live handoff has bound.
    fn skip_incarnations_up_to(&mut self, bound: ProxyIdentifier) {
        if bound.uuid == self.proxy_id.uuid && bound.incarnation > self.proxy_id.incarnation {
            self.proxy_id = bound;
        }
    }

    /// True once `max_reconnect_attempts` is set, the proxy has connected upstream, and that many
    /// consecutive connects have failed since. Initial establishment never exhausts it.
    fn reconnect_attempts_exhausted(&self) -> bool {
        let limit = self.proxy_config.nested_config.max_reconnect_attempts;
        self.has_connected && limit > 0 && u64::from(self.consecutive_connect_failures) >= limit
    }

    async fn exit_reconnect_attempts_exhausted(&self) -> ShutdownReason {
        error!(
            "conn={} event=reconnect_attempts_exhausted fsId={} Exiting after {} consecutive failed reconnects",
            self.partition_finder.conn_id().await,
            self.proxy_config.nested_config.fs_id,
            self.consecutive_connect_failures
        );
        ShutdownReason::ReconnectAttemptsExhausted
    }

    /// Counts a short-lived incarnation as a failed connect and returns the backoff before the
    /// next accept; `None` if it wasn't a failure. A single short incarnation (e.g. a one-off
    /// reset) gets a zero backoff; only repeated ones wait.
    fn on_incarnation_end(&mut self, lived: Duration, handed_over: bool) -> Option<Duration> {
        if lived >= MIN_HEALTHY_INCARNATION {
            self.consecutive_connect_failures = 0;
            return None;
        }
        if handed_over {
            return None;
        }
        let failures = self.consecutive_connect_failures;
        self.consecutive_connect_failures = failures.saturating_add(1);
        Some(match failures {
            0 => Duration::ZERO,
            n => reconnect_backoff(n - 1),
        })
    }

    pub(crate) async fn run_proxy_status_loop(
        &mut self,
        proxy: &mut Proxy<S>,
        state: &mut IncarnationState<S>,
        status_events_rx: &mut mpsc::Receiver<Event<S>>,
        shutdown: ShutdownHandle,
        metrics_emission_period: Duration,
    ) -> StatusLoopResult<S> {
        let mut metrics_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + metrics_emission_period,
            metrics_emission_period,
        );
        loop {
            let mut err = Ok(());
            tokio::select! {
                _ = metrics_interval.tick() => {
                    // Cloned: emit_nfs_reachability borrows self mutably.
                    let fs_id = self.proxy_config.nested_config.fs_id.clone();
                    self.emit_nfs_reachability(true, &fs_id).await;
                }
                // A closed request channel means no requester is left (the proxy is shutting
                // down), so it disables this branch instead of being answered.
                Ok(()) = self.status_reporter.await_report_request() => {
                    let report = status_reporter::Report {
                        proxy_id: state.proxy_id,
                        partition_id: state.partition_id,
                        connection_state: state.connection_state.clone(),
                        num_connections: state.num_connections as usize,
                        last_proxy_update: state.last_proxy_update,
                        scale_up_attempt_count: self.scale_up_attempt_count,
                        restart_count: self.restart_count
                    };
                    self.status_reporter.publish_status(report).await;
                }
                event = status_events_rx.recv() => {
                    if let Some(next_event) = event {
                        match self.handle_event(next_event, proxy, state, shutdown.clone()).await {
                            Ok(EventResult::Restart(connections)) => {
                                debug!("Restarting proxy to use multiple connections");
                                return StatusLoopResult::RestartWithConnections(connections);
                            },
                            Ok(EventResult::Ok) => continue,
                            Err(e) => err = Err(e),
                        };
                    } else {
                        err = Err("All senders have closed");
                    }
                }
                _ = shutdown.cancellation_token.cancelled() => {
                    debug!("Controller exiting due to child exit");
                    break;
                }
                _ = self.listener.accept() => {
                    warn!("Unexpected connection, ignoring")
                }
            }
            if let Err(e) = err {
                info!("Starting proxy restart due to {}", e);
                break;
            }
        }
        StatusLoopResult::Break
    }

    fn should_scale_up(&self, state: &mut IncarnationState<S>, stats: PerformanceStats) -> bool {
        if let ConnectionSearchState::Stop(last_failure) = state.connection_state {
            if Instant::now().duration_since(last_failure) > DEFAULT_SCALE_UP_BACKOFF {
                state.connection_state = ConnectionSearchState::Idle;
            }
        }

        state.num_connections == 1
            && state.connection_state == ConnectionSearchState::Idle
            && stats.get_total_throughput_per_second()
                >= self.scale_up_config.scale_up_bytes_per_sec_threshold as u64
    }

    async fn handle_event(
        &mut self,
        event: Event<S>,
        proxy: &mut Proxy<S>,
        state: &mut IncarnationState<S>,
        shutdown_handle: ShutdownHandle,
    ) -> Result<EventResult<S>, &str> {
        match event {
            Event::ProxyUpdate(stats) => {
                info!("Proxy performance: {:?}", stats);

                if !proxy.handoff_in_progress() && self.should_scale_up(state, stats) {
                    info!("Searching for a new connection");
                    if let Some(count) = self.scale_up_attempt_count.checked_add(1) {
                        self.scale_up_attempt_count = count;
                    }

                    state.connection_state =
                        ConnectionSearchState::SearchingAdditional(state.partition_id);
                    state.scale_up_proxy_id = Some(state.proxy_id);
                    self.partition_finder
                        .scale_up_connection(
                            state.proxy_id,
                            state.partition_id,
                            state.events_tx.clone(),
                            shutdown_handle,
                        )
                        .await;
                }
            }
            Event::ConnectionSuccess(id, streams, scale_up_config) => {
                info!("Established new TCP connection to {:?}", id);
                let bound_as = state.scale_up_proxy_id.take();
                let moved = bound_as.is_some_and(|p| p != state.proxy_id)
                    || proxy.handoff_in_progress()
                    || proxy
                        .handoff()
                        .is_some_and(|h| h.board.active_proxy_id() != bound_as);
                if moved {
                    // A live handoff moved this mount to another server while the search ran,
                    // or is moving it now: these connections do not belong to it.
                    info!(
                        "Dropping {} new connections bound before a live handoff",
                        streams.len()
                    );
                    drop(streams);
                    state.connection_state = ConnectionSearchState::Idle;
                    return Ok(EventResult::Ok);
                }
                if state.partition_id == id {
                    assert_eq!(
                        (self.scale_up_config.max_multiplexed_connections - 1) as usize,
                        streams.len()
                    );
                    match proxy.handoff() {
                        Some(handoff) => {
                            handoff.add_scale_up_streams(state.proxy_id, streams).await
                        }
                        None => {
                            for stream in streams {
                                ProxyBuilder::add_connection(proxy, stream).await;
                            }
                        }
                    }
                } else {
                    assert_eq!(
                        self.scale_up_config.max_multiplexed_connections as usize,
                        streams.len()
                    );
                    assert!(id.is_some());
                    assert_ne!(state.partition_id, id);

                    return Ok(EventResult::Restart((id, streams, Some(scale_up_config))));
                }
                state.num_connections = self.scale_up_config.max_multiplexed_connections as u16;
                state.connection_state = ConnectionSearchState::Idle;
                self.scale_up_config = scale_up_config;
            }
            Event::ConnectionFail(scale_up_config) => {
                state.scale_up_proxy_id = None;
                state.connection_state = ConnectionSearchState::Stop(Instant::now());
                self.scale_up_config = scale_up_config.unwrap_or(self.scale_up_config);
                info!("Connection failed");
            }
            Event::HandoffEnded(outcome) => {
                self.skip_incarnations_up_to(outcome.last_incarnation);
                if let Some(commit) = outcome.committed {
                    info!(
                        "Live handoff committed; now bound as incarnation {}",
                        commit.proxy_id.incarnation
                    );
                    state.proxy_id = commit.proxy_id;
                    state.partition_id = commit.partition_id;
                    state.num_connections = 1;
                    state.connection_state = ConnectionSearchState::Idle;
                    self.scale_up_config = commit.scale_up_config.unwrap_or(self.scale_up_config);
                }
            }
        }
        debug!("ScaleUpConfig: {:#?}", self.scale_up_config);
        Ok(EventResult::Ok)
    }

    async fn emit_nfs_reachability(&mut self, is_reachable: bool, fs_id: &str) {
        // Emit only on a value change (transition) or once per period (heartbeat), not on
        // every reconnect attempt, to avoid exhausting the account's CloudWatch quota.
        let now = Instant::now();
        let changed = self.last_reachability_emitted != Some(is_reachable);
        let heartbeat_due = self
            .last_reachability_emit_at
            .map(|last| now.duration_since(last) >= self.reachability_emit_period)
            .unwrap_or(true);
        if !changed && !heartbeat_due {
            return;
        }
        self.last_reachability_emitted = Some(is_reachable);
        self.last_reachability_emit_at = Some(now);

        if let Some(publisher) = &self.cw_publisher {
            let (level, message) = if is_reachable {
                (
                    LogLevel::Info,
                    format!("NFS connection to EFS is established: fs_id='{}'", fs_id),
                )
            } else {
                (
                    // We use Warn level since these logs might be emitted during reconnections
                    // (scale up / scale down, EFS-side load balancing etc), which is not a real reachibility error
                    LogLevel::Warn,
                    format!(
                        "Failed to establish NFS connection to EFS: fs_id='{}'",
                        fs_id
                    ),
                )
            };
            publisher.emit_log(level, &message);
            publisher.publish_nfs_reachability(is_reachable, fs_id);
        }
    }

    /// The RPC error that tells the kernel why the mount failed, for connect errors where
    /// retrying cannot help. Other errors close the connection and the kernel reconnects.
    pub(crate) fn call_rejection(error: &ConnectError) -> Option<CallRejection> {
        match error {
            ConnectError::AccessDenied => Some(CallRejection::AuthError),
            _ => None,
        }
    }

    /// Fails the pending NFS call with an RPC error, so the mount fails right away instead of
    /// hanging until it times out.
    async fn reject_nfs_client(
        &self,
        nfs_client: &mut dyn ProxyStream,
        rejection: CallRejection,
        deadline: Instant,
    ) {
        let fs_id = &self.proxy_config.nested_config.fs_id;
        match tokio::time::timeout_at(deadline, reject_call(nfs_client, rejection)).await {
            Ok(Ok(())) => {
                info!("conn=unknown event=nfs_call_rejected fsId={fs_id} rejection={rejection:?}")
            }
            Ok(Err(e)) => warn!(
                "conn=unknown event=nfs_call_reject_failed fsId={fs_id} rejection={rejection:?} error={e}"
            ),
            Err(_) => warn!(
                "conn=unknown event=nfs_call_reject_timed_out fsId={fs_id} rejection={rejection:?}"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aws::s3_client::S3ClientStandardBuilder,
        awsfile_rpc::AwsFileRpcClient,
        config::channel_init_config::ChannelInitConfig,
        proxy_builder::ProxyBuilder,
        status_reporter::create_status_channel,
        test_utils::{
            create_nfs_null_call, make_test_controller, MockCloudWatchClient, MockPartitionFinder,
        },
    };
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    async fn create_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn new_binds_listen_addr() {
        let free_addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let (_status_requester, status_reporter) = create_status_channel();

        let controller = Controller::<TcpStream>::new(
            &free_addr.to_string(),
            ProxyConfig::default(),
            Arc::new(MockPartitionFinder),
            status_reporter,
            None,
        )
        .await;

        assert_eq!(free_addr, controller.listener.local_addr().unwrap());
        assert_eq!(0, controller.restart_count);
        assert_eq!(DEFAULT_SCALE_UP_CONFIG, controller.scale_up_config);
    }

    #[tokio::test]
    #[should_panic(expected = "Failed to bind")]
    async fn new_panics_when_listen_addr_is_in_use() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_status_requester, status_reporter) = create_status_channel();

        Controller::<TcpStream>::new(
            &taken.local_addr().unwrap().to_string(),
            ProxyConfig::default(),
            Arc::new(MockPartitionFinder),
            status_reporter,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn with_listener_serves_the_given_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_status_requester, status_reporter) = create_status_channel();
        let publisher: Arc<dyn CloudWatchClient> = Arc::new(MockCloudWatchClient::new());

        let controller = Controller::<TcpStream>::with_listener(
            listener,
            ProxyConfig::default(),
            Arc::new(MockPartitionFinder),
            status_reporter,
            Some(publisher),
        );

        assert_eq!(addr, controller.listener.local_addr().unwrap());
        assert!(controller.cw_publisher.is_some());
        assert_eq!(0, controller.consecutive_connect_failures);
        let _client = TcpStream::connect(addr).await.unwrap();
        controller.listener.accept().await.unwrap();
    }

    #[tokio::test]
    #[should_panic(expected = "Missing TLS configuration in endpoint mode")]
    async fn endpoint_run_panics_without_tls_config() {
        let (_status_requester, status_reporter) = create_status_channel();
        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.endpoint_mode = ENDPOINT_MODE.to_string();
        let mut controller = Controller::<TcpStream>::new(
            "127.0.0.1:0",
            proxy_config,
            Arc::new(MockPartitionFinder),
            status_reporter,
            None,
        )
        .await;
        // The test client is not the kernel NFS client, so admit it.
        controller.peer_verifier = |_, _| crate::peer_owner::PeerVerdict::Admit;
        let listen_addr = controller.listener.local_addr().unwrap();

        tokio::spawn(async move {
            let mut client = TcpStream::connect(listen_addr).await.unwrap();
            client.write_all(&[1]).await.unwrap();
            std::future::pending::<()>().await;
        });

        controller
            .run(
                CancellationToken::new(),
                AwsFileRpcClient,
                S3ClientStandardBuilder,
                None,
            )
            .await;
    }

    #[tokio::test]
    async fn test_status_loop_emits_nfs_reachability_every_minute() {
        let mock_publisher = Arc::new(MockCloudWatchClient::new());
        let (_status_requester, status_reporter) = create_status_channel();

        let controller_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.fs_id = "fs-test123".to_string();

        let mut controller = Controller::<TcpStream> {
            listener: controller_listener,
            partition_finder: Arc::new(MockPartitionFinder),
            proxy_id: ProxyIdentifier::new(),
            scale_up_attempt_count: 0,
            restart_count: 0,
            scale_up_config: DEFAULT_SCALE_UP_CONFIG,
            status_reporter,
            proxy_config: proxy_config.clone(),
            cw_publisher: Some(mock_publisher.clone()),
            last_reachability_emitted: None,
            last_reachability_emit_at: None,
            // Smaller than the 10s status-loop tick so every tick clears the dedupe window.
            reachability_emit_period: Duration::from_secs(1),
            consecutive_connect_failures: 0,
            unanswered_hellos: 0,
            has_connected: false,
            peer_verifier: |_, _| crate::peer_owner::PeerVerdict::Admit,
        };

        // Build a minimal proxy
        let (nfs_client, _nfs_server) = create_tcp_pair().await;
        let (_efs_client, efs_server) = create_tcp_pair().await;
        let (events_tx, mut events_rx) = mpsc::channel(1024);
        let token = CancellationToken::new();
        let (shutdown, _waiter) = ShutdownHandle::new(token.clone());

        let mut proxy = ProxyBuilder::<TcpStream>::build_proxy(
            nfs_client,
            vec![efs_server],
            events_tx.clone(),
            shutdown.clone(),
            proxy_config,
            ChannelInitConfig::default(),
            None,
        )
        .await;

        let mut state = IncarnationState::new(ProxyIdentifier::new(), None, events_tx, 1);

        let period_secs = 10;
        let publisher_clone = mock_publisher.clone();
        let cancel_token = token.clone();

        tokio::time::pause();

        let handle = tokio::spawn(async move {
            controller
                .run_proxy_status_loop(
                    &mut proxy,
                    &mut state,
                    &mut events_rx,
                    shutdown,
                    Duration::from_secs(period_secs),
                )
                .await;
            proxy
        });

        // Let the spawned task start polling
        tokio::task::yield_now().await;

        // First tick
        tokio::time::advance(Duration::from_secs(period_secs)).await;
        for _ in 0..10 {
            tokio::time::advance(Duration::from_millis(10)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(publisher_clone.nfs_reachability_call_count(), 1);

        // Second tick
        tokio::time::advance(Duration::from_secs(period_secs)).await;
        for _ in 0..10 {
            tokio::time::advance(Duration::from_millis(10)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(publisher_clone.nfs_reachability_call_count(), 2);

        // Third tick
        tokio::time::advance(Duration::from_secs(period_secs)).await;
        for _ in 0..10 {
            tokio::time::advance(Duration::from_millis(10)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(publisher_clone.nfs_reachability_call_count(), 3);

        cancel_token.cancel();
        tokio::time::resume();

        let proxy = handle.await.unwrap();
        let _ = proxy.shutdown().await;
    }

    // make_test_controller drops the StatusRequester, as main() does on SIGTERM.
    #[tokio::test]
    async fn test_status_loop_ends_cleanly_after_requester_dropped() {
        let mut controller = make_test_controller(
            Arc::new(MockCloudWatchClient::new()),
            METRICS_EMISSION_PERIOD,
        )
        .await;
        let proxy_config = controller.proxy_config.clone();

        let (nfs_client, _nfs_server) = create_tcp_pair().await;
        let (_efs_client, efs_server) = create_tcp_pair().await;
        let (events_tx, mut events_rx) = mpsc::channel(1024);
        let token = CancellationToken::new();
        let (shutdown, _waiter) = ShutdownHandle::new(token.clone());

        let mut proxy = ProxyBuilder::<TcpStream>::build_proxy(
            nfs_client,
            vec![efs_server],
            events_tx.clone(),
            shutdown.clone(),
            proxy_config,
            ChannelInitConfig::default(),
            None,
        )
        .await;
        let mut state = IncarnationState::new(ProxyIdentifier::new(), None, events_tx, 1);

        let handle = tokio::spawn(async move {
            controller
                .run_proxy_status_loop(
                    &mut proxy,
                    &mut state,
                    &mut events_rx,
                    shutdown,
                    METRICS_EMISSION_PERIOD,
                )
                .await;
            proxy
        });

        // Give the loop a chance to see the closed request channel before the cancel.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        token.cancel();

        let proxy = tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("status loop did not end after the cancel")
            .expect("status loop panicked");
        let _ = proxy.shutdown().await;
    }

    // Repeated failures within one period collapse to a single metric + log emit.
    #[tokio::test]
    async fn test_emit_nfs_reachability_dedupes_repeated_failures() {
        tokio::time::pause();
        let publisher = Arc::new(MockCloudWatchClient::new());
        let mut controller = make_test_controller(publisher.clone(), METRICS_EMISSION_PERIOD).await;

        for _ in 0..500 {
            controller.emit_nfs_reachability(false, "fs-test123").await;
        }

        assert_eq!(publisher.nfs_reachability_call_count(), 1);
        assert_eq!(publisher.emit_log_call_count(), 1);
    }

    // A value change emits immediately, regardless of the dedupe timer.
    #[tokio::test]
    async fn test_emit_nfs_reachability_emits_on_transition() {
        tokio::time::pause();
        let publisher = Arc::new(MockCloudWatchClient::new());
        let mut controller = make_test_controller(publisher.clone(), METRICS_EMISSION_PERIOD).await;

        controller.emit_nfs_reachability(true, "fs-test123").await; // first emit
        controller.emit_nfs_reachability(true, "fs-test123").await; // deduped
        controller.emit_nfs_reachability(false, "fs-test123").await; // transition -> emit
        controller.emit_nfs_reachability(false, "fs-test123").await; // deduped
        controller.emit_nfs_reachability(true, "fs-test123").await; // transition -> emit

        assert_eq!(publisher.nfs_reachability_call_count(), 3);
        assert_eq!(publisher.emit_log_call_count(), 3);
    }

    // For an unchanged value, one heartbeat emit is allowed per period.
    #[tokio::test]
    async fn test_emit_nfs_reachability_heartbeat_after_period() {
        tokio::time::pause();
        let publisher = Arc::new(MockCloudWatchClient::new());
        let mut controller = make_test_controller(publisher.clone(), METRICS_EMISSION_PERIOD).await;

        controller.emit_nfs_reachability(false, "fs-test123").await; // emit 1 (transition)
        controller.emit_nfs_reachability(false, "fs-test123").await; // deduped
        assert_eq!(publisher.nfs_reachability_call_count(), 1);

        tokio::time::advance(METRICS_EMISSION_PERIOD).await;
        controller.emit_nfs_reachability(false, "fs-test123").await; // emit 2 (heartbeat)
        assert_eq!(publisher.nfs_reachability_call_count(), 2);
        assert_eq!(publisher.emit_log_call_count(), 2);
    }

    // Backoff grows exponentially with consecutive failures and is capped; the first failure
    // waits only the base so transient reconnects recover quickly.
    #[test]
    fn test_reconnect_backoff_grows_and_caps() {
        assert_eq!(reconnect_backoff_ceiling(0), DEFAULT_RECONNECT_BACKOFF_BASE); // 1s
        assert_eq!(reconnect_backoff_ceiling(1), Duration::from_secs(2));
        assert_eq!(reconnect_backoff_ceiling(2), Duration::from_secs(4));
        assert_eq!(reconnect_backoff_ceiling(4), Duration::from_secs(16));
        assert_eq!(reconnect_backoff_ceiling(5), Duration::from_secs(32));
        // 2^6 * 1s = 64s > 60s cap
        assert_eq!(reconnect_backoff_ceiling(6), DEFAULT_RECONNECT_BACKOFF_CAP);
        // Very large counts must saturate to the cap, not overflow/panic.
        assert_eq!(
            reconnect_backoff_ceiling(1000),
            DEFAULT_RECONNECT_BACKOFF_CAP
        );
    }

    // The jittered backoff stays within [ceiling/2, ceiling], never exceeds the cap, and
    // actually spreads (a constant `ceiling` would satisfy the bounds alone).
    #[test]
    fn test_reconnect_backoff_jitter_within_bounds() {
        for failures in [0, 3, 10, 1000] {
            let ceiling = reconnect_backoff_ceiling(failures);
            let mut min = Duration::MAX;
            let mut max = Duration::ZERO;
            for _ in 0..1000 {
                let b = reconnect_backoff(failures);
                assert!(
                    b >= ceiling / 2 && b <= ceiling,
                    "failures={failures} backoff={b:?}"
                );
                assert!(b <= DEFAULT_RECONNECT_BACKOFF_CAP);
                min = min.min(b);
                max = max.max(b);
            }
            if failures == 3 {
                // 1,000 draws from a 4 s-wide range all landing on one value would be a
                // broken RNG, not jitter.
                assert!(min < max, "failures=3 backoff did not vary: {min:?}");
            }
        }
        assert!(reconnect_backoff(0) >= Duration::from_millis(500));
    }

    // peek() reconnect-handoff tests: a connection that is accepted but never sends data is
    // dropped after PEEK_FIRST_BYTE_TIMEOUT, and the NFS client's connection is then serviced.
    use crate::test_utils::make_signaling_controller;

    fn spawn_run(
        controller: Controller<TcpStream>,
    ) -> tokio::task::JoinHandle<Option<ShutdownReason>> {
        tokio::spawn(controller.run(
            CancellationToken::new(),
            crate::awsfile_rpc::AwsFileRpcClient,
            crate::aws::s3_client::S3ClientStandardBuilder,
            None,
        ))
    }

    // An idle connection accepted first is dropped after the peek timeout, and the NFS client
    // waiting in the listen backlog is then serviced.
    #[tokio::test(start_paused = true)]
    async fn idle_connection_is_dropped_and_nfs_client_is_served() {
        let (addr, controller, mut rx) = make_signaling_controller().await;
        let _handle = spawn_run(controller);

        // Barrier: connect the idle socket and, before the peek timeout elapses, assert the
        // controller has NOT established yet. This guarantees the idle socket (not the NFS
        // client) is the one being peeked, so the test provably exercises the drop path.
        let _idle = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(PEEK_FIRST_BYTE_TIMEOUT / 2).await;
        assert!(
            rx.try_recv().is_err(),
            "controller established before the idle socket's peek timed out"
        );

        // NFS client waits in the backlog; it must be served once the idle socket is dropped.
        let mut nfs_client = TcpStream::connect(addr).await.unwrap();
        nfs_client.write_all(&[0x80, 0, 0, 0]).await.unwrap();

        let reached = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await;
        assert!(
            matches!(reached, Ok(Some(()))),
            "controller did not recover: NFS client was not served after the idle socket was dropped"
        );
    }

    // After the idle socket is dropped on timeout, a NFS client that connects afterwards is still
    // served -- i.e. dropping the idle socket returns the controller to accept().
    #[tokio::test(start_paused = true)]
    async fn nfs_client_connecting_after_idle_drop_is_served() {
        let (addr, controller, mut rx) = make_signaling_controller().await;
        let _handle = spawn_run(controller);

        let idle = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(PEEK_FIRST_BYTE_TIMEOUT + Duration::from_secs(1)).await;
        assert!(
            rx.try_recv().is_err(),
            "establish_connection reached with no data-sending client"
        );
        drop(idle);

        let mut nfs_client = TcpStream::connect(addr).await.unwrap();
        nfs_client.write_all(&[0x80, 0, 0, 0]).await.unwrap();

        let reached = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await;
        assert!(
            matches!(reached, Ok(Some(()))),
            "NFS client connecting after the idle socket was dropped was not served"
        );
    }

    // verify_peer rejects on an unreadable listen address or a failed verifier.
    #[tokio::test]
    async fn verify_peer_fails_closed() {
        use crate::peer_owner::PeerVerdict;
        let peer: std::net::SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let listen: std::net::SocketAddr = "127.0.0.1:20049".parse().unwrap();

        let admit = verify_peer(|_, _| PeerVerdict::Admit, peer, Ok(listen)).await;
        assert_eq!(admit, PeerVerdict::Admit);

        let no_addr = verify_peer(
            |_, _| PeerVerdict::Admit,
            peer,
            Err(std::io::Error::from_raw_os_error(libc::EBADF)),
        )
        .await;
        assert!(matches!(no_addr, PeerVerdict::Reject(_)));

        let panicked = verify_peer(|_, _| panic!("verifier failed"), peer, Ok(listen)).await;
        assert!(matches!(panicked, PeerVerdict::Reject(_)));
    }

    // A rejected peer is dropped and never served.
    #[tokio::test(start_paused = true)]
    async fn rejected_peer_is_not_served() {
        let (addr, mut controller, mut rx) = make_signaling_controller().await;
        controller.proxy_config.nested_config.peer_owner_check = true;
        controller.peer_verifier =
            |_, _| crate::peer_owner::PeerVerdict::Reject("test reject".to_string());
        let _handle = spawn_run(controller);

        let mut peer = TcpStream::connect(addr).await.unwrap();
        peer.write_all(&[0x80, 0, 0, 0]).await.unwrap();

        tokio::time::sleep(PEEK_FIRST_BYTE_TIMEOUT + Duration::from_secs(5)).await;
        assert!(
            rx.try_recv().is_err(),
            "a rejected peer was served: establish_connection was reached"
        );
    }

    // Without `peer_owner_check`, the verifier is not consulted.
    #[tokio::test(start_paused = true)]
    async fn peer_is_served_when_check_is_off() {
        let (addr, mut controller, mut rx) = make_signaling_controller().await;
        assert!(!controller.proxy_config.nested_config.peer_owner_check);
        controller.peer_verifier =
            |_, _| crate::peer_owner::PeerVerdict::Reject("test reject".to_string());
        let _handle = spawn_run(controller);

        let mut peer = TcpStream::connect(addr).await.unwrap();
        peer.write_all(&[0x80, 0, 0, 0]).await.unwrap();

        tokio::time::sleep(PEEK_FIRST_BYTE_TIMEOUT + Duration::from_secs(5)).await;
        assert!(
            rx.try_recv().is_ok(),
            "peer was not served with peer_owner_check off"
        );
    }

    #[tokio::test]
    async fn short_lived_incarnation_counts_as_a_failure() {
        let publisher = Arc::new(MockCloudWatchClient::new());
        let mut controller = make_test_controller(publisher, Duration::from_secs(60)).await;
        let short = Duration::from_secs(1);

        assert_eq!(
            controller.on_incarnation_end(short, false),
            Some(Duration::ZERO)
        );
        assert!(controller.on_incarnation_end(short, false).unwrap() > Duration::ZERO);
        assert_eq!(controller.consecutive_connect_failures, 2);

        assert!(controller
            .on_incarnation_end(MIN_HEALTHY_INCARNATION, false)
            .is_none());
        assert_eq!(controller.consecutive_connect_failures, 0);
    }

    // A scale-up handover is not a failure, but a long-lived one still clears the counter.
    #[tokio::test]
    async fn handover_resets_the_counter_only_if_long_lived() {
        let publisher = Arc::new(MockCloudWatchClient::new());
        let mut controller = make_test_controller(publisher, Duration::from_secs(60)).await;
        controller.consecutive_connect_failures = 2;

        assert!(controller
            .on_incarnation_end(Duration::from_secs(1), true)
            .is_none());
        assert_eq!(controller.consecutive_connect_failures, 2);

        assert!(controller
            .on_incarnation_end(MIN_HEALTHY_INCARNATION, true)
            .is_none());
        assert_eq!(controller.consecutive_connect_failures, 0);
    }

    #[tokio::test]
    async fn reconnect_attempts_are_exhausted_only_after_connecting() {
        let publisher = Arc::new(MockCloudWatchClient::new());
        let mut controller = make_test_controller(publisher, Duration::from_secs(60)).await;
        controller.consecutive_connect_failures = 3;

        // Unset: retry forever.
        controller.has_connected = true;
        assert!(!controller.reconnect_attempts_exhausted());

        controller.proxy_config.nested_config.max_reconnect_attempts = 3;
        assert!(controller.reconnect_attempts_exhausted());

        // Initial establishment never exhausts it.
        controller.has_connected = false;
        assert!(!controller.reconnect_attempts_exhausted());

        controller.has_connected = true;
        controller.consecutive_connect_failures = 2;
        assert!(!controller.reconnect_attempts_exhausted());
    }

    // Sends an NFS client's first bytes and waits for the controller to try to connect upstream.
    async fn send_nfs_client(addr: std::net::SocketAddr, rx: &mut mpsc::UnboundedReceiver<()>) {
        let mut nfs_client = TcpStream::connect(addr).await.unwrap();
        nfs_client.write_all(&[0x80, 0, 0, 0x28]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(120), rx.recv())
            .await
            .expect("controller tried to connect")
            .unwrap();
    }

    // After the proxy has connected, failed reconnects end the controller at the limit.
    #[tokio::test(start_paused = true)]
    async fn failed_reconnects_exhaust_max_reconnect_attempts() {
        let (addr, mut controller, mut rx) = make_signaling_controller().await;
        controller.proxy_config.nested_config.max_reconnect_attempts = 3;
        controller.has_connected = true;
        let handle = spawn_run(controller);

        for _ in 0..3 {
            send_nfs_client(addr, &mut rx).await;
        }

        let reason = tokio::time::timeout(Duration::from_secs(60), handle)
            .await
            .expect("controller exited")
            .unwrap();
        assert_eq!(reason, Some(ShutdownReason::ReconnectAttemptsExhausted));
    }

    // Failures before the first connection never end the controller.
    #[tokio::test(start_paused = true)]
    async fn initial_connect_failures_do_not_exhaust_max_reconnect_attempts() {
        let (addr, mut controller, mut rx) = make_signaling_controller().await;
        controller.proxy_config.nested_config.max_reconnect_attempts = 2;
        let handle = spawn_run(controller);

        for _ in 0..5 {
            send_nfs_client(addr, &mut rx).await;
        }

        assert!(!handle.is_finished());
        handle.abort();
    }

    // Connections that end within MIN_HEALTHY_INCARNATION count toward the limit, and the first
    // successful connect arms it. Real time: the incarnation ends on socket I/O.
    #[tokio::test]
    async fn short_lived_incarnations_exhaust_max_reconnect_attempts() {
        let (addr, mut controller, mut rx, mut status_requester) =
            crate::test_utils::make_signaling_controller_with(true).await;
        controller.proxy_config.nested_config.max_reconnect_attempts = 3;
        let handle = spawn_run(controller);

        let mut restarts = 0;
        for _ in 0..3 {
            send_nfs_client(addr, &mut rx).await;
            restarts = status_requester
                .wait_for_restart_above(restarts)
                .await
                .unwrap();
        }

        let reason = tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("controller exited")
            .unwrap();
        assert_eq!(reason, Some(ShutdownReason::ReconnectAttemptsExhausted));
    }

    // Each connect succeeds but the connection is already closed by the peer, so the
    // incarnation ends at once; the wait before the next connect must grow. Real time: the
    // incarnation ends on socket I/O.
    #[tokio::test]
    async fn immediately_failing_incarnations_back_off() {
        let (addr, controller, mut rx, mut status_requester) =
            crate::test_utils::make_signaling_controller_with(true).await;
        let _handle = spawn_run(controller);

        let mut attempts = Vec::new();
        let mut restarts = 0;
        for _ in 0..4 {
            let mut nfs_client = TcpStream::connect(addr).await.unwrap();
            nfs_client.write_all(&[0x80, 0, 0, 0x28]).await.unwrap();
            tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("controller connected again")
                .unwrap();
            attempts.push(Instant::now());
            restarts = status_requester
                .wait_for_restart_above(restarts)
                .await
                .unwrap();
        }

        // The first short-lived incarnation reconnects at once, the second waits [0.5s, 1s] and
        // the third [1s, 2s]; a reset counter would never wait.
        assert!(attempts[1] - attempts[0] < Duration::from_millis(500));
        assert!(attempts[3] - attempts[2] >= Duration::from_secs(1));
    }

    #[tokio::test]
    async fn reject_nfs_client_answers_the_pending_call() {
        let controller = make_test_controller(
            Arc::new(MockCloudWatchClient::new()),
            METRICS_EMISSION_PERIOD,
        )
        .await;
        let (mut kernel, mut nfs_client) = tokio::io::duplex(1024);
        kernel
            .write_all(&create_nfs_null_call(0x1234_5678))
            .await
            .unwrap();

        controller
            .reject_nfs_client(
                &mut nfs_client,
                CallRejection::AuthError,
                create_deadline(Duration::from_secs(5)),
            )
            .await;

        let reply = crate::rpc::rpc::read_rpc_bytes(&mut kernel).await.unwrap();
        let reply = onc_rpc::RpcMessage::try_from(reply.as_slice()).unwrap();
        assert_eq!(reply.xid(), 0x1234_5678);
    }

    #[tokio::test]
    async fn reject_nfs_client_returns_when_the_client_is_gone() {
        let controller = make_test_controller(
            Arc::new(MockCloudWatchClient::new()),
            METRICS_EMISSION_PERIOD,
        )
        .await;
        let (kernel, mut nfs_client) = tokio::io::duplex(1024);
        drop(kernel);

        controller
            .reject_nfs_client(
                &mut nfs_client,
                CallRejection::AuthError,
                create_deadline(Duration::from_secs(5)),
            )
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn reject_nfs_client_returns_at_the_deadline() {
        let controller = make_test_controller(
            Arc::new(MockCloudWatchClient::new()),
            METRICS_EMISSION_PERIOD,
        )
        .await;
        let (_kernel, mut nfs_client) = tokio::io::duplex(1024);

        controller
            .reject_nfs_client(
                &mut nfs_client,
                CallRejection::AuthError,
                create_deadline(Duration::from_secs(1)),
            )
            .await;
    }

    #[test]
    fn call_rejection_only_for_terminal_connect_errors() {
        assert!(matches!(
            Controller::<TcpStream>::call_rejection(&ConnectError::AccessDenied),
            Some(CallRejection::AuthError)
        ));
        for error in [
            ConnectError::Timeout,
            ConnectError::Cancelled,
            ConnectError::MaxAttemptsExceeded,
        ] {
            assert!(Controller::<TcpStream>::call_rejection(&error).is_none());
        }
    }
}
