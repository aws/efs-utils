//! Endpoint mode: CreateMountSession and endpoint selection for the controller.

use crate::{
    aws::{
        mount_session_cache::{load_cached_mount_session, persist_mount_session},
        utils::{
            create_mount_session, CreateMountSessionError, CreateMountSessionResponse,
            IpAddressFamily,
        },
    },
    awsfile_prot::ScaleUpConfig,
    awsfile_rpc::PartitionId,
    connections::ProxyStream,
    controller::Controller,
    error::ConnectError,
    tls::TlsConfig,
};
use futures::stream::{FuturesUnordered, StreamExt};
use log::{error, info, warn};
use std::{future::Future, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::Instant};
use tokio_util::sync::CancellationToken;

/// Maximum number of outward connection retries before dropping the local NFS connection
pub const ENDPOINT_MAX_RETRIES: u32 = 5;

/// Initial backoff delay for endpoint connection retries
pub const ENDPOINT_INITIAL_BACKOFF: Duration = Duration::from_millis(100);

/// Maximum backoff delay cap for endpoint connection retries
pub const ENDPOINT_MAX_BACKOFF: Duration = Duration::from_millis(500);

/// Per-attempt TCP connection timeout for endpoint connections
pub const ENDPOINT_TCP_PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);

/// How long an endpoint's IPv6 address has to connect before its IPv4 address is also
/// dialed (the Happy Eyeballs Connection Attempt Delay, RFC 8305 section 5). This bounds
/// the latency added when IPv6 is configured but does not work, and is many times the
/// in-Region round trip, so a working IPv6 path wins.
pub const ENDPOINT_CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(50);

/// Per-attempt TLS connection timeout for endpoint connections
pub const ENDPOINT_TLS_PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

impl<S: ProxyStream> Controller<S> {
    /// Returns a new mount session, or the cached one if CreateMountSession fails for a
    /// reason that retrying can fix. A denial is reported as is, so a revoked client cannot
    /// keep connecting on a cached token.
    async fn get_or_create_mount_session(
        &self,
    ) -> Result<CreateMountSessionResponse, ConnectError> {
        let error = match create_mount_session(&self.proxy_config).await {
            Ok(response) => {
                info!(
                    "conn=unknown event=create_mount_session_success fsId={} endpoints={}",
                    self.proxy_config.nested_config.fs_id,
                    response.endpoints.len()
                );
                if !self
                    .proxy_config
                    .nested_config
                    .mount_session_cache_path
                    .is_empty()
                {
                    if let Err(e) = persist_mount_session(
                        Path::new(&self.proxy_config.nested_config.mount_session_cache_path),
                        &response,
                    )
                    .await
                    {
                        warn!("Failed to persist mount session cache: {}", e);
                    }
                }
                return Ok(response);
            }
            Err(e) => {
                warn!(
                    "conn=unknown event=create_mount_session_failed fsId={} error={}",
                    self.proxy_config.nested_config.fs_id, e
                );
                e
            }
        };

        let connect_error = Self::connect_error(&error);
        if !Self::is_terminal(&connect_error)
            && !self
                .proxy_config
                .nested_config
                .mount_session_cache_path
                .is_empty()
        {
            if let Some(cached) = load_cached_mount_session(Path::new(
                &self.proxy_config.nested_config.mount_session_cache_path,
            ))
            .await
            {
                return Ok(cached);
            }
        }

        warn!(
            "conn=unknown event=no_mount_session fsId={}",
            self.proxy_config.nested_config.fs_id
        );
        Err(connect_error)
    }

    /// The connect error for a CreateMountSession failure.
    fn connect_error(error: &CreateMountSessionError) -> ConnectError {
        match error {
            CreateMountSessionError::AccessDenied(_) => ConnectError::AccessDenied,
            _ => ConnectError::Timeout,
        }
    }

    /// Whether retrying cannot change the outcome, so the kernel is told why the mount failed
    /// and a cached mount session must not be used.
    fn is_terminal(error: &ConnectError) -> bool {
        Self::call_rejection(error).is_some()
    }

    /// Attempt to connect through an endpoint with bounded retries.
    ///
    /// Holds the kernel's local NFS connection while retrying outward, so the kernel does
    /// not drive retry timing
    ///
    /// Returns the established connection on success, `AccessDenied` if the caller may not
    /// mount, or `Timeout` if all retries are exhausted.
    pub(crate) async fn connect_endpoint_with_retry(
        &self,
        tls_config: &Arc<Mutex<TlsConfig>>,
        cancellation_token: &CancellationToken,
        deadline: Instant,
    ) -> Result<(S, Option<PartitionId>, Option<ScaleUpConfig>), ConnectError> {
        let mount_session = self.get_or_create_mount_session().await?;

        for attempt in 0..=ENDPOINT_MAX_RETRIES {
            if Instant::now() >= deadline {
                warn!(
                    "conn=unknown event=endpoint_deadline_exceeded fsId={} attempt={}/{}",
                    self.proxy_config.nested_config.fs_id, attempt, ENDPOINT_MAX_RETRIES
                );
                return Err(ConnectError::Timeout);
            }

            if let Some(conn_tuple) = self
                .find_addr_and_update_tls_config_for_endpoint(&mount_session, tls_config, deadline)
                .await
            {
                return Ok(conn_tuple);
            }

            let backoff = Self::compute_backoff_with_jitter(attempt);
            info!(
                "conn=unknown event=endpoint_retry fsId={} attempt={}/{} backoff_ms={}",
                self.proxy_config.nested_config.fs_id,
                attempt,
                ENDPOINT_MAX_RETRIES,
                backoff.as_millis()
            );

            // Wait for backoff or shutdown, whichever comes first. Sleep even after the last retry
            // to avoid proxy restarting and connecting to the endpoint again too quickly
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = cancellation_token.cancelled() => {
                    info!(
                        "conn=unknown event=endpoint_retry_cancelled fsId={} reason=shutdown",
                        self.proxy_config.nested_config.fs_id
                    );
                    return Err(ConnectError::Cancelled);
                }
            }
        }

        error!(
            "conn=unknown event=endpoint_retries_exhausted fsId={} max_retries={}",
            self.proxy_config.nested_config.fs_id, ENDPOINT_MAX_RETRIES
        );
        Err(ConnectError::Timeout)
    }

    /// Compute backoff duration with jitter for a given retry attempt.
    ///
    /// Uses capped exponential backoff: base * 2^(attempt-1), capped at MAX_BACKOFF.
    /// Jitter is applied as uniform random in [0.5 * delay, delay] to decorrelate
    /// clients that hit the same stale routing view simultaneously.
    fn compute_backoff_with_jitter(attempt: u32) -> Duration {
        use rand::Rng;

        let base_ms = ENDPOINT_INITIAL_BACKOFF.as_millis() as u64;
        let max_ms = ENDPOINT_MAX_BACKOFF.as_millis() as u64;

        // Exponential: base * 2^(attempt-1), saturating to avoid overflow.
        let shift = attempt.saturating_sub(1);
        let exponential_ms = 1u64
            .checked_shl(shift)
            .unwrap_or(u64::MAX)
            .saturating_mul(base_ms);
        let capped_ms = exponential_ms.min(max_ms);

        let jittered_ms = rand::thread_rng().gen_range(capped_ms / 2..=capped_ms);

        Duration::from_millis(jittered_ms)
    }

    async fn find_addr_and_update_tls_config_for_endpoint(
        &self,
        mount_session: &CreateMountSessionResponse,
        tls_config: &Mutex<TlsConfig>,
        deadline: Instant,
    ) -> Option<(S, Option<PartitionId>, Option<ScaleUpConfig>)> {
        let endpoint_count = mount_session.endpoints.len();
        if endpoint_count == 0 {
            error!(
                "conn=unknown event=no_endpoints fsId={} reason=CreateMountSession returned no endpoints",
                self.proxy_config.nested_config.fs_id
            );
            return None;
        }

        let family = IpAddressFamily::from_config(
            &self.proxy_config.nested_config.endpoint_ip_address_family,
        );

        for endpoint in &mount_session.endpoints {
            let conn = endpoint.conn_id().unwrap_or_else(|| "unknown".to_string());
            let all_addrs = endpoint.socket_addrs();
            if all_addrs.is_empty() {
                error!(
                    "conn={} event=endpoint_invalid fsId={} reason=Endpoint has no valid IPv4 or IPv6 address",
                    conn, self.proxy_config.nested_config.fs_id
                );
                continue;
            }
            let mut addrs = family.candidates(all_addrs);
            if addrs.is_empty() {
                warn!(
                    "conn={} event=endpoint_no_address_in_family fsId={} ipAddressFamily={}",
                    conn, self.proxy_config.nested_config.fs_id, family
                );
                continue;
            }

            let fs_id = &self.proxy_config.nested_config.fs_id;
            let probe = |addr: SocketAddr| {
                let conn = &conn;
                async move {
                    let reachable = Self::test_addr_connectivity(addr).await;
                    if !reachable {
                        warn!(
                            "conn={} event=endpoint_unreachable_tcp fsId={} remoteAddr={}",
                            conn, fs_id, addr
                        );
                    }
                    reachable
                }
            };

            while let Some(FirstReachable { addr, outpaced }) =
                first_reachable_addr(&addrs, ENDPOINT_CONNECTION_ATTEMPT_DELAY, probe).await
            {
                if !outpaced.is_empty() {
                    let outpaced: Vec<String> = outpaced.iter().map(ToString::to_string).collect();
                    warn!(
                        "conn={} event=endpoint_preferred_address_slow fsId={} remoteAddr={} slowAddrs={}",
                        conn,
                        fs_id,
                        addr,
                        outpaced.join(",")
                    );
                }
                addrs.retain(|candidate| *candidate != addr);
                let mut locked = tls_config.lock().await;
                locked.remote_addr = addr.to_string();
                locked.endpoint_mount_token = Some(endpoint.mount_token.clone());
                drop(locked);

                // Cap each TLS attempt so a single slow endpoint cannot
                // consume the entire init_deadline budget.
                let per_attempt_deadline =
                    (Instant::now() + ENDPOINT_TLS_PER_ATTEMPT_TIMEOUT).min(deadline);
                let result = self
                    .partition_finder
                    .establish_connection(per_attempt_deadline, self.proxy_id)
                    .await;

                match result {
                    Ok(conn_tuple) => {
                        info!(
                            "conn={} event=endpoint_selected fsId={} remoteAddr={} endpoints={}",
                            conn, self.proxy_config.nested_config.fs_id, addr, endpoint_count
                        );
                        return Some(conn_tuple);
                    }
                    Err(e) => {
                        warn!(
                            "conn={} event=endpoint_unreachable_tls fsId={} remoteAddr={} error={:?}",
                            conn, self.proxy_config.nested_config.fs_id, addr, e
                        );
                    }
                }
            }
        }

        error!(
            "conn=unknown event=all_endpoints_unreachable fsId={} endpoints={}",
            self.proxy_config.nested_config.fs_id, endpoint_count
        );
        None
    }

    async fn test_addr_connectivity(addr: SocketAddr) -> bool {
        match tokio::time::timeout(
            ENDPOINT_TCP_PER_ATTEMPT_TIMEOUT,
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(_)) => {
                info!("Endpoint {} is reachable", addr);
                true
            }
            Ok(Err(e)) => {
                warn!("Endpoint {} is unreachable: {}", addr, e);
                false
            }
            Err(e) => {
                warn!("Endpoint {} connection timed out: {}", addr, e);
                false
            }
        }
    }
}

/// The first address to connect, and the addresses preferred over it that were still
/// connecting when it did.
#[derive(Debug, PartialEq)]
struct FirstReachable {
    addr: SocketAddr,
    outpaced: Vec<SocketAddr>,
}

/// Dials `addrs` in order and returns the first to connect, or `None` if none does.
///
/// Each address is dialed when the attempt before it fails or has been in flight for
/// `attempt_delay`, whichever comes first, so earlier addresses are preferred without
/// waiting out a full connect timeout on one that does not answer (Happy Eyeballs,
/// RFC 8305 section 5). Attempts still in flight when one connects are dropped.
async fn first_reachable_addr<F, Fut>(
    addrs: &[SocketAddr],
    attempt_delay: Duration,
    connect: F,
) -> Option<FirstReachable>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = bool>,
{
    let start = |addr: SocketAddr| {
        let attempt = connect(addr);
        async move { (addr, attempt.await) }
    };

    let (first, mut pending) = addrs.split_first()?;
    let mut attempts = FuturesUnordered::new();
    attempts.push(start(*first));
    let mut failed = Vec::new();

    loop {
        tokio::select! {
            Some((addr, connected)) = attempts.next() => {
                if connected {
                    let outpaced = addrs
                        .iter()
                        .take_while(|preferred| **preferred != addr)
                        .filter(|preferred| !failed.contains(*preferred))
                        .copied()
                        .collect();
                    return Some(FirstReachable { addr, outpaced });
                }
                failed.push(addr);
            }
            () = tokio::time::sleep(attempt_delay), if !pending.is_empty() => {}
            else => return None,
        }

        if let Some((next, rest)) = pending.split_first() {
            attempts.push(start(*next));
            pending = rest;
        } else if attempts.is_empty() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aws::utils::Endpoint,
        config_parser::ProxyConfig,
        controller::METRICS_EMISSION_PERIOD,
        status_reporter::create_status_channel,
        test_utils::{
            make_test_controller, MockCloudWatchClient, MockFailPartitionFinder,
            MockFailThenSucceedPartitionFinder, MockSuccessPartitionFinder,
        },
        utils::create_deadline,
    };
    use tokio::net::{TcpListener, TcpStream};
    use zeroize::Zeroizing;

    /// Minimal Controller whose mount session cache, in `cache_dir`, holds `session`.
    async fn make_test_controller_with_cached_session(
        cache_dir: &Path,
        session: &CreateMountSessionResponse,
    ) -> Controller<TcpStream> {
        let cache_path = cache_dir.join("mount_session_cache.json");
        persist_mount_session(&cache_path, session).await.unwrap();

        let mut controller = make_test_controller(
            Arc::new(MockCloudWatchClient::new()),
            METRICS_EMISSION_PERIOD,
        )
        .await;
        controller
            .proxy_config
            .nested_config
            .mount_session_cache_path = cache_path.to_string_lossy().to_string();
        controller
    }

    fn create_test_tls_config() -> Arc<Mutex<TlsConfig>> {
        Arc::new(Mutex::new(TlsConfig {
            fips_enabled: false,
            ca_file_contents: Vec::new(),
            client_cert: Zeroizing::new(Vec::new()),
            client_private_key: Zeroizing::new(Vec::new()),
            remote_addr: "original.example.com:2049".to_string(),
            server_domain: "fs-test.efs.us-east-1.amazonaws.com".to_string(),
            is_endpoint_mode: true,
            endpoint_mount_token: None,
        }))
    }

    fn create_test_endpoint(
        ipv4_address: Option<&str>,
        ipv6_address: Option<&str>,
        port: u16,
        mount_token: &str,
    ) -> Endpoint {
        Endpoint {
            availability_zone_id: "use1-az1".to_string(),
            ipv4_address: ipv4_address.map(str::to_string),
            ipv6_address: ipv6_address.map(str::to_string),
            port,
            mount_token: mount_token.to_string(),
            issued_at: 0.0,
        }
    }

    fn create_test_mount_session(endpoints: Vec<Endpoint>) -> CreateMountSessionResponse {
        CreateMountSessionResponse {
            file_system_id: "fs-test".to_string(),
            preferred_availability_zone_id: Some("use1-az1".to_string()),
            endpoints,
        }
    }

    async fn create_test_controller_with_success_finder() -> Controller<TcpStream> {
        let (_status_requester, status_reporter) = create_status_channel();
        Controller::<TcpStream>::new(
            "127.0.0.1:0",
            ProxyConfig::default(),
            Arc::new(MockSuccessPartitionFinder),
            status_reporter,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn reachable_candidate_updates_shared_tls_config() {
        let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_port = endpoint_listener.local_addr().unwrap().port();
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.1"),
            None,
            endpoint_port,
            "selected-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_success_finder().await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_some());
        let locked = tls_config.lock().await;
        assert_eq!(locked.remote_addr, format!("127.0.0.1:{}", endpoint_port));
        assert_eq!(
            locked.endpoint_mount_token.as_deref(),
            Some("selected-token")
        );
    }

    #[tokio::test]
    async fn later_reachable_candidate_is_selected() {
        let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_port = endpoint_listener.local_addr().unwrap().port();
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![
            create_test_endpoint(Some("127.0.0.2"), None, endpoint_port, "unreachable-token"),
            create_test_endpoint(Some("127.0.0.1"), None, endpoint_port, "selected-token"),
        ]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_success_finder().await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_some());
        let locked = tls_config.lock().await;
        assert_eq!(locked.remote_addr, format!("127.0.0.1:{}", endpoint_port));
        assert_eq!(
            locked.endpoint_mount_token.as_deref(),
            Some("selected-token")
        );
    }

    #[tokio::test]
    async fn no_reachable_candidate_leaves_tls_config_unchanged() {
        let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_port = endpoint_listener.local_addr().unwrap().port();
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.2"),
            None,
            endpoint_port,
            "unreachable-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_success_finder().await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_none());
        let locked = tls_config.lock().await;
        assert_eq!(locked.remote_addr, "original.example.com:2049");
        assert_eq!(locked.endpoint_mount_token, None);
    }

    async fn create_test_controller_with_endpoint_ip_address_family(
        endpoint_ip_address_family: &str,
    ) -> Controller<TcpStream> {
        let (_status_requester, status_reporter) = create_status_channel();
        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.endpoint_ip_address_family =
            endpoint_ip_address_family.to_string();
        Controller::<TcpStream>::new(
            "127.0.0.1:0",
            proxy_config,
            Arc::new(MockSuccessPartitionFinder),
            status_reporter,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn ipv4_family_connects_over_ipv4() {
        let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_port = endpoint_listener.local_addr().unwrap().port();
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.1"),
            Some("2001:db8::1"),
            endpoint_port,
            "selected-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_endpoint_ip_address_family("ipv4").await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_some());
        assert_eq!(
            tls_config.lock().await.remote_addr,
            format!("127.0.0.1:{}", endpoint_port)
        );
    }

    #[tokio::test]
    async fn ipv6_family_skips_endpoints_without_an_ipv6_address() {
        let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_port = endpoint_listener.local_addr().unwrap().port();
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.1"),
            None,
            endpoint_port,
            "ipv4-only-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_endpoint_ip_address_family("ipv6").await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_none());
        let locked = tls_config.lock().await;
        assert_eq!(locked.remote_addr, "original.example.com:2049");
        assert_eq!(locked.endpoint_mount_token, None);
    }

    #[tokio::test]
    async fn ipv4_family_skips_endpoints_without_an_ipv4_address() {
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            None,
            Some("2001:db8::1"),
            443,
            "ipv6-only-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_endpoint_ip_address_family("ipv4").await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_none());
        let locked = tls_config.lock().await;
        assert_eq!(locked.remote_addr, "original.example.com:2049");
        assert_eq!(locked.endpoint_mount_token, None);
    }

    /// A listener on `ip:port` that never completes a TCP handshake. Its accept queue
    /// is filled and never drained, so the kernel drops further SYNs, as a host does
    /// when a route, security group or NACL drops the packets.
    async fn silent_listener(ip: &str, port: u16) -> (TcpListener, Vec<TcpStream>) {
        let addr: SocketAddr = format!("{ip}:{port}").parse().unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(addr).unwrap();
        let listener = socket.listen(0).unwrap();

        let mut queued = Vec::new();
        for _ in 0..16 {
            match tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => queued.push(stream),
                Ok(Err(e)) => panic!("connect to {addr} failed: {e}"),
                Err(_) => return (listener, queued),
            }
        }
        panic!(
            "{addr} still completes handshakes after {} queued connections",
            queued.len()
        );
    }

    /// With both addresses reachable, the IPv6 address is dialed first and selected;
    /// IPv4 is dialed only if IPv6 has not connected within the attempt delay.
    #[tokio::test]
    async fn dual_stack_endpoint_selects_working_ipv6() {
        let ipv6_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ipv6_listener.local_addr().unwrap().port();
        let _ipv4_listener = TcpListener::bind(format!("127.0.0.2:{port}"))
            .await
            .unwrap();
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.2"),
            Some("::ffff:127.0.0.1"),
            port,
            "selected-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_success_finder().await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_some());
        assert_eq!(
            tls_config.lock().await.remote_addr,
            format!("[::ffff:127.0.0.1]:{port}")
        );
    }

    /// An IPv6 address that never answers does not hold up the connect until its TCP
    /// probe times out: IPv4 is dialed after the attempt delay and selected.
    #[tokio::test]
    async fn dual_stack_endpoint_with_silent_ipv6_selects_ipv4_before_the_probe_timeout() {
        let ipv4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ipv4_listener.local_addr().unwrap().port();
        let _silent_ipv6 = silent_listener("127.0.0.2", port).await;
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.1"),
            Some("::ffff:127.0.0.2"),
            port,
            "selected-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_success_finder().await;

        let started = std::time::Instant::now();
        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;
        let elapsed = started.elapsed();

        assert!(selected.is_some());
        assert_eq!(
            tls_config.lock().await.remote_addr,
            format!("127.0.0.1:{port}")
        );
        assert!(
            elapsed < ENDPOINT_TCP_PER_ATTEMPT_TIMEOUT,
            "selecting IPv4 took {elapsed:?}, as long as the {ENDPOINT_TCP_PER_ATTEMPT_TIMEOUT:?} \
             TCP probe timeout on the silent IPv6 address"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn endpoint_connectivity_timeout_returns_false() {
        let addr = "192.0.2.1:9".parse().unwrap();

        assert!(!Controller::<TcpStream>::test_addr_connectivity(addr).await);
    }

    #[tokio::test]
    async fn empty_mount_session_leaves_tls_config_unchanged() {
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(Vec::new());
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_success_finder().await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_none());
        let locked = tls_config.lock().await;
        assert_eq!(locked.remote_addr, "original.example.com:2049");
        assert_eq!(locked.endpoint_mount_token, None);
    }

    #[tokio::test]
    async fn endpoint_without_addresses_is_rejected() {
        let tls_config = create_test_tls_config();
        let response =
            create_test_mount_session(vec![create_test_endpoint(None, None, 2049, "token")]);
        let deadline = create_deadline(Duration::from_secs(15));
        let controller = create_test_controller_with_success_finder().await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_none());
        let locked = tls_config.lock().await;
        assert_eq!(locked.remote_addr, "original.example.com:2049");
        assert_eq!(locked.endpoint_mount_token, None);
    }

    #[tokio::test]
    async fn find_addr_returns_none_when_tls_fails_after_tcp_success() {
        // The endpoint is TCP-reachable (a real listener is bound), but the partition
        // finder always fails to establish the TLS/bind connection
        let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_port = endpoint_listener.local_addr().unwrap().port();
        let tls_config = create_test_tls_config();
        let response = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.1"),
            None,
            endpoint_port,
            "selected-token",
        )]);
        let deadline = create_deadline(Duration::from_secs(15));

        let (_status_requester, status_reporter) = create_status_channel();
        let controller = Controller::<TcpStream>::new(
            "127.0.0.1:0",
            ProxyConfig::default(),
            Arc::new(MockFailPartitionFinder),
            status_reporter,
            None,
        )
        .await;

        let selected = controller
            .find_addr_and_update_tls_config_for_endpoint(&response, &tls_config, deadline)
            .await;

        assert!(selected.is_none());
    }

    #[tokio::test]
    async fn connect_endpoint_with_retry_recovers_after_transient_failure() {
        // The first outward connection attempt fails (establish_connection errors),
        // and a later attempt succeeds
        let endpoint_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint_port = endpoint_listener.local_addr().unwrap().port();

        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("mount_session_cache.json");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let mut endpoint = create_test_endpoint(Some("127.0.0.1"), None, endpoint_port, "token");
        endpoint.issued_at = now;
        let response = create_test_mount_session(vec![endpoint]);
        persist_mount_session(&cache_path, &response).await.unwrap();

        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.mount_session_cache_path =
            cache_path.to_string_lossy().to_string();

        let (_status_requester, status_reporter) = create_status_channel();
        let finder = Arc::new(MockFailThenSucceedPartitionFinder::new(1));
        let controller = Controller::<TcpStream>::new(
            "127.0.0.1:0",
            proxy_config,
            finder.clone(),
            status_reporter,
            None,
        )
        .await;

        let tls_config = create_test_tls_config();
        let token = CancellationToken::new();
        let deadline = create_deadline(Duration::from_secs(15));

        let result = controller
            .connect_endpoint_with_retry(&tls_config, &token, deadline)
            .await;

        assert!(
            result.is_ok(),
            "retry loop should recover and return a connection after a transient failure"
        );
        assert!(
            finder.call_count() >= 2,
            "expected at least one retry after the initial failure, calls={}",
            finder.call_count()
        );
    }

    #[test]
    fn is_terminal_only_for_denials() {
        assert!(Controller::<TcpStream>::is_terminal(
            &ConnectError::AccessDenied
        ));
        assert!(!Controller::<TcpStream>::is_terminal(
            &ConnectError::Timeout
        ));
        assert!(!Controller::<TcpStream>::is_terminal(
            &ConnectError::Cancelled
        ));
    }

    #[tokio::test]
    async fn get_or_create_mount_session_uses_the_cache_when_cms_fails() {
        // CreateMountSession fails to reach the endpoint in unit tests, which is retryable,
        // so this exercises the cache fallback.
        let dir = tempfile::tempdir().unwrap();
        let cached = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.1"),
            None,
            443,
            "token",
        )]);
        let controller = make_test_controller_with_cached_session(dir.path(), &cached).await;

        let session = controller.get_or_create_mount_session().await.unwrap();

        assert_eq!(session.endpoints[0].mount_token, "token");
    }

    #[tokio::test]
    async fn get_or_create_mount_session_fails_without_a_cache() {
        let controller = make_test_controller(
            Arc::new(MockCloudWatchClient::new()),
            METRICS_EMISSION_PERIOD,
        )
        .await;

        assert!(controller.get_or_create_mount_session().await.is_err());
    }

    #[tokio::test]
    async fn connect_endpoint_with_retry_times_out_at_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let cached = create_test_mount_session(vec![create_test_endpoint(
            Some("127.0.0.1"),
            None,
            443,
            "token",
        )]);
        let controller = make_test_controller_with_cached_session(dir.path(), &cached).await;

        let result = controller
            .connect_endpoint_with_retry(
                &create_test_tls_config(),
                &CancellationToken::new(),
                Instant::now(),
            )
            .await;

        assert!(matches!(result, Err(ConnectError::Timeout)));
    }

    #[test]
    fn connect_error_for_create_mount_session_failures() {
        let cases = [
            (
                CreateMountSessionError::AccessDenied(String::new()),
                "AccessDenied",
            ),
            (CreateMountSessionError::Http(String::new()), "Timeout"),
            (
                CreateMountSessionError::RetriesExhausted(String::new()),
                "Timeout",
            ),
        ];

        for (error, expected) in cases {
            let actual = match Controller::<TcpStream>::connect_error(&error) {
                ConnectError::AccessDenied => "AccessDenied",
                ConnectError::Timeout => "Timeout",
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(actual, expected, "{error}");
        }
    }

    #[test]
    fn compute_backoff_with_jitter_respects_bounds() {
        // Verify that backoff values stay within expected bounds for all attempts.
        for attempt in 1..=ENDPOINT_MAX_RETRIES {
            for _ in 0..100 {
                let backoff = Controller::<TcpStream>::compute_backoff_with_jitter(attempt);
                let base_ms = ENDPOINT_INITIAL_BACKOFF.as_millis() as u64;
                let max_ms = ENDPOINT_MAX_BACKOFF.as_millis() as u64;
                let shift = attempt.saturating_sub(1);
                let exponential_ms = 1u64
                    .checked_shl(shift)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(base_ms);
                let capped_ms = exponential_ms.min(max_ms);

                // Jitter is in [capped_ms/2, capped_ms]
                assert!(
                    backoff.as_millis() as u64 >= capped_ms / 2,
                    "attempt={} backoff={}ms below min={}ms",
                    attempt,
                    backoff.as_millis(),
                    capped_ms / 2
                );
                assert!(
                    backoff.as_millis() as u64 <= capped_ms,
                    "attempt={} backoff={}ms above max={}ms",
                    attempt,
                    backoff.as_millis(),
                    capped_ms
                );
            }
        }
    }

    #[test]
    fn compute_backoff_exponential_growth_until_cap() {
        let base_ms = ENDPOINT_INITIAL_BACKOFF.as_millis() as u64;
        let max_ms = ENDPOINT_MAX_BACKOFF.as_millis() as u64;

        let mut observed_upper: Vec<u64> = Vec::new();
        for attempt in 1..=ENDPOINT_MAX_RETRIES {
            // Theoretical cap for this attempt: min(base * 2^(attempt-1), max).
            let shift = attempt.saturating_sub(1);
            let expected_cap = 1u64
                .checked_shl(shift)
                .unwrap_or(u64::MAX)
                .saturating_mul(base_ms)
                .min(max_ms);

            let mut max_seen = 0u64;
            for _ in 0..50 {
                let backoff = Controller::<TcpStream>::compute_backoff_with_jitter(attempt)
                    .as_millis() as u64;
                // Actual output must never exceed this attempt's cap, nor the global cap.
                assert!(
                    backoff <= expected_cap,
                    "attempt={attempt} backoff={backoff}ms exceeds cap={expected_cap}ms"
                );
                assert!(
                    backoff <= max_ms,
                    "attempt={attempt} backoff={backoff}ms exceeds global max={max_ms}ms"
                );
                max_seen = max_seen.max(backoff);
            }
            observed_upper.push(max_seen);
        }

        // Check that the first three attempts increase
        assert!(
            observed_upper[0] < observed_upper[1],
            "expected growth between attempt 1 and 2: {observed_upper:?}"
        );
        assert!(
            observed_upper[1] < observed_upper[2],
            "expected growth between attempt 2 and 3: {observed_upper:?}"
        );
        assert!(
            observed_upper[2] < observed_upper[3],
            "expected growth between attempt 3 and 4: {observed_upper:?}"
        );

        // Plateau: once the exponential term saturates, the upper bound stays at the global max
        let last = *observed_upper.last().unwrap();
        assert!(
            last > max_ms / 2 && last <= max_ms,
            "expected final upper bound to plateau near max={max_ms}ms, got {last}ms"
        );
    }

    mod first_reachable_addr {
        use super::super::{
            first_reachable_addr, FirstReachable, ENDPOINT_CONNECTION_ATTEMPT_DELAY,
        };
        use std::{net::SocketAddr, sync::Mutex, time::Duration};
        use tokio::time::Instant;

        const V6: &str = "[2001:db8::1]:443";
        const V4: &str = "192.0.2.1:443";

        /// How a mocked connect attempt to one address ends.
        #[derive(Clone, Copy)]
        enum Outcome {
            ConnectsAfter(Duration),
            FailsAfter(Duration),
            NeverAnswers,
        }

        /// Runs `first_reachable_addr` over IPv6 then IPv4 with the given outcomes and
        /// returns the winner, the elapsed time and the offset at which each address was
        /// dialed.
        async fn race(
            v6: Outcome,
            v4: Outcome,
        ) -> (
            Option<FirstReachable>,
            Duration,
            Vec<(SocketAddr, Duration)>,
        ) {
            let v6_addr: SocketAddr = V6.parse().unwrap();
            let v4_addr: SocketAddr = V4.parse().unwrap();
            let started = Instant::now();
            let dials = Mutex::new(Vec::new());

            let winner = first_reachable_addr(
                &[v6_addr, v4_addr],
                ENDPOINT_CONNECTION_ATTEMPT_DELAY,
                |addr| {
                    dials.lock().unwrap().push((addr, started.elapsed()));
                    let outcome = if addr == v6_addr { v6 } else { v4 };
                    async move {
                        match outcome {
                            Outcome::ConnectsAfter(d) => {
                                tokio::time::sleep(d).await;
                                true
                            }
                            Outcome::FailsAfter(d) => {
                                tokio::time::sleep(d).await;
                                false
                            }
                            Outcome::NeverAnswers => {
                                tokio::time::sleep(Duration::from_secs(3600)).await;
                                false
                            }
                        }
                    }
                },
            )
            .await;

            (winner, started.elapsed(), dials.into_inner().unwrap())
        }

        fn ms(n: u64) -> Duration {
            Duration::from_millis(n)
        }

        fn reached(addr: &str, outpaced: &[&str]) -> Option<FirstReachable> {
            Some(FirstReachable {
                addr: addr.parse().unwrap(),
                outpaced: outpaced.iter().map(|a| a.parse().unwrap()).collect(),
            })
        }

        #[tokio::test(start_paused = true)]
        async fn working_ipv6_wins_without_dialing_ipv4() {
            let (winner, elapsed, dials) =
                race(Outcome::ConnectsAfter(ms(2)), Outcome::ConnectsAfter(ms(1))).await;

            assert_eq!(winner, reached(V6, &[]));
            assert_eq!(elapsed, ms(2));
            assert_eq!(dials.len(), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn silent_ipv6_costs_only_the_attempt_delay() {
            let (winner, elapsed, dials) =
                race(Outcome::NeverAnswers, Outcome::ConnectsAfter(ms(1))).await;

            assert_eq!(winner, reached(V4, &[V6]));
            assert_eq!(elapsed, ENDPOINT_CONNECTION_ATTEMPT_DELAY + ms(1));
            assert_eq!(
                dials[1],
                (V4.parse().unwrap(), ENDPOINT_CONNECTION_ATTEMPT_DELAY)
            );
        }

        #[tokio::test(start_paused = true)]
        async fn slow_ipv6_still_wins_if_it_connects_before_ipv4() {
            let (winner, elapsed, dials) = race(
                Outcome::ConnectsAfter(ms(60)),
                Outcome::ConnectsAfter(ms(20)),
            )
            .await;

            assert_eq!(winner, reached(V6, &[]));
            assert_eq!(elapsed, ms(60));
            assert_eq!(dials.len(), 2);
        }

        #[tokio::test(start_paused = true)]
        async fn ipv6_that_connects_after_ipv4_is_reported_as_outpaced() {
            let (winner, elapsed, _) = race(
                Outcome::ConnectsAfter(ms(200)),
                Outcome::ConnectsAfter(ms(1)),
            )
            .await;

            assert_eq!(winner, reached(V4, &[V6]));
            assert_eq!(elapsed, ENDPOINT_CONNECTION_ATTEMPT_DELAY + ms(1));
        }

        #[tokio::test(start_paused = true)]
        async fn failed_ipv6_dials_ipv4_immediately() {
            let (winner, elapsed, dials) =
                race(Outcome::FailsAfter(ms(0)), Outcome::ConnectsAfter(ms(1))).await;

            assert_eq!(winner, reached(V4, &[]));
            assert_eq!(elapsed, ms(1));
            assert_eq!(dials[1], (V4.parse().unwrap(), ms(0)));
        }

        #[tokio::test(start_paused = true)]
        async fn returns_none_when_every_address_fails() {
            let (winner, _, dials) =
                race(Outcome::FailsAfter(ms(5)), Outcome::FailsAfter(ms(5))).await;

            assert_eq!(winner, None);
            assert_eq!(dials.len(), 2);
        }

        #[tokio::test(start_paused = true)]
        async fn returns_none_without_addresses() {
            let winner =
                first_reachable_addr(&[], ENDPOINT_CONNECTION_ATTEMPT_DELAY, |_| async { true })
                    .await;

            assert_eq!(winner, None);
        }
    }
}
