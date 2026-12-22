use crate::awsfile_prot::{BindClientResponse, BindResponse, ScaleUpConfig};
use crate::awsfile_rpc::{AwsFileRpcClient, PartitionId, RpcClient};
use crate::error::{ConnectError, RpcError};
use crate::proxy_identifier::ProxyIdentifier;
use crate::util::time_utils::create_deadline;
use crate::{
    controller::Event, shutdown::ShutdownHandle, tls::establish_tls_stream, tls::TlsConfig,
};
use async_trait::async_trait;
use futures::future::{self, BoxFuture};
use log::{debug, info, warn};
use s2n_tls_tokio::TlsStream;
use socket2::{SockRef, TcpKeepalive};
use std::sync::Arc;
use std::{collections::HashMap, time::Duration};
use tokio::task::JoinHandle;
use tokio::time::{timeout_at, Instant};
use tokio::{
    io::AsyncWriteExt,
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
};

extern crate static_assertions as sa;

const CONCURRENT_ATTEMPT_COUNT: u32 = 3;

pub const MAX_ATTEMPT_COUNT: u32 = 120;

// We want default single connection timeout to be longer than multiplex one,
// to avoid mixing up different timeouts and have a clear timeout reason.
const SINGLE_CONNECTION_TIMEOUT_SEC: u64 = 20;
const MULTIPLEX_CONNECTION_TIMEOUT_SEC: u64 = 15;
sa::const_assert!(MULTIPLEX_CONNECTION_TIMEOUT_SEC < SINGLE_CONNECTION_TIMEOUT_SEC);
const SINGLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(SINGLE_CONNECTION_TIMEOUT_SEC);
pub const MULTIPLEX_CONNECTION_TIMEOUT: Duration =
    Duration::from_secs(MULTIPLEX_CONNECTION_TIMEOUT_SEC);

// Dead-peer detection for the proxy's outward connections to EFS and S3 Files: keepalive probes an idle
// connection, TCP_USER_TIMEOUT covers data in flight (keepalive never fires then). Sized to the
// keepalive schedule so both bound detection to ~75s.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_RETRIES: u32 = 3;
// Unsupported on macOS
#[cfg(target_os = "linux")]
const USER_TIMEOUT: Duration = Duration::from_secs(75);

pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> ProxyStream for T {}

/// An address to dial instead of a finder's default one, with the endpoint mount token
/// that admits a connection to it.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    pub remote_addr: String,
    pub mount_token: Option<String>,
}

impl std::fmt::Debug for UpstreamTarget {
    /// The mount token authorizes the connection, so only its presence is reported.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTarget")
            .field("remote_addr", &self.remote_addr)
            .field(
                "mount_token",
                &self.mount_token.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

#[async_trait]
pub trait PartitionFinder<S: ProxyStream> {
    async fn create_connect_future(&self) -> BoxFuture<'static, Result<S, ConnectError>>;

    /// A connect future to `target`, or to the default address when `target` is None. The
    /// finder's own configuration is not changed. A finder with one fixed address ignores
    /// `target`.
    async fn create_connect_future_to(
        &self,
        target: Option<&UpstreamTarget>,
    ) -> BoxFuture<'static, Result<S, ConnectError>> {
        let _ = target;
        self.create_connect_future().await
    }

    /// The default address later connections are dialed at, if the finder has one.
    async fn current_target(&self) -> Option<UpstreamTarget> {
        None
    }

    /// Makes `target` the default address for later connections.
    async fn adopt_target(&self, target: &UpstreamTarget) {
        let _ = target;
    }

    /// Connection trace id (`conn`) for this finder's connections, logged on
    /// lifecycle events; `"unknown"` when unavailable.
    async fn conn_id(&self) -> String {
        "unknown".to_string()
    }

    async fn establish_connection(
        &self,
        deadline: Instant,
        proxy_id: ProxyIdentifier,
    ) -> Result<(S, Option<PartitionId>, Option<ScaleUpConfig>), ConnectError> {
        match self.inner_establish_connection(deadline, proxy_id).await? {
            (stream, Ok(response)) => {
                debug!(
                    "EFS RPC call succeeded while establishing connection. Response: {}",
                    get_bind_response_string(&response.bind_response)
                );
                let partition_id = match &response.bind_response {
                    BindResponse::READY(id) => Some(PartitionId { id: id.0 }),
                    _ => None,
                };
                Ok((stream, partition_id, Some(response.scale_up_config)))
            }
            (_, Err(e)) => {
                warn!(
                    "conn={} event=bind_failed EFS RPC call errored while establishing connection. Error {e}",
                    self.conn_id().await
                );
                let stream = self.create_connect_future().await.await?;
                return Ok((stream, None, None));
            }
        }
    }

    async fn inner_establish_connection(
        &self,
        deadline: Instant,
        proxy_id: ProxyIdentifier,
    ) -> Result<(S, Result<BindClientResponse, RpcError>), ConnectError> {
        self.spawn_establish_connection_task(deadline, proxy_id)
            .await
            .await
            .map_err(ConnectError::from)?
    }

    async fn spawn_establish_connection_task(
        &self,
        deadline: Instant,
        proxy_id: ProxyIdentifier,
    ) -> JoinHandle<Result<(S, Result<BindClientResponse, RpcError>), ConnectError>> {
        let connect_future = self.create_connect_future().await;
        let conn = self.conn_id().await;
        tokio::spawn(async move {
            timeout_at(deadline, async {
                let mut stream = connect_future.await?;
                let bind_response =
                    AwsFileRpcClient::bind_client_to_partition(&proxy_id.into(), &mut stream).await;
                match &bind_response {
                    Ok(_) => debug!(
                        "conn={} event=bound BindClientToPartition RPC succeeded",
                        conn
                    ),
                    Err(e) => warn!(
                        "conn={} event=bind_failed BindClientToPartition RPC failed: {e}",
                        conn
                    ),
                }
                Ok((stream, bind_response))
            })
            .await
            .map_err(|_| ConnectError::Timeout)?
        })
    }

    // Establish multiple connections to an EFS "Partition" to enable higher IO throughput. A
    // `target` partition should be provided if the proxy owns an existing connection to EFS. When
    // provided, the search will prefer to find a connection that maps to this `target` partition.
    // This `target` does not represent a hard requirement, as connections mapping to a different
    // partition can still be returned.
    //
    async fn inner_establish_multiplex_connection(
        &self,
        timeout: Duration,
        proxy_id: ProxyIdentifier,
        target: Option<PartitionId>,
        shutdown_handle: ShutdownHandle,
    ) -> Result<(PartitionId, Vec<S>, ScaleUpConfig), (ConnectError, Option<ScaleUpConfig>)> {
        let mut connect_futures = Vec::with_capacity(CONCURRENT_ATTEMPT_COUNT as usize);
        for _ in 0..CONCURRENT_ATTEMPT_COUNT {
            let deadline = create_deadline(SINGLE_CONNECTION_TIMEOUT);
            connect_futures.push(
                self.spawn_establish_connection_task(deadline, proxy_id)
                    .await,
            );
        }

        let mut connected_partitions: HashMap<PartitionId, Vec<S>> = HashMap::new();

        let mut failure_count = 0;
        let mut attempt_count = CONCURRENT_ATTEMPT_COUNT;

        let overall_timeout = tokio::time::sleep(timeout);
        tokio::pin!(overall_timeout);

        loop {
            tokio::select! {
                (join_result, index, _) = future::select_all(connect_futures.iter_mut()) => {
                    let Ok(connection_result) = join_result else {
                        warn!("JoinError encountered during connection search.");
                        tokio::spawn(shutdown_connections(connected_partitions));
                        return Err((ConnectError::MultiplexFailure, None));
                    };

                    let (stream, bind_result) = match connection_result {
                        Ok(r) => r,
                        Err(ConnectError::IoError(e)) => {
                            debug!("Retryable ConnectError encountered during connection search. Error: {:?}", e);
                            failure_count += 1;
                            self.retry_multiplex_connection_attempt(proxy_id, &mut attempt_count, index, &mut connect_futures).await?;
                            continue;
                        },
                        Err(e) => {
                            warn!("Non-retryable ConnectError encountered during connection search. Error: {}", e);
                            tokio::spawn(shutdown_connections(connected_partitions));
                            return Err((ConnectError::MultiplexFailure, None))
                        }
                    };

                    let response = match bind_result {
                        Ok(r) => r,
                        Err(RpcError::IoError(e)) => {
                            debug!("Retryable RpcError encountered during connection search. Error: {:?}", e);
                            failure_count += 1;
                            self.retry_multiplex_connection_attempt(proxy_id, &mut attempt_count, index, &mut connect_futures).await?;
                            continue;
                        },
                        Err(e) => {
                            warn!("Non-retryable RpcError encountered during connection search. Error: {}", e);
                            tokio::spawn(shutdown_connections(connected_partitions));
                            return Err((ConnectError::MultiplexFailure, None))
                        }
                    };

                    let bind_response = response.bind_response;
                    let new_scale_up_config = response.scale_up_config;
                    debug!("Received {}", get_bind_response_string(&bind_response));
                    match bind_response {
                        BindResponse::READY(id) => {
                            let partition_id = PartitionId { id: id.0 };

                            if Some(partition_id) == target {
                                debug!("Connection to target partition found. Attempt Count: {}, Failure Count: {}", attempt_count, failure_count);
                            } else {
                                debug!("Connection to non-target partition found. Attempt Count: {}, Failure Count: {}", attempt_count, failure_count);
                            }

                            if let Some(mut streams) = connected_partitions.remove(&partition_id) {
                                streams.push(stream);

                                let target_connection_count = if Some(partition_id) == target {
                                    (new_scale_up_config.max_multiplexed_connections - 1) as usize
                                } else {
                                    new_scale_up_config.max_multiplexed_connections as usize
                                };

                                if streams.len() >= target_connection_count {
                                    tokio::spawn(shutdown_connections(connected_partitions));
                                    return Ok((partition_id, streams, new_scale_up_config));
                                } else {
                                    connected_partitions.insert(partition_id, streams);
                                }
                            } else {
                                connected_partitions.insert(partition_id, vec!(stream));
                            }
                        },
                        BindResponse::RETRY(_) | BindResponse::PREFERRED(_) => (),
                        BindResponse::RETRY_LATER(_) | BindResponse::ERROR(_) | BindResponse::default => {
                            tokio::spawn(shutdown_connections(connected_partitions));
                            return Err((ConnectError::MultiplexFailure, Some(new_scale_up_config)))
                        },
                    };

                    debug!("Continuing partition search. Attempt Count: {}, Failure Count: {}, Partitions Found: {}", attempt_count, failure_count, connected_partitions.len());
                    self.retry_multiplex_connection_attempt(proxy_id, &mut attempt_count, index, &mut connect_futures).await?;
                },
                _ = &mut overall_timeout => {
                    tokio::spawn(shutdown_connections(connected_partitions));
                    return Err((ConnectError::Timeout, None));
                },
                _ = shutdown_handle.cancellation_token.cancelled() => {
                    tokio::spawn(shutdown_connections(connected_partitions));
                    return Err((ConnectError::Cancelled, None));
                }
            }
        }
    }

    async fn retry_multiplex_connection_attempt(
        &self,
        proxy_id: ProxyIdentifier,
        attempt_count: &mut u32,
        last_failed_index: usize,
        connect_futures: &mut Vec<
            JoinHandle<Result<(S, Result<BindClientResponse, RpcError>), ConnectError>>,
        >,
    ) -> Result<(), (ConnectError, Option<ScaleUpConfig>)> {
        if *attempt_count > MAX_ATTEMPT_COUNT {
            return Err((ConnectError::MaxAttemptsExceeded, None));
        } else {
            connect_futures.swap_remove(last_failed_index);
            connect_futures.push(
                self.spawn_establish_connection_task(
                    create_deadline(SINGLE_CONNECTION_TIMEOUT),
                    proxy_id,
                )
                .await,
            );
            *attempt_count += 1;
            Ok(())
        }
    }

    // Increase the number of connections to the EFS Service.
    async fn scale_up_connection(
        &self,
        proxy_id: ProxyIdentifier,
        partition_id: Option<PartitionId>,
        notification_queue: mpsc::Sender<Event<S>>,
        shutdown_handle: ShutdownHandle,
    ) {
        let result = match self
            .inner_establish_multiplex_connection(
                MULTIPLEX_CONNECTION_TIMEOUT,
                proxy_id,
                partition_id,
                shutdown_handle,
            )
            .await
        {
            Ok((id, proxy_streams, scale_up_config)) => {
                notification_queue
                    .send(Event::ConnectionSuccess(
                        Some(id),
                        proxy_streams,
                        scale_up_config,
                    ))
                    .await
            }
            Err(e) => {
                info!("Attempt to scale up failed: {}", e.0);
                notification_queue.send(Event::ConnectionFail(e.1)).await
            }
        };
        result.unwrap_or_else(|_| warn!("Unable to notify event queue of established connections"));
    }
}

/// Sets `TCP_NODELAY`; when `set_timeouts`, also adds keepalive + `TCP_USER_TIMEOUT` for
/// dead-peer detection. Outward sockets pass `true`; the kernel loopback passes `false`.
pub fn configure_stream(tcp_stream: TcpStream, set_timeouts: bool) -> TcpStream {
    match tcp_stream.set_nodelay(true) {
        Ok(_) => {}
        Err(e) => warn!("Error setting TCP_NODELAY: {}", e),
    }
    if set_timeouts {
        let sock = SockRef::from(&tcp_stream);
        let keepalive = TcpKeepalive::new()
            .with_time(KEEPALIVE_IDLE)
            .with_interval(KEEPALIVE_INTERVAL)
            .with_retries(KEEPALIVE_RETRIES);
        if let Err(e) = sock.set_tcp_keepalive(&keepalive) {
            warn!("Error setting TCP keepalive: {}", e);
        }
        #[cfg(target_os = "linux")]
        if let Err(e) = sock.set_tcp_user_timeout(Some(USER_TIMEOUT)) {
            warn!("Error setting TCP_USER_TIMEOUT: {}", e);
        }
    }
    tcp_stream
}

// Allow for graceful closure of Tls connections
async fn shutdown_connections<S: ProxyStream>(connections: HashMap<PartitionId, Vec<S>>) {
    for streams in connections.into_values() {
        for mut stream in streams.into_iter() {
            tokio::spawn(async move {
                if let Err(e) = stream.shutdown().await {
                    debug!("Failed to gracefully shutdown connection: {}", e);
                }
            });
        }
    }
}

// BindResponse in generated by xdrgen and does not implement the Debug or Display traits
pub fn get_bind_response_string(bind_response: &BindResponse) -> String {
    match bind_response {
        BindResponse::PREFERRED(_partition_id) => String::from("BindResponse::PREFERRED"),
        BindResponse::READY(_partition_id) => String::from("BindResponse::READY"),
        BindResponse::RETRY(m) => {
            if m.is_empty() {
                String::from("BindResponse::RETRY")
            } else {
                format!("BindResponse::RETRY. message: {m}")
            }
        }
        BindResponse::RETRY_LATER(m) => {
            if m.is_empty() {
                String::from("BindResponse::RETRY_LATER")
            } else {
                format!("BindResponse::RETRY_LATER. message: {m}")
            }
        }
        BindResponse::ERROR(m) => {
            if m.is_empty() {
                String::from("BindResponse::ERROR")
            } else {
                format!("BindResponse::ERROR. message: {m}")
            }
        }
        BindResponse::default => String::from("BindResponse::default"),
    }
}

#[derive(Clone)]
pub struct PlainTextPartitionFinder {
    pub mount_target_addr: String,
}

impl PlainTextPartitionFinder {
    fn connect_future(address: String) -> BoxFuture<'static, Result<TcpStream, ConnectError>> {
        Box::pin(async move {
            match TcpStream::connect(address).await {
                Ok(tcp_stream) => Ok(configure_stream(tcp_stream, true)),
                Err(e) => Err(ConnectError::IoError(e)),
            }
        })
    }
}

#[async_trait]
impl PartitionFinder<TcpStream> for PlainTextPartitionFinder {
    async fn create_connect_future(&self) -> BoxFuture<'static, Result<TcpStream, ConnectError>> {
        Self::connect_future(self.mount_target_addr.clone())
    }

    async fn create_connect_future_to(
        &self,
        target: Option<&UpstreamTarget>,
    ) -> BoxFuture<'static, Result<TcpStream, ConnectError>> {
        match target {
            Some(t) => Self::connect_future(t.remote_addr.clone()),
            None => self.create_connect_future().await,
        }
    }

    async fn current_target(&self) -> Option<UpstreamTarget> {
        Some(UpstreamTarget {
            remote_addr: self.mount_target_addr.clone(),
            mount_token: None,
        })
    }
}

pub struct TlsPartitionFinder {
    tls_config: Arc<tokio::sync::Mutex<TlsConfig>>,
}

impl TlsPartitionFinder {
    pub fn new(tls_config: Arc<tokio::sync::Mutex<TlsConfig>>) -> Self {
        TlsPartitionFinder { tls_config }
    }
}

#[async_trait]
impl PartitionFinder<TlsStream<TcpStream>> for TlsPartitionFinder {
    async fn create_connect_future(
        &self,
    ) -> BoxFuture<'static, Result<TlsStream<TcpStream>, ConnectError>> {
        let tls_config_copy = self.tls_config.lock().await.clone();
        Box::pin(establish_tls_stream(tls_config_copy))
    }

    async fn conn_id(&self) -> String {
        self.tls_config.lock().await.conn_id()
    }

    async fn create_connect_future_to(
        &self,
        target: Option<&UpstreamTarget>,
    ) -> BoxFuture<'static, Result<TlsStream<TcpStream>, ConnectError>> {
        let mut tls_config_copy = self.tls_config.lock().await.clone();
        if let Some(t) = target {
            tls_config_copy.remote_addr = t.remote_addr.clone();
            tls_config_copy.endpoint_mount_token = t.mount_token.clone();
        }
        Box::pin(establish_tls_stream(tls_config_copy))
    }

    async fn current_target(&self) -> Option<UpstreamTarget> {
        let config = self.tls_config.lock().await;
        Some(UpstreamTarget {
            remote_addr: config.remote_addr.clone(),
            mount_token: config.endpoint_mount_token.clone(),
        })
    }

    async fn adopt_target(&self, target: &UpstreamTarget) {
        let mut config = self.tls_config.lock().await;
        config.remote_addr = target.remote_addr.clone();
        config.endpoint_mount_token = target.mount_token.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_parser::ProxyConfig;
    use crate::connections::PartitionFinder;
    use crate::test_utils::{find_available_port, getsockopt_int};
    use crate::tls::get_tls_config;
    use nix::sys::signal::kill;
    use nix::sys::signal::Signal;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    use std::str::FromStr;
    use tokio::signal;
    use tokio::sync::Mutex;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    const PROXY_ID: ProxyIdentifier = ProxyIdentifier {
        uuid: Uuid::from_u128(1_u128),
        incarnation: 0,
    };

    #[tokio::test]
    async fn test_establish_connection_timeout() {
        let (_listener, port) = find_available_port().await;

        let test_single_connection_timeout: Duration = Duration::from_secs(1);

        let error = tokio::spawn(async move {
            let partition_finder = PlainTextPartitionFinder {
                mount_target_addr: format!("127.0.0.1:{}", port.clone()),
            };
            partition_finder
                .establish_connection(create_deadline(test_single_connection_timeout), PROXY_ID)
                .await
        })
        .await
        .expect("join err");

        assert!(matches!(error, Err(ConnectError::Timeout)));
    }

    #[tokio::test]
    async fn test_establish_multiplex_timeout() {
        let (_listener, port) = find_available_port().await;

        let test_multiple_connection_timeout_sec: Duration = Duration::from_secs(1);

        let error = tokio::spawn(async move {
            let (shutdown_handle, _waiter) = ShutdownHandle::new(CancellationToken::new());

            let partition_finder = PlainTextPartitionFinder {
                mount_target_addr: format!("127.0.0.1:{}", port.clone()),
            };
            partition_finder
                .inner_establish_multiplex_connection(
                    test_multiple_connection_timeout_sec,
                    PROXY_ID,
                    None,
                    shutdown_handle,
                )
                .await
        })
        .await
        .expect("join err");

        // Since we did not start/configure any Server to respond, PartitionFinder should fail by timeout
        let err = error.unwrap_err();
        assert!(
            matches!(err, (ConnectError::Timeout, None)),
            "Expected ConnectError::Timeout error, actual error: {:?}",
            err
        );
    }

    #[tokio::test]
    async fn test_establish_multiplex_shutdown() {
        let (_listener, port) = find_available_port().await;

        let (shutdown_handle, _waiter) = ShutdownHandle::new(CancellationToken::new());

        let shutdown_handle_clone = shutdown_handle.clone();
        let task = tokio::spawn(async move {
            let partition_finder = PlainTextPartitionFinder {
                mount_target_addr: format!("127.0.0.1:{}", port.clone()),
            };
            partition_finder
                .inner_establish_multiplex_connection(
                    MULTIPLEX_CONNECTION_TIMEOUT,
                    PROXY_ID,
                    None,
                    shutdown_handle_clone,
                )
                .await
        });

        shutdown_handle.exit(None).await;
        let error = task.await.expect("Unexpected join error");

        assert!(matches!(error, Err((ConnectError::Cancelled, None))));
    }

    #[allow(clippy::enum_variant_names)]
    enum BrokenPartitionFinderType {
        _ConnectIoError,
        _RpcIoError,
        RpcNonIoError,
    }

    struct BrokenPartitionFinder {
        finder_type: BrokenPartitionFinderType,
    }

    impl BrokenPartitionFinder {
        fn new(finder_type: BrokenPartitionFinderType) -> Self {
            Self { finder_type }
        }
    }

    #[async_trait]
    impl PartitionFinder<TcpStream> for BrokenPartitionFinder {
        async fn create_connect_future(
            &self,
        ) -> BoxFuture<'static, Result<TcpStream, ConnectError>> {
            unimplemented!()
        }

        async fn spawn_establish_connection_task(
            &self,
            _deadline: Instant,
            _proxy_id: ProxyIdentifier,
        ) -> JoinHandle<Result<(TcpStream, Result<BindClientResponse, RpcError>), ConnectError>>
        {
            let (_listener, port) = find_available_port().await;
            let tcp_stream = TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("Could not establish TCP stream.");
            let error = match self.finder_type {
                BrokenPartitionFinderType::_ConnectIoError => Err(ConnectError::IoError(
                    tokio::io::ErrorKind::BrokenPipe.into(),
                )),
                BrokenPartitionFinderType::_RpcIoError => Ok((
                    tcp_stream,
                    Err(RpcError::IoError(tokio::io::ErrorKind::BrokenPipe.into())),
                )),
                BrokenPartitionFinderType::RpcNonIoError => {
                    Ok((tcp_stream, Err(RpcError::GarbageArgs)))
                }
            };
            tokio::spawn(async { error })
        }
    }

    #[tokio::test]
    async fn test_scale_up_rpc_error() {
        let partition_finder = BrokenPartitionFinder::new(BrokenPartitionFinderType::RpcNonIoError);

        let (shutdown_handle, _waiter) = ShutdownHandle::new(CancellationToken::new());
        let error = partition_finder
            .inner_establish_multiplex_connection(
                MULTIPLEX_CONNECTION_TIMEOUT,
                PROXY_ID,
                None,
                shutdown_handle.clone(),
            )
            .await;

        assert!(matches!(error, Err((ConnectError::MultiplexFailure, None))));
    }

    #[tokio::test]
    async fn test_reload_certificate() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut sigs_hangup_listener =
            signal::unix::signal(signal::unix::SignalKind::hangup()).unwrap();
        let config_file_path = Path::new("tests/certs/test_config.ini");
        let config_contents = std::fs::read_to_string(config_file_path).unwrap();
        let proxy_config = ProxyConfig::from_str(&config_contents).unwrap();
        let mut tls_config = TlsConfig::new_from_config(
            &proxy_config,
            &proxy_config.nested_config.mount_target_addr,
            None,
        )
        .await
        .unwrap();
        tls_config.client_cert = Zeroizing::new(vec![1, 2]);
        let old_cert = tls_config.client_cert.clone();
        let tls_config_ptr = Arc::new(Mutex::new(tls_config));
        let cloned_tls_config_ptr = Arc::clone(&tls_config_ptr);
        tokio::spawn(async move {
            loop {
                // Check if the SIGHUP signal is received
                if (sigs_hangup_listener.recv().await).is_some() {
                    //Reloading the TLS configuration
                    let mut locked_config = cloned_tls_config_ptr.lock().await;
                    let mount_address = locked_config.remote_addr.clone();
                    let mount_token = locked_config.endpoint_mount_token.clone();
                    *locked_config = get_tls_config(&proxy_config, &mount_address, mount_token)
                        .await
                        .unwrap();
                    tx.send(()).unwrap();
                    break;
                }
            }
        });
        let tls_partition_finder = TlsPartitionFinder {
            tls_config: tls_config_ptr.clone(),
        };
        let _ = kill(nix::unistd::Pid::this(), Signal::SIGHUP);
        rx.await.unwrap();
        assert_ne!(
            old_cert,
            tls_partition_finder.tls_config.lock().await.client_cert
        );
    }

    #[tokio::test]
    async fn test_configure_stream_sets_timeouts() {
        let (listener, port) = find_available_port().await;
        let accept = tokio::spawn(async move { listener.accept().await });
        let client = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        let client = configure_stream(client, true);
        let _server = accept.await.unwrap().unwrap();

        let fd = client.as_raw_fd();
        assert_eq!(getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        // macOS names the idle option TCP_KEEPALIVE.
        #[cfg(target_os = "linux")]
        let keepalive_idle_opt = libc::TCP_KEEPIDLE;
        #[cfg(target_os = "macos")]
        let keepalive_idle_opt = libc::TCP_KEEPALIVE;
        assert_eq!(
            getsockopt_int(fd, libc::IPPROTO_TCP, keepalive_idle_opt),
            KEEPALIVE_IDLE.as_secs() as libc::c_int
        );
        assert_eq!(
            getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
            KEEPALIVE_INTERVAL.as_secs() as libc::c_int
        );
        assert_eq!(
            getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
            KEEPALIVE_RETRIES as libc::c_int
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT),
            USER_TIMEOUT.as_millis() as libc::c_int
        );
    }

    #[tokio::test]
    async fn test_configure_stream_no_timeouts_leaves_keepalive_off() {
        let (listener, port) = find_available_port().await;
        let accept = tokio::spawn(async move { listener.accept().await });
        let client = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();
        let client = configure_stream(client, false);
        let _server = accept.await.unwrap().unwrap();

        let fd = client.as_raw_fd();
        assert_eq!(getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    }
}
