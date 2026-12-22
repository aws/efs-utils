// Testing utility used for both unit and integration tests.
//

// Using #[allow(dead_code)] is a common and acceptable practice for test utility functions.
#![allow(dead_code)]

use crate::{
    aws::cw_publisher::{CloudWatchClient, LogLevel},
    awsfile_prot::{
        self, AwsFileChannelInitArgs, AwsFileChannelInitRes, BindClientResponse, BindResponse,
        ScaleUpConfig,
    },
    awsfile_rpc::{parse_rpc_response, AWSFILE_PROGRAM_NUMBER, AWSFILE_PROGRAM_VERSION},
    config_parser::ProxyConfig,
    connections::PartitionFinder,
    controller::{Controller, DEFAULT_SCALE_UP_CONFIG},
    error::{ConnectError, RpcError},
    nfs::{
        nfs4_1_xdr,
        nfs_compound::{NfsMetadata, RefNfsCompoundInfo},
    },
    proxy_identifier::ProxyIdentifier,
    status_reporter::{create_status_channel, StatusRequester},
    tls::{create_config_builder, InsecureAcceptAllCertificatesHandler, TlsConfig},
};
use anyhow::Result;
use bytes::BytesMut;
use rand::{Rng, RngCore};
use s2n_tls::config::Config;
use std::net::SocketAddr;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::{io::Cursor, path::Path};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;

// Proxy Configuration testing utils
//

pub static TEST_CONFIG_PATH: &str = "tests/certs/test_config.ini";
const XID: u32 = 1;

pub fn get_test_config() -> ProxyConfig {
    ProxyConfig::from_path(Path::new(TEST_CONFIG_PATH)).expect("Could not parse test config.")
}

/// Proxy config with read bypass requested and enabled, or neither.
pub fn create_proxy_config(read_bypass_enabled: bool) -> ProxyConfig {
    let mut config = ProxyConfig::default();
    config.nested_config.read_bypass_config.requested = read_bypass_enabled;
    config.nested_config.read_bypass_config.enabled = read_bypass_enabled;
    config
}

/// A connected loopback TCP pair: (accepted stream, connecting stream).
pub async fn create_tcp_stream() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let writer_stream = TcpStream::connect(addr).await.unwrap();
    let (reader_stream, _addr) = listener.accept().await.unwrap();
    (reader_stream, writer_stream)
}

pub async fn get_client_config() -> Result<Config> {
    let proxy_config = get_test_config();
    let tls_config = TlsConfig::new_from_config(
        &proxy_config,
        &proxy_config.nested_config.mount_target_addr,
        None,
    )
    .await?;
    let builder = create_config_builder(&tls_config);

    let config = builder.build()?;
    Ok(config)
}

pub async fn get_server_config() -> Result<Config> {
    let proxy_config = get_test_config();
    let tls_config = TlsConfig::new_from_config(
        &proxy_config,
        &proxy_config.nested_config.mount_target_addr,
        None,
    )
    .await?;
    let mut builder = create_config_builder(&tls_config);

    // Accept all client certificates
    builder.set_verify_host_callback(InsecureAcceptAllCertificatesHandler {})?;

    let config = builder.build()?;
    Ok(config)
}

pub async fn find_available_port() -> (TcpListener, u16) {
    for port in 10000..15000 {
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(v) => {
                return (v, port);
            }
            Err(_) => continue,
        }
    }
    panic!("Failed to find port");
}

/// Reads an `int`-valued socket option via `libc::getsockopt` — used to assert that options
/// set by `configure_stream` (keepalive, `TCP_USER_TIMEOUT`, etc.) landed on the kernel socket.
pub fn getsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> libc::c_int {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: fd is a live socket; value/len are correctly sized stack locals.
    let ret = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            std::ptr::addr_of_mut!(value).cast::<libc::c_void>(),
            &mut len,
        )
    };
    assert_eq!(
        ret,
        0,
        "getsockopt failed: {}",
        std::io::Error::last_os_error()
    );
    value
}

/// generate_rpc_msg_fragments: Generates message fragments for tests
///
/// This function generates a set of message fragments from random data. The fragments are constructed
/// in a way that they can be later assembled  into the full long message data
/// function.
///
/// # Arguments
/// * `size` - The total size of the message.
/// * `num_fragments` - The number of fragments to generate.
///
pub fn generate_rpc_msg_fragments(size: usize, num_fragments: usize) -> (bytes::BytesMut, Vec<u8>) {
    let mut rng = rand::thread_rng();
    let data: Vec<u8> = (0..size).map(|_| rng.gen()).collect();

    let base_fragment_size = data.len() / num_fragments;
    let remainder = data.len() % num_fragments;

    let mut data_buffer = bytes::BytesMut::new();
    let mut start_idx = 0;

    for i in 0..num_fragments {
        let current_fragment_size = if i < remainder {
            base_fragment_size + 1
        } else {
            base_fragment_size
        };

        let end_idx = start_idx + current_fragment_size;
        let fragment_data = &data[start_idx..end_idx];

        let mut header = current_fragment_size as u32;
        if i == num_fragments - 1 {
            header |= 1 << 31;
        }

        data_buffer.extend_from_slice(&header.to_be_bytes());
        data_buffer.extend_from_slice(fragment_data);

        start_idx = end_idx;
    }

    assert_eq!(start_idx, data.len());
    assert_eq!(data_buffer.len(), (num_fragments * 4) + data.len());

    (data_buffer, data)
}

/// Serialized NFSv4 NULL call with `xid`, including the record marker.
pub fn create_nfs_null_call(xid: u32) -> Vec<u8> {
    use onc_rpc::{auth::AuthFlavor, CallBody, MessageType, RpcMessage};

    RpcMessage::new(
        xid,
        MessageType::Call(CallBody::new(
            crate::rpc::rpc::NFS_PROGRAM,
            4,
            0,
            AuthFlavor::AuthNone::<Vec<u8>>(None),
            AuthFlavor::AuthNone::<Vec<u8>>(None),
            Vec::new(),
        )),
    )
    .serialise()
    .expect("NULL call serializes")
}

pub fn generate_partition_id() -> awsfile_prot::NfsStatePartitionId {
    let mut bytes = [0u8; awsfile_prot::NFS_STATE_PARTITION_ID_LENGTH as usize];
    rand::thread_rng().fill_bytes(&mut bytes);
    awsfile_prot::NfsStatePartitionId(bytes)
}

pub fn parse_bind_client_to_partition_request(
    request: &onc_rpc::RpcMessage<&[u8], &[u8]>,
) -> Result<ProxyIdentifier, RpcError> {
    let call_body = request.call_body().expect("not a call rpc");

    if AWSFILE_PROGRAM_NUMBER != call_body.program()
        || AWSFILE_PROGRAM_VERSION != call_body.program_version()
    {
        return Err(RpcError::GarbageArgs);
    }

    let mut payload = Cursor::new(call_body.payload());
    let raw_proxy_id = xdr_codec::unpack::<_, awsfile_prot::ProxyIdentifier>(&mut payload)?;
    raw_proxy_id.try_into()
}

pub fn create_bind_client_to_partition_response(
    xid: u32,
    bind_response: BindResponse,
    scale_up_config: ScaleUpConfig,
) -> Result<Vec<u8>, RpcError> {
    let mut payload_buf = Vec::new();

    let response = BindClientResponse {
        bind_response,
        scale_up_config,
    };
    xdr_codec::pack(&response, &mut payload_buf)?;

    create_bind_client_to_partition_response_from_accepted_status(
        xid,
        onc_rpc::AcceptedStatus::Success(payload_buf),
    )
}

pub fn parse_channel_init_request(
    request: &onc_rpc::RpcMessage<&[u8], &[u8]>,
) -> Result<AwsFileChannelInitArgs, RpcError> {
    let call_body = request.call_body().expect("not a call rpc");

    if AWSFILE_PROGRAM_NUMBER != call_body.program()
        || AWSFILE_PROGRAM_VERSION != call_body.program_version()
    {
        return Err(RpcError::GarbageArgs);
    }

    let mut payload = Cursor::new(call_body.payload());
    Ok(xdr_codec::unpack::<_, AwsFileChannelInitArgs>(
        &mut payload,
    )?)
}

pub fn create_bind_client_to_partition_response_from_accepted_status(
    xid: u32,
    accepted_status: onc_rpc::AcceptedStatus<Vec<u8>>,
) -> Result<Vec<u8>, RpcError> {
    let reply_body = onc_rpc::ReplyBody::Accepted(onc_rpc::AcceptedReply::new(
        onc_rpc::auth::AuthFlavor::AuthNone::<Vec<_>>(None),
        accepted_status,
    ));

    onc_rpc::RpcMessage::new(xid, onc_rpc::MessageType::Reply(reply_body))
        .serialise()
        .map_err(|e| e.into())
}

pub fn generate_parse_bind_client_to_partition_response_result(
    accepted_status: onc_rpc::AcceptedStatus<Vec<u8>>,
) -> Result<BindClientResponse, RpcError> {
    let response =
        create_bind_client_to_partition_response_from_accepted_status(XID, accepted_status)?;
    let deserialized = onc_rpc::RpcMessage::try_from(response.as_slice())?;
    parse_rpc_response::<BindClientResponse>(&deserialized)
}

pub fn create_test_compound_info(
    op_vec: Vec<nfs4_1_xdr::nfs_opnum4>,
) -> RefNfsCompoundInfo<nfs4_1_xdr::COMPOUND4args> {
    let nfs_metadata = NfsMetadata {
        session_id: nfs4_1_xdr::sessionid4([0; nfs4_1_xdr::NFS4_SESSIONID_SIZE as usize]),
        slot_id: 1,
        sequence_id: 1,
    };

    let compound = nfs4_1_xdr::COMPOUND4args {
        tag: nfs4_1_xdr::utf8string(vec![]),
        minorversion: 1,
        argarray: vec![],
    };

    RefNfsCompoundInfo::new(nfs_metadata, compound, op_vec, BytesMut::new())
}

pub fn create_channel_init_response(
    xid: u32,
    channel_init_res: AwsFileChannelInitRes,
) -> Result<Vec<u8>, RpcError> {
    let mut payload = Vec::new();
    xdr_codec::pack(&channel_init_res, &mut payload)?;

    let accepted_reply = onc_rpc::AcceptedReply::new(
        onc_rpc::auth::AuthFlavor::AuthNone::<Vec<_>>(None),
        onc_rpc::AcceptedStatus::Success(payload),
    );

    let reply_body = onc_rpc::ReplyBody::Accepted(accepted_reply);
    onc_rpc::RpcMessage::new(xid, onc_rpc::MessageType::Reply(reply_body))
        .serialise()
        .map_err(|e| e.into())
}

// Controller testing utils
//

/// CloudWatchClient mock that counts nfs-reachability metric and log emissions.
pub struct MockCloudWatchClient {
    nfs_reachability_calls: AtomicU64,
    emit_log_calls: AtomicU64,
}

impl MockCloudWatchClient {
    pub fn new() -> Self {
        Self {
            nfs_reachability_calls: AtomicU64::new(0),
            emit_log_calls: AtomicU64::new(0),
        }
    }

    pub fn nfs_reachability_call_count(&self) -> u64 {
        self.nfs_reachability_calls.load(Ordering::SeqCst)
    }

    pub fn emit_log_call_count(&self) -> u64 {
        self.emit_log_calls.load(Ordering::SeqCst)
    }
}

impl Default for MockCloudWatchClient {
    fn default() -> Self {
        Self::new()
    }
}

impl CloudWatchClient for MockCloudWatchClient {
    fn emit_log(&self, _level: LogLevel, _message: &str) {
        self.emit_log_calls.fetch_add(1, Ordering::SeqCst);
    }
    fn publish_s3_reachable(&self, _bucket: &str, _is_reachable: bool) {}
    fn publish_s3_permitted(&self, _bucket: &str, _is_permitted: bool) {}
    fn publish_nfs_reachability(&self, _is_reachable: bool, _fs_id: &str) {
        self.nfs_reachability_calls.fetch_add(1, Ordering::SeqCst);
    }
}

pub struct MockPartitionFinder;

#[async_trait::async_trait]
impl PartitionFinder<TcpStream> for MockPartitionFinder {
    async fn create_connect_future(
        &self,
    ) -> futures::future::BoxFuture<'static, Result<TcpStream, crate::error::ConnectError>> {
        unimplemented!()
    }
}

/// Minimal Controller for exercising emit_nfs_reachability directly.
pub async fn make_test_controller(
    publisher: Arc<MockCloudWatchClient>,
    emit_period: Duration,
) -> Controller<TcpStream> {
    let (_status_requester, status_reporter) = create_status_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut proxy_config = ProxyConfig::default();
    proxy_config.nested_config.fs_id = "fs-test123".to_string();
    Controller::<TcpStream> {
        listener,
        partition_finder: Arc::new(MockPartitionFinder),
        proxy_id: ProxyIdentifier::new(),
        scale_up_attempt_count: 0,
        restart_count: 0,
        scale_up_config: DEFAULT_SCALE_UP_CONFIG,
        status_reporter,
        proxy_config,
        cw_publisher: Some(publisher),
        last_reachability_emitted: None,
        last_reachability_emit_at: None,
        reachability_emit_period: emit_period,
        consecutive_connect_failures: 0,
        unanswered_hellos: 0,
        has_connected: false,
        peer_verifier: |_, _| crate::peer_owner::PeerVerdict::Admit,
    }
}

// PartitionFinder that signals when establish_connection is reached (i.e. the controller got
// past peek()), then fails fast so the controller loops back to accept().
pub struct SignalingPartitionFinder {
    pub reached_establish: mpsc::UnboundedSender<()>,
    // Succeed with a connection the peer has already closed, instead of failing.
    pub dead_stream: bool,
}

#[async_trait::async_trait]
impl PartitionFinder<TcpStream> for SignalingPartitionFinder {
    async fn create_connect_future(
        &self,
    ) -> futures::future::BoxFuture<'static, Result<TcpStream, crate::error::ConnectError>> {
        unimplemented!("establish_connection is overridden; connect future is never used")
    }

    async fn establish_connection(
        &self,
        _deadline: Instant,
        _proxy_id: ProxyIdentifier,
    ) -> Result<
        (
            TcpStream,
            Option<crate::awsfile_rpc::PartitionId>,
            Option<ScaleUpConfig>,
        ),
        crate::error::ConnectError,
    > {
        let _ = self.reached_establish.send(());
        if self.dead_stream {
            return Ok((accept_loopback_stream().await, None, None));
        }
        Err(crate::error::ConnectError::Timeout)
    }
}

// Build a Controller bound to an ephemeral localhost port whose PartitionFinder signals when
// establish_connection is reached. Returns the listen address, the controller (spawn its run
// loop in the test), and a receiver that fires on each establish_connection.
pub async fn make_signaling_controller() -> (
    SocketAddr,
    Controller<TcpStream>,
    mpsc::UnboundedReceiver<()>,
) {
    let (addr, controller, rx, _status_requester) = make_signaling_controller_with(false).await;
    (addr, controller, rx)
}

// Also returns the status requester, which must stay alive while the controller runs an
// incarnation.
pub async fn make_signaling_controller_with(
    dead_stream: bool,
) -> (
    SocketAddr,
    Controller<TcpStream>,
    mpsc::UnboundedReceiver<()>,
    StatusRequester,
) {
    let (status_requester, status_reporter) = create_status_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let mut proxy_config = ProxyConfig::default();
    proxy_config.nested_config.fs_id = "fs-test123".to_string();
    let controller = Controller::<TcpStream> {
        listener,
        partition_finder: Arc::new(SignalingPartitionFinder {
            reached_establish: tx,
            dead_stream,
        }),
        proxy_id: ProxyIdentifier::new(),
        scale_up_attempt_count: 0,
        restart_count: 0,
        scale_up_config: DEFAULT_SCALE_UP_CONFIG,
        status_reporter,
        proxy_config,
        cw_publisher: None,
        last_reachability_emitted: None,
        last_reachability_emit_at: None,
        reachability_emit_period: Duration::from_secs(1),
        consecutive_connect_failures: 0,
        unanswered_hellos: 0,
        has_connected: false,
        peer_verifier: |_, _| crate::peer_owner::PeerVerdict::Admit,
    };
    (addr, controller, rx, status_requester)
}

/// Bind a loopback listener, connect to it, and return the accepted server-side stream
async fn accept_loopback_stream() -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    server
}

pub struct MockSuccessPartitionFinder;

#[async_trait::async_trait]
impl PartitionFinder<TcpStream> for MockSuccessPartitionFinder {
    async fn create_connect_future(
        &self,
    ) -> futures::future::BoxFuture<'static, Result<TcpStream, ConnectError>> {
        Box::pin(async { Ok(accept_loopback_stream().await) })
    }
}

pub struct MockFailPartitionFinder;

#[async_trait::async_trait]
impl PartitionFinder<TcpStream> for MockFailPartitionFinder {
    async fn create_connect_future(
        &self,
    ) -> futures::future::BoxFuture<'static, Result<TcpStream, ConnectError>> {
        Box::pin(async { Err(ConnectError::Timeout) })
    }
}

/// A partition finder that fails its first `fail_first_n` connect attempts and succeeds after
pub struct MockFailThenSucceedPartitionFinder {
    fail_first_n: usize,
    calls: Arc<AtomicUsize>,
}

impl MockFailThenSucceedPartitionFinder {
    pub fn new(fail_first_n: usize) -> Self {
        Self {
            fail_first_n,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl PartitionFinder<TcpStream> for MockFailThenSucceedPartitionFinder {
    async fn create_connect_future(
        &self,
    ) -> futures::future::BoxFuture<'static, Result<TcpStream, ConnectError>> {
        let prior = self.calls.fetch_add(1, Ordering::SeqCst);
        if prior < self.fail_first_n {
            Box::pin(async { Err(ConnectError::Timeout) })
        } else {
            Box::pin(async { Ok(accept_loopback_stream().await) })
        }
    }
}
