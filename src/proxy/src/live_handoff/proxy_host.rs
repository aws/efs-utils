//! efs-proxy's [`HandoffHost`] over the [`Switchboard`](super::Switchboard) of one incarnation.
//!
//! Every dial of the target binds a new incarnation value, recorded so a reconnect never
//! reuses it. The target is dialed at the mount target address, or on an endpoint at
//! endpoints from the mount session cache or CreateMountSession. A dial is connect and bind
//! only, never `AWSFILE_CHANNEL_INIT`.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as StdMutex, MutexGuard},
    time::Duration,
};

use log::warn;
use tokio::{
    sync::mpsc,
    time::{timeout_at, Instant},
};

use crate::{
    awsfile_prot::{BindResponse, ScaleUpConfig},
    awsfile_rpc::{AwsFileRpcClient, PartitionId, RpcClient},
    config_parser::{ProxyConfig, ENDPOINT_MODE},
    connections::{get_bind_response_string, PartitionFinder, ProxyStream, UpstreamTarget},
    controller::Event,
    error::RpcError,
    live_handoff_prot::{HelloArgs, HelloRes, HelloResOk},
    proxy_identifier::ProxyIdentifier,
};
use efs_client_core::live_handoff::{
    ControlError, DialError, FreezeTimeout, HandoffHost, HandoffOutcome, HandoffStats, Ignored,
    Notice, SourceInfo, TargetInfo, Timers,
};

use super::{
    hello_on_stream,
    switchboard::{
        close_stream, BundleId, BundleInfo, BundleState, HandoffRuntime, LegId, STALE_IN_FLIGHT,
    },
};

// On an endpoint the target comes from the mount session cache or CreateMountSession,
// which exist only with the `endpoint` feature.
#[cfg(feature = "endpoint")]
mod endpoint;
#[cfg(not(feature = "endpoint"))]
#[path = "proxy_host/endpoint/disabled.rs"]
mod endpoint;

/// The bundle a committed handoff moved to, for the controller.
#[derive(Debug, Clone)]
pub struct HandoffCommit {
    pub proxy_id: ProxyIdentifier,
    pub partition_id: Option<PartitionId>,
    pub scale_up_config: Option<ScaleUpConfig>,
}

/// The end of a handoff, for the controller.
#[derive(Debug, Clone)]
pub struct HandoffReport {
    /// The highest incarnation value bound during the handoff; the controller does not reuse it.
    pub last_incarnation: ProxyIdentifier,
    pub committed: Option<HandoffCommit>,
}

/// A bundle of the switchboard, as the coordinator calls it.
pub struct BundleConn {
    bundle: BundleId,
    /// The leg calls go on while it lives: the notice's for the source, the only one for the
    /// target.
    prefer: Option<LegId>,
    info: BundleInfo,
    /// The source's: the deadline of the notice it received.
    deadline: Option<Instant>,
}

/// A connection to the target, bound and not yet said HELLO.
pub struct DialedTarget<S> {
    stream: S,
    proxy_id: ProxyIdentifier,
    partition_id: Option<PartitionId>,
    scale_up_config: ScaleUpConfig,
    target: Option<UpstreamTarget>,
}

/// Where the target is dialed.
enum Targets {
    /// The mount target address; the network picks the server.
    SameAddress,
    /// Endpoints other than the source, from CreateMountSession, or from the
    /// mount session cache when CreateMountSession fails.
    Listed(Vec<UpstreamTarget>),
}

/// Why CreateMountSession gave no targets.
pub(super) enum CreateMountSessionFailure {
    /// The caller may not mount: the cache must not be used, as on reconnect. Only a build
    /// with the `endpoint` feature calls CreateMountSession, so only it can be denied.
    #[cfg(any(feature = "endpoint", test))]
    Denied(String),
    /// Any other failure, which the mount session cache stands in for.
    Failed(String),
}

/// CreateMountSession's targets; on a failure other than a denial, the cache's, read only then.
async fn targets_or_cache<F>(
    created: Result<Vec<UpstreamTarget>, CreateMountSessionFailure>,
    cached: impl FnOnce() -> F,
) -> Result<Vec<UpstreamTarget>, String>
where
    F: Future<Output = Option<Vec<UpstreamTarget>>>,
{
    match created {
        Ok(list) => Ok(list),
        #[cfg(any(feature = "endpoint", test))]
        Err(CreateMountSessionFailure::Denied(e)) => Err(e),
        Err(CreateMountSessionFailure::Failed(e)) => {
            warn!("event=live_handoff_targets source=create_mount_session error={e}");
            cached().await.ok_or(e)
        }
    }
}

/// The targets of one handoff, and the next one to dial.
pub struct TargetPlan {
    targets: Targets,
    next: usize,
}

/// What one handoff has bound and committed to, for its [`HandoffReport`].
struct Progress {
    last_incarnation: ProxyIdentifier,
    committed: Option<HandoffCommit>,
    /// The deadline of the notice being handled; the router is waited for until then.
    deadline: Option<Instant>,
}

pub struct ProxyHost<S: ProxyStream> {
    rt: Arc<HandoffRuntime<S>>,
    finder: Arc<dyn PartitionFinder<S> + Sync + Send>,
    config: ProxyConfig,
    events: mpsc::Sender<Event<S>>,
    progress: StdMutex<Progress>,
}

impl<S: ProxyStream> ProxyHost<S> {
    pub fn new(
        rt: Arc<HandoffRuntime<S>>,
        finder: Arc<dyn PartitionFinder<S> + Sync + Send>,
        config: ProxyConfig,
        events: mpsc::Sender<Event<S>>,
    ) -> Self {
        Self {
            rt,
            finder,
            config,
            events,
            progress: StdMutex::new(Progress {
                last_incarnation: ProxyIdentifier::default(),
                committed: None,
                deadline: None,
            }),
        }
    }

    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn source_ip(source_info: &BundleInfo) -> Option<IpAddr> {
        source_info
            .target
            .as_ref()
            .and_then(|t| t.remote_addr.parse::<SocketAddr>().ok())
            .map(|a| a.ip())
    }

    /// The file system's current endpoints, from CreateMountSession, as a reconnect
    /// gets them. The mount session cache is used only when CreateMountSession fails for a
    /// reason other than a denial.
    async fn endpoint_target_list(
        &self,
        source_ip: Option<IpAddr>,
    ) -> Result<Vec<UpstreamTarget>, String> {
        targets_or_cache(self.created_targets(source_ip).await, || {
            self.cached_targets(source_ip)
        })
        .await
    }
}

impl<S: ProxyStream> HandoffHost for ProxyHost<S> {
    type Origin = LegId;
    type Conn = BundleConn;
    type Dialed = DialedTarget<S>;
    type Plan = TargetPlan;
    /// None dials the finder's default address.
    type Addr = Option<UpstreamTarget>;

    fn stats(&self) -> &HandoffStats {
        &self.rt.board.stats
    }

    fn accept_notice(&self, notice: &Notice<LegId>) -> Result<(BundleConn, SourceInfo), Ignored> {
        let board = &self.rt.board;
        let source = board.active_bundle();
        if board.is_halted() {
            return Err(Ignored::Ending);
        }
        if board.bundle_of(notice.origin) != Some(source) {
            return Err(Ignored::NotFromActiveConnections);
        }
        if !board.bundle_capable(source) {
            return Err(Ignored::NotCapable);
        }
        let info = board.bundle_info(source).ok_or(Ignored::Gone)?;
        let source_info = SourceInfo {
            state_format_versions: info.state_format_versions.clone(),
        };
        Ok((
            BundleConn {
                bundle: source,
                prefer: Some(notice.origin),
                info,
                deadline: Some(notice.received + Timers::from_notice(&notice.args).deadline),
            },
            source_info,
        ))
    }

    /// The dials of this handoff count up from the highest identity bound so far: the source's,
    /// or one that an earlier handoff of this incarnation dialed, committed or not.
    fn begin(&self, source: &BundleConn) {
        let mut last_incarnation = source.info.proxy_id;
        if let Some(bound) = self.rt.board.highest_bound() {
            if bound.uuid == last_incarnation.uuid
                && bound.incarnation > last_incarnation.incarnation
            {
                last_incarnation = bound;
            }
        }
        *self.progress() = Progress {
            last_incarnation,
            committed: None,
            deadline: source.deadline,
        };
        self.rt.board.set_handoff_in_progress(true);
    }

    async fn finish(&self, _outcome: HandoffOutcome) {
        self.rt.board.set_handoff_in_progress(false);
        let report = {
            let mut p = self.progress();
            HandoffReport {
                last_incarnation: p.last_incarnation,
                committed: p.committed.take(),
            }
        };
        // An incarnation the handoff ended may have no controller loop left to tell; the
        // controller then reads the identities bound from the switchboard.
        if self.events.send(Event::HandoffEnded(report)).await.is_err()
            && !self.rt.shutdown_token().is_cancelled()
        {
            warn!("event=live_handoff_controller_gone");
        }
    }

    async fn plan_targets(&self, source: &BundleConn) -> Result<TargetPlan, String> {
        let source_ip = Self::source_ip(&source.info);
        let targets = if self.config.nested_config.endpoint_mode != ENDPOINT_MODE {
            Targets::SameAddress
        } else {
            Targets::Listed(self.endpoint_target_list(source_ip).await?)
        };
        Ok(TargetPlan { targets, next: 0 })
    }

    async fn next_target(
        &self,
        plan: &mut TargetPlan,
    ) -> Result<Option<Option<UpstreamTarget>>, String> {
        let list = match &plan.targets {
            Targets::SameAddress => return Ok(Some(None)),
            Targets::Listed(list) => list,
        };
        Ok(list.get(plan.next).cloned().map(|t| {
            plan.next += 1;
            Some(t)
        }))
    }

    /// Every dial is bound as a new incarnation, so it never joins the source's bundle or the
    /// binding of an abandoned dial. A dial sends bind and nothing else.
    async fn dial(
        &self,
        target: Option<UpstreamTarget>,
        deadline: Instant,
    ) -> Result<DialedTarget<S>, DialError> {
        let proxy_id = {
            let mut p = self.progress();
            p.last_incarnation.increment();
            p.last_incarnation
        };
        self.rt.board.note_bound(proxy_id);
        let connect = self.finder.create_connect_future_to(target.as_ref()).await;
        let mut stream = match timeout_at(deadline, connect).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(DialError(format!("connect failed: {e}"))),
            Err(_) => return Err(DialError("connect timed out".into())),
        };
        let bind = timeout_at(
            deadline,
            AwsFileRpcClient::bind_client_to_partition(&proxy_id.into(), &mut stream),
        )
        .await;
        let bind = match bind {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                close_stream(stream);
                return Err(DialError(format!("bind failed: {e}")));
            }
            Err(_) => {
                close_stream(stream);
                return Err(DialError("bind timed out".into()));
            }
        };
        let partition_id = match &bind.bind_response {
            BindResponse::READY(id) | BindResponse::PREFERRED(id) => Some(PartitionId { id: id.0 }),
            other => {
                let why = get_bind_response_string(other);
                close_stream(stream);
                return Err(DialError(why));
            }
        };
        Ok(DialedTarget {
            stream,
            proxy_id,
            partition_id,
            scale_up_config: bind.scale_up_config,
            target,
        })
    }

    async fn hello(
        &self,
        dialed: &mut DialedTarget<S>,
        args: &HelloArgs,
        timeout: Duration,
    ) -> Result<HelloRes, RpcError> {
        hello_on_stream(&mut dialed.stream, args, timeout).await
    }

    fn discard(&self, dialed: DialedTarget<S>) {
        close_stream(dialed.stream);
    }

    fn attach(
        &self,
        dialed: DialedTarget<S>,
        hello: &HelloResOk,
    ) -> Option<(BundleConn, TargetInfo)> {
        let info = BundleInfo {
            proxy_id: dialed.proxy_id,
            partition_id: dialed.partition_id,
            scale_up_config: Some(dialed.scale_up_config),
            server_id: hello.server_id.clone(),
            state_format_versions: hello.state_format_versions.clone(),
            target: dialed.target,
        };
        let board = &self.rt.board;
        let bundle = board.new_bundle(info.clone(), BundleState::Pending, true);
        let Some(leg) = self.rt.add_leg(bundle, dialed.stream) else {
            board.close_bundle(bundle);
            return None;
        };
        let bound_as = info.proxy_id.incarnation.to_string();
        Some((
            BundleConn {
                bundle,
                prefer: Some(leg),
                info,
                deadline: None,
            },
            TargetInfo { bound_as },
        ))
    }

    async fn call(
        &self,
        conn: &BundleConn,
        procedure: u32,
        args: Vec<u8>,
        deadline: Instant,
    ) -> Result<Vec<u8>, ControlError> {
        let board = &self.rt.board;
        let leg = board
            .pick_leg(conn.bundle, conn.prefer)
            .ok_or(ControlError::NotSent)?;
        board.call(leg, procedure, args, deadline).await
    }

    fn is_live(&self, conn: &BundleConn) -> bool {
        self.rt.board.pick_leg(conn.bundle, conn.prefer).is_some()
    }

    fn close(&self, conn: &BundleConn) {
        self.rt.board.close_bundle(conn.bundle);
    }

    /// A call that has had no reply for [`STALE_IN_FLIGHT`] would not return within the budget,
    /// and its reply must reach the NFS client: the freeze gives up at once, holding nothing.
    async fn freeze(&self, drain_by: Instant) -> Result<(), FreezeTimeout> {
        let stale = self.rt.board.stale_in_flight();
        if stale > 0 {
            warn!(
                "event=live_handoff_stale_calls count={stale} Calls with no reply for {}s; not freezing",
                STALE_IN_FLIGHT.as_secs()
            );
            return Err(FreezeTimeout);
        }
        if !self.rt.freeze(drain_by).await {
            warn!("event=live_handoff_freeze_not_taken The router is busy sending to a connection");
            return Err(FreezeTimeout);
        }
        if self.rt.board.wait_drained(drain_by).await {
            Ok(())
        } else {
            Err(FreezeTimeout)
        }
    }

    fn in_flight(&self) -> usize {
        self.rt.board.in_flight_count()
    }

    async fn release(&self) -> usize {
        let by = self.progress().deadline;
        self.rt.release(None, by).await
    }

    /// Makes the target bundle active, sends the held calls to it, and adopts its address for
    /// later connections. If the target's connection is gone by now, the switchboard ends the
    /// incarnation instead, which also stops the coordinator: the address is not adopted and
    /// nothing is reported as committed.
    async fn commit(&self, target: &BundleConn) -> usize {
        // The target holds the state now: wait for the router to say where the calls went.
        let released = self.rt.release(Some(target.bundle), None).await;
        if !self.rt.board.carries(target.bundle) {
            return released;
        }
        if let Some(t) = &target.info.target {
            self.finder.adopt_target(t).await;
        }
        self.progress().committed = Some(HandoffCommit {
            proxy_id: target.info.proxy_id,
            partition_id: target.info.partition_id,
            scale_up_config: target.info.scale_up_config,
        });
        released
    }

    fn set_survivable(&self, source: &BundleConn, survivable: bool) {
        self.rt.board.set_survivable(source.bundle, survivable);
    }

    async fn halt(&self) -> usize {
        let by = self.progress().deadline;
        self.rt.halt(by).await
    }

    async fn fail_incarnation(&self) {
        if !self.rt.shutdown_token().is_cancelled() {
            self.rt.board.fail_incarnation().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::ServerSocketReader,
        error::ConnectError,
        proxy_task::ConnectionMessage,
        rpc::rpc_domain::{RpcServerDispatcher, RpcServerReader},
        shutdown::ShutdownHandle,
        test_utils::get_test_config,
    };
    use tokio::io::DuplexStream;
    use tokio_util::sync::CancellationToken;

    fn target(addr: &str) -> UpstreamTarget {
        UpstreamTarget {
            remote_addr: addr.into(),
            mount_token: Some("t".into()),
        }
    }

    /// Records the addresses it is told to adopt; never dials.
    #[derive(Default)]
    struct RecordingFinder {
        adopted: StdMutex<Vec<UpstreamTarget>>,
    }

    #[async_trait::async_trait]
    impl PartitionFinder<DuplexStream> for RecordingFinder {
        async fn create_connect_future(
            &self,
        ) -> futures::future::BoxFuture<'static, Result<DuplexStream, ConnectError>> {
            Box::pin(async { Err(ConnectError::Timeout) })
        }

        async fn adopt_target(&self, target: &UpstreamTarget) {
            self.adopted.lock().unwrap().push(target.clone());
        }
    }

    fn bundle_info(incarnation: i64, target: Option<UpstreamTarget>) -> BundleInfo {
        BundleInfo {
            proxy_id: ProxyIdentifier {
                uuid: uuid::Uuid::from_u128(9),
                incarnation,
            },
            partition_id: None,
            scale_up_config: None,
            server_id: Vec::new(),
            state_format_versions: Vec::new(),
            target,
        }
    }

    /// A host over a fresh switchboard; the second value keeps the NFS client's side open.
    fn host() -> (
        ProxyHost<DuplexStream>,
        Arc<RecordingFinder>,
        mpsc::Receiver<ConnectionMessage>,
    ) {
        let (shutdown, _waiter) = ShutdownHandle::new(CancellationToken::new());
        let (kernel_tx, kernel) = mpsc::channel(16);
        let reader: Box<dyn ServerSocketReader<DuplexStream>> = Box::new(RpcServerReader {
            dispatcher: RpcServerDispatcher { sender: kernel_tx },
        });
        let (rt, _, _) = HandoffRuntime::start(shutdown, reader, bundle_info(1, None), true);
        let finder = Arc::new(RecordingFinder::default());
        let (events, _) = mpsc::channel(4);
        (
            ProxyHost::new(rt, finder.clone(), get_test_config(), events),
            finder,
            kernel,
        )
    }

    fn pending_target(host: &ProxyHost<DuplexStream>) -> BundleConn {
        let info = bundle_info(2, Some(target("192.0.2.9:443")));
        let bundle = host
            .rt
            .board
            .new_bundle(info.clone(), BundleState::Pending, true);
        BundleConn {
            bundle,
            prefer: None,
            info,
            deadline: None,
        }
    }

    #[tokio::test]
    async fn a_commit_adopts_the_target_address_and_reports_the_commit() {
        let (host, finder, _kernel) = host();
        let conn = pending_target(&host);
        let (proxy_side, _server_side) = tokio::io::duplex(1 << 16);
        host.rt.add_leg(conn.bundle, proxy_side).unwrap();
        host.commit(&conn).await;
        assert_eq!(
            *finder.adopted.lock().unwrap(),
            vec![target("192.0.2.9:443")]
        );
        assert_eq!(
            host.progress()
                .committed
                .as_ref()
                .map(|c| c.proxy_id.incarnation),
            Some(2)
        );
    }

    #[tokio::test]
    async fn a_commit_to_a_target_with_no_connection_adopts_nothing() {
        let (host, finder, _kernel) = host();
        let conn = pending_target(&host);
        host.commit(&conn).await;
        assert!(host.rt.board.is_halted());
        assert!(finder.adopted.lock().unwrap().is_empty());
        assert!(host.progress().committed.is_none());
    }

    #[tokio::test]
    async fn create_mount_session_targets_are_used_without_reading_the_cache() {
        let fresh = vec![target("192.0.2.2:443")];
        let got = targets_or_cache(Ok(fresh.clone()), || async {
            panic!("the cache is read only when CreateMountSession fails")
        })
        .await;
        assert_eq!(got, Ok(fresh));
    }

    #[tokio::test]
    async fn a_denial_never_falls_back_to_the_cache() {
        let got = targets_or_cache(
            Err(CreateMountSessionFailure::Denied("denied".into())),
            || async { panic!("a denied caller must not use cached tokens") },
        )
        .await;
        assert_eq!(got, Err("denied".into()));
    }

    #[tokio::test]
    async fn another_failure_falls_back_to_the_cache() {
        let cached = vec![target("192.0.2.3:443")];
        let got = targets_or_cache(
            Err(CreateMountSessionFailure::Failed("throttled".into())),
            || async { Some(cached.clone()) },
        )
        .await;
        assert_eq!(got, Ok(cached));
        let got = targets_or_cache(
            Err(CreateMountSessionFailure::Failed("throttled".into())),
            || async { None },
        )
        .await;
        assert_eq!(got, Err("throttled".into()));
    }
}
