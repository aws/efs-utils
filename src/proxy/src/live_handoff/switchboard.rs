//! The data path of an incarnation that can be handed off: the NFS client's connection stays
//! up while the server connections behind it are replaced.
//!
//! Server connections ("legs") are grouped into bundles, one per bind identity. The active
//! bundle carries the NFS client's calls; during a handoff a pending bundle holds the
//! target. A failed leg of the active bundle ends the incarnation, as without handoff, and so
//! does a commit to a target whose legs have all failed.
//!
//! The router can be frozen (new calls are held in a bounded buffer while in-flight calls
//! drain) and released to the active bundle or, on commit, to the target. Each leg's reader
//! takes out replies to the proxy's own control calls, and answers handoff notices and passes
//! them to the coordinator; neither reaches the NFS client. Server callback calls are remembered
//! so the NFS client's reply returns on the leg that delivered the call. A halted switchboard
//! forwards nothing from the NFS client, for an incarnation that must end.

use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc, Mutex as StdMutex},
    time::Duration,
};

use bytes::BytesMut;
use futures::future::join_all;
use log::{debug, info, warn};
use tokio::{
    io::{split, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{mpsc, oneshot, Notify},
    time::{timeout, timeout_at, Instant},
};
use tokio_util::sync::CancellationToken;

use crate::{
    awsfile_prot::ScaleUpConfig,
    awsfile_rpc::PartitionId,
    connection_task::CLOSE_TIMEOUT,
    connections::{ProxyStream, UpstreamTarget},
    domain::ServerSocketReader,
    error::RpcError,
    live_handoff_prot::{
        self as prot, HelloArgs, NoticeArgs, RpcHeader, AWSFILE_CALLBACK_PROGRAM,
        AWSFILE_CALLBACK_VERSION, AWSFILE_PROGRAM, AWSFILE_VERSION, CB_PROC_HANDOFF_NOTICE,
    },
    proxy_identifier::ProxyIdentifier,
    rpc::{
        rpc::{BufferedRpcReader, RpcBatch, RpcBufferedReaderError},
        rpc_domain::ServerReaderErrorHandler,
    },
    shutdown::{ShutdownHandle, ShutdownReason},
};

pub use efs_client_core::live_handoff::{status_of, ControlError, HandoffStats};

use super::{hello_on_stream, HELLO_TIMEOUT};

pub type LegId = u64;
pub type BundleId = u64;

/// Calls held while frozen. The NFS client has at most one call per session slot outstanding,
/// so this is only reached by a misbehaving client; the router then stops reading until release.
pub const MAX_HELD_CALLS: usize = 1024;
pub const MAX_HELD_BYTES: usize = 64 * 1024 * 1024;

/// A call with no reply for this long makes a freeze give up at once rather than wait for it.
pub const STALE_IN_FLIGHT: Duration = Duration::from_secs(120);

/// Remembered callback calls; more than this means the client is not answering them.
const MAX_CALLBACK_ORIGINS: usize = 4096;

/// In-flight calls above which entries with no reply for [`STALE_IN_FLIGHT`] are dropped. A
/// dropped entry still counts as a stale call, so a freeze never waits past it.
const IN_FLIGHT_PURGE_ABOVE: usize = 16 * 1024;

/// Control call xids are this far from the client's latest xid, which counts up by one per call.
const CONTROL_XID_DISTANCE: u32 = 0x4000_0000;

const LEG_QUEUE_DEPTH: usize = 64;

/// Timed-out control calls remembered above which those older than [`STALE_IN_FLIGHT`] are
/// forgotten.
const CONTROL_LATE_PURGE_ABOVE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleState {
    /// Carries the NFS client's calls.
    Active,
    /// The target of a handoff in progress.
    Pending,
    /// Closing; its legs ending is expected.
    Retiring,
}

/// What a bundle is bound as, and what its servers said to HELLO.
#[derive(Clone, Debug)]
pub struct BundleInfo {
    pub proxy_id: ProxyIdentifier,
    pub partition_id: Option<PartitionId>,
    pub scale_up_config: Option<ScaleUpConfig>,
    pub server_id: Vec<u8>,
    /// The state format versions the server listed in its HELLO reply.
    pub state_format_versions: Vec<u32>,
    /// The address the bundle was dialed at, when it differs from the finder's default.
    pub target: Option<UpstreamTarget>,
}

struct Bundle {
    info: BundleInfo,
    state: BundleState,
    legs: Vec<LegId>,
    next: usize,
    /// Every connection of the bundle said HELLO OK.
    capable: bool,
    /// Losing every leg does not end the incarnation: GET_STATE from it has completed.
    survivable: bool,
}

struct Leg {
    bundle: BundleId,
    sender: Option<mpsc::Sender<RpcBatch>>,
}

struct State {
    next_id: u64,
    legs: HashMap<LegId, Leg>,
    bundles: HashMap<BundleId, Bundle>,
    active: BundleId,
    in_flight: HashMap<u32, Instant>,
    /// Stale calls dropped from `in_flight` to bound its size. Their replies can no longer be
    /// matched, so every later freeze gives up as it does while a stale call is in flight.
    stale_dropped: usize,
    draining: bool,
    callback_origin: HashMap<u32, (LegId, BundleId)>,
    control: HashMap<u32, (LegId, oneshot::Sender<BytesMut>)>,
    /// Control calls that timed out, by xid, so that a late reply is dropped rather than
    /// forwarded to the NFS client.
    control_late: HashMap<u32, Instant>,
    last_client_xid: Option<u32>,
    control_seq: u32,
    handoff_in_progress: bool,
    halted: bool,
    /// The highest identity a handoff has bound a connection as.
    highest_bound: Option<ProxyIdentifier>,
}

impl State {
    fn alloc_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn alloc_control_xid(&mut self) -> u32 {
        loop {
            self.control_seq = self.control_seq.wrapping_add(1);
            let xid = self
                .last_client_xid
                .unwrap_or(0)
                .wrapping_add(CONTROL_XID_DISTANCE)
                .wrapping_add(self.control_seq);
            if !self.control.contains_key(&xid)
                && !self.control_late.contains_key(&xid)
                && !self.in_flight.contains_key(&xid)
            {
                return xid;
            }
        }
    }

    /// The leg of the active bundle the next call goes to, round robin.
    fn next_active_leg(&mut self) -> Option<(LegId, mpsc::Sender<RpcBatch>)> {
        let bundle = self.bundles.get_mut(&self.active)?;
        for _ in 0..bundle.legs.len() {
            let id = bundle.legs[bundle.next % bundle.legs.len()];
            bundle.next = bundle.next.wrapping_add(1);
            if let Some(sender) = self.legs.get(&id).and_then(|l| l.sender.clone()) {
                return Some((id, sender));
            }
        }
        None
    }

    fn sender(&self, leg: LegId) -> Option<mpsc::Sender<RpcBatch>> {
        self.legs.get(&leg).and_then(|l| l.sender.clone())
    }

    /// Whether `bundle` has a leg that messages can be sent on.
    fn has_live_leg(&self, bundle: BundleId) -> bool {
        self.bundles.get(&bundle).is_some_and(|b| {
            b.legs
                .iter()
                .any(|id| self.legs.get(id).is_some_and(|l| l.sender.is_some()))
        })
    }

    /// Remembers a control call that timed out, so that its reply is dropped if it comes.
    fn bury_control(&mut self, xid: u32, now: Instant) {
        self.control.remove(&xid);
        if self.control_late.len() >= CONTROL_LATE_PURGE_ABOVE {
            self.control_late
                .retain(|_, at| now.saturating_duration_since(*at) < STALE_IN_FLIGHT);
        }
        self.control_late.insert(xid, now);
    }
}

/// A handoff notice, taken off the leg it names.
pub type Notice = efs_client_core::live_handoff::Notice<LegId>;

/// How a leg's task ended.
pub enum LegEnd {
    Read(RpcBufferedReaderError),
    Reason(Option<ShutdownReason>),
}

/// Shared, non-generic state of a handoff-capable incarnation.
pub struct Switchboard {
    state: StdMutex<State>,
    drained: Notify,
    notices: mpsc::Sender<Notice>,
    shutdown: ShutdownHandle,
    pub stats: HandoffStats,
}

impl Switchboard {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn handoff_in_progress(&self) -> bool {
        self.lock().handoff_in_progress
    }

    pub fn set_handoff_in_progress(&self, value: bool) {
        self.lock().handoff_in_progress = value;
    }

    /// Stops every message from the NFS client from reaching any server connection, for good.
    pub fn halt(&self) {
        self.lock().halted = true;
    }

    pub fn is_halted(&self) -> bool {
        self.lock().halted
    }

    /// Records an identity a handoff bound a connection as.
    pub fn note_bound(&self, proxy_id: ProxyIdentifier) {
        let mut st = self.lock();
        if st
            .highest_bound
            .is_none_or(|h| h.uuid != proxy_id.uuid || h.incarnation < proxy_id.incarnation)
        {
            st.highest_bound = Some(proxy_id);
        }
    }

    /// The highest identity a handoff bound a connection as, so a reconnect never reuses it.
    pub fn highest_bound(&self) -> Option<ProxyIdentifier> {
        self.lock().highest_bound
    }

    pub fn active_bundle(&self) -> BundleId {
        self.lock().active
    }

    /// Whether `bundle` carries the NFS client's calls: it is the active one and the switchboard
    /// is not halted.
    pub fn carries(&self, bundle: BundleId) -> bool {
        let st = self.lock();
        !st.halted && st.active == bundle
    }

    /// The identity the active bundle is bound as.
    pub fn active_proxy_id(&self) -> Option<ProxyIdentifier> {
        let st = self.lock();
        st.bundles.get(&st.active).map(|b| b.info.proxy_id)
    }

    pub fn bundle_info(&self, bundle: BundleId) -> Option<BundleInfo> {
        self.lock().bundles.get(&bundle).map(|b| b.info.clone())
    }

    pub fn bundle_capable(&self, bundle: BundleId) -> bool {
        self.lock().bundles.get(&bundle).is_some_and(|b| b.capable)
    }

    pub fn bundle_of(&self, leg: LegId) -> Option<BundleId> {
        self.lock().legs.get(&leg).map(|l| l.bundle)
    }

    pub fn leg_count(&self, bundle: BundleId) -> usize {
        self.lock().bundles.get(&bundle).map_or(0, |b| b.legs.len())
    }

    /// `preferred` if it is still a live leg of `bundle`, else any live leg of it.
    pub fn pick_leg(&self, bundle: BundleId, preferred: Option<LegId>) -> Option<LegId> {
        let st = self.lock();
        let b = st.bundles.get(&bundle)?;
        let live = |id: &LegId| st.legs.get(id).is_some_and(|l| l.sender.is_some());
        preferred
            .filter(|p| b.legs.contains(p) && live(p))
            .or_else(|| b.legs.iter().copied().find(live))
    }

    pub fn set_survivable(&self, bundle: BundleId, value: bool) {
        if let Some(b) = self.lock().bundles.get_mut(&bundle) {
            b.survivable = value;
        }
    }

    pub fn new_bundle(&self, info: BundleInfo, state: BundleState, capable: bool) -> BundleId {
        let mut st = self.lock();
        let id = st.alloc_id();
        st.bundles.insert(
            id,
            Bundle {
                info,
                state,
                legs: Vec::new(),
                next: 0,
                capable,
                survivable: false,
            },
        );
        id
    }

    /// Makes `bundle` the active one; the previous active bundle starts retiring. False, with
    /// nothing changed, if `bundle` has no live leg to carry the calls. A leg that fails after
    /// this returns true finds its bundle active in [`leg_down`](Self::leg_down), which ends
    /// the incarnation.
    fn activate(&self, bundle: BundleId) -> bool {
        let mut st = self.lock();
        if !st.has_live_leg(bundle) {
            return false;
        }
        let old = st.active;
        if old == bundle {
            return true;
        }
        if let Some(b) = st.bundles.get_mut(&old) {
            b.state = BundleState::Retiring;
        }
        if let Some(b) = st.bundles.get_mut(&bundle) {
            b.state = BundleState::Active;
        }
        st.active = bundle;
        true
    }

    /// Closes every leg of `bundle` once the messages queued on it are written.
    pub fn close_bundle(&self, bundle: BundleId) {
        let mut senders = Vec::new();
        {
            let mut st = self.lock();
            let legs = match st.bundles.get_mut(&bundle) {
                Some(b) => {
                    b.state = BundleState::Retiring;
                    b.legs.clone()
                }
                None => return,
            };
            if legs.is_empty() {
                st.bundles.remove(&bundle);
            }
            for id in legs {
                if let Some(l) = st.legs.get_mut(&id) {
                    senders.extend(l.sender.take());
                }
            }
        }
        drop(senders);
    }

    /// Registers a leg of `bundle`; None if the bundle is gone or closing.
    fn register_leg(&self, bundle: BundleId, sender: mpsc::Sender<RpcBatch>) -> Option<LegId> {
        let mut st = self.lock();
        match st.bundles.get(&bundle) {
            Some(b) if b.state != BundleState::Retiring => {}
            _ => return None,
        }
        let id = st.alloc_id();
        st.legs.insert(
            id,
            Leg {
                bundle,
                sender: Some(sender),
            },
        );
        st.bundles.get_mut(&bundle)?.legs.push(id);
        Some(id)
    }

    /// Routes messages from the NFS client: calls to the next leg of the active bundle, recorded
    /// as in flight until their reply or a failure to send them; replies to the leg the call
    /// they answer came from.
    async fn dispatch(&self, rpcs: Vec<BytesMut>) {
        if rpcs.is_empty() {
            return;
        }
        // Per connection: what goes on it, and the xids of the calls among them.
        let mut groups: Vec<(mpsc::Sender<RpcBatch>, Vec<BytesMut>, Vec<u32>)> =
            Vec::with_capacity(1);
        {
            let mut st = self.lock();
            if st.halted {
                debug!(
                    "event=live_handoff_halted_drop count={} The incarnation is ending",
                    rpcs.len()
                );
                return;
            }
            let mut default_leg: Option<(LegId, mpsc::Sender<RpcBatch>)> = None;
            let now = Instant::now();
            for rpc in rpcs {
                let mut call_xid = None;
                let target = match prot::peek_rpc_header(&rpc) {
                    Some(RpcHeader::Reply { xid }) => match st.callback_origin.remove(&xid) {
                        Some((leg, bundle)) => match st.sender(leg) {
                            Some(s) => Some((leg, s)),
                            // The leg that delivered the call is gone. Another leg of the
                            // active bundle may take the reply; any other bundle never sent
                            // the call.
                            None if bundle == st.active => None,
                            None => {
                                debug!("event=live_handoff_callback_reply_dropped xid={xid}");
                                continue;
                            }
                        },
                        None => None,
                    },
                    Some(RpcHeader::Call { xid, .. }) => {
                        if st.in_flight.len() > IN_FLIGHT_PURGE_ABOVE {
                            let before = st.in_flight.len();
                            st.in_flight.retain(|_, sent| {
                                now.saturating_duration_since(*sent) < STALE_IN_FLIGHT
                            });
                            let dropped = before - st.in_flight.len();
                            if dropped > 0 {
                                warn!("event=live_handoff_stale_calls_dropped count={dropped}");
                            }
                            st.stale_dropped += dropped;
                        }
                        call_xid = Some(xid);
                        // The NFS client now owns this xid.
                        st.control_late.remove(&xid);
                        let newer = st
                            .last_client_xid
                            .is_none_or(|last| xid.wrapping_sub(last) < CONTROL_XID_DISTANCE);
                        if newer {
                            st.last_client_xid = Some(xid);
                        }
                        None
                    }
                    None => None,
                };
                let target = match target {
                    Some(t) => t,
                    None => {
                        if default_leg.is_none() {
                            default_leg = st.next_active_leg();
                        }
                        match &default_leg {
                            Some(t) => t.clone(),
                            None => {
                                warn!("event=live_handoff_no_connection Dropping a message from the NFS client");
                                continue;
                            }
                        }
                    }
                };
                if let Some(xid) = call_xid {
                    st.in_flight.insert(xid, now);
                }
                let group = match groups
                    .iter_mut()
                    .find(|(s, _, _)| s.same_channel(&target.1))
                {
                    Some(g) => g,
                    None => {
                        groups.push((target.1, Vec::new(), Vec::new()));
                        groups.last_mut().expect("just pushed")
                    }
                };
                group.1.push(rpc);
                group.2.extend(call_xid);
            }
        }
        for (sender, rpcs, xids) in groups {
            if sender.send(RpcBatch { rpcs }).await.is_err() {
                debug!("event=live_handoff_send_failed The connection closed");
                let mut st = self.lock();
                for xid in xids {
                    st.in_flight.remove(&xid);
                }
            }
        }
    }

    /// Takes apart a batch from a server leg. Returns what the domain should see, and the
    /// notices and replies to them the leg must handle.
    fn demux(&self, leg: LegId, rpcs: Vec<BytesMut>) -> (Vec<BytesMut>, Vec<(u32, BytesMut)>) {
        let mut forward = Vec::with_capacity(rpcs.len());
        let mut notices = Vec::new();
        let mut notify = false;
        {
            let mut st = self.lock();
            for rpc in rpcs {
                match prot::peek_rpc_header(&rpc) {
                    Some(RpcHeader::Reply { xid }) => {
                        if let Some((_, waiter)) = st.control.remove(&xid) {
                            let _ = waiter.send(rpc);
                            continue;
                        }
                        if st.control_late.remove(&xid).is_some() {
                            debug!("event=live_handoff_late_control_reply xid={xid} Dropped");
                            continue;
                        }
                        if st.in_flight.remove(&xid).is_some()
                            && st.draining
                            && st.in_flight.is_empty()
                        {
                            notify = true;
                        }
                        forward.push(rpc);
                    }
                    Some(RpcHeader::Call {
                        xid,
                        program: AWSFILE_CALLBACK_PROGRAM,
                        version: AWSFILE_CALLBACK_VERSION,
                        procedure: CB_PROC_HANDOFF_NOTICE,
                    }) => notices.push((xid, rpc)),
                    Some(RpcHeader::Call { xid, .. }) => {
                        if st.callback_origin.len() >= MAX_CALLBACK_ORIGINS {
                            warn!(
                                "event=live_handoff_callback_origins_reset count={}",
                                st.callback_origin.len()
                            );
                            st.callback_origin.clear();
                        }
                        let bundle = st.legs.get(&leg).map_or(st.active, |l| l.bundle);
                        st.callback_origin.insert(xid, (leg, bundle));
                        forward.push(rpc);
                    }
                    None => forward.push(rpc),
                }
            }
        }
        if notify {
            self.drained.notify_waiters();
        }
        (forward, notices)
    }

    /// Passes a notice to the coordinator, then answers it on the leg it arrived on. The reply
    /// only acknowledges the call; a notice that is invalid or finds the queue full is logged.
    async fn take_notice(&self, leg: LegId, xid: u32, frame: BytesMut) {
        let received = Instant::now();
        match prot::call_args(&frame)
            .map_err(ControlError::from)
            .and_then(|a| NoticeArgs::decode(&a).map_err(ControlError::from))
        {
            Ok(args) => {
                self.stats.notices.fetch_add(1, Ordering::Relaxed);
                let notice = Notice {
                    origin: leg,
                    args,
                    received,
                };
                if self.notices.try_send(notice).is_err() {
                    warn!("event=live_handoff_notice_dropped reason=busy");
                }
            }
            Err(e) => warn!("event=live_handoff_notice_invalid error={e}"),
        }
        let sender = self.lock().sender(leg);
        match prot::encode_success_reply(xid, Vec::new()) {
            Ok(reply) => {
                if let Some(sender) = sender {
                    let _ = sender
                        .send(RpcBatch {
                            rpcs: vec![BytesMut::from(&reply[..])],
                        })
                        .await;
                }
            }
            Err(e) => warn!("event=live_handoff_notice_reply_failed error={e}"),
        }
    }

    /// Waits until every forwarded call has its reply, or the deadline.
    pub async fn wait_drained(&self, deadline: Instant) -> bool {
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.lock();
                if st.in_flight.is_empty() {
                    st.draining = false;
                    return true;
                }
                st.draining = true;
            }
            if timeout_at(deadline, notified).await.is_err() {
                self.lock().draining = false;
                return false;
            }
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.lock().in_flight.len()
    }

    /// Calls forwarded [`STALE_IN_FLIGHT`] or more ago that still have no reply, those dropped
    /// to bound the in-flight table included. A freeze cannot drain while there is one.
    pub fn stale_in_flight(&self) -> usize {
        let now = Instant::now();
        let st = self.lock();
        st.stale_dropped
            + st.in_flight
                .values()
                .filter(|sent| now.saturating_duration_since(**sent) >= STALE_IN_FLIGHT)
                .count()
    }

    /// Sends an AWSFILE call of the proxy's own on `leg` and waits for its reply payload.
    /// [`ControlError::NotSent`] means the call never left; any other error leaves open whether
    /// the server ran it.
    /// A reply that arrives after the deadline is dropped, never forwarded to the NFS client.
    pub async fn call(
        &self,
        leg: LegId,
        procedure: u32,
        args: Vec<u8>,
        deadline: Instant,
    ) -> Result<Vec<u8>, ControlError> {
        let (tx, rx) = oneshot::channel();
        let (xid, sender) = {
            let mut st = self.lock();
            let sender = st.sender(leg).ok_or(ControlError::NotSent)?;
            let xid = st.alloc_control_xid();
            st.control.insert(xid, (leg, tx));
            (xid, sender)
        };
        let frame = match prot::encode_call(xid, AWSFILE_PROGRAM, AWSFILE_VERSION, procedure, args)
        {
            Ok(f) => f,
            Err(e) => {
                warn!("event=live_handoff_encode_failed procedure={procedure} error={e}");
                self.lock().control.remove(&xid);
                return Err(ControlError::NotSent);
            }
        };
        // A connection whose queue stays full until the deadline never takes the call.
        let sent = timeout_at(
            deadline,
            sender.send(RpcBatch {
                rpcs: vec![BytesMut::from(&frame[..])],
            }),
        )
        .await;
        if !matches!(sent, Ok(Ok(()))) {
            self.lock().control.remove(&xid);
            return Err(ControlError::NotSent);
        }
        match timeout_at(deadline, rx).await {
            Ok(Ok(reply)) => Ok(prot::reply_payload(&reply)?),
            Ok(Err(_)) => Err(ControlError::LegGone),
            Err(_) => {
                self.lock().bury_control(xid, Instant::now());
                Err(ControlError::Timeout)
            }
        }
    }

    /// A leg's task ended. Ends the incarnation if the leg belonged to the active bundle, as a
    /// failed server connection does without handoff.
    async fn leg_down(&self, leg: LegId, end: LegEnd) {
        let escalate = {
            let mut st = self.lock();
            let Some(l) = st.legs.remove(&leg) else {
                return;
            };
            st.control.retain(|_, (owner, _)| *owner != leg);
            let mut escalate = false;
            let mut remove_bundle = false;
            if let Some(b) = st.bundles.get_mut(&l.bundle) {
                b.legs.retain(|x| *x != leg);
                match b.state {
                    BundleState::Active => escalate = !b.survivable,
                    BundleState::Pending => {
                        info!("event=live_handoff_target_connection_lost")
                    }
                    BundleState::Retiring => remove_bundle = b.legs.is_empty(),
                }
            }
            if remove_bundle {
                st.bundles.remove(&l.bundle);
            }
            escalate
        };
        if !escalate {
            if let LegEnd::Read(e) = &end {
                debug!("event=live_handoff_connection_closed error={e}");
            }
            return;
        }
        let reason = match end {
            LegEnd::Read(e) => Some(ServerReaderErrorHandler::get_shutdown_reason(&e)),
            LegEnd::Reason(r) => r,
        };
        self.shutdown.clone().exit(reason).await;
    }

    /// Ends the incarnation, for a handoff that can resume nowhere.
    pub async fn fail_incarnation(&self) {
        self.shutdown
            .clone()
            .exit(Some(ShutdownReason::NeedsRestart))
            .await;
    }
}

enum RouterCmd {
    Freeze(oneshot::Sender<()>),
    Release {
        commit_to: Option<BundleId>,
        done: oneshot::Sender<usize>,
    },
}

/// The handoff data path of one incarnation, generic over the server connection type.
pub struct HandoffRuntime<S> {
    pub board: Arc<Switchboard>,
    server_reader: Box<dyn ServerSocketReader<S>>,
    /// Unbounded, so that a command is queued at once and never lost: the router runs them in
    /// order, and a release always follows the freeze it ends.
    router: mpsc::UnboundedSender<RouterCmd>,
    notices: StdMutex<Option<mpsc::Receiver<Notice>>>,
}

impl<S: ProxyStream> HandoffRuntime<S> {
    /// Starts the router and returns the runtime, the source bundle, and the sender the NFS
    /// client's dispatcher sends to.
    pub fn start(
        shutdown: ShutdownHandle,
        server_reader: Box<dyn ServerSocketReader<S>>,
        source: BundleInfo,
        capable: bool,
    ) -> (Arc<Self>, BundleId, mpsc::Sender<RpcBatch>) {
        let (notice_tx, notice_rx) = mpsc::channel(4);
        let mut state = State {
            next_id: 0,
            legs: HashMap::new(),
            bundles: HashMap::new(),
            active: 0,
            in_flight: HashMap::new(),
            stale_dropped: 0,
            draining: false,
            callback_origin: HashMap::new(),
            control: HashMap::new(),
            control_late: HashMap::new(),
            last_client_xid: None,
            control_seq: 0,
            handoff_in_progress: false,
            halted: false,
            highest_bound: None,
        };
        let source_id = state.alloc_id();
        state.bundles.insert(
            source_id,
            Bundle {
                info: source,
                state: BundleState::Active,
                legs: Vec::new(),
                next: 0,
                capable,
                survivable: false,
            },
        );
        state.active = source_id;
        let board = Arc::new(Switchboard {
            state: StdMutex::new(state),
            drained: Notify::new(),
            notices: notice_tx,
            shutdown: shutdown.clone(),
            stats: HandoffStats::default(),
        });
        let (input_tx, input_rx) = mpsc::channel(LEG_QUEUE_DEPTH);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        tokio::spawn(run_router(
            board.clone(),
            input_rx,
            cmd_rx,
            shutdown.cancellation_token.clone(),
        ));
        let rt = Arc::new(Self {
            board,
            server_reader,
            router: cmd_tx,
            notices: StdMutex::new(Some(notice_rx)),
        });
        (rt, source_id, input_tx)
    }

    pub fn take_notices(&self) -> Option<mpsc::Receiver<Notice>> {
        self.notices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.board.shutdown.cancellation_token.clone()
    }

    /// Starts a leg of `bundle` on `stream`. A stream for a bundle that is gone is closed.
    pub fn add_leg(&self, bundle: BundleId, stream: S) -> Option<LegId> {
        let (tx, rx) = mpsc::channel(LEG_QUEUE_DEPTH);
        let Some(id) = self.board.register_leg(bundle, tx) else {
            close_stream(stream);
            return None;
        };
        spawn_leg(
            self.board.clone(),
            id,
            stream,
            rx,
            self.server_reader.clone(),
            self.shutdown_token(),
        );
        Some(id)
    }

    /// Adds scale-up connections bound as `proxy_id` to the active bundle, after HELLO. Streams
    /// bound for a bundle that is no longer active, or found during a handoff, are closed.
    pub async fn add_scale_up_streams(&self, proxy_id: ProxyIdentifier, mut streams: Vec<S>) {
        let target = {
            let st = self.board.lock();
            st.bundles
                .get(&st.active)
                .filter(|b| b.info.proxy_id == proxy_id && !st.handoff_in_progress)
                .map(|b| (st.active, b.capable))
        };
        let Some((bundle, capable)) = target else {
            info!(
                "event=live_handoff_scale_up_dropped count={} The connections were bound for another bundle",
                streams.len()
            );
            streams.into_iter().for_each(close_stream);
            return;
        };
        if capable {
            let args = HelloArgs::source();
            let replies = join_all(
                streams
                    .iter_mut()
                    .map(|s| hello_on_stream(s, &args, HELLO_TIMEOUT)),
            )
            .await;
            if !replies.iter().all(|r| matches!(r, Ok(Ok(_)))) {
                warn!("event=live_handoff_capability_lost reason=scale_up_hello_failed");
                if let Some(b) = self.board.lock().bundles.get_mut(&bundle) {
                    b.capable = false;
                }
            }
            // A connection whose HELLO got no reply may hold part of one: it is closed, not used.
            for (stream, reply) in streams.into_iter().zip(replies) {
                if matches!(&reply, Err(e) if e.no_reply()) {
                    close_stream(stream);
                } else {
                    self.add_leg(bundle, stream);
                }
            }
            return;
        }
        for stream in streams {
            self.add_leg(bundle, stream);
        }
    }

    /// Adds a connection that has not said HELLO to the active bundle, which then cannot be
    /// handed off.
    pub fn add_unprobed_connection(&self, stream: S) {
        let bundle = {
            let mut st = self.board.lock();
            let active = st.active;
            if let Some(b) = st.bundles.get_mut(&active) {
                b.capable = false;
            }
            active
        };
        self.add_leg(bundle, stream);
    }

    /// Holds new calls from the NFS client until `release`. False if the router did not take
    /// the freeze by `by` (it is busy sending to a connection that does not read); it takes it
    /// later, and the release that follows ends it.
    pub async fn freeze(&self, by: Instant) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.router.send(RouterCmd::Freeze(tx)).is_err() {
            return false;
        }
        matches!(timeout_at(by, rx).await, Ok(Ok(())))
    }

    /// Sends the held calls, to `commit_to` (which becomes the active bundle) or to the active
    /// bundle. Returns how many calls were held.
    ///
    /// A `commit_to` whose every connection is gone cannot carry them, and the bundle it
    /// replaces no longer serves the client: the switchboard is halted, the held calls are
    /// dropped and the incarnation ends, as when a connection of the active bundle fails.
    ///
    /// With `by`, waits for the router until then: a release it has not run by then still runs,
    /// and 0 is returned.
    pub async fn release(&self, commit_to: Option<BundleId>, by: Option<Instant>) -> usize {
        let (tx, rx) = oneshot::channel();
        if self
            .router
            .send(RouterCmd::Release {
                commit_to,
                done: tx,
            })
            .is_err()
        {
            return 0;
        }
        match by {
            None => rx.await.unwrap_or(0),
            Some(by) => match timeout_at(by, rx).await {
                Ok(count) => count.unwrap_or(0),
                Err(_) => {
                    warn!("event=live_handoff_release_queued The router is busy; the held calls go once it is free");
                    0
                }
            },
        }
    }

    /// Halts the switchboard and drops the held calls: the NFS client retransmits them after it
    /// reconnects. Returns how many calls were held, if the router ran it by `by`.
    pub async fn halt(&self, by: Option<Instant>) -> usize {
        self.board.halt();
        self.release(None, by).await
    }
}

/// Shuts the write side down gracefully, waiting at most [`CLOSE_TIMEOUT`] for a peer that does
/// not read; the stream is dropped either way.
async fn shutdown_within_close_timeout<W: AsyncWrite + Unpin>(w: &mut W) {
    match timeout(CLOSE_TIMEOUT, w.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => debug!("Failed to gracefully shutdown connection: {}", e),
        Err(_) => debug!(
            "Gracefully shutting down the connection timed out after {:?}",
            CLOSE_TIMEOUT
        ),
    }
}

/// Closes a stream that carries no calls, in the background.
pub(super) fn close_stream<S: ProxyStream>(mut stream: S) {
    tokio::spawn(async move { shutdown_within_close_timeout(&mut stream).await });
}

async fn run_router(
    board: Arc<Switchboard>,
    mut input: mpsc::Receiver<RpcBatch>,
    mut cmds: mpsc::UnboundedReceiver<RouterCmd>,
    token: CancellationToken,
) {
    let mut frozen = false;
    let mut held: Vec<BytesMut> = Vec::new();
    let mut held_bytes = 0usize;
    loop {
        let room = held.len() < MAX_HELD_CALLS && held_bytes < MAX_HELD_BYTES;
        tokio::select! {
            biased;
            _ = token.cancelled() => break,
            cmd = cmds.recv() => match cmd {
                Some(RouterCmd::Freeze(ack)) => {
                    frozen = true;
                    let _ = ack.send(());
                }
                Some(RouterCmd::Release { commit_to, done }) => {
                    let target_lost = commit_to.is_some_and(|bundle| !board.activate(bundle));
                    if target_lost {
                        board.halt();
                    }
                    frozen = false;
                    let count = held.len();
                    held_bytes = 0;
                    board.dispatch(std::mem::take(&mut held)).await;
                    if target_lost {
                        // The coordinator logs it as event=live_handoff_target_lost_at_commit.
                        board.fail_incarnation().await;
                    }
                    let _ = done.send(count);
                }
                None => break,
            },
            batch = input.recv(), if !frozen || room => {
                let Some(batch) = batch else { break };
                if frozen {
                    // Only calls are held: holding the reply to a server callback could stall
                    // the handoff.
                    let (calls, others): (Vec<_>, Vec<_>) = batch.rpcs.into_iter().partition(|r| {
                        matches!(prot::peek_rpc_header(r), Some(RpcHeader::Call { .. }))
                    });
                    held_bytes += calls.iter().map(|c| c.len()).sum::<usize>();
                    held.extend(calls);
                    board.dispatch(others).await;
                } else {
                    board.dispatch(batch.rpcs).await;
                }
            }
        }
    }
}

fn spawn_leg<S: ProxyStream>(
    board: Arc<Switchboard>,
    id: LegId,
    stream: S,
    rx: mpsc::Receiver<RpcBatch>,
    mut reader: Box<dyn ServerSocketReader<S>>,
    token: CancellationToken,
) {
    let (r, w) = split(stream);
    // Lets the reader stop only after the writer has shut its half down, for a graceful TLS
    // close.
    let conn_token = CancellationToken::new();
    {
        let board = board.clone();
        let token = token.clone();
        let conn_token = conn_token.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = token.cancelled() => {}
                reason = leg_writer(w, rx, conn_token) => {
                    board.leg_down(id, LegEnd::Reason(reason)).await;
                }
            }
        });
    }
    tokio::spawn(async move {
        tokio::select! {
            _ = token.cancelled() => {}
            _ = conn_token.cancelled() => {}
            end = leg_reader(&board, id, r, &mut reader) => board.leg_down(id, end).await,
        }
    });
}

async fn leg_writer<S: ProxyStream>(
    mut w: WriteHalf<S>,
    mut rx: mpsc::Receiver<RpcBatch>,
    conn_token: CancellationToken,
) -> Option<ShutdownReason> {
    let mut reason = None;
    'outer: while let Some(batch) = rx.recv().await {
        for b in &batch.rpcs {
            if let Err(e) = w.write_all(b).await {
                debug!("Error writing to server: {:?}", e);
                reason = Some(ShutdownReason::NeedsRestart);
                break 'outer;
            }
        }
    }
    tokio::spawn(async move {
        shutdown_within_close_timeout(&mut w).await;
        conn_token.cancel();
    });
    reason
}

async fn leg_reader<S: ProxyStream>(
    board: &Switchboard,
    id: LegId,
    r: ReadHalf<S>,
    reader: &mut Box<dyn ServerSocketReader<S>>,
) -> LegEnd {
    let mut buffered = BufferedRpcReader::new(r, None);
    loop {
        let batch = match buffered.read().await {
            Ok(b) => b,
            Err(e) => return LegEnd::Read(e),
        };
        let (forward, notices) = board.demux(id, batch.rpcs);
        for (xid, frame) in notices {
            board.take_notice(id, xid, frame).await;
        }
        if !forward.is_empty() {
            if let Err(reason) = reader.process_batch(RpcBatch { rpcs: forward }).await {
                return LegEnd::Reason(Some(reason));
            }
        }
    }
}

/// What the HELLO replies of a bundle's connections said together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloSummary {
    pub server_id: Vec<u8>,
    /// The state format versions every connection listed.
    pub state_format_versions: Vec<u32>,
}

/// Logs the HELLO replies of a bundle's connections. Some only if every one said OK.
pub fn log_hello_replies(
    role: &str,
    replies: &[Result<prot::HelloRes, RpcError>],
) -> Option<HelloSummary> {
    let mut ok: Option<HelloSummary> = None;
    let mut all_ok = true;
    for r in replies {
        match r {
            Ok(Ok(res)) => {
                ok = Some(match ok {
                    None => HelloSummary {
                        server_id: res.server_id.clone(),
                        state_format_versions: res.state_format_versions.clone(),
                    },
                    Some(mut sum) => {
                        sum.state_format_versions
                            .retain(|v| res.state_format_versions.contains(v));
                        sum
                    }
                });
            }
            Ok(Err(status)) => {
                all_ok = false;
                info!("event=live_handoff_hello role={role} status={status}");
            }
            Err(e) => {
                all_ok = false;
                info!("event=live_handoff_hello role={role} error={e}");
            }
        }
    }
    if !all_ok {
        return None;
    }
    if let Some(sum) = &ok {
        info!(
            "event=live_handoff_hello role={role} status=OK connections={} formatVersions={:?}",
            replies.len(),
            sum.state_format_versions
        );
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        live_handoff_prot::{HandoffStatus, HelloResOk, PROC_HANDOFF_HELLO},
        proxy_task::ConnectionMessage,
        rpc::{
            rpc::read_rpc_bytes,
            rpc_domain::{RpcServerDispatcher, RpcServerReader},
        },
    };
    use tokio::io::{duplex, AsyncWriteExt, DuplexStream};

    const NFS_PROGRAM: u32 = 100003;
    const CB_PROGRAM: u32 = 0x4000_0000;

    fn info(incarnation: i64) -> BundleInfo {
        BundleInfo {
            proxy_id: ProxyIdentifier {
                uuid: uuid::Uuid::from_u128(9),
                incarnation,
            },
            partition_id: None,
            scale_up_config: None,
            server_id: Vec::new(),
            state_format_versions: Vec::new(),
            target: None,
        }
    }

    fn call(xid: u32, program: u32, procedure: u32, args: Vec<u8>) -> BytesMut {
        BytesMut::from(&prot::encode_call(xid, program, 1, procedure, args).unwrap()[..])
    }

    fn nfs_call(xid: u32) -> BytesMut {
        call(xid, NFS_PROGRAM, 0, Vec::new())
    }

    fn reply(xid: u32) -> Vec<u8> {
        prot::encode_success_reply(xid, Vec::new()).unwrap()
    }

    fn batch(rpcs: Vec<BytesMut>) -> RpcBatch {
        RpcBatch { rpcs }
    }

    struct Harness {
        rt: Arc<HandoffRuntime<DuplexStream>>,
        source: BundleId,
        input: mpsc::Sender<RpcBatch>,
        kernel: mpsc::Receiver<ConnectionMessage>,
        waiter: mpsc::Receiver<ShutdownReason>,
        token: CancellationToken,
    }

    fn harness() -> Harness {
        harness_with(info(1))
    }

    fn harness_with(source: BundleInfo) -> Harness {
        let token = CancellationToken::new();
        let (shutdown, waiter) = ShutdownHandle::new(token.clone());
        let (kernel_tx, kernel) = mpsc::channel(16);
        let reader: Box<dyn ServerSocketReader<DuplexStream>> = Box::new(RpcServerReader {
            dispatcher: RpcServerDispatcher { sender: kernel_tx },
        });
        let (rt, source, input) = HandoffRuntime::start(shutdown, reader, source, true);
        Harness {
            rt,
            source,
            input,
            kernel,
            waiter,
            token,
        }
    }

    impl Harness {
        fn leg(&self, bundle: BundleId) -> (LegId, DuplexStream) {
            let (proxy_side, server_side) = duplex(1 << 16);
            (self.rt.add_leg(bundle, proxy_side).unwrap(), server_side)
        }

        async fn kernel_xids(&mut self, n: usize) -> Vec<u32> {
            let mut xids = Vec::new();
            while xids.len() < n {
                let msg = tokio::time::timeout(Duration::from_secs(5), self.kernel.recv())
                    .await
                    .expect("message to the NFS client")
                    .unwrap();
                let ConnectionMessage::Response(b) = msg;
                for r in b.rpcs {
                    xids.push(xid_of(&r));
                }
            }
            xids
        }

        async fn kernel_is_quiet(&mut self) -> bool {
            tokio::time::timeout(Duration::from_millis(100), self.kernel.recv())
                .await
                .is_err()
        }
    }

    fn xid_of(frame: &[u8]) -> u32 {
        match prot::peek_rpc_header(frame).unwrap() {
            RpcHeader::Call { xid, .. } | RpcHeader::Reply { xid } => xid,
        }
    }

    async fn next_frame(server: &mut DuplexStream) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), read_rpc_bytes(server))
            .await
            .expect("a message on the server connection")
            .unwrap()
    }

    async fn is_quiet(server: &mut DuplexStream) -> bool {
        tokio::time::timeout(Duration::from_millis(100), read_rpc_bytes(server))
            .await
            .is_err()
    }

    #[tokio::test]
    async fn calls_round_robin_over_the_active_bundle_and_drain() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        let (_, mut s2) = h.leg(h.source);
        h.input.send(batch(vec![nfs_call(1)])).await.unwrap();
        h.input.send(batch(vec![nfs_call(2)])).await.unwrap();
        assert_eq!(xid_of(&next_frame(&mut s1).await), 1);
        assert_eq!(xid_of(&next_frame(&mut s2).await), 2);
        assert_eq!(h.rt.board.in_flight_count(), 2);
        assert!(!h.rt.board.wait_drained(Instant::now()).await);

        s1.write_all(&reply(1)).await.unwrap();
        s2.write_all(&reply(2)).await.unwrap();
        let mut xids = h.kernel_xids(2).await;
        xids.sort();
        assert_eq!(xids, vec![1, 2]);
        assert!(
            h.rt.board
                .wait_drained(Instant::now() + Duration::from_secs(1))
                .await
        );
    }

    #[tokio::test]
    async fn a_call_with_no_connection_to_take_it_is_not_in_flight() {
        let h = harness();
        h.rt.board.dispatch(vec![nfs_call(1)]).await;
        assert_eq!(h.rt.board.in_flight_count(), 0);
        assert!(h.rt.board.wait_drained(Instant::now()).await);
    }

    #[tokio::test]
    async fn a_call_that_could_not_be_sent_is_not_in_flight() {
        let h = harness();
        let (leg, _server) = h.leg(h.source);
        // The leg's queue is closed but the leg is still registered.
        let sender =
            h.rt.board
                .lock()
                .legs
                .get(&leg)
                .unwrap()
                .sender
                .clone()
                .unwrap();
        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_rx);
        h.rt.board.lock().legs.get_mut(&leg).unwrap().sender = Some(closed_tx);
        h.rt.board.dispatch(vec![nfs_call(2)]).await;
        assert_eq!(h.rt.board.in_flight_count(), 0);
        drop(sender);
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_with_no_reply_for_two_minutes_is_stale_and_still_waited_for() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        h.input.send(batch(vec![nfs_call(7)])).await.unwrap();
        next_frame(&mut s1).await;
        assert_eq!(h.rt.board.stale_in_flight(), 0);

        tokio::time::advance(STALE_IN_FLIGHT).await;
        assert_eq!(h.rt.board.stale_in_flight(), 1);
        assert!(!h.rt.board.wait_drained(Instant::now()).await);
        assert_eq!(h.rt.board.in_flight_count(), 1);

        s1.write_all(&reply(7)).await.unwrap();
        assert_eq!(h.kernel_xids(1).await, vec![7]);
        assert_eq!(h.rt.board.stale_in_flight(), 0);
        assert!(h.rt.board.wait_drained(Instant::now()).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stale_call_dropped_to_bound_the_table_still_counts_as_stale() {
        let h = harness();
        let (_, mut s1) = h.leg(h.source);
        h.input.send(batch(vec![nfs_call(7)])).await.unwrap();
        next_frame(&mut s1).await;
        tokio::time::advance(STALE_IN_FLIGHT).await;

        // Enough fresh calls that the table is purged, read off the server side as they come.
        let fresh = IN_FLIGHT_PURGE_ABOVE as u32 + 1;
        let reader = tokio::spawn(async move {
            for _ in 0..fresh {
                next_frame(&mut s1).await;
            }
            s1
        });
        for chunk in (100..100 + fresh).collect::<Vec<_>>().chunks(256) {
            let calls = chunk.iter().map(|&xid| nfs_call(xid)).collect();
            h.input.send(batch(calls)).await.unwrap();
        }
        let _s1 = reader.await.unwrap();

        assert_eq!(h.rt.board.in_flight_count(), fresh as usize);
        assert_eq!(h.rt.board.stale_in_flight(), 1);
    }

    #[tokio::test]
    async fn a_drain_wakes_when_the_last_reply_arrives() {
        let h = harness();
        let (_, mut s1) = h.leg(h.source);
        h.input.send(batch(vec![nfs_call(5)])).await.unwrap();
        next_frame(&mut s1).await;
        let board = h.rt.board.clone();
        let waiting = tokio::spawn(async move {
            board
                .wait_drained(Instant::now() + Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        s1.write_all(&reply(5)).await.unwrap();
        assert!(waiting.await.unwrap());
    }

    #[tokio::test]
    async fn frozen_calls_are_held_and_released_to_the_committed_bundle() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.input
            .send(batch(vec![nfs_call(3), nfs_call(4)]))
            .await
            .unwrap();
        assert!(is_quiet(&mut s1).await);

        let target = h.rt.board.new_bundle(info(2), BundleState::Pending, true);
        let (_, mut t1) = h.leg(target);
        assert_eq!(h.rt.release(Some(target), None).await, 2);
        assert_eq!(xid_of(&next_frame(&mut t1).await), 3);
        assert_eq!(xid_of(&next_frame(&mut t1).await), 4);
        assert!(is_quiet(&mut s1).await);
        assert_eq!(h.rt.board.active_bundle(), target);

        // The old bundle is retiring: its connection closing does not end the incarnation.
        drop(s1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!h.token.is_cancelled());
        assert!(h.waiter.try_recv().is_err());
        assert!(h.kernel_is_quiet().await);
    }

    #[tokio::test]
    async fn a_release_without_commit_resumes_on_the_active_bundle() {
        let h = harness();
        let (_, mut s1) = h.leg(h.source);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.input.send(batch(vec![nfs_call(8)])).await.unwrap();
        assert!(is_quiet(&mut s1).await);
        assert_eq!(h.rt.release(None, None).await, 1);
        assert_eq!(xid_of(&next_frame(&mut s1).await), 8);
    }

    #[tokio::test]
    async fn a_halted_switchboard_forwards_neither_held_nor_later_calls() {
        let h = harness();
        let (_, mut s1) = h.leg(h.source);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.input
            .send(batch(vec![nfs_call(20), nfs_call(21)]))
            .await
            .unwrap();
        assert!(is_quiet(&mut s1).await);

        assert_eq!(h.rt.halt(None).await, 2);
        assert!(h.rt.board.is_halted());
        h.input.send(batch(vec![nfs_call(22)])).await.unwrap();
        // A later freeze and release, as a second handoff would make, sends nothing either.
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.input.send(batch(vec![nfs_call(23)])).await.unwrap();
        assert_eq!(h.rt.release(None, None).await, 1);
        assert!(is_quiet(&mut s1).await);
        assert_eq!(h.rt.board.in_flight_count(), 0);
    }

    #[tokio::test]
    async fn a_control_call_tells_a_call_never_sent_from_one_never_answered() {
        let h = harness();
        let target = h.rt.board.new_bundle(info(2), BundleState::Pending, true);
        let (leg, mut t1) = h.leg(target);
        let board = h.rt.board.clone();
        let pending = tokio::spawn(async move {
            board
                .call(
                    leg,
                    PROC_HANDOFF_HELLO,
                    Vec::new(),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
        });
        next_frame(&mut t1).await;
        drop(t1);
        let unanswered = pending.await.unwrap().unwrap_err();
        assert!(matches!(unanswered, ControlError::LegGone));
        assert!(unanswered.sent());

        let not_sent =
            h.rt.board
                .call(
                    leg,
                    PROC_HANDOFF_HELLO,
                    Vec::new(),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
                .unwrap_err();
        assert!(matches!(not_sent, ControlError::NotSent));
        assert!(!not_sent.sent());
    }

    #[tokio::test]
    async fn replies_to_callbacks_return_on_the_connection_that_delivered_the_call() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        let (_, mut s2) = h.leg(h.source);
        s2.write_all(&call(77, CB_PROGRAM, 1, vec![0; 8]))
            .await
            .unwrap();
        assert_eq!(h.kernel_xids(1).await, vec![77]);

        // Round robin would send the next message to s1.
        h.input
            .send(batch(vec![BytesMut::from(&reply(77)[..])]))
            .await
            .unwrap();
        assert_eq!(xid_of(&next_frame(&mut s2).await), 77);
        assert!(is_quiet(&mut s1).await);

        // Also while frozen, and when the reply shares a batch with a call.
        s1.write_all(&call(78, CB_PROGRAM, 1, vec![0; 8]))
            .await
            .unwrap();
        assert_eq!(h.kernel_xids(1).await, vec![78]);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.input
            .send(batch(vec![nfs_call(10), BytesMut::from(&reply(78)[..])]))
            .await
            .unwrap();
        assert_eq!(xid_of(&next_frame(&mut s1).await), 78);
        assert!(is_quiet(&mut s2).await);
        h.rt.release(None, None).await;
    }

    #[tokio::test]
    async fn a_callback_reply_is_not_sent_to_another_bundle() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        s1.write_all(&call(79, CB_PROGRAM, 1, vec![0; 8]))
            .await
            .unwrap();
        assert_eq!(h.kernel_xids(1).await, vec![79]);

        // The source is replaced and closed before the NFS client replies.
        let target = h.rt.board.new_bundle(info(2), BundleState::Pending, true);
        let (_, mut t1) = h.leg(target);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.rt.release(Some(target), None).await;
        h.rt.board.close_bundle(h.source);
        tokio::time::sleep(Duration::from_millis(50)).await;

        h.input
            .send(batch(vec![BytesMut::from(&reply(79)[..]), nfs_call(80)]))
            .await
            .unwrap();
        assert_eq!(xid_of(&next_frame(&mut t1).await), 80);
        assert!(is_quiet(&mut t1).await);
    }

    #[tokio::test]
    async fn a_notice_is_answered_and_never_reaches_the_nfs_client() {
        let mut h = harness();
        let mut notices = h.rt.take_notices().unwrap();
        let (leg, mut s1) = h.leg(h.source);
        let args = NoticeArgs {
            handoff_id: [1; 16],
            reason: 5,
            deadline_ms: 1000,
            freeze_budget_ms: 100,
            put_state_timeout_ms: 4000,
            end_timeout_ms: 2000,
            source_server_id: b"a".to_vec(),
        };
        let mut frames = call(
            9,
            AWSFILE_CALLBACK_PROGRAM,
            CB_PROC_HANDOFF_NOTICE,
            args.encode(),
        )
        .to_vec();
        frames.extend(reply(1234));
        s1.write_all(&frames).await.unwrap();

        let answer = next_frame(&mut s1).await;
        assert_eq!(
            prot::peek_rpc_header(&answer),
            Some(RpcHeader::Reply { xid: 9 })
        );
        assert!(prot::reply_payload(&answer).unwrap().is_empty());
        let notice = notices.recv().await.unwrap();
        assert_eq!(notice.origin, leg);
        assert_eq!(notice.args, args);
        // Only the ordinary reply reaches the NFS client.
        assert_eq!(h.kernel_xids(1).await, vec![1234]);
        assert!(h.kernel_is_quiet().await);
    }

    #[tokio::test]
    async fn control_replies_go_to_the_caller_not_the_nfs_client() {
        let mut h = harness();
        let (leg, mut s1) = h.leg(h.source);
        let board = h.rt.board.clone();
        let call = tokio::spawn(async move {
            board
                .call(
                    leg,
                    PROC_HANDOFF_HELLO,
                    HelloArgs::source().encode(),
                    Instant::now() + Duration::from_secs(5),
                )
                .await
        });
        let frame = next_frame(&mut s1).await;
        let RpcHeader::Call {
            xid,
            program,
            procedure,
            ..
        } = prot::peek_rpc_header(&frame).unwrap()
        else {
            panic!("not a call");
        };
        assert_eq!((program, procedure), (AWSFILE_PROGRAM, PROC_HANDOFF_HELLO));
        let res: prot::HelloRes = Ok(HelloResOk {
            protocol_version: 1,
            state_format_versions: vec![1],
            server_id: b"s".to_vec(),
        });
        s1.write_all(&prot::encode_success_reply(xid, prot::encode_hello_res(&res)).unwrap())
            .await
            .unwrap();
        let payload = call.await.unwrap().unwrap();
        assert_eq!(prot::decode_hello_res(&payload).unwrap(), res);
        assert!(h.kernel_is_quiet().await);
    }

    #[tokio::test]
    async fn a_control_reply_after_its_call_timed_out_is_dropped() {
        let mut h = harness();
        let (leg, mut s1) = h.leg(h.source);
        let timed_out =
            h.rt.board
                .call(
                    leg,
                    PROC_HANDOFF_HELLO,
                    HelloArgs::source().encode(),
                    Instant::now() + Duration::from_millis(50),
                )
                .await
                .unwrap_err();
        assert!(matches!(timed_out, ControlError::Timeout));
        let xid = xid_of(&next_frame(&mut s1).await);

        // The late reply reaches neither a caller nor the NFS client; an ordinary reply that
        // follows it still does.
        let mut frames = reply(xid);
        frames.extend(reply(1234));
        s1.write_all(&frames).await.unwrap();
        assert_eq!(h.kernel_xids(1).await, vec![1234]);
        assert!(h.kernel_is_quiet().await);

        // Once is enough: the xid is forgotten after its reply was dropped.
        s1.write_all(&reply(xid)).await.unwrap();
        assert_eq!(h.kernel_xids(1).await, vec![xid]);
    }

    #[tokio::test]
    async fn a_client_call_reusing_a_timed_out_control_xid_gets_its_reply() {
        let mut h = harness();
        let (leg, mut s1) = h.leg(h.source);
        let _ =
            h.rt.board
                .call(
                    leg,
                    PROC_HANDOFF_HELLO,
                    Vec::new(),
                    Instant::now() + Duration::from_millis(50),
                )
                .await;
        let xid = xid_of(&next_frame(&mut s1).await);
        h.input.send(batch(vec![nfs_call(xid)])).await.unwrap();
        assert_eq!(xid_of(&next_frame(&mut s1).await), xid);
        s1.write_all(&reply(xid)).await.unwrap();
        assert_eq!(h.kernel_xids(1).await, vec![xid]);
    }

    #[tokio::test]
    async fn a_failed_active_connection_ends_the_incarnation() {
        let mut h = harness();
        let (_, s1) = h.leg(h.source);
        drop(s1);
        let reason = tokio::time::timeout(Duration::from_secs(5), h.waiter.recv())
            .await
            .unwrap();
        assert_eq!(reason, Some(ShutdownReason::NeedsRestart));
        assert!(h.token.is_cancelled());
    }

    // A reply arrives after the task that writes to the NFS client has gone, as it does while
    // the client's connection is torn down: the incarnation restarts.
    #[tokio::test]
    async fn a_reply_that_cannot_reach_the_nfs_client_restarts_the_incarnation() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        h.kernel.close();
        s1.write_all(&reply(1)).await.unwrap();
        let reason = tokio::time::timeout(Duration::from_secs(5), h.waiter.recv())
            .await
            .unwrap();
        assert_eq!(reason, Some(ShutdownReason::NeedsRestart));
        assert!(h.token.is_cancelled());
    }

    #[tokio::test]
    async fn a_failed_target_or_survivable_source_connection_does_not() {
        let mut h = harness();
        let target = h.rt.board.new_bundle(info(2), BundleState::Pending, true);
        let (_, t1) = h.leg(target);
        drop(t1);
        let (_, s1) = h.leg(h.source);
        h.rt.board.set_survivable(h.source, true);
        drop(s1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!h.token.is_cancelled());
        assert!(h.waiter.try_recv().is_err());
        assert_eq!(h.rt.board.leg_count(target), 0);
        assert_eq!(h.rt.board.leg_count(h.source), 0);
    }

    /// Waits until `bundle` has `legs` connections left.
    async fn wait_for_leg_count(h: &Harness, bundle: BundleId, legs: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while h.rt.board.leg_count(bundle) != legs {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the connection's end is noticed");
    }

    // The target's only connection is lost while its bundle is pending, which ends nothing. The
    // commit that follows finds no connection to carry the calls: the incarnation ends, and the
    // held calls reach no server.
    #[tokio::test]
    async fn a_commit_to_a_target_with_no_connection_left_ends_the_incarnation() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        h.rt.board.set_survivable(h.source, true);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.input
            .send(batch(vec![nfs_call(3), nfs_call(4)]))
            .await
            .unwrap();
        assert!(is_quiet(&mut s1).await);

        let target = h.rt.board.new_bundle(info(2), BundleState::Pending, true);
        let (_, t1) = h.leg(target);
        drop(t1);
        wait_for_leg_count(&h, target, 0).await;
        assert!(!h.token.is_cancelled());

        assert_eq!(h.rt.release(Some(target), None).await, 2);
        let reason = tokio::time::timeout(Duration::from_secs(5), h.waiter.recv())
            .await
            .expect("the incarnation ends");
        assert_eq!(reason, Some(ShutdownReason::NeedsRestart));
        assert!(h.token.is_cancelled());
        assert!(h.rt.board.is_halted());
        assert_eq!(h.rt.board.in_flight_count(), 0);
        // The source's connection closes with the incarnation, with neither held call on it.
        let mut written = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_to_end(&mut s1, &mut written),
        )
        .await
        .expect("the source connection closes")
        .unwrap();
        assert!(written.is_empty());
    }

    // A target that lost one of two connections while pending is committed to on the other.
    #[tokio::test]
    async fn a_commit_to_a_target_with_a_connection_left_uses_it() {
        let mut h = harness();
        let (_, mut s1) = h.leg(h.source);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        h.input.send(batch(vec![nfs_call(3)])).await.unwrap();

        let target = h.rt.board.new_bundle(info(2), BundleState::Pending, true);
        let (_, t1) = h.leg(target);
        let (_, mut t2) = h.leg(target);
        drop(t1);
        wait_for_leg_count(&h, target, 1).await;

        assert_eq!(h.rt.release(Some(target), None).await, 1);
        assert_eq!(xid_of(&next_frame(&mut t2).await), 3);
        h.input.send(batch(vec![nfs_call(4)])).await.unwrap();
        assert_eq!(xid_of(&next_frame(&mut t2).await), 4);
        assert!(is_quiet(&mut s1).await);
        assert!(!h.token.is_cancelled());
        assert!(h.waiter.try_recv().is_err());
    }

    // After the commit the target is the active bundle: its connection failing ends the
    // incarnation, with or without a call on it.
    #[tokio::test]
    async fn a_target_connection_that_fails_after_the_commit_ends_the_incarnation() {
        let mut h = harness();
        let (_, _s1) = h.leg(h.source);
        assert!(h.rt.freeze(Instant::now() + Duration::from_secs(5)).await);
        let target = h.rt.board.new_bundle(info(2), BundleState::Pending, true);
        let (_, t1) = h.leg(target);
        assert_eq!(h.rt.release(Some(target), None).await, 0);
        assert!(!h.token.is_cancelled());

        drop(t1);
        let reason = tokio::time::timeout(Duration::from_secs(5), h.waiter.recv())
            .await
            .expect("the incarnation ends");
        assert_eq!(reason, Some(ShutdownReason::NeedsRestart));
        assert!(h.token.is_cancelled());
    }

    #[tokio::test]
    async fn scale_up_streams_for_another_bundle_are_dropped() {
        let h = harness();
        let (proxy_side, mut server_side) = duplex(1 << 16);
        h.rt.add_scale_up_streams(info(7).proxy_id, vec![proxy_side])
            .await;
        assert_eq!(h.rt.board.leg_count(h.source), 0);
        let mut buf = [0u8; 1];
        let n = tokio::io::AsyncReadExt::read(&mut server_side, &mut buf)
            .await
            .unwrap();
        assert_eq!(n, 0, "the stream is closed");
    }

    /// Answers the HELLO on `server` with `status` (OK with a reply body, or an error);
    /// returns its arguments.
    async fn answer_scale_up_hello(mut server: DuplexStream, status: HandoffStatus) -> HelloArgs {
        let frame = read_rpc_bytes(&mut server).await.unwrap();
        let Some(RpcHeader::Call { xid, procedure, .. }) = prot::peek_rpc_header(&frame) else {
            panic!("not a call");
        };
        assert_eq!(procedure, PROC_HANDOFF_HELLO);
        let res: prot::HelloRes = if status == HandoffStatus::OK {
            Ok(HelloResOk {
                protocol_version: 1,
                state_format_versions: vec![1],
                server_id: b"s".to_vec(),
            })
        } else {
            Err(status)
        };
        server
            .write_all(&prot::encode_success_reply(xid, prot::encode_hello_res(&res)).unwrap())
            .await
            .unwrap();
        // Keep the leg open for the caller's assertions.
        tokio::spawn(async move {
            let _server = server;
            std::future::pending::<()>().await;
        });
        HelloArgs::decode(&prot::call_args(&frame).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn scale_up_streams_say_hello_and_keep_it_capable() {
        let h = harness();
        let (proxy_side, server_side) = duplex(1 << 16);
        let server = tokio::spawn(answer_scale_up_hello(server_side, HandoffStatus::OK));
        h.rt.add_scale_up_streams(info(1).proxy_id, vec![proxy_side])
            .await;
        assert_eq!(server.await.unwrap(), HelloArgs::source());
        assert_eq!(h.rt.board.leg_count(h.source), 1);
        assert!(h.rt.board.bundle_capable(h.source));
    }

    #[tokio::test]
    async fn a_scale_up_stream_that_refuses_hello_turns_handoff_off() {
        let h = harness();
        let (proxy_side, server_side) = duplex(1 << 16);
        let server = tokio::spawn(answer_scale_up_hello(
            server_side,
            HandoffStatus::ERR_NOT_ELIGIBLE,
        ));
        h.rt.add_scale_up_streams(info(1).proxy_id, vec![proxy_side])
            .await;
        server.await.unwrap();
        assert_eq!(h.rt.board.leg_count(h.source), 1);
        assert!(!h.rt.board.bundle_capable(h.source));
    }

    /// A scale-up stream whose HELLO gets no reply is closed, not added: it may hold part of a
    /// late reply.
    #[tokio::test(start_paused = true)]
    async fn a_scale_up_stream_with_no_hello_reply_is_closed() {
        let h = harness();
        let (proxy_side, mut server_side) = duplex(1 << 16);
        h.rt.add_scale_up_streams(info(1).proxy_id, vec![proxy_side])
            .await;
        assert_eq!(h.rt.board.leg_count(h.source), 0);
        assert!(!h.rt.board.bundle_capable(h.source));
        // The HELLO arrived, and then the proxy closed its side.
        let hello = read_rpc_bytes(&mut server_side).await.unwrap();
        assert!(matches!(
            prot::peek_rpc_header(&hello),
            Some(RpcHeader::Call {
                procedure: PROC_HANDOFF_HELLO,
                ..
            })
        ));
        assert!(read_rpc_bytes(&mut server_side).await.is_err());
    }

    /// A stream whose graceful shutdown never finishes, as with a peer that stops reading.
    struct NeverShutsDown {
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for NeverShutsDown {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl tokio::io::AsyncRead for NeverShutsDown {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for NeverShutsDown {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_close_that_does_not_finish_is_given_up_after_the_close_timeout() {
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        close_stream(NeverShutsDown {
            dropped: dropped.clone(),
        });
        tokio::time::sleep(CLOSE_TIMEOUT / 2).await;
        assert!(!dropped.load(Ordering::SeqCst));
        tokio::time::sleep(CLOSE_TIMEOUT).await;
        assert!(dropped.load(Ordering::SeqCst));
    }

    /// The active connection stops reading, so the router blocks sending to it: a freeze or a
    /// release is waited for no longer than its bound, a control call that cannot be queued is
    /// not sent, and once the connection reads again the router runs the freeze and the release
    /// in order, holding nothing.
    #[tokio::test]
    async fn a_busy_router_is_waited_for_no_longer_than_the_bound() {
        let h = harness();
        let (proxy_side, mut server) = duplex(256);
        let leg = h.rt.add_leg(h.source, proxy_side).unwrap();
        let input = h.input.clone();
        let filler = tokio::spawn(async move {
            for xid in 0..400 {
                if input.send(batch(vec![nfs_call(xid)])).await.is_err() {
                    break;
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let started = Instant::now();
        assert!(
            !h.rt
                .freeze(Instant::now() + Duration::from_millis(100))
                .await
        );
        assert_eq!(
            h.rt.release(None, Some(Instant::now() + Duration::from_millis(100)))
                .await,
            0
        );
        let call =
            h.rt.board
                .call(
                    leg,
                    PROC_HANDOFF_HELLO,
                    Vec::new(),
                    Instant::now() + Duration::from_millis(100),
                )
                .await;
        assert!(matches!(call, Err(ControlError::NotSent)), "{call:?}");
        assert!(started.elapsed() < Duration::from_secs(2));

        // The server reads again: every call arrives, and one sent after them is not held.
        let reader = tokio::spawn(async move {
            let mut xids = Vec::new();
            while let Ok(Ok(frame)) =
                tokio::time::timeout(Duration::from_secs(2), read_rpc_bytes(&mut server)).await
            {
                xids.push(xid_of(&frame));
                if xids.contains(&9999) {
                    break;
                }
            }
            xids
        });
        filler.await.unwrap();
        h.input.send(batch(vec![nfs_call(9999)])).await.unwrap();
        let xids = reader.await.unwrap();
        assert_eq!(xids.last(), Some(&9999));
        assert_eq!(xids.len(), 401);
    }
}
