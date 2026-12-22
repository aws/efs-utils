//! What the [`Coordinator`](super::Coordinator) needs from the client it runs in.
//!
//! The coordinator owns the protocol: which calls are made, in what order, with which timers,
//! and what each answer means. The host owns everything about the client: how server
//! connections are dialed, bound and grouped, how the NFS client's calls are held and
//! released, and what a commit or a failed handoff does to the client.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use super::prot::{HelloArgs, HelloRes, HelloResOk, NoticeArgs, XdrError};
use crate::error::RpcError;
use crate::sync::atomic::AtomicU64;

/// A handoff notice, as the host took it off a server connection.
#[derive(Debug, Clone)]
pub struct Notice<O> {
    /// Where the notice arrived; the host reads it in [`HandoffHost::accept_notice`].
    pub origin: O,
    pub args: NoticeArgs,
    /// When the notice was received; the notice's deadline counts from here.
    pub received: Instant,
}

/// Why a notice starts no handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// The client is ending.
    Ending,
    /// The notice came from connections that no longer carry the client's calls.
    NotFromActiveConnections,
    /// A connection of the source did not say `HELLO(SOURCE)` OK.
    NotCapable,
    /// The notice arrived before the `HELLO(SOURCE)` its connection last said, so the server
    /// sent it to a client it no longer sees.
    Stale,
    /// The source is gone; nothing is logged.
    Gone,
    /// The notice left no time to prepare before its deadline, so the server has fallen back
    /// or is about to.
    Expired,
    /// A handoff already ran for this notice's id; the server has settled it.
    Repeated,
}

impl Ignored {
    /// The `reason=` of `event=live_handoff_notice_ignored`, if the notice is logged as ignored.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Ending => Some("incarnation_ending"),
            Self::NotFromActiveConnections => Some("not_from_active_connections"),
            Self::NotCapable => Some("not_capable"),
            Self::Stale => Some("stale"),
            Self::Gone => None,
            Self::Expired => Some("expired"),
            Self::Repeated => Some("repeated"),
        }
    }
}

/// What the source's `HELLO(SOURCE)` replies said, over all its connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    /// The state format versions every source connection listed.
    pub state_format_versions: Vec<u32>,
}

/// What the host says about a target it attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetInfo {
    /// How the host names the target's binding, logged as `incarnation=` in
    /// `event=live_handoff_prepared`.
    pub bound_as: String,
}

/// A dial of the target failed; another dial may not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct DialError(pub String);

/// The in-flight calls did not all return within the freeze budget. The calls held since the
/// freeze stay held until [`HandoffHost::release`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreezeTimeout;

/// A control call (GET_STATE, PUT_STATE, END) that got no usable answer.
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    /// The call never left the client, so the server cannot have run it.
    #[error("the connection is gone; the call was not sent")]
    NotSent,
    /// The call was sent and the connection ended before the reply.
    #[error("the connection closed before the reply")]
    LegGone,
    #[error("no reply before the deadline")]
    Timeout,
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error(transparent)]
    Xdr(#[from] XdrError),
    /// The source answered GET_STATE OK with an empty reference.
    #[error("the reply carries an empty reference")]
    EmptyReference,
}

impl ControlError {
    /// Whether the call left the client, so the server may have run it.
    pub fn sent(&self) -> bool {
        match self {
            Self::NotSent => false,
            Self::LegGone | Self::Timeout | Self::Rpc(_) | Self::Xdr(_) | Self::EmptyReference => {
                true
            }
        }
    }
}

/// How a handoff the coordinator started ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffOutcome {
    /// The target carries the client's calls; the source was told `END(committed=true)`.
    Committed,
    /// Not committed; the held calls were released to the source. It answered
    /// `END(committed=false)` OK, or was never asked for the state.
    Resumed,
    /// Not committed, and the source, asked for the state, refused END or did not answer it; or
    /// the target had no connection left at the commit. The held calls were dropped and
    /// [`HandoffHost::fail_incarnation`] was called.
    Restarted,
}

/// Counters for the handoffs of one client. The coordinator counts every field but `notices`,
/// which the host counts as it takes notices off its connections.
#[derive(Debug)]
pub struct HandoffStats {
    pub notices: AtomicU64,
    /// Notices the host did not accept, which started no handoff.
    pub ignored: AtomicU64,
    pub committed: AtomicU64,
    /// Ended uncommitted before GET_STATE returned a reference; the source said OK to END.
    pub declined: AtomicU64,
    /// Ended uncommitted after GET_STATE returned a reference; the source said OK to END.
    pub aborted: AtomicU64,
    /// Ended uncommitted and the source refused END or did not answer it, which ended the
    /// client's server connections.
    pub restarted: AtomicU64,
    pub last_pause_ms: AtomicU64,
}

impl Default for HandoffStats {
    fn default() -> Self {
        Self {
            notices: AtomicU64::new(0),
            ignored: AtomicU64::new(0),
            committed: AtomicU64::new(0),
            declined: AtomicU64::new(0),
            aborted: AtomicU64::new(0),
            restarted: AtomicU64::new(0),
            last_pause_ms: AtomicU64::new(0),
        }
    }
}

/// The client a [`Coordinator`](super::Coordinator) hands off.
///
/// The coordinator runs one handoff at a time and calls [`begin`](Self::begin) and
/// [`finish`](Self::finish) around every notice it accepts. Futures are `Send` so that the
/// coordinator can run on a spawned task.
pub trait HandoffHost: Send + Sync {
    /// Where a notice arrived.
    type Origin: Send + Sync;
    /// Server connections control calls are made on: the source of a handoff, or an attached
    /// handoff target.
    type Conn: Send + Sync;
    /// A dialed and bound target connection that has not said HELLO.
    type Dialed: Send;
    /// Where the target of one handoff is dialed, and how far through it the handoff is.
    type Plan: Send;
    /// One place to dial.
    type Addr: Send;

    fn stats(&self) -> &HandoffStats;

    /// Whether `notice` starts a handoff: the source connections, and what they said to
    /// `HELLO(SOURCE)`. Prefers the connection the notice arrived on for every call to them.
    fn accept_notice(
        &self,
        notice: &Notice<Self::Origin>,
    ) -> Result<(Self::Conn, SourceInfo), Ignored>;

    /// A handoff of `source` starts.
    fn begin(&self, source: &Self::Conn);

    /// The handoff [`begin`](Self::begin) started ended.
    fn finish(&self, outcome: HandoffOutcome) -> impl Future<Output = ()> + Send;

    /// Where to dial the target. An error ends the handoff uncommitted.
    fn plan_targets(
        &self,
        source: &Self::Conn,
    ) -> impl Future<Output = Result<Self::Plan, String>> + Send;

    /// The next place to dial, or None when the plan has no more. An error ends the handoff
    /// uncommitted.
    fn next_target(
        &self,
        plan: &mut Self::Plan,
    ) -> impl Future<Output = Result<Option<Self::Addr>, String>> + Send;

    /// Connects to `addr` and binds the connection under an identity of its own, never the
    /// source's or an earlier dial's.
    fn dial(
        &self,
        addr: Self::Addr,
        deadline: Instant,
    ) -> impl Future<Output = Result<Self::Dialed, DialError>> + Send;

    /// Sends HELLO on a dialed connection and reads its reply.
    fn hello(
        &self,
        dialed: &mut Self::Dialed,
        args: &HelloArgs,
        timeout: Duration,
    ) -> impl Future<Output = Result<HelloRes, RpcError>> + Send;

    /// Closes a dialed connection that will not be the target.
    fn discard(&self, dialed: Self::Dialed);

    /// Makes a dialed connection that said `HELLO(TARGET)` OK the pending target.
    /// None if the connection is already gone.
    fn attach(&self, dialed: Self::Dialed, hello: &HelloResOk) -> Option<(Self::Conn, TargetInfo)>;

    /// Sends an AWSFILE call on `conn` and waits for its reply payload until `deadline`.
    fn call(
        &self,
        conn: &Self::Conn,
        procedure: u32,
        args: Vec<u8>,
        deadline: Instant,
    ) -> impl Future<Output = Result<Vec<u8>, ControlError>> + Send;

    /// Whether `conn` has a connection left to make a call on.
    fn is_live(&self, conn: &Self::Conn) -> bool;

    /// Closes `conn` once what is queued on it is written; its connections ending is expected.
    fn close(&self, conn: &Self::Conn);

    /// Holds new calls from the NFS client and waits until every call sent before has its
    /// reply, or `drain_by`.
    fn freeze(&self, drain_by: Instant) -> impl Future<Output = Result<(), FreezeTimeout>> + Send;

    /// Calls sent and not yet answered.
    fn in_flight(&self) -> usize;

    /// Sends the held calls to the source and stops holding. Returns how many were held.
    fn release(&self) -> impl Future<Output = usize> + Send;

    /// The target carries the client's calls from now on: the held calls go to it.
    /// Returns how many were held. A target with no connection left cannot carry them: the
    /// coordinator then finds it not [`is_live`](Self::is_live) and fails the client.
    fn commit(&self, target: &Self::Conn) -> impl Future<Output = usize> + Send;

    /// Whether losing every connection of `source` leaves the client running.
    fn set_survivable(&self, source: &Self::Conn, survivable: bool);

    /// Drops the held calls and stops every call from the NFS client from reaching any server,
    /// for good. Returns how many were held.
    fn halt(&self) -> impl Future<Output = usize> + Send;

    /// Ends the client's server connections, so the NFS client recovers as after a failed
    /// server connection. May be called when the client is already ending.
    fn fail_incarnation(&self) -> impl Future<Output = ()> + Send;
}
