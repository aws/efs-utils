//! Runs one handoff at a time for a client: prepare, freeze, carry the reference to the state
//! from the source to the target, then commit or fall back. Generic over the client it runs in,
//! through [`HandoffHost`].
//!
//! 1. A notice the host accepts starts a handoff. The coordinator dials the target until
//!    a server other than the source says `HELLO(TARGET)` OK, at most
//!    [`MAX_TARGET_DIALS`] times and before the deadline less one freeze budget. A dial that
//!    fails, reaches the source, or gets no answer to its HELLO is one of them; a target that
//!    refuses HELLO ends the handoff.
//! 2. It freezes the NFS client's calls and waits for the in-flight ones to return, at most
//!    [`MAX_DRAIN_TIMEOUTS`] times, then asks the source for `GET_STATE`, retrying BUSY. The
//!    source keeps the state and answers with a sealed reference to it.
//! 3. It sends the reference to the target in `PUT_STATE`, and the target fetches the state from
//!    the source. The reply is bounded by the notice's PUT_STATE timeout, which counts from the
//!    GET_STATE reply, and the call carries what is left of it as `reply_within_ms`.
//! 4. On the target's OK it commits: the held calls go to the target, and the source is told
//!    `END(committed=true)`.
//!
//! A handoff that does not commit always ends with `END(committed=false, reason)` to the source,
//! including after a `PUT_STATE` that got no answer. Before `GET_STATE` was sent the source
//! froze nothing, and the held calls resume on it whatever it answers. After, only an OK answer
//! resumes them; any other answer, or none, ends the client's server connections and the NFS
//! client recovers as after a failed connection.
//!
//! A notice that leaves no time to prepare, or whose handoff id already ran, starts nothing and
//! gets no END: the server has fallen back or settled it.
//!
//! The protocol timers come from the notice; the constants below are local bounds.

use std::collections::VecDeque;
use std::time::Duration;

use log::{info, warn};
use tokio::time::Instant;

use super::host::{
    ControlError, HandoffHost, HandoffOutcome, Ignored, Notice, SourceInfo, TargetInfo,
};
use super::prot::{
    self, common_state_format, EndArgs, GetStateArgs, GetStateRes, HandoffId, HandoffStatus,
    HelloArgs, HelloResOk, NoticeArgs, PutStateArgs, HANDOFF_PROTOCOL_V1, PROC_HANDOFF_END,
    PROC_HANDOFF_GET_STATE, PROC_HANDOFF_PUT_STATE,
};
use crate::error::RpcError;
use crate::sync::atomic::Ordering;
use crate::sync::Mutex;

/// Bound on a HELLO made on a connection before it carries traffic.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(2);

/// Dials of the target before giving up: a dial of the same address can reach the
/// source server again, and a server that was dialed can fail to answer HELLO.
pub const MAX_TARGET_DIALS: u32 = 5;

/// Bound on one dial, bind and HELLO of the target.
pub const TARGET_DIAL_TIMEOUT: Duration = Duration::from_secs(2);

/// Freeze attempts per notice whose in-flight calls may fail to drain within the freeze budget.
/// The protocol fixes it at two.
pub const MAX_DRAIN_TIMEOUTS: u32 = 2;

/// Upper bounds on the notice's timers: the largest values a server sends. A value above one is
/// read as the bound, so that a notice cannot hold the NFS client's calls for longer than a server
/// would ask for.
pub const MAX_NOTICE_DEADLINE: Duration = Duration::from_secs(9);
pub const MAX_FREEZE_BUDGET: Duration = Duration::from_secs(5);
pub const MAX_PUT_STATE_TIMEOUT: Duration = Duration::from_secs(4);
pub const MAX_END_TIMEOUT: Duration = Duration::from_secs(2);

// The calls a handoff holds wait at most for the deadline (the freeze happens within it), then
// PUT_STATE, then END before an abort releases them: 15 s at the bounds. With 5 s of clock skew
// between servers that is within half the NFS client's 90 s lease.
const _: () = assert!(
    MAX_NOTICE_DEADLINE.as_millis()
        + MAX_PUT_STATE_TIMEOUT.as_millis()
        + MAX_END_TIMEOUT.as_millis()
        + 5_000
        <= 45_000
);

/// The protocol timers of one handoff, from its notice. A zero is read as 1 ms, and a value
/// above its bound (`MAX_NOTICE_DEADLINE` and the others) as the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    /// From receipt of the notice; after it the source falls back.
    pub deadline: Duration,
    /// Bound on one drain of the in-flight calls, and the pause after one that timed out.
    pub freeze_budget: Duration,
    /// How long the reply to PUT_STATE is waited for, from when the GET_STATE reply arrived.
    pub put_state_timeout: Duration,
    /// How long END is waited for.
    pub end_timeout: Duration,
}

impl Timers {
    pub fn from_notice(n: &NoticeArgs) -> Self {
        let ms = |v: u32, max: Duration| Duration::from_millis(v.max(1) as u64).min(max);
        Self {
            deadline: ms(n.deadline_ms, MAX_NOTICE_DEADLINE),
            freeze_budget: ms(n.freeze_budget_ms, MAX_FREEZE_BUDGET),
            put_state_timeout: ms(n.put_state_timeout_ms, MAX_PUT_STATE_TIMEOUT),
            end_timeout: ms(n.end_timeout_ms, MAX_END_TIMEOUT),
        }
    }

    /// Whether a timer of `n` is above its bound.
    fn bounded(n: &NoticeArgs) -> bool {
        let above = |v: u32, max: Duration| u128::from(v) > max.as_millis();
        above(n.deadline_ms, MAX_NOTICE_DEADLINE)
            || above(n.freeze_budget_ms, MAX_FREEZE_BUDGET)
            || above(n.put_state_timeout_ms, MAX_PUT_STATE_TIMEOUT)
            || above(n.end_timeout_ms, MAX_END_TIMEOUT)
    }
}

/// The status a failed control call is reported as.
pub fn status_of(e: &ControlError) -> HandoffStatus {
    match e {
        ControlError::Rpc(RpcError::ProcedureUnavailable | RpcError::ProgramUnavailable) => {
            HandoffStatus::ERR_VERSION
        }
        ControlError::Timeout => HandoffStatus::ERR_EXPIRED,
        _ => HandoffStatus::ERR_INTERNAL_ERROR,
    }
}

/// Handoff ids remembered so that a repeated notice is not run again.
const SEEN_IDS: usize = 16;

/// Runs the handoffs of one client, one notice at a time.
pub struct Coordinator<H> {
    host: H,
    /// The ids of the latest handoffs this coordinator started, newest last.
    seen: Mutex<VecDeque<HandoffId>>,
}

enum PrepareError {
    /// The dial reached the source server; dial again.
    SameServer,
    /// This dial failed; another may not.
    Retry(String),
    /// The dialed server did not answer `HELLO(TARGET)`; dial again.
    Unanswered(String),
    /// The target cannot take the state; give up.
    Fail(HandoffStatus, String),
}

struct Prepared<D> {
    dialed: D,
    hello: HelloResOk,
    /// The state format version `GET_STATE` asks for.
    format: u32,
}

/// Why a handoff did not commit: the reason END carries, and a description for the log.
struct Failure {
    status: HandoffStatus,
    why: String,
    /// A GET_STATE may have reached the source and frozen the client's state there: it was
    /// answered other than BUSY, or it was sent and got no answer.
    asked: bool,
}

impl Failure {
    fn new(status: HandoffStatus, why: impl Into<String>) -> Self {
        Self {
            status,
            why: why.into(),
            asked: false,
        }
    }
}

/// The source answered GET_STATE with a reference to the client's state.
struct GotState {
    reference: Vec<u8>,
    frozen_at: Instant,
    /// When the GET_STATE reply arrived; the PUT_STATE timeout counts from here.
    got_at: Instant,
    /// How long the GET_STATE that was answered took.
    get_state: Duration,
    drain: Duration,
    attempts: u32,
}

/// One handoff in progress.
struct Ctx<'a, H: HandoffHost> {
    notice: &'a Notice<H::Origin>,
    id: HandoffId,
    id_hex: String,
    source: H::Conn,
    deadline: Instant,
    timers: Timers,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ms(d: Duration) -> u128 {
    d.as_millis()
}

impl<H: HandoffHost> Coordinator<H> {
    pub fn new(host: H) -> Self {
        Self {
            host,
            seen: Mutex::new(VecDeque::with_capacity(SEEN_IDS)),
        }
    }

    /// Records `id` as started; false if a handoff already ran for it.
    fn first_time(&self, id: &HandoffId) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.contains(id) {
            return false;
        }
        if seen.len() == SEEN_IDS {
            seen.pop_front();
        }
        seen.push_back(*id);
        true
    }

    fn ignore(&self, id_hex: &str, ignored: Ignored) {
        self.host.stats().ignored.fetch_add(1, Ordering::Relaxed);
        if let Some(reason) = ignored.reason() {
            warn!("event=live_handoff_notice_ignored id={id_hex} reason={reason}");
        }
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    /// Handles one notice: ignores it, or runs a handoff to its end.
    pub async fn handle(&self, notice: Notice<H::Origin>) {
        let args = &notice.args;
        let id_hex = hex(&args.handoff_id);
        info!(
            "event=live_handoff_notice id={} reason={} deadlineMs={} freezeBudgetMs={} putStateTimeoutMs={} endTimeoutMs={}",
            id_hex,
            args.reason,
            args.deadline_ms,
            args.freeze_budget_ms,
            args.put_state_timeout_ms,
            args.end_timeout_ms
        );
        // A notice that waited past the time it leaves to prepare, or one whose handoff already
        // ran, gets no END: the server has fallen back or settled it, and would refuse the END.
        let timers = Timers::from_notice(args);
        if Instant::now() + timers.freeze_budget >= notice.received + timers.deadline {
            return self.ignore(&id_hex, Ignored::Expired);
        }
        let (source, source_info) = match self.host.accept_notice(&notice) {
            Ok(accepted) => accepted,
            Err(ignored) => return self.ignore(&id_hex, ignored),
        };
        if !self.first_time(&args.handoff_id) {
            return self.ignore(&id_hex, Ignored::Repeated);
        }
        if Timers::bounded(args) {
            warn!(
                "event=live_handoff_notice_timers_bounded id={id_hex} deadlineMs={} freezeBudgetMs={} putStateTimeoutMs={} endTimeoutMs={}",
                ms(timers.deadline),
                ms(timers.freeze_budget),
                ms(timers.put_state_timeout),
                ms(timers.end_timeout)
            );
        }
        let ctx = Ctx::<H> {
            notice: &notice,
            id: args.handoff_id,
            id_hex,
            source,
            deadline: notice.received + timers.deadline,
            timers,
        };
        self.host.begin(&ctx.source);
        let outcome = self.run_handoff(&ctx, &source_info).await;
        self.host.finish(outcome).await;
    }

    async fn run_handoff(&self, ctx: &Ctx<'_, H>, source_info: &SourceInfo) -> HandoffOutcome {
        let host = &self.host;

        // Prepare, with no pause.
        let prepare_deadline = ctx
            .deadline
            .checked_sub(ctx.timers.freeze_budget)
            .unwrap_or(ctx.notice.received);
        let prepared = match self.prepare(ctx, source_info, prepare_deadline).await {
            Ok(p) => p,
            Err(f) => return self.give_up(ctx, None, false, f).await,
        };
        let Prepared {
            dialed,
            hello,
            format,
        } = prepared;
        let Some((target, TargetInfo { bound_as })) = host.attach(dialed, &hello) else {
            let f = Failure::new(HandoffStatus::ERR_INTERNAL_ERROR, "target connection lost");
            return self.give_up(ctx, None, false, f).await;
        };
        let prepared_at = Instant::now();
        info!(
            "event=live_handoff_prepared id={} noticeToPreparedMs={} incarnation={} target={} formatVersion={format}",
            ctx.id_hex,
            ms(prepared_at - ctx.notice.received),
            bound_as,
            String::from_utf8_lossy(&hello.server_id)
        );

        // Freeze, then get the reference to the state.
        let get_state_args = GetStateArgs {
            handoff_id: ctx.id,
            state_format_version: format,
            target_server_id: hello.server_id.clone(),
        };
        let got = match self
            .freeze_and_get_state(ctx, &target, &get_state_args)
            .await
        {
            Ok(g) => g,
            Err(f) => return self.give_up(ctx, Some(&target), false, f).await,
        };
        info!(
            "event=live_handoff_frozen id={} drainMs={} attempts={}",
            ctx.id_hex,
            ms(got.drain),
            got.attempts
        );
        // The client holds the reference: losing the source no longer ends the client.
        host.set_survivable(&ctx.source, true);
        let frozen_at = got.frozen_at;
        let reference_bytes = got.reference.len();
        let get_state_ms = ms(got.get_state);
        info!(
            "event=live_handoff_got_state id={} referenceBytes={reference_bytes} getStateMs={get_state_ms} sinceFreezeMs={}",
            ctx.id_hex,
            ms(frozen_at.elapsed())
        );

        // Carry the reference to the target, which fetches the state from the source.
        let put_state_started = Instant::now();
        let put_state_deadline = got.got_at + ctx.timers.put_state_timeout;
        if let Err(f) = self
            .put_state(ctx, &target, got.reference, put_state_deadline)
            .await
        {
            return self.give_up(ctx, Some(&target), true, f).await;
        }
        let put_state_ms = ms(put_state_started.elapsed());
        info!(
            "event=live_handoff_put_state id={} putStateMs={put_state_ms}",
            ctx.id_hex
        );

        // Commit: the target carries the calls from here on.
        let released = host.commit(&target).await;
        if !host.is_live(&target) {
            host.stats().restarted.fetch_add(1, Ordering::Relaxed);
            warn!(
                "event=live_handoff_target_lost_at_commit id={} droppedCalls={released} totalMs={} The target has no connection left; restarting",
                ctx.id_hex,
                ms(ctx.notice.received.elapsed())
            );
            host.fail_incarnation().await;
            return HandoffOutcome::Restarted;
        }
        let pause = frozen_at.elapsed();
        host.set_survivable(&ctx.source, false);
        let stats = host.stats();
        stats.committed.fetch_add(1, Ordering::Relaxed);
        stats
            .last_pause_ms
            .store(pause.as_millis() as u64, Ordering::Relaxed);
        info!(
            "event=live_handoff_committed id={} pauseMs={} releasedCalls={} referenceBytes={} getStateMs={} putStateMs={} totalMs={}",
            ctx.id_hex,
            ms(pause),
            released,
            reference_bytes,
            get_state_ms,
            put_state_ms,
            ms(ctx.notice.received.elapsed())
        );

        match self.end(ctx, EndArgs::commit(ctx.id)).await {
            Ok(status) => info!(
                "event=live_handoff_source_ended id={} status={status}",
                ctx.id_hex
            ),
            Err(e) => info!(
                "event=live_handoff_source_ended id={} error={e}",
                ctx.id_hex
            ),
        }
        host.close(&ctx.source);
        HandoffOutcome::Committed
    }

    /// Dials and says HELLO(TARGET) until a target other than the source accepts it. A dial that
    /// fails, a target that is the source and a target that does not answer HELLO each use one of
    /// the [`MAX_TARGET_DIALS`]; any other answer but OK ends the handoff.
    async fn prepare(
        &self,
        ctx: &Ctx<'_, H>,
        source_info: &SourceInfo,
        prepare_deadline: Instant,
    ) -> Result<Prepared<H::Dialed>, Failure> {
        let host = &self.host;
        // Planning may call CreateMountSession, which retries on its own; the dials need what
        // is left of the prepare deadline, so planning gets no more than that.
        let mut plan = tokio::time::timeout_at(prepare_deadline, host.plan_targets(&ctx.source))
            .await
            .map_err(|_| {
                Failure::new(
                    HandoffStatus::ERR_EXPIRED,
                    "prepare deadline while planning",
                )
            })?
            .map_err(|e| Failure::new(HandoffStatus::ERR_INTERNAL_ERROR, e))?;
        let mut last_error = Failure::new(HandoffStatus::ERR_INTERNAL_ERROR, "no target");
        for attempt in 0..MAX_TARGET_DIALS {
            if Instant::now() >= prepare_deadline {
                return Err(Failure::new(HandoffStatus::ERR_EXPIRED, "prepare deadline"));
            }
            let next = host
                .next_target(&mut plan)
                .await
                .map_err(|e| Failure::new(HandoffStatus::ERR_INTERNAL_ERROR, e))?;
            let Some(addr) = next else {
                break;
            };
            let dial_deadline = prepare_deadline.min(Instant::now() + TARGET_DIAL_TIMEOUT);
            match self
                .prepare_one(ctx, source_info, addr, dial_deadline)
                .await
            {
                Ok(p) => return Ok(p),
                Err(PrepareError::SameServer) => {
                    info!(
                        "event=live_handoff_redial id={} attempt={} reason=same_server",
                        ctx.id_hex,
                        attempt + 1
                    );
                    last_error = Failure::new(
                        HandoffStatus::ERR_SAME_SERVER,
                        "every dial reached the source",
                    );
                }
                Err(PrepareError::Retry(e)) => {
                    info!(
                        "event=live_handoff_redial id={} attempt={} error={e}",
                        ctx.id_hex,
                        attempt + 1
                    );
                    last_error = Failure::new(HandoffStatus::ERR_INTERNAL_ERROR, e);
                }
                Err(PrepareError::Unanswered(e)) => {
                    info!(
                        "event=live_handoff_redial id={} attempt={} reason=hello_unanswered error={e}",
                        ctx.id_hex,
                        attempt + 1
                    );
                    last_error = Failure::new(
                        HandoffStatus::ERR_INTERNAL_ERROR,
                        format!("target HELLO unanswered: {e}"),
                    );
                }
                Err(PrepareError::Fail(status, why)) => return Err(Failure::new(status, why)),
            }
        }
        Err(last_error)
    }

    async fn prepare_one(
        &self,
        ctx: &Ctx<'_, H>,
        source_info: &SourceInfo,
        addr: H::Addr,
        deadline: Instant,
    ) -> Result<Prepared<H::Dialed>, PrepareError> {
        let host = &self.host;
        let mut dialed = host
            .dial(addr, deadline)
            .await
            .map_err(|e| PrepareError::Retry(e.0))?;
        let hello_args = HelloArgs::target(&ctx.notice.args);
        let hello_timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(HELLO_TIMEOUT);
        let hello = host.hello(&mut dialed, &hello_args, hello_timeout).await;
        let res: HelloResOk = match hello {
            Ok(Ok(res)) => res,
            Ok(Err(HandoffStatus::ERR_SAME_SERVER)) => {
                host.discard(dialed);
                return Err(PrepareError::SameServer);
            }
            Ok(Err(status)) => {
                host.discard(dialed);
                return Err(PrepareError::Fail(status, "target refused".into()));
            }
            Err(e) if e.no_reply() => {
                host.discard(dialed);
                return Err(PrepareError::Unanswered(e.to_string()));
            }
            Err(e) => {
                host.discard(dialed);
                let status = status_of(&ControlError::Rpc(e));
                return Err(PrepareError::Fail(status, "target HELLO failed".into()));
            }
        };
        let format = common_state_format(
            &source_info.state_format_versions,
            &res.state_format_versions,
        );
        let format = match format {
            Some(f) if res.protocol_version == HANDOFF_PROTOCOL_V1 => f,
            _ => {
                host.discard(dialed);
                return Err(PrepareError::Fail(
                    HandoffStatus::ERR_VERSION,
                    format!(
                        "no common version: protocol {}, state formats {:?} and {:?}",
                        res.protocol_version,
                        source_info.state_format_versions,
                        res.state_format_versions
                    ),
                ));
            }
        };
        Ok(Prepared {
            dialed,
            hello: res,
            format,
        })
    }

    /// Freezes until the in-flight calls drain and the source answers GET_STATE with a
    /// reference. An attempt whose calls do not drain within the freeze budget releases them and
    /// pauses for the budget; the second such attempt gives up with BUSY. A BUSY answer releases
    /// the calls, pauses for the budget and is not counted. Either way it retries while an
    /// attempt fits before the deadline. Held calls stay held on any other failure.
    /// Freezes and gets the state; a failure records whether a GET_STATE may have frozen the
    /// client's state at the source (a BUSY answer froze nothing).
    async fn freeze_and_get_state(
        &self,
        ctx: &Ctx<'_, H>,
        target: &H::Conn,
        args: &GetStateArgs,
    ) -> Result<GotState, Failure> {
        let mut asked = false;
        self.freeze_and_get_state_asking(ctx, target, args, &mut asked)
            .await
            .map_err(|f| Failure { asked, ..f })
    }

    async fn freeze_and_get_state_asking(
        &self,
        ctx: &Ctx<'_, H>,
        target: &H::Conn,
        args: &GetStateArgs,
        asked: &mut bool,
    ) -> Result<GotState, Failure> {
        let host = &self.host;
        let budget = ctx.timers.freeze_budget;
        let mut attempts = 0;
        let mut drain_timeouts = 0;
        loop {
            if Instant::now() + budget > ctx.deadline {
                return Err(Failure::new(
                    HandoffStatus::ERR_EXPIRED,
                    "no freeze attempt fits before the deadline",
                ));
            }
            if !host.is_live(target) {
                return Err(Failure::new(
                    HandoffStatus::ERR_INTERNAL_ERROR,
                    "target connection lost",
                ));
            }
            attempts += 1;
            let frozen_at = Instant::now();
            if host.freeze(frozen_at + budget).await.is_err() {
                drain_timeouts += 1;
                let held = host.release().await;
                info!(
                    "event=live_handoff_freeze_timeout id={} attempt={attempts} drainTimeouts={drain_timeouts} budgetMs={} inFlight={} releasedCalls={held}",
                    ctx.id_hex,
                    ms(budget),
                    host.in_flight()
                );
                if drain_timeouts >= MAX_DRAIN_TIMEOUTS {
                    return Err(Failure::new(
                        HandoffStatus::ERR_BUSY,
                        "the in-flight calls did not drain",
                    ));
                }
                tokio::time::sleep(budget).await;
                continue;
            }
            let drain = frozen_at.elapsed();
            if !host.is_live(&ctx.source) {
                return Err(Failure::new(
                    HandoffStatus::ERR_INTERNAL_ERROR,
                    "source connection lost",
                ));
            }
            let get_state_started = Instant::now();
            let res = self.get_state(ctx, args).await;
            *asked |= match &res {
                // The source answers BUSY before it freezes or serializes anything.
                Ok(Err(HandoffStatus::ERR_BUSY)) => false,
                Ok(_) => true,
                Err(e) => e.sent(),
            };
            match res {
                Ok(Ok(ok)) => {
                    let got_at = Instant::now();
                    return Ok(GotState {
                        reference: ok.reference,
                        frozen_at,
                        got_at,
                        get_state: got_at - get_state_started,
                        drain,
                        attempts,
                    });
                }
                Ok(Err(HandoffStatus::ERR_BUSY)) => {
                    let held = host.release().await;
                    info!(
                        "event=live_handoff_get_state_busy id={} attempt={attempts} releasedCalls={held}",
                        ctx.id_hex
                    );
                    tokio::time::sleep(budget).await;
                }
                Ok(Err(status)) => {
                    info!(
                        "event=live_handoff_get_state_refused id={} status={status}",
                        ctx.id_hex
                    );
                    return Err(Failure::new(status, "GET_STATE refused"));
                }
                Err(e) => {
                    warn!(
                        "event=live_handoff_get_state_failed id={} error={e}",
                        ctx.id_hex
                    );
                    return Err(Failure::new(status_of(&e), format!("GET_STATE: {e}")));
                }
            }
        }
    }

    /// Asks the source for the reference to the client's state and waits for it until the
    /// notice deadline. An OK answer with an empty reference is an error.
    async fn get_state(
        &self,
        ctx: &Ctx<'_, H>,
        args: &GetStateArgs,
    ) -> Result<GetStateRes, ControlError> {
        let reply = self
            .host
            .call(
                &ctx.source,
                PROC_HANDOFF_GET_STATE,
                args.encode(),
                ctx.deadline,
            )
            .await?;
        match prot::decode_get_state_res(&reply)? {
            Ok(ok) if ok.reference.is_empty() => Err(ControlError::EmptyReference),
            res => Ok(res),
        }
    }

    /// Sends the reference to the target and waits for its status until `deadline`. The call
    /// carries the time left before `deadline` as `reply_within_ms`.
    async fn put_state(
        &self,
        ctx: &Ctx<'_, H>,
        target: &H::Conn,
        reference: Vec<u8>,
        deadline: Instant,
    ) -> Result<(), Failure> {
        let reply_within_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, u32::MAX as u128) as u32;
        let args = PutStateArgs {
            handoff_id: ctx.id,
            reference,
            reply_within_ms,
        };
        let reply = self
            .host
            .call(target, PROC_HANDOFF_PUT_STATE, args.encode(), deadline)
            .await;
        let status = match reply {
            Ok(payload) => match prot::decode_status(&payload) {
                Ok(status) => status,
                Err(e) => {
                    warn!("event=live_handoff_put_state_failed error={e}");
                    return Err(Failure::new(
                        HandoffStatus::ERR_INTERNAL_ERROR,
                        format!("PUT_STATE: undecodable reply: {e}"),
                    ));
                }
            },
            Err(e) => {
                warn!(
                    "event=live_handoff_put_state_failed sent={} error={e}",
                    e.sent()
                );
                return Err(Failure::new(status_of(&e), format!("PUT_STATE: {e}")));
            }
        };
        if status != HandoffStatus::OK {
            warn!("event=live_handoff_put_state_refused status={status}");
            return Err(Failure::new(status, "PUT_STATE refused"));
        }
        Ok(())
    }

    /// Ends a handoff that did not commit: the target goes, and `END(committed=false)` tells the
    /// source why. A source never asked for the state, or that answered every GET_STATE with BUSY,
    /// froze nothing, and the held calls resume on it whatever it answers. Once it was asked
    /// otherwise, only its OK resumes them: after an error status
    /// or no answer the client cannot assume the source still serves it, so the held calls are
    /// dropped, the host is halted and the client's server connections end.
    /// `got_state` is whether GET_STATE returned a reference; it names the log event and the
    /// counter.
    async fn give_up(
        &self,
        ctx: &Ctx<'_, H>,
        target: Option<&H::Conn>,
        got_state: bool,
        failure: Failure,
    ) -> HandoffOutcome {
        let host = &self.host;
        if let Some(target) = target {
            host.close(target);
        }
        let Failure { status, why, asked } = failure;
        let asked = asked || got_state;
        let end = self.end(ctx, EndArgs::abort(ctx.id, status)).await;
        host.set_survivable(&ctx.source, false);
        let event = if got_state {
            "live_handoff_aborted"
        } else {
            "live_handoff_declined"
        };
        let end_text = match &end {
            Ok(s) => s.to_string(),
            Err(e) => format!("NO_REPLY({e})"),
        };
        // A source never asked for the state (BUSY answers aside) froze nothing, so the client
        // resumes on it whatever END answered; once asked, only its OK says that it serves the
        // client again.
        let resumable =
            (matches!(end, Ok(HandoffStatus::OK)) || !asked) && host.is_live(&ctx.source);
        let stats = host.stats();
        if resumable {
            let counter = if got_state {
                &stats.aborted
            } else {
                &stats.declined
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let released = host.release().await;
            info!(
                "event={event} id={} reason={status} why={why:?} end={end_text} resumed=true releasedCalls={released} totalMs={}",
                ctx.id_hex,
                ms(ctx.notice.received.elapsed())
            );
            return HandoffOutcome::Resumed;
        }
        stats.restarted.fetch_add(1, Ordering::Relaxed);
        let dropped = host.halt().await;
        warn!(
            "event={event} id={} reason={status} why={why:?} end={end_text} resumed=false droppedCalls={dropped} totalMs={} The source did not confirm the client can resume on it; restarting",
            ctx.id_hex,
            ms(ctx.notice.received.elapsed())
        );
        host.fail_incarnation().await;
        HandoffOutcome::Restarted
    }

    /// Sends END to the source and waits up to the notice's END timeout for its status.
    async fn end(&self, ctx: &Ctx<'_, H>, args: EndArgs) -> Result<HandoffStatus, ControlError> {
        let started = Instant::now();
        let res: Result<HandoffStatus, ControlError> = async {
            let reply = self
                .host
                .call(
                    &ctx.source,
                    PROC_HANDOFF_END,
                    args.encode(),
                    started + ctx.timers.end_timeout,
                )
                .await?;
            Ok(prot::decode_status(&reply)?)
        }
        .await;
        match &res {
            Ok(status) => info!(
                "event=live_handoff_end_result id={} committed={} reason={} status={status} endMs={}",
                ctx.id_hex,
                args.committed,
                args.reason,
                ms(started.elapsed())
            ),
            Err(e) => warn!(
                "event=live_handoff_end_result id={} committed={} reason={} status=NO_REPLY sent={} error={e} endMs={}",
                ctx.id_hex,
                args.committed,
                args.reason,
                e.sent(),
                ms(started.elapsed())
            ),
        }
        res
    }
}

#[cfg(test)]
mod tests {
    //! The coordinator against a scripted host: the protocol runs with no proxy types.

    use super::*;
    use crate::live_handoff::host::{DialError, FreezeTimeout, HandoffStats};
    use crate::live_handoff::prot::{
        encode_get_state_res, encode_status, GetStateResOk, HandoffRole, HelloRes,
        HANDOFF_STATE_FORMAT_V1,
    };

    const ID: HandoffId = [3; 16];
    const REFERENCE: [u8; 4] = [1, 2, 3, 4];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Peer {
        Source,
        Target,
    }

    /// How the mock answers one control call.
    enum Reply {
        Answer(Vec<u8>),
        /// The answer, after a delay.
        Late(Duration, Vec<u8>),
        /// Nothing before the call's deadline.
        Silence,
    }

    /// What a dialed target does with `HELLO(TARGET)` instead of answering it.
    #[derive(Debug, Clone, Copy)]
    enum Hello {
        /// Nothing before the HELLO's timeout.
        Silence,
        /// Its connection fails at once.
        Reset,
        /// It does not have the procedure.
        ProcUnavail,
    }

    /// What the host was asked to do, in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Op {
        Begin,
        Dial(u32),
        Hello(u32),
        Discard(u32),
        Attach(u32),
        Freeze,
        Release,
        Commit,
        Survivable(bool),
        GetState,
        PutState {
            reference: Vec<u8>,
            reply_within_ms: u32,
        },
        End {
            committed: bool,
            reason: HandoffStatus,
        },
        Close(Peer),
        Halt,
        Fail,
        Finish(HandoffOutcome),
    }

    #[derive(Default)]
    struct Script {
        /// Freeze outcomes, in order; Ok once they run out.
        freezes: VecDeque<Result<(), FreezeTimeout>>,
        /// GET_STATE answers BUSY this many times first.
        get_state_busy: u32,
        /// The answer to GET_STATE; OK with [`REFERENCE`] when None.
        get_state: Option<fn() -> Reply>,
        /// The answer to PUT_STATE; OK when None.
        put_state: Option<fn() -> Reply>,
        /// The answer to `END(committed=false)`.
        end_abort: Option<fn() -> Reply>,
        /// The target's refusal of `HELLO(TARGET)`; OK when None.
        target_refuses: Option<HandoffStatus>,
        /// What the first dialed targets do with `HELLO(TARGET)`, one each, in order. The
        /// targets dialed after them answer it.
        hellos: VecDeque<Hello>,
        /// Why the host does not accept the notice; it accepts it when None.
        ignores: Option<Ignored>,
        /// The target has no connection left once the commit has run.
        target_lost_at_commit: bool,
        /// The target has no connection left once the source was sent a GET_STATE.
        target_lost_at_get_state: bool,
    }

    struct MockHost {
        stats: HandoffStats,
        script: Mutex<Script>,
        ops: Mutex<Vec<Op>>,
        dials: Mutex<u32>,
    }

    impl MockHost {
        fn new(script: Script) -> Self {
            Self {
                stats: HandoffStats::default(),
                script: Mutex::new(script),
                ops: Mutex::new(Vec::new()),
                dials: Mutex::new(0),
            }
        }

        fn op(&self, op: Op) {
            self.ops.lock().unwrap().push(op);
        }

        fn ops(&self) -> Vec<Op> {
            self.ops.lock().unwrap().clone()
        }

        fn ends(&self) -> Vec<Op> {
            self.ops()
                .into_iter()
                .filter(|o| matches!(o, Op::End { .. }))
                .collect()
        }

        fn count(&self, op: &Op) -> usize {
            self.ops().iter().filter(|o| *o == op).count()
        }

        fn reply(&self, peer: Peer, procedure: u32, args: &[u8]) -> Reply {
            let ok = || Reply::Answer(encode_status(HandoffStatus::OK));
            match (peer, procedure) {
                (Peer::Source, PROC_HANDOFF_GET_STATE) => {
                    let a = GetStateArgs::decode(args).unwrap();
                    assert_eq!(a.state_format_version, HANDOFF_STATE_FORMAT_V1);
                    assert_eq!(a.handoff_id, ID);
                    assert_eq!(a.target_server_id, b"server-b");
                    self.op(Op::GetState);
                    let mut script = self.script.lock().unwrap();
                    if script.get_state_busy > 0 {
                        script.get_state_busy -= 1;
                        return Reply::Answer(encode_get_state_res(&Err(HandoffStatus::ERR_BUSY)));
                    }
                    match script.get_state {
                        Some(f) => f(),
                        None => get_state_ok(&REFERENCE),
                    }
                }
                (Peer::Target, PROC_HANDOFF_PUT_STATE) => {
                    let a = PutStateArgs::decode(args).unwrap();
                    assert_eq!(a.handoff_id, ID);
                    self.op(Op::PutState {
                        reference: a.reference,
                        reply_within_ms: a.reply_within_ms,
                    });
                    match self.script.lock().unwrap().put_state {
                        Some(f) => f(),
                        None => ok(),
                    }
                }
                (Peer::Source, PROC_HANDOFF_END) => {
                    let a = EndArgs::decode(args).unwrap();
                    self.op(Op::End {
                        committed: a.committed,
                        reason: a.reason,
                    });
                    match self.script.lock().unwrap().end_abort {
                        Some(f) if !a.committed => f(),
                        _ => ok(),
                    }
                }
                other => panic!("unexpected call {other:?}"),
            }
        }
    }

    impl HandoffHost for MockHost {
        type Origin = ();
        type Conn = Peer;
        type Dialed = u32;
        type Plan = ();
        type Addr = ();

        fn stats(&self) -> &HandoffStats {
            &self.stats
        }

        fn accept_notice(&self, _: &Notice<()>) -> Result<(Peer, SourceInfo), Ignored> {
            if let Some(ignored) = self.script.lock().unwrap().ignores {
                return Err(ignored);
            }
            Ok((
                Peer::Source,
                SourceInfo {
                    state_format_versions: vec![HANDOFF_STATE_FORMAT_V1],
                },
            ))
        }

        fn begin(&self, source: &Peer) {
            assert_eq!(*source, Peer::Source);
            self.op(Op::Begin);
        }

        async fn finish(&self, outcome: HandoffOutcome) {
            self.op(Op::Finish(outcome));
        }

        async fn plan_targets(&self, _: &Peer) -> Result<(), String> {
            Ok(())
        }

        async fn next_target(&self, _: &mut ()) -> Result<Option<()>, String> {
            Ok(Some(()))
        }

        async fn dial(&self, _: (), _: Instant) -> Result<u32, DialError> {
            let mut dials = self.dials.lock().unwrap();
            *dials += 1;
            self.op(Op::Dial(*dials));
            Ok(*dials)
        }

        async fn hello(
            &self,
            dialed: &mut u32,
            args: &HelloArgs,
            timeout: Duration,
        ) -> Result<HelloRes, RpcError> {
            assert_eq!(args.handoff_id, ID.to_vec());
            assert_eq!(args.role, HandoffRole::TARGET);
            self.op(Op::Hello(*dialed));
            let scripted = self.script.lock().unwrap().hellos.pop_front();
            match scripted {
                Some(Hello::Silence) => {
                    tokio::time::sleep(timeout).await;
                    return Err(RpcError::IoError(std::io::ErrorKind::TimedOut.into()));
                }
                Some(Hello::Reset) => {
                    return Err(RpcError::IoError(
                        std::io::ErrorKind::ConnectionReset.into(),
                    ));
                }
                Some(Hello::ProcUnavail) => return Err(RpcError::ProcedureUnavailable),
                None => {}
            }
            if let Some(status) = self.script.lock().unwrap().target_refuses {
                return Ok(Err(status));
            }
            Ok(Ok(HelloResOk {
                protocol_version: HANDOFF_PROTOCOL_V1,
                state_format_versions: vec![HANDOFF_STATE_FORMAT_V1],
                server_id: b"server-b".to_vec(),
            }))
        }

        fn discard(&self, dialed: u32) {
            self.op(Op::Discard(dialed));
        }

        fn attach(&self, dialed: u32, _: &HelloResOk) -> Option<(Peer, TargetInfo)> {
            self.op(Op::Attach(dialed));
            Some((
                Peer::Target,
                TargetInfo {
                    bound_as: dialed.to_string(),
                },
            ))
        }

        async fn call(
            &self,
            conn: &Peer,
            procedure: u32,
            args: Vec<u8>,
            deadline: Instant,
        ) -> Result<Vec<u8>, ControlError> {
            match self.reply(*conn, procedure, &args) {
                Reply::Answer(payload) => Ok(payload),
                Reply::Late(delay, payload) => {
                    tokio::time::sleep(delay).await;
                    Ok(payload)
                }
                Reply::Silence => {
                    tokio::time::sleep_until(deadline).await;
                    Err(ControlError::Timeout)
                }
            }
        }

        fn is_live(&self, conn: &Peer) -> bool {
            if *conn != Peer::Target {
                return true;
            }
            let (at_commit, at_get_state) = {
                let script = self.script.lock().unwrap();
                (
                    script.target_lost_at_commit,
                    script.target_lost_at_get_state,
                )
            };
            let ops = self.ops();
            let lost = (at_commit && ops.contains(&Op::Commit))
                || (at_get_state && ops.contains(&Op::GetState));
            !lost
        }

        fn close(&self, conn: &Peer) {
            self.op(Op::Close(*conn));
        }

        async fn freeze(&self, drain_by: Instant) -> Result<(), FreezeTimeout> {
            self.op(Op::Freeze);
            let res = self
                .script
                .lock()
                .unwrap()
                .freezes
                .pop_front()
                .unwrap_or(Ok(()));
            if res.is_err() {
                tokio::time::sleep_until(drain_by).await;
            }
            res
        }

        fn in_flight(&self) -> usize {
            0
        }

        async fn release(&self) -> usize {
            self.op(Op::Release);
            0
        }

        async fn commit(&self, target: &Peer) -> usize {
            assert_eq!(*target, Peer::Target);
            self.op(Op::Commit);
            0
        }

        fn set_survivable(&self, source: &Peer, survivable: bool) {
            assert_eq!(*source, Peer::Source);
            self.op(Op::Survivable(survivable));
        }

        async fn halt(&self) -> usize {
            self.op(Op::Halt);
            0
        }

        async fn fail_incarnation(&self) {
            self.op(Op::Fail);
        }
    }

    /// The payload of an OK answer to GET_STATE that carries `reference`.
    fn get_state_res_ok(reference: &[u8]) -> Vec<u8> {
        encode_get_state_res(&Ok(GetStateResOk {
            reference: reference.to_vec(),
        }))
    }

    fn get_state_ok(reference: &[u8]) -> Reply {
        Reply::Answer(get_state_res_ok(reference))
    }

    fn notice() -> Notice<()> {
        Notice {
            origin: (),
            args: NoticeArgs {
                handoff_id: ID,
                reason: 5,
                deadline_ms: 3000,
                freeze_budget_ms: 500,
                put_state_timeout_ms: 4000,
                end_timeout_ms: 2000,
                source_server_id: b"server-a".to_vec(),
            },
            received: Instant::now(),
        }
    }

    async fn run(script: Script) -> MockHost {
        run_notice(script, notice()).await
    }

    async fn run_notice(script: Script, notice: Notice<()>) -> MockHost {
        let coordinator = Coordinator::new(MockHost::new(script));
        coordinator.handle(notice).await;
        coordinator.host
    }

    #[tokio::test(start_paused = true)]
    async fn a_handoff_commits_to_the_target_and_ends_the_source() {
        let host = run(Script::default()).await;
        assert_eq!(
            host.ops(),
            vec![
                Op::Begin,
                Op::Dial(1),
                Op::Hello(1),
                Op::Attach(1),
                Op::Freeze,
                Op::GetState,
                Op::Survivable(true),
                Op::PutState {
                    reference: REFERENCE.to_vec(),
                    reply_within_ms: 4000
                },
                Op::Commit,
                Op::Survivable(false),
                Op::End {
                    committed: true,
                    reason: HandoffStatus::OK
                },
                Op::Close(Peer::Source),
                Op::Finish(HandoffOutcome::Committed),
            ]
        );
        assert_eq!(host.stats.committed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_put_state_resumes_on_the_source_that_says_ok() {
        let host = run(Script {
            put_state: Some(|| Reply::Silence),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_EXPIRED
            }]
        );
        let ops = host.ops();
        assert!(ops.contains(&Op::Close(Peer::Target)));
        assert_eq!(
            ops[ops.len() - 2..],
            [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
        );
        assert_eq!(host.count(&Op::Commit), 0);
        assert_eq!(host.count(&Op::Halt), 0);
        assert_eq!(host.count(&Op::Fail), 0);
        assert_eq!(host.stats.aborted.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_refuses_the_state_resumes_on_the_source() {
        let host = run(Script {
            put_state: Some(|| Reply::Answer(encode_status(HandoffStatus::ERR_NOT_ELIGIBLE))),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_NOT_ELIGIBLE
            }]
        );
        let ops = host.ops();
        assert!(ops.contains(&Op::Close(Peer::Target)));
        assert_eq!(
            ops[ops.len() - 2..],
            [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
        );
        assert_eq!(host.count(&Op::Commit), 0);
        assert_eq!(host.count(&Op::Fail), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_end_fails_the_incarnation() {
        let host = run(Script {
            put_state: Some(|| Reply::Answer(encode_status(HandoffStatus::ERR_COLLISION))),
            end_abort: Some(|| Reply::Answer(encode_status(HandoffStatus::ERR_INVALID_STATE))),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_COLLISION
            }]
        );
        let ops = host.ops();
        assert_eq!(
            ops[ops.len() - 3..],
            [Op::Halt, Op::Fail, Op::Finish(HandoffOutcome::Restarted)]
        );
        assert_eq!(host.count(&Op::Release), 0);
        assert_eq!(host.stats.restarted.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_put_state_timeout_counts_from_the_get_state_reply() {
        let started = Instant::now();
        let host = run(Script {
            get_state: Some(|| {
                Reply::Late(Duration::from_millis(700), get_state_res_ok(&REFERENCE))
            }),
            put_state: Some(|| Reply::Silence),
            ..Script::default()
        })
        .await;
        // Sent as the GET_STATE reply arrives, with the whole 4 s timeout left.
        assert_eq!(
            host.count(&Op::PutState {
                reference: REFERENCE.to_vec(),
                reply_within_ms: 4000
            }),
            1
        );
        // Given up 4 s after the GET_STATE reply, which is past the notice's 3 s deadline.
        assert_eq!(started.elapsed(), Duration::from_millis(4700));
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_EXPIRED
            }]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_empty_reference_ends_uncommitted_and_resumes_on_the_source() {
        let host = run(Script {
            get_state: Some(|| get_state_ok(&[])),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_INTERNAL_ERROR
            }]
        );
        let ops = host.ops();
        assert!(!ops.iter().any(|o| matches!(o, Op::PutState { .. })));
        assert!(ops.contains(&Op::Close(Peer::Target)));
        assert_eq!(
            ops[ops.len() - 2..],
            [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
        );
        assert_eq!(host.count(&Op::GetState), 1);
        assert_eq!(host.count(&Op::Survivable(true)), 0);
        assert_eq!(host.count(&Op::Commit), 0);
        assert_eq!(host.count(&Op::Halt), 0);
        assert_eq!(host.stats.declined.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reference_above_its_bound_ends_uncommitted_and_resumes_on_the_source() {
        let host = run(Script {
            get_state: Some(|| get_state_ok(&[7; prot::HANDOFF_REFERENCE_MAX + 1])),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_INTERNAL_ERROR
            }]
        );
        let ops = host.ops();
        assert!(!ops.iter().any(|o| matches!(o, Op::PutState { .. })));
        assert_eq!(
            ops[ops.len() - 2..],
            [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_reference_at_its_bound_is_carried_to_the_target() {
        let host = run(Script {
            get_state: Some(|| get_state_ok(&[7; prot::HANDOFF_REFERENCE_MAX])),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.count(&Op::PutState {
                reference: vec![7; prot::HANDOFF_REFERENCE_MAX],
                reply_within_ms: 4000
            }),
            1
        );
        assert_eq!(
            host.ops().last(),
            Some(&Op::Finish(HandoffOutcome::Committed))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_get_state_ends_uncommitted_with_its_status() {
        let host = run(Script {
            get_state: Some(|| {
                Reply::Answer(encode_get_state_res(&Err(HandoffStatus::ERR_NOT_ELIGIBLE)))
            }),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_NOT_ELIGIBLE
            }]
        );
        let ops = host.ops();
        assert!(!ops.iter().any(|o| matches!(o, Op::PutState { .. })));
        assert_eq!(
            ops[ops.len() - 2..],
            [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
        );
        assert_eq!(host.stats.declined.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn busy_answers_to_get_state_are_retried_after_releasing_the_held_calls() {
        let host = run(Script {
            get_state_busy: 2,
            ..Script::default()
        })
        .await;
        let ops = host.ops();
        let around_get_state: Vec<&Op> = ops
            .iter()
            .filter(|o| matches!(o, Op::Freeze | Op::GetState | Op::Release))
            .collect();
        assert_eq!(
            around_get_state,
            [
                &Op::Freeze,
                &Op::GetState,
                &Op::Release,
                &Op::Freeze,
                &Op::GetState,
                &Op::Release,
                &Op::Freeze,
                &Op::GetState,
            ]
        );
        assert_eq!(ops.last(), Some(&Op::Finish(HandoffOutcome::Committed)));
    }

    #[tokio::test(start_paused = true)]
    async fn two_drain_timeouts_end_uncommitted_with_busy() {
        let host = run(Script {
            freezes: VecDeque::from([Err(FreezeTimeout), Err(FreezeTimeout)]),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_BUSY
            }]
        );
        assert_eq!(host.count(&Op::Freeze), 2);
        // Released after each drain timeout, then on the source's OK.
        assert_eq!(host.count(&Op::Release), 3);
        assert_eq!(host.count(&Op::GetState), 0);
        assert_eq!(
            host.ops().last(),
            Some(&Op::Finish(HandoffOutcome::Resumed))
        );
        assert_eq!(host.stats.declined.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_refuses_hello_ends_uncommitted_before_any_freeze() {
        let host = run(Script {
            target_refuses: Some(HandoffStatus::ERR_NOT_ELIGIBLE),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_NOT_ELIGIBLE
            }]
        );
        // Not retried on another dial, and nothing was frozen or attached.
        assert_eq!(host.count(&Op::Dial(2)), 0);
        assert_eq!(host.count(&Op::Freeze), 0);
        assert_eq!(host.count(&Op::Attach(1)), 0);
        assert_eq!(
            host.ops().last(),
            Some(&Op::Finish(HandoffOutcome::Resumed))
        );
        assert_eq!(host.stats.declined.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_does_not_answer_hello_is_redialed() {
        let started = Instant::now();
        let host = run(Script {
            hellos: VecDeque::from([Hello::Silence]),
            ..Script::default()
        })
        .await;
        let ops = host.ops();
        assert_eq!(
            ops[..8],
            [
                Op::Begin,
                Op::Dial(1),
                Op::Hello(1),
                Op::Discard(1),
                Op::Dial(2),
                Op::Hello(2),
                Op::Attach(2),
                Op::Freeze,
            ]
        );
        assert_eq!(ops.last(), Some(&Op::Finish(HandoffOutcome::Committed)));
        assert_eq!(host.count(&Op::Halt), 0);
        // The first HELLO was waited for as long as one dial may take.
        assert_eq!(started.elapsed(), TARGET_DIAL_TIMEOUT);
        assert_eq!(host.stats.committed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn targets_that_never_answer_hello_end_uncommitted_after_the_last_dial() {
        let host = run(Script {
            hellos: VecDeque::from([Hello::Reset; MAX_TARGET_DIALS as usize]),
            ..Script::default()
        })
        .await;
        for dial in 1..=MAX_TARGET_DIALS {
            assert_eq!(host.count(&Op::Dial(dial)), 1);
            assert_eq!(host.count(&Op::Discard(dial)), 1);
        }
        // A dial past the bound would have been answered.
        assert_eq!(host.count(&Op::Dial(MAX_TARGET_DIALS + 1)), 0);
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_INTERNAL_ERROR
            }]
        );
        assert_eq!(host.count(&Op::Freeze), 0);
        assert_eq!(host.count(&Op::GetState), 0);
        let ops = host.ops();
        assert_eq!(
            ops[ops.len() - 2..],
            [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
        );
        assert_eq!(host.stats.declined.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_prepare_deadline_bounds_the_redials_of_unanswered_hellos() {
        let started = Instant::now();
        let host = run(Script {
            hellos: VecDeque::from([Hello::Silence; MAX_TARGET_DIALS as usize]),
            ..Script::default()
        })
        .await;
        // The notice leaves 2.5 s to prepare (its 3 s deadline less the 500 ms freeze budget):
        // one HELLO waited for 2 s, a second for the 500 ms left, and no third dial.
        assert_eq!(host.count(&Op::Dial(2)), 1);
        assert_eq!(host.count(&Op::Dial(3)), 0);
        assert_eq!(started.elapsed(), Duration::from_millis(2500));
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_EXPIRED
            }]
        );
        assert_eq!(host.count(&Op::Freeze), 0);
        assert_eq!(
            host.ops().last(),
            Some(&Op::Finish(HandoffOutcome::Resumed))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_without_the_procedure_ends_uncommitted_with_no_redial() {
        let host = run(Script {
            hellos: VecDeque::from([Hello::ProcUnavail]),
            ..Script::default()
        })
        .await;
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_VERSION
            }]
        );
        assert_eq!(host.count(&Op::Discard(1)), 1);
        assert_eq!(host.count(&Op::Dial(2)), 0);
        assert_eq!(host.count(&Op::Freeze), 0);
        assert_eq!(
            host.ops().last(),
            Some(&Op::Finish(HandoffOutcome::Resumed))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_the_host_does_not_accept_starts_nothing_and_is_counted() {
        for ignored in [Ignored::Stale, Ignored::NotCapable, Ignored::Gone] {
            let host = run(Script {
                ignores: Some(ignored),
                ..Script::default()
            })
            .await;
            assert_eq!(host.ops(), vec![], "{ignored:?}");
            assert_eq!(host.stats.ignored.load(Ordering::Relaxed), 1);
        }
        assert_eq!(Ignored::Stale.reason(), Some("stale"));
    }

    #[test]
    fn timers_come_from_the_notice() {
        let mut n = notice().args;
        n.end_timeout_ms = 0;
        assert_eq!(
            Timers::from_notice(&n),
            Timers {
                deadline: Duration::from_secs(3),
                freeze_budget: Duration::from_millis(500),
                put_state_timeout: Duration::from_secs(4),
                end_timeout: Duration::from_millis(1),
            }
        );
        assert!(!Timers::bounded(&n));
    }

    #[test]
    fn timers_above_their_bounds_are_read_as_the_bounds() {
        let mut n = notice().args;
        n.deadline_ms = u32::MAX;
        n.freeze_budget_ms = u32::MAX;
        n.put_state_timeout_ms = u32::MAX;
        n.end_timeout_ms = u32::MAX;
        assert_eq!(
            Timers::from_notice(&n),
            Timers {
                deadline: MAX_NOTICE_DEADLINE,
                freeze_budget: MAX_FREEZE_BUDGET,
                put_state_timeout: MAX_PUT_STATE_TIMEOUT,
                end_timeout: MAX_END_TIMEOUT,
            }
        );
        assert!(Timers::bounded(&n));

        // A bound itself is kept as it is.
        n.deadline_ms = MAX_NOTICE_DEADLINE.as_millis() as u32;
        n.freeze_budget_ms = 500;
        n.put_state_timeout_ms = 4000;
        n.end_timeout_ms = 2000;
        assert_eq!(Timers::from_notice(&n).deadline, MAX_NOTICE_DEADLINE);
        assert!(!Timers::bounded(&n));
    }

    /// A notice whose freeze budget is far above its bound pauses the NFS client's calls for no
    /// more than the bound before the handoff gives up on the drain.
    #[tokio::test(start_paused = true)]
    async fn a_huge_freeze_budget_holds_the_calls_no_longer_than_its_bound() {
        let mut n = notice();
        n.args.deadline_ms = u32::MAX;
        n.args.freeze_budget_ms = u32::MAX;
        let started = Instant::now();
        let host = run_notice(
            Script {
                freezes: VecDeque::from([Err(FreezeTimeout), Err(FreezeTimeout)]),
                ..Script::default()
            },
            n,
        )
        .await;
        // One drain of the bound and the pause after it leave no room for a second drain
        // before the bounded deadline.
        assert_eq!(
            host.ends(),
            vec![Op::End {
                committed: false,
                reason: HandoffStatus::ERR_EXPIRED
            }]
        );
        assert_eq!(host.count(&Op::Freeze), 1);
        assert!(started.elapsed() <= 2 * MAX_FREEZE_BUDGET);
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_with_no_time_left_to_prepare_starts_nothing() {
        let mut n = notice();
        // 3 s deadline, 500 ms freeze budget: 2.5 s after receipt nothing fits.
        n.received = Instant::now() - Duration::from_millis(2500);
        let host = run_notice(Script::default(), n).await;
        assert_eq!(host.ops(), vec![]);
        assert_eq!(host.stats.ignored.load(Ordering::Relaxed), 1);
        assert_eq!(Ignored::Expired.reason(), Some("expired"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_repeated_notice_starts_nothing() {
        let coordinator = Coordinator::new(MockHost::new(Script::default()));
        coordinator.handle(notice()).await;
        let after_first = coordinator.host.ops();
        assert_eq!(
            after_first.last(),
            Some(&Op::Finish(HandoffOutcome::Committed))
        );
        coordinator.handle(notice()).await;
        assert_eq!(coordinator.host.ops(), after_first);
        assert_eq!(coordinator.host.stats.ignored.load(Ordering::Relaxed), 1);
        assert_eq!(Ignored::Repeated.reason(), Some("repeated"));
    }

    /// Before GET_STATE the source froze nothing: a refused or unanswered END still resumes.
    #[tokio::test(start_paused = true)]
    async fn an_end_refused_or_unanswered_before_get_state_resumes_on_the_source() {
        for end in [
            (|| Reply::Answer(encode_status(HandoffStatus::ERR_UNKNOWN_HANDOFF))) as fn() -> Reply,
            || Reply::Silence,
        ] {
            let host = run(Script {
                target_refuses: Some(HandoffStatus::ERR_NOT_ELIGIBLE),
                end_abort: Some(end),
                ..Script::default()
            })
            .await;
            assert_eq!(
                host.ops().last(),
                Some(&Op::Finish(HandoffOutcome::Resumed))
            );
            assert_eq!(host.count(&Op::GetState), 0);
            assert_eq!(host.count(&Op::Halt), 0);
            assert_eq!(host.count(&Op::Fail), 0);
            assert_eq!(host.stats.declined.load(Ordering::Relaxed), 1);
        }
    }

    /// A GET_STATE that got no answer may have frozen the source: a refused END restarts.
    #[tokio::test(start_paused = true)]
    async fn a_refused_end_after_an_unanswered_get_state_restarts() {
        let host = run(Script {
            get_state: Some(|| Reply::Silence),
            end_abort: Some(|| Reply::Answer(encode_status(HandoffStatus::ERR_UNKNOWN_HANDOFF))),
            ..Script::default()
        })
        .await;
        assert_eq!(host.count(&Op::GetState), 1);
        let ops = host.ops();
        assert_eq!(
            ops[ops.len() - 3..],
            [Op::Halt, Op::Fail, Op::Finish(HandoffOutcome::Restarted)]
        );
    }

    /// The END answers a source may give that do not say it serves the client again.
    const END_NOT_OK: [fn() -> Reply; 2] = [
        || Reply::Answer(encode_status(HandoffStatus::ERR_UNKNOWN_HANDOFF)),
        || Reply::Silence,
    ];

    /// A source that answered every GET_STATE with BUSY froze nothing: when no further attempt
    /// fits before the deadline, a refused or unanswered END still resumes on it.
    #[tokio::test(start_paused = true)]
    async fn an_end_refused_or_unanswered_after_busy_until_the_deadline_resumes_on_the_source() {
        for end in END_NOT_OK {
            let host = run(Script {
                get_state_busy: u32::MAX,
                end_abort: Some(end),
                ..Script::default()
            })
            .await;
            // A 3 s deadline and a 500 ms budget: attempts at 0, 0.5, ... 2.5 s.
            assert_eq!(host.count(&Op::GetState), 6);
            assert_eq!(
                host.ends(),
                vec![Op::End {
                    committed: false,
                    reason: HandoffStatus::ERR_EXPIRED
                }]
            );
            let ops = host.ops();
            assert_eq!(
                ops[ops.len() - 2..],
                [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
            );
            assert_eq!(host.count(&Op::Halt), 0);
            assert_eq!(host.count(&Op::Fail), 0);
            assert_eq!(host.stats.declined.load(Ordering::Relaxed), 1);
            assert_eq!(host.stats.restarted.load(Ordering::Relaxed), 0);
        }
    }

    /// A target lost after a BUSY answer ends the handoff with the source still unfrozen: a
    /// refused or unanswered END resumes on it.
    #[tokio::test(start_paused = true)]
    async fn an_end_refused_or_unanswered_after_busy_and_a_lost_target_resumes_on_the_source() {
        for end in END_NOT_OK {
            let host = run(Script {
                get_state_busy: 1,
                target_lost_at_get_state: true,
                end_abort: Some(end),
                ..Script::default()
            })
            .await;
            assert_eq!(host.count(&Op::GetState), 1);
            assert_eq!(
                host.ends(),
                vec![Op::End {
                    committed: false,
                    reason: HandoffStatus::ERR_INTERNAL_ERROR
                }]
            );
            let ops = host.ops();
            assert_eq!(
                ops[ops.len() - 2..],
                [Op::Release, Op::Finish(HandoffOutcome::Resumed)]
            );
            assert_eq!(host.count(&Op::Halt), 0);
            assert_eq!(host.count(&Op::Fail), 0);
        }
    }

    /// A GET_STATE refused with a status other than BUSY, after a BUSY answer or not, counts as
    /// asked: a refused or unanswered END restarts.
    #[tokio::test(start_paused = true)]
    async fn an_end_refused_or_unanswered_after_a_refused_get_state_restarts() {
        for busy in [0, 1] {
            for end in END_NOT_OK {
                let host = run(Script {
                    get_state_busy: busy,
                    get_state: Some(|| {
                        Reply::Answer(encode_get_state_res(&Err(HandoffStatus::ERR_NOT_ELIGIBLE)))
                    }),
                    end_abort: Some(end),
                    ..Script::default()
                })
                .await;
                assert_eq!(host.count(&Op::GetState), busy as usize + 1);
                assert_eq!(
                    host.ends(),
                    vec![Op::End {
                        committed: false,
                        reason: HandoffStatus::ERR_NOT_ELIGIBLE
                    }]
                );
                let ops = host.ops();
                assert_eq!(
                    ops[ops.len() - 3..],
                    [Op::Halt, Op::Fail, Op::Finish(HandoffOutcome::Restarted)],
                    "busy={busy}"
                );
                assert_eq!(host.stats.restarted.load(Ordering::Relaxed), 1);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_commit_to_a_target_with_no_connection_left_is_a_restart() {
        let host = run(Script {
            target_lost_at_commit: true,
            ..Script::default()
        })
        .await;
        let ops = host.ops();
        assert_eq!(
            ops[ops.len() - 3..],
            [Op::Commit, Op::Fail, Op::Finish(HandoffOutcome::Restarted)]
        );
        assert!(host.ends().is_empty());
        assert_eq!(host.stats.committed.load(Ordering::Relaxed), 0);
        assert_eq!(host.stats.restarted.load(Ordering::Relaxed), 1);
    }
}
