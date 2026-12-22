//! Live handoff for efs-proxy (`live_handoff_enabled = true` in `[efs]`).
//!
//! At incarnation start, after channel init, the proxy checks that the client side of every
//! channel-config arm it negotiated survives a handoff ([`may_say_hello`]). If so, every server
//! connection says `HELLO(SOURCE)`, and only if all of the incarnation's first connections answer
//! OK does it run on the [`switchboard`] data path; otherwise it runs exactly as without the
//! feature. The protocol itself runs in `efs_client_core::live_handoff` over
//! [`proxy_host::ProxyHost`].
//!
//! `AWSFILE_CHANNEL_INIT` runs only at incarnation start; target connections are connect
//! and bind only, and the client keeps the channel init answers the source gave it.

pub mod proxy_host;
pub mod switchboard;

use std::{sync::Arc, time::Duration};

use efs_client_core::live_handoff::{
    channel::{first_uncarried_arm, ChannelArm},
    Coordinator,
};
use log::info;
use tokio::{io::AsyncWriteExt, sync::mpsc};

use crate::{
    awsfile_prot::ChannelConfigArgs,
    config_parser::ProxyConfig,
    connections::{PartitionFinder, ProxyStream},
    controller::Event,
    error::RpcError,
    live_handoff_prot::{
        self as prot, HelloArgs, HelloRes, RpcHeader, AWSFILE_PROGRAM, AWSFILE_VERSION,
        PROC_HANDOFF_HELLO,
    },
    rpc::rpc::read_rpc_bytes,
};

pub use efs_client_core::live_handoff::HELLO_TIMEOUT;
pub use proxy_host::{HandoffCommit, HandoffReport, ProxyHost};
pub use switchboard::{BundleInfo, HandoffRuntime, HelloSummary, Switchboard};

/// Runs the handoffs of a handoff-capable incarnation, one notice at a time, until it shuts
/// down. Tells the controller how each one ended.
pub fn spawn_coordinator<S: ProxyStream>(
    rt: Arc<HandoffRuntime<S>>,
    finder: Arc<dyn PartitionFinder<S> + Sync + Send>,
    config: ProxyConfig,
    events: mpsc::Sender<Event<S>>,
) {
    let Some(mut notices) = rt.take_notices() else {
        return;
    };
    let token = rt.shutdown_token();
    let coordinator = Coordinator::new(ProxyHost::new(rt, finder, config, events));
    tokio::spawn(async move {
        loop {
            let notice = tokio::select! {
                biased;
                _ = token.cancelled() => return,
                n = notices.recv() => match n {
                    Some(n) => n,
                    None => return,
                },
            };
            tokio::select! {
                biased;
                _ = token.cancelled() => return,
                _ = coordinator.handle(notice) => {}
            }
        }
    });
}

/// Sends HELLO on a connection that carries no other traffic yet and reads its reply.
pub async fn hello_on_stream<S: ProxyStream>(
    stream: &mut S,
    args: &HelloArgs,
    timeout: Duration,
) -> Result<HelloRes, RpcError> {
    let xid = rand::random::<u32>();
    let call = prot::encode_call(
        xid,
        AWSFILE_PROGRAM,
        AWSFILE_VERSION,
        PROC_HANDOFF_HELLO,
        args.encode(),
    )?;
    let exchange = async {
        stream.write_all(&call).await?;
        stream.flush().await?;
        let reply = read_rpc_bytes(stream).await?;
        match prot::peek_rpc_header(&reply) {
            Some(RpcHeader::Reply { xid: x }) if x == xid => {}
            _ => return Err(RpcError::MalformedResponse),
        }
        Ok(prot::decode_hello_res(&prot::reply_payload(&reply)?)?)
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| RpcError::IoError(std::io::ErrorKind::TimedOut.into()))?
}

/// The arms of `sent` (the channel init arguments) that this incarnation negotiated.
fn negotiated_arms(
    sent: &[ChannelConfigArgs],
    read_bypass_active: bool,
) -> impl Iterator<Item = &ChannelConfigArgs> {
    sent.iter().filter(move |arm| match arm {
        ChannelConfigArgs::AWSFILE_READ_BYPASS_V2(_) => read_bypass_active,
        // Its answer is not read; counted whenever sent.
        ChannelConfigArgs::AWSFILE_READ_BYPASS(_) => true,
    })
}

/// Whether the incarnation may say `HELLO(SOURCE)`: the client side of every channel-config arm
/// it negotiated survives a handoff. `sent` is what channel init asked for (empty when it did not
/// run). Logs the first arm that does not survive.
pub fn may_say_hello(sent: &[ChannelConfigArgs], read_bypass_active: bool) -> bool {
    match first_uncarried_arm(negotiated_arms(sent, read_bypass_active)) {
        None => true,
        Some(arm) => {
            info!(
                "event=live_handoff_not_offered arm={} This mount uses a channel setting that stays with its connection; it runs without handoff",
                arm.name()
            );
            false
        }
    }
}

/// Incarnations in a row whose HELLO(SOURCE) gets no reply, after which efs-proxy says no HELLO
/// until it restarts. Each unanswered HELLO ends the incarnation, so this bounds the restarts a
/// server that never answers can cause, and a server slow for one incarnation does not turn the
/// feature off.
pub const MAX_UNANSWERED_HELLOS: u32 = 3;

/// What an incarnation's first connections said to `HELLO(SOURCE)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceProbe {
    /// Every connection said OK: the incarnation can be handed off.
    Capable(HelloSummary),
    /// Every connection answered, not all with OK: it runs as without the feature.
    NotCapable,
    /// A connection gave no reply in time, so it may hold part of one and cannot carry NFS
    /// traffic.
    Unanswered,
}

/// Says `HELLO(SOURCE)` on each of an incarnation's first connections.
pub async fn probe_source<S: ProxyStream>(streams: &mut [S]) -> SourceProbe {
    let args = HelloArgs::source();
    let replies = futures::future::join_all(
        streams
            .iter_mut()
            .map(|s| hello_on_stream(s, &args, HELLO_TIMEOUT)),
    )
    .await;
    let summary = switchboard::log_hello_replies("SOURCE", &replies);
    if replies.iter().any(|r| matches!(r, Err(e) if e.no_reply())) {
        return SourceProbe::Unanswered;
    }
    match summary {
        Some(summary) => SourceProbe::Capable(summary),
        None => SourceProbe::NotCapable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        awsfile_prot::{AwsFileReadBypassConfigArgs, AwsFileReadBypassConfigArgsV2},
        live_handoff_prot::{encode_hello_res, encode_success_reply, HandoffStatus, HelloResOk},
    };
    use tokio::io::duplex;

    /// Answers one HELLO on `server` with `res`, and returns the arguments it carried.
    async fn answer_hello(mut server: tokio::io::DuplexStream, res: HelloRes) -> HelloArgs {
        let frame = crate::rpc::rpc::read_rpc_bytes(&mut server).await.unwrap();
        let Some(RpcHeader::Call { xid, procedure, .. }) = prot::peek_rpc_header(&frame) else {
            panic!("not a call");
        };
        assert_eq!(procedure, PROC_HANDOFF_HELLO);
        server
            .write_all(&encode_success_reply(xid, encode_hello_res(&res)).unwrap())
            .await
            .unwrap();
        HelloArgs::decode(&prot::call_args(&frame).unwrap()).unwrap()
    }

    fn ok(server_id: &[u8], state_format_versions: &[u32]) -> HelloRes {
        Ok(HelloResOk {
            protocol_version: 1,
            state_format_versions: state_format_versions.to_vec(),
            server_id: server_id.to_vec(),
        })
    }

    fn read_bypass_v2() -> ChannelConfigArgs {
        ChannelConfigArgs::AWSFILE_READ_BYPASS_V2(AwsFileReadBypassConfigArgsV2 {
            enabled: true,
            efs_utils_version: b"3.3.4".to_vec(),
        })
    }

    fn read_bypass_v1() -> ChannelConfigArgs {
        ChannelConfigArgs::AWSFILE_READ_BYPASS(AwsFileReadBypassConfigArgs { enabled: true })
    }

    #[test]
    fn hello_is_said_without_channel_init() {
        assert!(may_say_hello(&[], false));
    }

    #[test]
    fn hello_is_said_with_read_bypass_active() {
        assert!(may_say_hello(&[read_bypass_v2()], true));
    }

    #[test]
    fn hello_is_said_when_read_bypass_was_asked_for_but_is_not_active() {
        assert!(may_say_hello(&[read_bypass_v2()], false));
    }

    /// The proxy sends only `AWSFILE_READ_BYPASS_V2`, so an arm that blocks HELLO is reachable
    /// only with a synthetic set.
    #[test]
    fn an_arm_whose_client_side_does_not_survive_blocks_hello() {
        assert!(!may_say_hello(&[read_bypass_v1()], false));
        assert!(!may_say_hello(&[read_bypass_v2(), read_bypass_v1()], true));
    }

    #[tokio::test]
    async fn source_probe_succeeds_when_every_connection_says_ok() {
        let (c1, s1) = duplex(4096);
        let (c2, s2) = duplex(4096);
        let servers = tokio::spawn(async {
            (
                answer_hello(s1, ok(b"s1", &[1, 7])).await,
                answer_hello(s2, ok(b"s1", &[1])).await,
            )
        });
        let SourceProbe::Capable(probe) = probe_source(&mut [c1, c2]).await else {
            panic!("not capable");
        };
        assert_eq!(probe.server_id, b"s1");
        // Only the versions every connection listed.
        assert_eq!(probe.state_format_versions, vec![1]);
        let (a1, a2) = servers.await.unwrap();
        assert_eq!(a1, HelloArgs::source());
        assert_eq!(a2, HelloArgs::source());
    }

    #[tokio::test]
    async fn one_refused_hello_turns_handoff_off() {
        let (c1, s1) = duplex(4096);
        let (c2, s2) = duplex(4096);
        let servers = tokio::spawn(async {
            (
                answer_hello(s1, ok(b"s1", &[1])).await,
                answer_hello(s2, Err(HandoffStatus::ERR_NOT_ELIGIBLE)).await,
            )
        });
        assert_eq!(probe_source(&mut [c1, c2]).await, SourceProbe::NotCapable);
        servers.await.unwrap();
    }

    #[tokio::test]
    async fn a_hello_with_no_answer_turns_handoff_off() {
        let (mut c1, _s1) = duplex(4096);
        let res = hello_on_stream(&mut c1, &HelloArgs::source(), Duration::from_millis(50)).await;
        assert!(matches!(res, Err(RpcError::IoError(_))));
    }
}
