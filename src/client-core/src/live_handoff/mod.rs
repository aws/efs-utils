//! Live handoff: moving a client's NFS state from one server to another while the NFS client's
//! connection stays open. The servers move the state between themselves; the client carries a
//! sealed reference to it from the source to the target.
//!
//! - [`prot`] encodes the procedures and the handoff notice.
//! - [`channel`] checks that the client side of every channel-config arm a mount negotiated
//!   survives a handoff.
//! - [`coordinator`] runs the protocol for one client.
//! - [`host`] is what the coordinator needs from the client it runs in ([`HandoffHost`]).

pub mod channel;
pub mod coordinator;
pub mod host;
pub mod prot;

pub use coordinator::{
    status_of, Coordinator, Timers, HELLO_TIMEOUT, MAX_DRAIN_TIMEOUTS, MAX_TARGET_DIALS,
    TARGET_DIAL_TIMEOUT,
};
pub use host::{
    ControlError, DialError, FreezeTimeout, HandoffHost, HandoffOutcome, HandoffStats, Ignored,
    Notice, SourceInfo, TargetInfo,
};
