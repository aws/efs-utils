//! Wire encoding of the live handoff procedures (`AWSFILE_PROGRAM` 400123 v1) and the handoff
//! notice (`AWSFILE_CALLBACK` 400124 v1). A server without the feature answers `PROC_UNAVAIL`,
//! so `HELLO` doubles as the capability probe. The XDR is encoded by hand; every message has
//! `encode` and `decode` so tests can play the server.
//!
//! The client's state stays on the servers: `GET_STATE` returns a small sealed reference to it,
//! the client carries the reference to the target in `PUT_STATE`, and the target fetches the
//! state from the source. The reference is opaque bytes to the client.

use std::fmt;

use crate::error::RpcError;

pub const AWSFILE_PROGRAM: u32 = 400123;
pub const AWSFILE_VERSION: u32 = 1;
pub const AWSFILE_CALLBACK_PROGRAM: u32 = 400124;
pub const AWSFILE_CALLBACK_VERSION: u32 = 1;

pub const PROC_HANDOFF_HELLO: u32 = 4;
pub const PROC_HANDOFF_GET_STATE: u32 = 6;
pub const PROC_HANDOFF_PUT_STATE: u32 = 7;
pub const PROC_HANDOFF_END: u32 = 8;
pub const CB_PROC_HANDOFF_NOTICE: u32 = 2;

pub const HANDOFF_PROTOCOL_V1: u32 = 1;
/// The state format: `GET_STATE` returns a sealed reference to the state, which the target
/// server resolves with the source server.
pub const HANDOFF_STATE_FORMAT_V1: u32 = 1;
/// The state format versions this client lists in HELLO. `GET_STATE` asks for the highest one
/// both servers list ([`common_state_format`]).
pub const HANDOFF_STATE_FORMATS: &[u32] = &[HANDOFF_STATE_FORMAT_V1];
pub const HANDOFF_ID_SIZE: usize = 16;
/// Bound on the server identity strings.
pub const HANDOFF_SERVER_ID_MAX: usize = 64;
/// Bound on the sealed reference.
pub const HANDOFF_REFERENCE_MAX: usize = 1024;
/// Bound on the version lists.
pub const HANDOFF_VERSIONS_MAX: usize = 8;

pub type HandoffId = [u8; HANDOFF_ID_SIZE];

/// `AwsFileHandoffStatus`. A newtype rather than an enum so that a status this client does not
/// know decodes and is reported instead of failing the message.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandoffStatus(pub u32);

impl HandoffStatus {
    pub const OK: Self = Self(0);
    pub const ERR_DISABLED: Self = Self(1);
    pub const ERR_VERSION: Self = Self(2);
    pub const ERR_SAME_SERVER: Self = Self(3);
    pub const ERR_NOT_ELIGIBLE: Self = Self(4);
    pub const ERR_BUSY: Self = Self(5);
    pub const ERR_UNKNOWN_HANDOFF: Self = Self(6);
    pub const ERR_INVALID_STATE: Self = Self(7);
    pub const ERR_IDENTITY_MISMATCH: Self = Self(8);
    pub const ERR_COLLISION: Self = Self(9);
    pub const ERR_EXPIRED: Self = Self(10);
    pub const ERR_TOO_LARGE: Self = Self(11);
    /// `HANDOFF_ERR_INTERNAL`.
    pub const ERR_INTERNAL_ERROR: Self = Self(12);

    pub fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0 => "OK",
            1 => "DISABLED",
            2 => "VERSION",
            3 => "SAME_SERVER",
            4 => "NOT_ELIGIBLE",
            5 => "BUSY",
            6 => "UNKNOWN_HANDOFF",
            7 => "INVALID_STATE",
            8 => "IDENTITY_MISMATCH",
            9 => "COLLISION",
            10 => "EXPIRED",
            11 => "TOO_LARGE",
            12 => "INTERNAL",
            _ => return None,
        })
    }
}

impl fmt::Display for HandoffStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "UNKNOWN({})", self.0),
        }
    }
}

impl fmt::Debug for HandoffStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// `AwsFileHandoffRole`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HandoffRole(pub u32);

impl HandoffRole {
    /// A normal connection; may receive notices.
    pub const SOURCE: Self = Self(0);
    /// A fresh connection that the state will be put to.
    pub const TARGET: Self = Self(1);
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XdrError {
    #[error("XDR message truncated: {needed} bytes needed at offset {offset}")]
    Truncated { offset: usize, needed: usize },
    #[error("XDR field {field} is {len} long, above its bound of {max}")]
    TooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("XDR field {field} has invalid value {value}")]
    Invalid { field: &'static str, value: u32 },
}

#[derive(Default)]
struct XdrWriter {
    buf: Vec<u8>,
}

impl XdrWriter {
    fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn bool(&mut self, v: bool) -> &mut Self {
        self.u32(v as u32)
    }

    fn pad(&mut self, len: usize) {
        self.buf.resize(self.buf.len() + (4 - len % 4) % 4, 0);
    }

    fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self.pad(v.len());
        self
    }

    fn opaque(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32);
        self.fixed(v)
    }

    fn u32_array(&mut self, v: &[u32]) -> &mut Self {
        self.u32(v.len() as u32);
        for x in v {
            self.u32(*x);
        }
        self
    }

    fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

struct XdrReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], XdrError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.buf.len())
            .ok_or(XdrError::Truncated {
                offset: self.pos,
                needed: n,
            })?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, XdrError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bool(&mut self, field: &'static str) -> Result<bool, XdrError> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(XdrError::Invalid { field, value }),
        }
    }

    fn skip_pad(&mut self, len: usize) -> Result<(), XdrError> {
        self.take((4 - len % 4) % 4).map(|_| ())
    }

    fn handoff_id(&mut self) -> Result<HandoffId, XdrError> {
        let mut id = [0u8; HANDOFF_ID_SIZE];
        id.copy_from_slice(self.take(HANDOFF_ID_SIZE)?);
        Ok(id)
    }

    fn opaque(&mut self, field: &'static str, max: usize) -> Result<Vec<u8>, XdrError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(XdrError::TooLong { field, len, max });
        }
        let v = self.take(len)?.to_vec();
        self.skip_pad(len)?;
        Ok(v)
    }

    fn u32_array(&mut self, field: &'static str, max: usize) -> Result<Vec<u32>, XdrError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(XdrError::TooLong { field, len, max });
        }
        (0..len).map(|_| self.u32()).collect()
    }
}

/// `AwsFileHandoffHelloArgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloArgs {
    pub protocol_versions: Vec<u32>,
    pub state_format_versions: Vec<u32>,
    pub role: HandoffRole,
    /// TARGET: from the notice; else empty.
    pub handoff_id: Vec<u8>,
    /// TARGET: from the notice; else empty. A server answers `ERR_SAME_SERVER` if it is
    /// its own id.
    pub source_server_id: Vec<u8>,
}

impl HelloArgs {
    /// The capability probe sent on every connection after bind.
    pub fn source() -> Self {
        Self {
            protocol_versions: vec![HANDOFF_PROTOCOL_V1],
            state_format_versions: HANDOFF_STATE_FORMATS.to_vec(),
            role: HandoffRole::SOURCE,
            handoff_id: Vec::new(),
            source_server_id: Vec::new(),
        }
    }

    /// The hello that turns a fresh connection into the target of the handoff named by `notice`.
    pub fn target(notice: &NoticeArgs) -> Self {
        Self {
            protocol_versions: vec![HANDOFF_PROTOCOL_V1],
            state_format_versions: HANDOFF_STATE_FORMATS.to_vec(),
            role: HandoffRole::TARGET,
            handoff_id: notice.handoff_id.to_vec(),
            source_server_id: notice.source_server_id.clone(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        XdrWriter::default()
            .u32_array(&self.protocol_versions)
            .u32_array(&self.state_format_versions)
            .u32(self.role.0)
            .opaque(&self.handoff_id)
            .opaque(&self.source_server_id)
            .finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, XdrError> {
        let mut r = XdrReader::new(b);
        Ok(Self {
            protocol_versions: r.u32_array("protocol_versions", HANDOFF_VERSIONS_MAX)?,
            state_format_versions: r.u32_array("state_format_versions", HANDOFF_VERSIONS_MAX)?,
            role: HandoffRole(r.u32()?),
            handoff_id: r.opaque("handoff_id", HANDOFF_ID_SIZE)?,
            source_server_id: r.opaque("source_server_id", HANDOFF_SERVER_ID_MAX)?,
        })
    }
}

/// `AwsFileHandoffHelloResOK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloResOk {
    pub protocol_version: u32,
    pub state_format_versions: Vec<u32>,
    /// Stable id of the server.
    pub server_id: Vec<u8>,
}

/// `AwsFileHandoffHelloRes`.
pub type HelloRes = Result<HelloResOk, HandoffStatus>;

pub fn encode_hello_res(res: &HelloRes) -> Vec<u8> {
    let mut w = XdrWriter::default();
    match res {
        Ok(ok) => w
            .u32(HandoffStatus::OK.0)
            .u32(ok.protocol_version)
            .u32_array(&ok.state_format_versions)
            .opaque(&ok.server_id),
        Err(status) => w.u32(status.0),
    };
    w.finish()
}

pub fn decode_hello_res(b: &[u8]) -> Result<HelloRes, XdrError> {
    let mut r = XdrReader::new(b);
    let status = HandoffStatus(r.u32()?);
    if status != HandoffStatus::OK {
        return Ok(Err(status));
    }
    Ok(Ok(HelloResOk {
        protocol_version: r.u32()?,
        state_format_versions: r.u32_array("state_format_versions", HANDOFF_VERSIONS_MAX)?,
        server_id: r.opaque("server_id", HANDOFF_SERVER_ID_MAX)?,
    }))
}

/// `AwsFileHandoffNoticeArgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeArgs {
    pub handoff_id: HandoffId,
    /// Why the server sent the notice. The client only logs it.
    pub reason: u32,
    /// Relative to receipt; after it the source server falls back.
    pub deadline_ms: u32,
    /// Bound on one attempt to drain the in-flight calls.
    pub freeze_budget_ms: u32,
    /// How long the client waits for the reply to PUT_STATE, from when the GET_STATE reply
    /// arrived.
    pub put_state_timeout_ms: u32,
    /// How long the client waits for the reply to END.
    pub end_timeout_ms: u32,
    pub source_server_id: Vec<u8>,
}

impl NoticeArgs {
    pub fn encode(&self) -> Vec<u8> {
        XdrWriter::default()
            .fixed(&self.handoff_id)
            .u32(self.reason)
            .u32(self.deadline_ms)
            .u32(self.freeze_budget_ms)
            .u32(self.put_state_timeout_ms)
            .u32(self.end_timeout_ms)
            .opaque(&self.source_server_id)
            .finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, XdrError> {
        let mut r = XdrReader::new(b);
        Ok(Self {
            handoff_id: r.handoff_id()?,
            reason: r.u32()?,
            deadline_ms: r.u32()?,
            freeze_budget_ms: r.u32()?,
            put_state_timeout_ms: r.u32()?,
            end_timeout_ms: r.u32()?,
            source_server_id: r.opaque("source_server_id", HANDOFF_SERVER_ID_MAX)?,
        })
    }
}

/// `AwsFileHandoffGetStateArgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetStateArgs {
    pub handoff_id: HandoffId,
    /// The highest version both servers' HELLO replies listed.
    pub state_format_version: u32,
    /// The target's `server_id` from `HELLO(TARGET)`. The source answers `ERR_SAME_SERVER` if
    /// it is its own id.
    pub target_server_id: Vec<u8>,
}

impl GetStateArgs {
    pub fn encode(&self) -> Vec<u8> {
        XdrWriter::default()
            .fixed(&self.handoff_id)
            .u32(self.state_format_version)
            .opaque(&self.target_server_id)
            .finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, XdrError> {
        let mut r = XdrReader::new(b);
        Ok(Self {
            handoff_id: r.handoff_id()?,
            state_format_version: r.u32()?,
            target_server_id: r.opaque("target_server_id", HANDOFF_SERVER_ID_MAX)?,
        })
    }
}

/// `AwsFileHandoffGetStateResOK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetStateResOk {
    /// The sealed reference to the client's state on the source, at most
    /// [`HANDOFF_REFERENCE_MAX`] bytes.
    pub reference: Vec<u8>,
}

/// `AwsFileHandoffGetStateRes`.
pub type GetStateRes = Result<GetStateResOk, HandoffStatus>;

pub fn encode_get_state_res(res: &GetStateRes) -> Vec<u8> {
    let mut w = XdrWriter::default();
    match res {
        Ok(ok) => w.u32(HandoffStatus::OK.0).opaque(&ok.reference),
        Err(status) => w.u32(status.0),
    };
    w.finish()
}

pub fn decode_get_state_res(b: &[u8]) -> Result<GetStateRes, XdrError> {
    let mut r = XdrReader::new(b);
    let status = HandoffStatus(r.u32()?);
    if status != HandoffStatus::OK {
        return Ok(Err(status));
    }
    Ok(Ok(GetStateResOk {
        reference: r.opaque("reference", HANDOFF_REFERENCE_MAX)?,
    }))
}

/// `AwsFileHandoffPutStateArgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutStateArgs {
    pub handoff_id: HandoffId,
    /// The reference `GET_STATE` returned. An OK reply means the target has fetched the state
    /// it names from the source and accepted it.
    pub reference: Vec<u8>,
    /// The time the client still waits for the reply.
    pub reply_within_ms: u32,
}

impl PutStateArgs {
    pub fn encode(&self) -> Vec<u8> {
        XdrWriter::default()
            .fixed(&self.handoff_id)
            .opaque(&self.reference)
            .u32(self.reply_within_ms)
            .finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, XdrError> {
        let mut r = XdrReader::new(b);
        Ok(Self {
            handoff_id: r.handoff_id()?,
            reference: r.opaque("reference", HANDOFF_REFERENCE_MAX)?,
            reply_within_ms: r.u32()?,
        })
    }
}

/// `AwsFileHandoffEndArgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndArgs {
    pub handoff_id: HandoffId,
    /// true: the target has the state. false: the handoff did not commit; the source answers
    /// OK only if the client can resume on it.
    pub committed: bool,
    /// `committed = false` only: why the client gave up.
    pub reason: HandoffStatus,
}

impl EndArgs {
    pub fn commit(handoff_id: HandoffId) -> Self {
        Self {
            handoff_id,
            committed: true,
            reason: HandoffStatus::OK,
        }
    }

    pub fn abort(handoff_id: HandoffId, reason: HandoffStatus) -> Self {
        Self {
            handoff_id,
            committed: false,
            reason,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        XdrWriter::default()
            .fixed(&self.handoff_id)
            .bool(self.committed)
            .u32(self.reason.0)
            .finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, XdrError> {
        let mut r = XdrReader::new(b);
        Ok(Self {
            handoff_id: r.handoff_id()?,
            committed: r.bool("committed")?,
            reason: HandoffStatus(r.u32()?),
        })
    }
}

/// The bare `AwsFileHandoffStatus` result of PUT_STATE and END.
pub fn encode_status(status: HandoffStatus) -> Vec<u8> {
    status.0.to_be_bytes().to_vec()
}

pub fn decode_status(b: &[u8]) -> Result<HandoffStatus, XdrError> {
    XdrReader::new(b).u32().map(HandoffStatus)
}

/// The state format version `GET_STATE` asks for: the highest one both servers listed in their
/// HELLO replies.
pub fn common_state_format(source: &[u32], target: &[u32]) -> Option<u32> {
    source.iter().copied().filter(|v| target.contains(v)).max()
}

// ---- ONC RPC framing ------------------------------------------------------------------------

/// A record-marked RPC CALL with AUTH_NONE credentials, as the AWSFILE procedures use.
pub fn encode_call(
    xid: u32,
    program: u32,
    version: u32,
    procedure: u32,
    args: Vec<u8>,
) -> Result<Vec<u8>, RpcError> {
    let body = onc_rpc::CallBody::new(
        program,
        version,
        procedure,
        onc_rpc::auth::AuthFlavor::AuthNone::<Vec<u8>>(None),
        onc_rpc::auth::AuthFlavor::AuthNone::<Vec<u8>>(None),
        args,
    );
    Ok(onc_rpc::RpcMessage::new(xid, onc_rpc::MessageType::Call(body)).serialise()?)
}

/// A record-marked, accepted, successful RPC reply carrying `payload` (empty for `void`).
pub fn encode_success_reply(xid: u32, payload: Vec<u8>) -> Result<Vec<u8>, RpcError> {
    encode_accepted_reply(xid, onc_rpc::AcceptedStatus::Success(payload))
}

/// A record-marked, accepted reply with the given status.
pub fn encode_accepted_reply(
    xid: u32,
    status: onc_rpc::AcceptedStatus<Vec<u8>>,
) -> Result<Vec<u8>, RpcError> {
    let reply = onc_rpc::ReplyBody::Accepted(onc_rpc::AcceptedReply::new(
        onc_rpc::auth::AuthFlavor::AuthNone::<Vec<u8>>(None),
        status,
    ));
    Ok(onc_rpc::RpcMessage::new(xid, onc_rpc::MessageType::Reply(reply)).serialise()?)
}

/// The result payload of a record-marked reply, or the RPC-level error it carries.
pub fn reply_payload(frame: &[u8]) -> Result<Vec<u8>, RpcError> {
    let msg = onc_rpc::RpcMessage::try_from(frame)?;
    let Some(reply) = msg.reply_body() else {
        return Err(RpcError::MalformedResponse);
    };
    let status = match reply {
        onc_rpc::ReplyBody::Accepted(a) => a.status(),
        onc_rpc::ReplyBody::Denied(_) => return Err(RpcError::Denied),
    };
    match status {
        onc_rpc::AcceptedStatus::Success(p) => Ok(p.to_vec()),
        onc_rpc::AcceptedStatus::GarbageArgs => Err(RpcError::GarbageArgs),
        onc_rpc::AcceptedStatus::ProgramUnavailable => Err(RpcError::ProgramUnavailable),
        onc_rpc::AcceptedStatus::ProgramMismatch { low, high } => Err(RpcError::ProgramMismatch {
            low: *low,
            high: *high,
        }),
        onc_rpc::AcceptedStatus::ProcedureUnavailable => Err(RpcError::ProcedureUnavailable),
        onc_rpc::AcceptedStatus::SystemError => Err(RpcError::SystemError),
    }
}

/// The header fields of a record-marked RPC message, read without decoding the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcHeader {
    Call {
        xid: u32,
        program: u32,
        version: u32,
        procedure: u32,
    },
    Reply {
        xid: u32,
    },
}

/// Reads the RPC header of a single record-marked message. None if it is too short or not an
/// RPC message.
pub fn peek_rpc_header(frame: &[u8]) -> Option<RpcHeader> {
    let word = |i: usize| -> Option<u32> {
        let b = frame.get(4 * i..4 * i + 4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let xid = word(1)?;
    match word(2)? {
        0 => Some(RpcHeader::Call {
            xid,
            program: word(4)?,
            version: word(5)?,
            procedure: word(6)?,
        }),
        1 => Some(RpcHeader::Reply { xid }),
        _ => None,
    }
}

/// The argument bytes of a record-marked RPC CALL.
pub fn call_args(frame: &[u8]) -> Result<Vec<u8>, RpcError> {
    let msg = onc_rpc::RpcMessage::try_from(frame)?;
    let call = msg.call_body().ok_or(RpcError::InvalidParams)?;
    Ok(call.payload().to_vec())
}

impl From<XdrError> for RpcError {
    fn from(e: XdrError) -> Self {
        RpcError::SerializationError(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: HandoffId = [7; HANDOFF_ID_SIZE];

    fn notice() -> NoticeArgs {
        NoticeArgs {
            handoff_id: ID,
            reason: 2,
            deadline_ms: 8000,
            freeze_budget_ms: 500,
            put_state_timeout_ms: 5000,
            end_timeout_ms: 2000,
            source_server_id: b"i-0123456789abcdef0".to_vec(),
        }
    }

    fn word(b: &[u8], at: usize) -> u32 {
        u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    #[test]
    fn hello_args_round_trip_and_layout() {
        let args = HelloArgs::target(&notice());
        let bytes = args.encode();
        assert_eq!(HelloArgs::decode(&bytes).unwrap(), args);
        // protocol_versions<8> = [1]
        assert_eq!(&bytes[0..8], &[0, 0, 0, 1, 0, 0, 0, 1]);
        // state_format_versions<8> = [1], role = TARGET
        assert_eq!(&bytes[8..20], &[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]);
        // handoff_id<16>: length then 16 bytes, no padding
        assert_eq!(&bytes[20..24], &[0, 0, 0, 16]);
        assert_eq!(&bytes[24..40], &ID);
        // source id<64>: 19 bytes padded to 20
        assert_eq!(&bytes[40..44], &[0, 0, 0, 19]);
        assert_eq!(&bytes[44..63], b"i-0123456789abcdef0");
        // source id last
        assert_eq!(bytes.len(), 44 + 20);
        assert_eq!(bytes[63], 0);
    }

    #[test]
    fn source_hello_has_empty_ids() {
        let args = HelloArgs::source();
        let bytes = args.encode();
        // protocol_versions<1>, state_format_versions<1>, role, two empty opaques.
        assert_eq!(bytes.len(), 8 + 8 + 4 + 4 + 4);
        assert_eq!(args.state_format_versions, vec![HANDOFF_STATE_FORMAT_V1]);
        assert_eq!(HelloArgs::decode(&bytes).unwrap(), args);
    }

    #[test]
    fn hello_res_round_trips_both_arms() {
        let ok: HelloRes = Ok(HelloResOk {
            protocol_version: 1,
            state_format_versions: vec![1],
            server_id: b"srv".to_vec(),
        });
        assert_eq!(decode_hello_res(&encode_hello_res(&ok)).unwrap(), ok);
        let err: HelloRes = Err(HandoffStatus::ERR_SAME_SERVER);
        let bytes = encode_hello_res(&err);
        assert_eq!(bytes, vec![0, 0, 0, 3]);
        assert_eq!(decode_hello_res(&bytes).unwrap(), err);
    }

    #[test]
    fn hello_res_ok_layout_ends_with_the_server_id() {
        let ok: HelloRes = Ok(HelloResOk {
            protocol_version: 1,
            state_format_versions: vec![1],
            server_id: b"srv".to_vec(),
        });
        let bytes = encode_hello_res(&ok);
        assert_eq!(decode_hello_res(&bytes).unwrap(), ok);
        assert_eq!(word(&bytes, 0), 0); // status OK
        assert_eq!(word(&bytes, 4), 1); // protocol_version
        assert_eq!((word(&bytes, 8), word(&bytes, 12)), (1, 1)); // state_format_versions<8>
        assert_eq!(word(&bytes, 16), 3); // server_id<64>: 3 bytes padded to 4, last
        assert_eq!(&bytes[20..24], &[b's', b'r', b'v', 0]);
        assert_eq!(bytes.len(), 24);
    }

    #[test]
    fn notice_round_trip_and_layout() {
        let n = notice();
        let bytes = n.encode();
        assert_eq!(NoticeArgs::decode(&bytes).unwrap(), n);
        assert_eq!(&bytes[0..16], &ID); // fixed opaque: no length prefix
        assert_eq!(word(&bytes, 16), 2); // reason
        assert_eq!(word(&bytes, 20), 8000); // deadline_ms
        assert_eq!(word(&bytes, 24), 500); // freeze_budget_ms
        assert_eq!(word(&bytes, 28), 5000); // put_state_timeout_ms
        assert_eq!(word(&bytes, 32), 2000); // end_timeout_ms
        assert_eq!(word(&bytes, 36), 19); // source_server_id<64>
        assert_eq!(bytes.len(), 40 + 20);
    }

    #[test]
    fn end_round_trip_and_layout() {
        let commit = EndArgs::commit(ID);
        assert_eq!(EndArgs::decode(&commit.encode()).unwrap(), commit);
        let abort = EndArgs::abort(ID, HandoffStatus::ERR_BUSY);
        let bytes = abort.encode();
        assert_eq!(EndArgs::decode(&bytes).unwrap(), abort);
        assert_eq!(bytes.len(), 16 + 4 + 4);
        assert_eq!(word(&bytes, 16), 0); // committed = false
        assert_eq!(word(&bytes, 20), HandoffStatus::ERR_BUSY.0);
    }

    #[test]
    fn get_state_args_round_trip_and_layout() {
        let a = GetStateArgs {
            handoff_id: ID,
            state_format_version: HANDOFF_STATE_FORMAT_V1,
            target_server_id: b"i-b".to_vec(),
        };
        let bytes = a.encode();
        assert_eq!(GetStateArgs::decode(&bytes).unwrap(), a);
        assert_eq!(&bytes[0..16], &ID); // fixed opaque: no length prefix
        assert_eq!(word(&bytes, 16), 1); // state_format_version
        assert_eq!(word(&bytes, 20), 3); // target_server_id<64>: 3 bytes padded to 4
        assert_eq!(&bytes[24..28], &[b'i', b'-', b'b', 0]);
        assert_eq!(bytes.len(), 28);
    }

    #[test]
    fn get_state_res_round_trip_and_layout() {
        let res: GetStateRes = Ok(GetStateResOk {
            reference: vec![1, 2, 3, 4, 5],
        });
        let bytes = encode_get_state_res(&res);
        assert_eq!(decode_get_state_res(&bytes).unwrap(), res);
        assert_eq!(word(&bytes, 0), 0); // status OK
        assert_eq!(word(&bytes, 4), 5); // reference<1024>: 5 bytes padded to 8
        assert_eq!(&bytes[8..16], &[1, 2, 3, 4, 5, 0, 0, 0]);
        assert_eq!(bytes.len(), 16);

        let busy = encode_get_state_res(&Err(HandoffStatus::ERR_BUSY));
        assert_eq!(busy, vec![0, 0, 0, 5]);
        assert_eq!(
            decode_get_state_res(&busy).unwrap(),
            Err(HandoffStatus::ERR_BUSY)
        );
    }

    #[test]
    fn put_state_round_trip_and_layout() {
        let a = PutStateArgs {
            handoff_id: ID,
            reference: vec![9, 8, 7, 6, 5, 4],
            reply_within_ms: 4321,
        };
        let bytes = a.encode();
        assert_eq!(PutStateArgs::decode(&bytes).unwrap(), a);
        assert_eq!(&bytes[0..16], &ID); // fixed opaque: no length prefix
        assert_eq!(word(&bytes, 16), 6); // reference<1024>: 6 bytes padded to 8
        assert_eq!(&bytes[20..28], &[9, 8, 7, 6, 5, 4, 0, 0]);
        assert_eq!(word(&bytes, 28), 4321); // reply_within_ms, last
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn a_reference_at_its_bound_round_trips_and_one_byte_more_is_refused() {
        let reference = |len: usize| (0..len).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
        let too_long = XdrError::TooLong {
            field: "reference",
            len: HANDOFF_REFERENCE_MAX + 1,
            max: HANDOFF_REFERENCE_MAX,
        };

        let res = |len| -> GetStateRes {
            Ok(GetStateResOk {
                reference: reference(len),
            })
        };
        let at_bound = res(HANDOFF_REFERENCE_MAX);
        let bytes = encode_get_state_res(&at_bound);
        assert_eq!(bytes.len(), 4 + 4 + 1024);
        assert_eq!(decode_get_state_res(&bytes).unwrap(), at_bound);
        assert_eq!(
            decode_get_state_res(&encode_get_state_res(&res(HANDOFF_REFERENCE_MAX + 1))),
            Err(too_long.clone())
        );

        let args = |len| PutStateArgs {
            handoff_id: ID,
            reference: reference(len),
            reply_within_ms: 1,
        };
        let at_bound = args(HANDOFF_REFERENCE_MAX);
        let bytes = at_bound.encode();
        assert_eq!(bytes.len(), 16 + 4 + 1024 + 4);
        assert_eq!(PutStateArgs::decode(&bytes).unwrap(), at_bound);
        assert_eq!(
            PutStateArgs::decode(&args(HANDOFF_REFERENCE_MAX + 1).encode()),
            Err(too_long)
        );
    }

    #[test]
    fn an_empty_reference_decodes() {
        let res: GetStateRes = Ok(GetStateResOk {
            reference: Vec::new(),
        });
        let bytes = encode_get_state_res(&res);
        assert_eq!(bytes, vec![0; 8]);
        assert_eq!(decode_get_state_res(&bytes).unwrap(), res);
    }

    #[test]
    fn the_common_state_format_is_the_highest_both_servers_list() {
        assert_eq!(
            common_state_format(HANDOFF_STATE_FORMATS, HANDOFF_STATE_FORMATS),
            Some(HANDOFF_STATE_FORMAT_V1)
        );
        assert_eq!(common_state_format(&[1], &[1]), Some(1));
        assert_eq!(common_state_format(&[1, 3, 4], &[4, 3, 1]), Some(4));
        assert_eq!(common_state_format(&[3, 1], &[1, 5]), Some(1));
        assert_eq!(common_state_format(&[1], &[3]), None);
        assert_eq!(common_state_format(&[], &[1]), None);
        assert_eq!(common_state_format(&[1], &[]), None);
    }

    #[test]
    fn decoding_rejects_truncation_overlong_and_bad_bools() {
        let bytes = notice().encode();
        assert!(matches!(
            NoticeArgs::decode(&bytes[..bytes.len() - 1]),
            Err(XdrError::Truncated { .. })
        ));
        let mut long = HelloArgs::source().encode();
        long[20..24].copy_from_slice(&17u32.to_be_bytes()); // handoff_id length
        assert!(matches!(
            HelloArgs::decode(&long),
            Err(XdrError::TooLong { .. })
        ));
        let mut long_target = GetStateArgs {
            handoff_id: ID,
            state_format_version: HANDOFF_STATE_FORMAT_V1,
            target_server_id: Vec::new(),
        }
        .encode();
        long_target[20..24].copy_from_slice(&65u32.to_be_bytes());
        long_target.extend([0u8; 68]);
        assert!(matches!(
            GetStateArgs::decode(&long_target),
            Err(XdrError::TooLong { .. })
        ));
        let mut bad = EndArgs::abort(ID, HandoffStatus::ERR_VERSION).encode();
        bad[19] = 2;
        assert!(matches!(
            EndArgs::decode(&bad),
            Err(XdrError::Invalid { .. })
        ));
    }

    #[test]
    fn unknown_status_is_kept_and_named() {
        let s = decode_status(&[0, 0, 0, 99]).unwrap();
        assert_eq!(s, HandoffStatus(99));
        assert_eq!(s.to_string(), "UNKNOWN(99)");
        assert_eq!(HandoffStatus::ERR_BUSY.to_string(), "BUSY");
    }

    #[test]
    fn rpc_framing_round_trips() {
        let call = encode_call(
            42,
            AWSFILE_CALLBACK_PROGRAM,
            AWSFILE_CALLBACK_VERSION,
            CB_PROC_HANDOFF_NOTICE,
            notice().encode(),
        )
        .unwrap();
        assert_eq!(
            peek_rpc_header(&call),
            Some(RpcHeader::Call {
                xid: 42,
                program: AWSFILE_CALLBACK_PROGRAM,
                version: AWSFILE_CALLBACK_VERSION,
                procedure: CB_PROC_HANDOFF_NOTICE,
            })
        );
        assert_eq!(
            NoticeArgs::decode(&call_args(&call).unwrap()).unwrap(),
            notice()
        );

        let reply = encode_success_reply(42, encode_status(HandoffStatus::OK)).unwrap();
        assert_eq!(peek_rpc_header(&reply), Some(RpcHeader::Reply { xid: 42 }));
        assert_eq!(
            decode_status(&reply_payload(&reply).unwrap()).unwrap(),
            HandoffStatus::OK
        );

        let unavail =
            encode_accepted_reply(7, onc_rpc::AcceptedStatus::ProcedureUnavailable).unwrap();
        assert!(matches!(
            reply_payload(&unavail),
            Err(RpcError::ProcedureUnavailable)
        ));
        assert_eq!(peek_rpc_header(&[0, 0, 0, 1]), None);
    }
}
