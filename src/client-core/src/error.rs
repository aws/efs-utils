use thiserror::Error as ThisError;

#[derive(Debug, ThisError)]
pub enum ConnectError {
    #[error("Connect attempt cancelled")]
    Cancelled,
    #[error("{0}")]
    IoError(#[from] tokio::io::Error),
    #[error("{0}")]
    JoinError(#[from] tokio::task::JoinError),
    #[error("Connect attempt failed - Maximum attempt count exceeded")]
    MaxAttemptsExceeded,
    #[error("Attempt to acquire additional connections to EFS failed.")]
    MultiplexFailure,
    #[error(transparent)]
    Tls(#[from] s2n_tls::error::Error),
    #[error("Connect attempt failed - Timeout")]
    Timeout,
    /// The caller is not authorized to connect. Not recoverable by retrying.
    #[error("Connect attempt failed - Access denied")]
    AccessDenied,
}

#[derive(Debug, ThisError)]
pub enum RpcError {
    #[error("not a rpc response")]
    MalformedResponse,
    #[error("rpc reply_stat: MSG_DENIED")]
    Denied,
    #[error("rpc accept_stat: GARBAGE_ARGS")]
    GarbageArgs,
    #[error("rpc accept_stat: PROG_UNAVAIL")]
    ProgramUnavailable,
    #[error("rpc accept_stat: PROG_MISMATCH low: {} high: {}", .low, .high)]
    ProgramMismatch { low: u32, high: u32 },
    #[error("rpc accept_stat: PROC_UNAVAIL")]
    ProcedureUnavailable,
    #[error("rpc accept_stat: SystemError")]
    SystemError,
    #[error("RPC serialization failed: {0}")]
    SerializationError(String),
    #[error("Invalid RPC message params")]
    InvalidParams,
    #[error(transparent)]
    IoError(#[from] tokio::io::Error),
    #[error(transparent)]
    XdrCodecError(#[from] xdr_codec::Error),
    #[error(transparent)]
    OncRpc(#[from] onc_rpc::Error),
    #[error("awsfile_channel_init rpc failed. Reason: `{0}`")]
    AwsFileChannelInitFailure(String),
    #[error("awsfile_channel_init rpc timed out")]
    ChannelInitTimeout,
}

impl RpcError {
    /// Whether the call got no reply: its connection failed, or it timed out. Every other error
    /// is the peer's reply, or a failure to encode the call or to decode the reply.
    pub fn no_reply(&self) -> bool {
        match self {
            Self::IoError(_) | Self::ChannelInitTimeout => true,
            Self::MalformedResponse
            | Self::Denied
            | Self::GarbageArgs
            | Self::ProgramUnavailable
            | Self::ProgramMismatch { .. }
            | Self::ProcedureUnavailable
            | Self::SystemError
            | Self::SerializationError(_)
            | Self::InvalidParams
            | Self::XdrCodecError(_)
            | Self::OncRpc(_)
            | Self::AwsFileChannelInitFailure(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_connection_or_a_timeout_is_no_reply() {
        let timed_out = RpcError::IoError(std::io::ErrorKind::TimedOut.into());
        let reset = RpcError::IoError(std::io::ErrorKind::ConnectionReset.into());
        assert!(timed_out.no_reply());
        assert!(reset.no_reply());
        assert!(RpcError::ChannelInitTimeout.no_reply());
    }

    #[test]
    fn what_the_peer_answered_is_a_reply() {
        assert!(!RpcError::ProcedureUnavailable.no_reply());
        assert!(!RpcError::ProgramUnavailable.no_reply());
        assert!(!RpcError::Denied.no_reply());
        assert!(!RpcError::MalformedResponse.no_reply());
    }
}
