use std::time::Duration;

use log::{debug, trace};
use tokio::{
    io::{split, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::mpsc::{self},
};
use tokio_util::sync::CancellationToken;

use crate::{
    connections::ProxyStream,
    domain::ServerSocketReader,
    rpc::rpc::RpcBatch,
    shutdown::{ShutdownHandle, ShutdownReason},
};

/// How long closing a connection waits for the TLS close_notify (and FIN) to be written before dropping it anyway.
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

pub struct ConnectionTask<S> {
    stream: S,
    proxy_receiver: mpsc::Receiver<RpcBatch>,
}

impl<S: ProxyStream> ConnectionTask<S> {
    pub fn new(stream: S, proxy_receiver: mpsc::Receiver<RpcBatch>) -> Self {
        Self {
            stream,
            proxy_receiver,
        }
    }

    pub async fn run(
        self,
        socket_reader: Box<dyn ServerSocketReader<S>>,
        shutdown_handle: ShutdownHandle,
    ) {
        let (r, w) = split(self.stream);

        // This CancellationToken facilitates graceful TLS connection closures by ensuring that
        // that the ReadHalf is dropped only after the WriteHalf.shutdown() has returned
        let connection_cancellation_token = CancellationToken::new();

        // ConnectionTask Writer receives messages from NFSClient's Reader (ProxyTask reader) and writes them to connection socket.
        // It stops when the incarnation is cancelled too, and closes the connection whichever way it stops (see run_writer).
        let writer = Self::run_writer(
            w,
            self.proxy_receiver,
            shutdown_handle.clone(),
            connection_cancellation_token.clone(),
        );
        tokio::spawn(writer);

        // ConnectionTask Reader reads messages from NFSServer's socket and sends to NFSClient Writer (ProxyTask writer)
        let reader = Self::run_reader(r, socket_reader, shutdown_handle.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = connection_cancellation_token.cancelled() => trace!("Cancelled"),
                _ = reader => {},
            }
        });
    }

    // Reading and sending messages from EFS to Proxy
    //
    // Why do we use ReadHalf<S> but not OwnedReadHalf like in ProxyTask?
    // Because we can have connection with Tls and without it, so different types of TcpStream can be used.
    //
    async fn run_reader(
        server_read_half: ReadHalf<S>,
        mut socket_reader: Box<dyn ServerSocketReader<S>>,
        shutdown: ShutdownHandle,
    ) {
        trace!("Starting connection reader");
        socket_reader.run(server_read_half, shutdown).await;
    }

    // Getting messages from Proxy and sending to EFS
    //
    // Stops when the proxy side drops its sender, a write fails, or the incarnation is cancelled. Whichever it is, the
    // connection is then closed: the write half is shut down (a TLS close_notify, then FIN) and the reader released, so
    // both halves are dropped and the socket with them. Cancellation used to drop this future instead, which skipped
    // the close and left the reader holding the connection open until EFS sent something or closed it.
    async fn run_writer(
        mut server_write_half: WriteHalf<S>,
        receiver: mpsc::Receiver<RpcBatch>,
        shutdown: ShutdownHandle,
        connection_cancellation_token: CancellationToken,
    ) {
        let reason = tokio::select! {
            reason = Self::forward_batches(&mut server_write_half, receiver) => reason,
            _ = shutdown.cancellation_token.cancelled() => {
                trace!("Cancelled");
                None
            }
        };

        tokio::spawn(async move {
            match tokio::time::timeout(CLOSE_TIMEOUT, server_write_half.shutdown()).await {
                Ok(Ok(())) => (),
                Ok(Err(e)) => debug!("Failed to gracefully shutdown connection: {}", e),
                Err(_) => debug!(
                    "Gracefully shutting down the connection timed out after {:?}",
                    CLOSE_TIMEOUT
                ),
            };
            connection_cancellation_token.cancel();
        });
        shutdown.exit(reason).await;
    }

    /// Writes each batch from the proxy to the connection until the sender is dropped (None) or a write fails.
    async fn forward_batches(
        server_write_half: &mut WriteHalf<S>,
        mut receiver: mpsc::Receiver<RpcBatch>,
    ) -> Option<ShutdownReason> {
        loop {
            let Some(batch) = receiver.recv().await else {
                debug!("sender dropped");
                return None;
            };

            for b in &batch.rpcs {
                if let Err(e) = server_write_half.write_all(b).await {
                    debug!("Error writing to server: {:?}", e);
                    return Some(ShutdownReason::NeedsRestart);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, ReadHalf};
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::ConnectionTask;
    use crate::{
        domain::ServerSocketReader,
        rpc::rpc::RpcBatch,
        shutdown::{ShutdownHandle, ShutdownReason},
        test_utils::create_tcp_stream,
    };

    /// Reads until EOF and ignores cancellation, as the production server readers do.
    #[derive(Clone)]
    struct ReadUntilEof;

    #[async_trait]
    impl ServerSocketReader<TcpStream> for ReadUntilEof {
        async fn run(&mut self, mut read_half: ReadHalf<TcpStream>, _shutdown: ShutdownHandle) {
            let mut buf = [0u8; 1024];
            while matches!(read_half.read(&mut buf).await, Ok(n) if n > 0) {}
        }

        async fn process_batch(&mut self, _batch: RpcBatch) -> Result<(), ShutdownReason> {
            Ok(())
        }

        fn get_domain(&self) -> &'static str {
            "test"
        }
    }

    /// Starts a ConnectionTask on one end of a TCP connection; returns the other end (EFS's side), the incarnation's
    /// shutdown handle, and the proxy's sender to the connection.
    async fn start() -> (TcpStream, ShutdownHandle, mpsc::Sender<RpcBatch>) {
        let (proxy_side, efs_side) = create_tcp_stream().await;
        let (shutdown, _reasons) = ShutdownHandle::new(CancellationToken::new());
        let (sender, receiver) = mpsc::channel(8);
        tokio::spawn(
            ConnectionTask::new(proxy_side, receiver).run(Box::new(ReadUntilEof), shutdown.clone()),
        );
        (efs_side, shutdown, sender)
    }

    async fn assert_closed(mut efs_side: TcpStream, why: &str) {
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(5), efs_side.read(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(0))),
            "{why}: EFS's side must see the connection closed, got {read:?}"
        );
    }

    #[tokio::test]
    async fn cancelling_the_incarnation_closes_the_connection() {
        // The proxy still holds its sender: only the cancellation can end the connection.
        let (efs_side, shutdown, _sender) = start().await;

        shutdown.cancellation_token.cancel();

        assert_closed(efs_side, "after the incarnation is cancelled").await;
    }

    #[tokio::test]
    async fn dropping_the_proxy_sender_closes_the_connection() {
        let (efs_side, _shutdown, sender) = start().await;

        drop(sender);

        assert_closed(efs_side, "after the proxy drops its sender").await;
    }
}
