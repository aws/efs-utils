//! Endpoint mode in a build without the `endpoint` feature. Config validation rejects
//! `endpoint_mode = endpoint`; a config that skips validation gets an `Unsupported` connect
//! error, which the controller logs and retries like any other failed connect.

use crate::{
    awsfile_prot::ScaleUpConfig, awsfile_rpc::PartitionId, connections::ProxyStream,
    controller::Controller, error::ConnectError, tls::TlsConfig,
};
use std::{io, sync::Arc};
use tokio::{sync::Mutex, time::Instant};
use tokio_util::sync::CancellationToken;

impl<S: ProxyStream> Controller<S> {
    pub(crate) async fn connect_endpoint_with_retry(
        &self,
        _tls_config: &Arc<Mutex<TlsConfig>>,
        _cancellation_token: &CancellationToken,
        _deadline: Instant,
    ) -> Result<(S, Option<PartitionId>, Option<ScaleUpConfig>), ConnectError> {
        Err(ConnectError::IoError(io::Error::new(
            io::ErrorKind::Unsupported,
            "endpoint_mode = endpoint needs the endpoint feature",
        )))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        config_parser::ProxyConfig, controller::Controller, error::ConnectError,
        status_reporter::create_status_channel, test_utils::MockPartitionFinder, tls::TlsConfig,
        utils::create_deadline,
    };
    use std::{io, sync::Arc, time::Duration};
    use tokio::{net::TcpStream, sync::Mutex};
    use tokio_util::sync::CancellationToken;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn connect_endpoint_with_retry_is_unsupported() {
        let (_status_requester, status_reporter) = create_status_channel();
        let controller = Controller::<TcpStream>::new(
            "127.0.0.1:0",
            ProxyConfig::default(),
            Arc::new(MockPartitionFinder),
            status_reporter,
            None,
        )
        .await;
        let tls_config = Arc::new(Mutex::new(TlsConfig {
            fips_enabled: false,
            ca_file_contents: Vec::new(),
            client_cert: Zeroizing::new(Vec::new()),
            client_private_key: Zeroizing::new(Vec::new()),
            remote_addr: "original.example.com:2049".to_string(),
            server_domain: "fs-test.efs.us-east-1.amazonaws.com".to_string(),
            is_endpoint_mode: true,
            endpoint_mount_token: None,
        }));

        let result = controller
            .connect_endpoint_with_retry(
                &tls_config,
                &CancellationToken::new(),
                create_deadline(Duration::from_secs(1)),
            )
            .await;

        match result {
            Err(ConnectError::IoError(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::Unsupported);
                assert!(error.to_string().contains("endpoint feature"));
            }
            Err(other) => panic!("expected an Unsupported IoError, got {other}"),
            Ok(_) => panic!("expected an Unsupported IoError, got a connection"),
        }
        assert!(
            Controller::<TcpStream>::call_rejection(&ConnectError::IoError(io::Error::from(
                io::ErrorKind::Unsupported
            )))
            .is_none()
        );
    }
}
