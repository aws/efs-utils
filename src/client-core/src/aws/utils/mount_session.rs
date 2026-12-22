use aws_credential_types::provider::ProvideCredentials;
use aws_sdk_efs::config::SharedHttpClient;
use aws_sdk_efs::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_smithy_http_client::tls::{rustls_provider::CryptoMode, Provider};
use aws_smithy_types::retry::RetryConfig;
use aws_smithy_types::timeout::TimeoutConfig;
use aws_smithy_types::DateTime;
use http::StatusCode;
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use thiserror::Error;
use tokio::time::sleep;

use crate::aws::create_mount_session::{
    create_mount_session_endpoint, endpoint_options_from_sdk_config, EndpointOptions,
};
use crate::aws::credentials::get_aws_config_loader;
use crate::aws::sni::conn_id_from_token;
use crate::config_parser::{ProxyConfig, S3FILES_SERVICE_TYPE};

#[derive(Debug, Error)]
pub enum CreateMountSessionError {
    #[error("Failed to resolve credentials: {0}")]
    Credentials(String),
    #[error("Failed to resolve endpoint: {0}")]
    Endpoint(String),
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("API returned error status {status}: {body}")]
    ApiError { status: u16, body: String },
    #[error("Access denied: {0}")]
    AccessDenied(String),
    #[error("Failed to parse response: {0}")]
    Parse(String),
    #[error("All retries exhausted: {0}")]
    RetriesExhausted(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateMountSessionResponse {
    #[serde(alias = "fileSystemId")]
    pub file_system_id: String,
    // Echoed back as null when the request carried no preferred availability zone.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "preferredAvailabilityZoneId"
    )]
    pub preferred_availability_zone_id: Option<String>,
    #[serde(alias = "endpoints")]
    pub endpoints: Vec<Endpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Endpoint {
    #[serde(alias = "availabilityZoneId")]
    pub availability_zone_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ipv4Address"
    )]
    pub ipv4_address: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "ipv6Address"
    )]
    pub ipv6_address: Option<String>,
    #[serde(alias = "port")]
    pub port: u16,
    #[serde(alias = "mountToken")]
    pub mount_token: String,
    #[serde(alias = "issuedAt")]
    pub issued_at: f64,
}

impl Endpoint {
    /// Derive the connection trace id (`conn`) from this endpoint's mount token.
    pub fn conn_id(&self) -> Option<String> {
        conn_id_from_token(&self.mount_token)
    }

    /// Connection candidates for this endpoint, IPv6 before IPv4, each on the
    /// endpoint's port. Addresses that do not parse are logged and skipped.
    pub fn socket_addrs(&self) -> Vec<SocketAddr> {
        self.ipv6_address
            .iter()
            .chain(self.ipv4_address.iter())
            .filter_map(|address| match address.parse::<IpAddr>() {
                Ok(ip) => Some(SocketAddr::new(ip, self.port)),
                Err(error) => {
                    warn!("Ignoring invalid endpoint address {}: {}", address, error);
                    None
                }
            })
            .collect()
    }
}

/// Address families efs-proxy may use for endpoint connections, from the
/// efs-utils `endpoint_ip_address_family` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IpAddressFamily {
    /// Either family.
    #[default]
    Auto,
    Ipv4,
    Ipv6,
}

impl IpAddressFamily {
    /// Parse an `endpoint_ip_address_family` config value. Empty means `Auto`.
    /// efs-utils validates the setting before starting the proxy, so an unrecognised
    /// value is logged and treated as `Auto`.
    pub fn from_config(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Self::Auto,
            "ipv4" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            other => {
                warn!(
                    "Unrecognised endpoint_ip_address_family '{}', will auto detect the IP address family",
                    other
                );
                Self::Auto
            }
        }
    }

    /// Keep the addresses this setting allows, in their original order.
    pub fn candidates(self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        addrs
            .into_iter()
            .filter(|addr| match self {
                Self::Auto => true,
                Self::Ipv4 => addr.is_ipv4(),
                Self::Ipv6 => addr.is_ipv6(),
            })
            .collect()
    }
}

impl fmt::Display for IpAddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        })
    }
}

const MAX_RETRIES: u32 = 3;
const INITIAL_BACKOFF_MS: u64 = 100;
/// Bounds one attempt: connect, TLS handshake, request and response.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// A `CreateMountSession` call, independent of efs-proxy's `ProxyConfig` so that
/// callers without one can drive the API.
#[derive(Debug, Clone)]
pub struct MountSessionRequest {
    /// fs-id or file-system ARN; sent as FileSystemId.
    pub file_system_id: String,
    /// EFS_SERVICE_TYPE, S3FILES_SERVICE_TYPE, or "" (treated as EFS).
    pub service_type: String,
    pub region: String,
    pub client_az: Option<String>,
    pub network_origin: Option<String>,
    /// EFS / S3 Files endpoint URL; None builds it from the region.
    pub service_api_endpoint_url: Option<String>,
    pub endpoint_options: EndpointOptions,
}

/// `None` for an unset (empty) efs-utils config value, which is omitted from the
/// request rather than sent as an empty string.
fn config_value(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

impl MountSessionRequest {
    pub fn from_proxy_config(
        proxy_config: &ProxyConfig,
        region: &str,
        endpoint_options: EndpointOptions,
    ) -> Self {
        let efs_config = &proxy_config.nested_config;
        // Use ARN if available, otherwise plain fs_id. The API accepts either as FileSystemId.
        let file_system_id = if efs_config.fs_arn.is_empty() {
            efs_config.fs_id.clone()
        } else {
            efs_config.fs_arn.clone()
        };

        Self {
            file_system_id,
            service_type: efs_config.service_type.clone(),
            region: region.to_string(),
            client_az: config_value(&efs_config.client_az),
            network_origin: config_value(&efs_config.network_origin),
            service_api_endpoint_url: config_value(&efs_config.service_api_endpoint_url),
            endpoint_options,
        }
    }
}

/// Call CreateMountSession API with SigV4 signing and retry logic.
///
/// Returns endpoints (IPv4 address, IPv6 address, Port, MountToken)
/// Retries up to 3 times with exponential backoff (100ms, 200ms, 400ms).
pub async fn create_mount_session(
    proxy_config: &ProxyConfig,
) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
    let sdk_config = get_aws_config_loader(proxy_config).await.load().await;

    let region = sdk_config
        .region()
        .ok_or_else(|| CreateMountSessionError::Credentials("No region configured".into()))?
        .to_string();

    let endpoint_options = endpoint_options_from_sdk_config(&sdk_config);

    let credentials = sdk_config
        .credentials_provider()
        .ok_or_else(|| CreateMountSessionError::Credentials("No credentials provider".into()))?
        .provide_credentials()
        .await
        .map_err(|e| CreateMountSessionError::Credentials(e.to_string()))?;

    let request = MountSessionRequest::from_proxy_config(proxy_config, &region, endpoint_options);
    create_mount_session_with_credentials(&request, &credentials).await
}

/// Send `CreateMountSession` with caller-supplied credentials, under the same
/// retry policy as [`create_mount_session`].
pub async fn create_mount_session_with_credentials(
    request: &MountSessionRequest,
    credentials: &aws_credential_types::Credentials,
) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
    let http_client = https_client(request.endpoint_options.use_fips);
    create_mount_session_with_http_client(request, credentials, http_client).await
}

/// HTTPS client on the AWS-LC TLS provider, FIPS-validated in FIPS mode.
fn https_client(use_fips: bool) -> SharedHttpClient {
    let crypto_mode = if use_fips {
        CryptoMode::AwsLcFips
    } else {
        CryptoMode::AwsLc
    };
    aws_smithy_http_client::Builder::new()
        .tls_provider(Provider::Rustls(crypto_mode))
        .build_https()
}

async fn create_mount_session_with_http_client(
    request: &MountSessionRequest,
    credentials: &aws_credential_types::Credentials,
    http_client: SharedHttpClient,
) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
    let endpoint_url = create_mount_session_endpoint(
        request.service_api_endpoint_url.as_deref().unwrap_or(""),
        &request.service_type,
        &request.region,
        request.endpoint_options,
    )
    .await
    .map_err(|e| CreateMountSessionError::Endpoint(e.to_string()))?;
    // The response carries mount tokens, so it is only fetched over TLS.
    if !endpoint_url.starts_with("https://") {
        return Err(CreateMountSessionError::Endpoint(format!(
            "CreateMountSession endpoint must use https: {endpoint_url}"
        )));
    }
    debug!(
        "Using CreateMountSession endpoint {} for region {}",
        endpoint_url, request.region
    );

    let client = MountSessionClient::new(request, credentials, endpoint_url, http_client);
    call_with_retries(&client, request).await
}

/// SDK client for the service that owns the file system. It sends one attempt
/// per call; [`call_with_retries`] retries.
enum MountSessionClient {
    Efs(aws_sdk_efs::Client),
    S3Files(aws_sdk_s3files::Client),
}

impl MountSessionClient {
    fn new(
        request: &MountSessionRequest,
        credentials: &aws_credential_types::Credentials,
        endpoint_url: String,
        http_client: SharedHttpClient,
    ) -> Self {
        let timeout_config = TimeoutConfig::builder()
            .operation_attempt_timeout(ATTEMPT_TIMEOUT)
            .build();
        if request.service_type == S3FILES_SERVICE_TYPE {
            let config = aws_sdk_s3files::Config::builder()
                .behavior_version(aws_sdk_s3files::config::BehaviorVersion::latest())
                .region(aws_sdk_s3files::config::Region::new(request.region.clone()))
                .credentials_provider(credentials.clone())
                .endpoint_url(endpoint_url)
                .http_client(http_client)
                .retry_config(RetryConfig::disabled())
                .timeout_config(timeout_config)
                .build();
            Self::S3Files(aws_sdk_s3files::Client::from_conf(config))
        } else {
            let config = aws_sdk_efs::Config::builder()
                .behavior_version(aws_sdk_efs::config::BehaviorVersion::latest())
                .region(aws_sdk_efs::config::Region::new(request.region.clone()))
                .credentials_provider(credentials.clone())
                .endpoint_url(endpoint_url)
                .http_client(http_client)
                .retry_config(RetryConfig::disabled())
                .timeout_config(timeout_config)
                .build();
            Self::Efs(aws_sdk_efs::Client::from_conf(config))
        }
    }

    async fn send(
        &self,
        request: &MountSessionRequest,
    ) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
        let client_az = request.client_az.clone();
        let network_origin = request.network_origin.as_deref();
        match self {
            Self::Efs(client) => {
                let output = client
                    .create_mount_session()
                    .file_system_id(&request.file_system_id)
                    .set_preferred_availability_zone_id(client_az)
                    .set_network_origin(network_origin.map(aws_sdk_efs::types::NetworkOrigin::from))
                    .send()
                    .await
                    .map_err(sdk_error)?;
                mount_session_response(
                    output.file_system_id,
                    output.preferred_availability_zone_id,
                    output.endpoints,
                    |e| {
                        endpoint(
                            e.availability_zone_id,
                            e.ipv4_address,
                            e.ipv6_address,
                            Some(e.port),
                            e.mount_token,
                            e.issued_at,
                        )
                    },
                )
            }
            Self::S3Files(client) => {
                let output = client
                    .create_mount_session()
                    .file_system_id(&request.file_system_id)
                    .set_preferred_availability_zone_id(client_az)
                    .set_network_origin(
                        network_origin.map(aws_sdk_s3files::types::NetworkOrigin::from),
                    )
                    .send()
                    .await
                    .map_err(sdk_error)?;
                mount_session_response(
                    output.file_system_id,
                    output.preferred_availability_zone_id,
                    output.endpoints,
                    |e| {
                        endpoint(
                            e.availability_zone_id,
                            e.ipv4_address,
                            e.ipv6_address,
                            e.port,
                            e.mount_token,
                            e.issued_at,
                        )
                    },
                )
            }
        }
    }
}

fn required<T>(value: Option<T>, field: &str) -> Result<T, CreateMountSessionError> {
    value.ok_or_else(|| CreateMountSessionError::Parse(format!("response is missing {field}")))
}

fn mount_session_response<T>(
    file_system_id: Option<String>,
    preferred_availability_zone_id: Option<String>,
    endpoints: Option<Vec<T>>,
    to_endpoint: impl Fn(T) -> Result<Endpoint, CreateMountSessionError>,
) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
    Ok(CreateMountSessionResponse {
        file_system_id: required(file_system_id, "file system id")?,
        preferred_availability_zone_id,
        endpoints: required(endpoints, "endpoints")?
            .into_iter()
            .map(to_endpoint)
            .collect::<Result<_, _>>()?,
    })
}

/// Every field except the two addresses is required, and the port must be a
/// usable TCP port.
fn endpoint(
    availability_zone_id: Option<String>,
    ipv4_address: Option<String>,
    ipv6_address: Option<String>,
    port: Option<i32>,
    mount_token: Option<String>,
    issued_at: Option<DateTime>,
) -> Result<Endpoint, CreateMountSessionError> {
    let port = required(port, "endpoint port")?;
    let port = u16::try_from(port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| CreateMountSessionError::Parse(format!("invalid endpoint port {port}")))?;
    Ok(Endpoint {
        availability_zone_id: required(availability_zone_id, "endpoint availability zone id")?,
        ipv4_address,
        ipv6_address,
        port,
        mount_token: required(mount_token, "endpoint mount token")?,
        issued_at: required(issued_at, "endpoint issued-at time")?.as_secs_f64(),
    })
}

async fn call_with_retries(
    client: &MountSessionClient,
    request: &MountSessionRequest,
) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
    let mut last_err = None;

    for attempt in 0..MAX_RETRIES {
        if attempt > 0 {
            let backoff = Duration::from_millis(INITIAL_BACKOFF_MS * (1 << (attempt - 1)));
            debug!(
                "CreateMountSession retry {} after {}ms",
                attempt,
                backoff.as_millis()
            );
            sleep(backoff).await;
        }

        match client.send(request).await {
            Ok(response) => {
                // The response carries mount tokens (credential material); log
                // only the endpoint shape and the derived connection trace ids.
                let endpoint_summary: Vec<String> = response
                    .endpoints
                    .iter()
                    .map(|e| {
                        format!(
                            "conn={} az={} v4={} v6={} port={}",
                            e.conn_id().unwrap_or_else(|| "unknown".to_string()),
                            e.availability_zone_id,
                            e.ipv4_address.as_deref().unwrap_or("-"),
                            e.ipv6_address.as_deref().unwrap_or("-"),
                            e.port
                        )
                    })
                    .collect();
                info!(
                    "CreateMountSession succeeded for {}: {} endpoint(s) [{}]",
                    request.file_system_id,
                    response.endpoints.len(),
                    endpoint_summary.join("; ")
                );
                return Ok(response);
            }
            Err(e) => {
                warn!("CreateMountSession attempt {} failed: {}", attempt + 1, e);
                last_err = Some(e);
            }
        }
    }

    // A denial is still retried above, since the service can deny transiently. If the final
    // attempt is denied too, return the denial so the caller can fail the mount.
    match last_err {
        Some(e @ CreateMountSessionError::AccessDenied(_)) => Err(e),
        other => Err(CreateMountSessionError::RetriesExhausted(
            other.map(|e| e.to_string()).unwrap_or_default(),
        )),
    }
}

/// Service errors keep their status, error code and body (error bodies carry no
/// mount token). An undecodable response is a parse error; anything else is a
/// transport error.
fn sdk_error<E>(error: SdkError<E>) -> CreateMountSessionError
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
{
    match &error {
        // A 2xx whose body did not deserialize.
        SdkError::ServiceError(context) if context.raw().status().is_success() => {
            CreateMountSessionError::Parse(DisplayErrorContext(&error).to_string())
        }
        SdkError::ServiceError(context) => {
            let raw = context.raw();
            let body = raw
                .body()
                .bytes()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                .unwrap_or_default();
            api_error(StatusCode::from(raw.status()), context.err().code(), body)
        }
        SdkError::ResponseError(_) => {
            CreateMountSessionError::Parse(DisplayErrorContext(&error).to_string())
        }
        _ => CreateMountSessionError::Http(DisplayErrorContext(&error).to_string()),
    }
}

/// `AccessDenied` fails the mount; `ApiError` is retried.
fn api_error(
    status: StatusCode,
    error_code: Option<&str>,
    body: String,
) -> CreateMountSessionError {
    if is_access_denied(status, error_code) {
        CreateMountSessionError::AccessDenied(body)
    } else {
        CreateMountSessionError::ApiError {
            status: status.as_u16(),
            body,
        }
    }
}

/// A 401 or 403 with an error code, except errors that fresh credentials or a
/// correct clock can fix. One without an error code came from a proxy and is retried.
fn is_access_denied(status: StatusCode, error_code: Option<&str>) -> bool {
    let retryable = matches!(
        error_code,
        Some(
            "ExpiredToken"
                | "ExpiredTokenException"
                | "RequestExpired"
                | "InvalidSignatureException"
                | "SignatureDoesNotMatch"
                | "UnrecognizedClientException"
                | "InvalidClientTokenId"
        )
    );
    (status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN)
        && error_code.is_some_and(|code| !code.is_empty())
        && !retryable
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::sni::tests::token_with_id;

    /// `MountSessionRequest::from_proxy_config` maps efs-utils config onto the
    /// request, preferring the ARN so cross-account mounts carry the owner.
    #[test]
    fn test_from_proxy_config_prefers_fs_arn_over_fs_id() {
        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.fs_id = "fs-12341234".to_string();
        proxy_config.nested_config.fs_arn =
            "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-12341234".to_string();

        let request = MountSessionRequest::from_proxy_config(
            &proxy_config,
            "us-east-1",
            EndpointOptions::default(),
        );

        assert_eq!(
            request.file_system_id,
            "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-12341234"
        );
    }

    #[test]
    fn test_from_proxy_config_falls_back_to_fs_id() {
        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.fs_id = "fs-12341234".to_string();

        let request = MountSessionRequest::from_proxy_config(
            &proxy_config,
            "us-east-1",
            EndpointOptions::default(),
        );

        assert_eq!(request.file_system_id, "fs-12341234");
    }

    // Unset efs-utils values are empty strings; they must be omitted from the
    // request rather than sent as empty values.
    #[test]
    fn test_from_proxy_config_maps_empty_strings_to_none() {
        let proxy_config = ProxyConfig::default();

        let request = MountSessionRequest::from_proxy_config(
            &proxy_config,
            "us-east-1",
            EndpointOptions::default(),
        );

        assert_eq!(request.client_az, None);
        assert_eq!(request.network_origin, None);
        assert_eq!(request.service_api_endpoint_url, None);
    }

    #[tokio::test]
    async fn test_create_mount_session_is_sent_to_service_api_endpoint_url() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.fs_id = "fs-12341234".to_string();
        let mut request = MountSessionRequest::from_proxy_config(
            &proxy_config,
            "us-east-1",
            EndpointOptions::default(),
        );
        request.service_api_endpoint_url =
            Some(format!("https://{}", listener.local_addr().unwrap()));
        let credentials =
            aws_credential_types::Credentials::new("AKID", "SECRET", None, None, "test");

        tokio::select! {
            _ = create_mount_session_with_credentials(&request, &credentials) => {
                panic!("CreateMountSession never connected to service_api_endpoint_url")
            }
            accepted = listener.accept() => assert!(accepted.is_ok()),
        }
    }

    #[test]
    fn test_from_proxy_config_carries_populated_values() {
        let mut proxy_config = ProxyConfig::default();
        proxy_config.nested_config.fs_id = "fs-12341234".to_string();
        proxy_config.nested_config.service_type = S3FILES_SERVICE_TYPE.to_string();
        proxy_config.nested_config.client_az = "use1-az1".to_string();
        proxy_config.nested_config.network_origin = "PUBLIC".to_string();
        proxy_config.nested_config.service_api_endpoint_url = "https://localhost:8080".to_string();
        let options = EndpointOptions {
            use_fips: true,
            use_dual_stack: false,
        };

        let request = MountSessionRequest::from_proxy_config(&proxy_config, "us-west-2", options);

        assert_eq!(request.service_type, S3FILES_SERVICE_TYPE);
        assert_eq!(request.region, "us-west-2");
        assert_eq!(request.client_az.as_deref(), Some("use1-az1"));
        assert_eq!(request.network_origin.as_deref(), Some("PUBLIC"));
        assert_eq!(
            request.service_api_endpoint_url.as_deref(),
            Some("https://localhost:8080")
        );
        assert_eq!(request.endpoint_options, options);
    }

    #[test]
    fn test_create_mount_session_response_deserialization_efs() {
        let json = r#"{
            "FileSystemId": "fs-01234567",
            "PreferredAvailabilityZoneId": "use1-az1",
            "Endpoints": [
                {
                    "AvailabilityZoneId": "use1-az1",
                    "Ipv4Address": "54.1.2.3",
                    "Ipv6Address": "2600:1f18::1",
                    "Port": 443,
                    "MountToken": "dGVzdHRva2Vu",
                    "IssuedAt": 1780686009.655
                },
                {
                    "AvailabilityZoneId": "use1-az1",
                    "Ipv4Address": "54.1.2.4",
                    "Port": 443,
                    "MountToken": "dGVzdHRva2VuMg==",
                    "IssuedAt": 1780686009.655
                }
            ]
        }"#;

        let response: CreateMountSessionResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.file_system_id, "fs-01234567");
        assert_eq!(
            response.preferred_availability_zone_id.as_deref(),
            Some("use1-az1")
        );
        assert_eq!(response.endpoints.len(), 2);
        assert_eq!(response.endpoints[0].availability_zone_id, "use1-az1");
        assert_eq!(
            response.endpoints[0].ipv4_address,
            Some("54.1.2.3".to_string())
        );
        assert_eq!(
            response.endpoints[0].ipv6_address,
            Some("2600:1f18::1".to_string())
        );
        assert_eq!(response.endpoints[0].port, 443);
        assert_eq!(response.endpoints[0].mount_token, "dGVzdHRva2Vu");
        assert_eq!(response.endpoints[0].issued_at, 1780686009.655);
        assert_eq!(response.endpoints[1].ipv6_address, None);
        assert_eq!(response.endpoints[1].port, 443);
    }

    #[test]
    fn test_create_mount_session_response_deserialization_null_preferred_az() {
        let json = r#"{
            "FileSystemId": "fs-01234567",
            "PreferredAvailabilityZoneId": null,
            "Endpoints": [
                {
                    "AvailabilityZoneId": "caw1-az1",
                    "Ipv4Address": "54.1.2.3",
                    "Port": 443,
                    "MountToken": "dGVzdHRva2Vu",
                    "IssuedAt": 1780686009.655
                }
            ]
        }"#;

        let response: CreateMountSessionResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.preferred_availability_zone_id, None);
        assert_eq!(response.endpoints[0].availability_zone_id, "caw1-az1");
    }

    #[test]
    fn test_create_mount_session_response_deserialization_s3files() {
        let json = r#"{
            "endpoints": [{
                "availabilityZoneId": "use1-az2",
                "ipv4Address": "192.0.2.1",
                "ipv6Address": "2001:db8::1",
                "port": 443,
                "mountToken": "fake-mount-token-for-testing",
                "issuedAt": 1780718163.622
            }],
            "fileSystemId": "fs-fakefilesystemid1",
            "preferredAvailabilityZoneId": "use1-az2"
        }"#;

        let response: CreateMountSessionResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.file_system_id, "fs-fakefilesystemid1");
        assert_eq!(
            response.preferred_availability_zone_id.as_deref(),
            Some("use1-az2")
        );
        assert_eq!(response.endpoints.len(), 1);
        assert_eq!(response.endpoints[0].availability_zone_id, "use1-az2");
        assert_eq!(
            response.endpoints[0].ipv4_address,
            Some("192.0.2.1".to_string())
        );
        assert_eq!(
            response.endpoints[0].ipv6_address,
            Some("2001:db8::1".to_string())
        );
        assert_eq!(response.endpoints[0].port, 443);
        assert_eq!(
            response.endpoints[0].mount_token,
            "fake-mount-token-for-testing"
        );
        assert_eq!(response.endpoints[0].issued_at, 1780718163.622);
    }

    #[test]
    fn test_conn_id_endpoint_method() {
        let endpoint = Endpoint {
            availability_zone_id: "use1-az1".to_string(),
            ipv4_address: Some("54.1.2.3".to_string()),
            ipv6_address: None,
            port: 443,
            mount_token: token_with_id([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]),
            issued_at: 0.0,
        };
        assert_eq!(endpoint.conn_id(), Some("1122334455667788".to_string()));
    }

    /// Build an endpoint carrying just the addresses and port under test.
    fn endpoint_with_addrs(
        ipv4_address: Option<&str>,
        ipv6_address: Option<&str>,
        port: u16,
    ) -> Endpoint {
        Endpoint {
            availability_zone_id: "use1-az1".to_string(),
            ipv4_address: ipv4_address.map(str::to_string),
            ipv6_address: ipv6_address.map(str::to_string),
            port,
            mount_token: "token".to_string(),
            issued_at: 0.0,
        }
    }

    #[test]
    fn test_socket_addrs_orders_ipv6_before_ipv4() {
        let endpoint = endpoint_with_addrs(Some("127.0.0.1"), Some("::1"), 2049);

        assert_eq!(
            endpoint.socket_addrs(),
            vec![
                "[::1]:2049".parse().unwrap(),
                "127.0.0.1:2049".parse().unwrap()
            ]
        );
    }

    #[test]
    fn test_endpoint_ip_address_family_from_config() {
        assert_eq!(IpAddressFamily::from_config(""), IpAddressFamily::Auto);
        assert_eq!(IpAddressFamily::from_config("auto"), IpAddressFamily::Auto);
        assert_eq!(IpAddressFamily::from_config("ipv4"), IpAddressFamily::Ipv4);
        assert_eq!(
            IpAddressFamily::from_config(" IPv6 "),
            IpAddressFamily::Ipv6
        );
        assert_eq!(IpAddressFamily::from_config("ipv5"), IpAddressFamily::Auto);
    }

    fn dual_stack_addrs() -> Vec<SocketAddr> {
        endpoint_with_addrs(Some("192.0.2.1"), Some("2001:db8::1"), 443).socket_addrs()
    }

    #[test]
    fn test_candidates_auto_keeps_both_ipv6_first() {
        assert_eq!(
            IpAddressFamily::Auto.candidates(dual_stack_addrs()),
            vec![
                "[2001:db8::1]:443".parse().unwrap(),
                "192.0.2.1:443".parse().unwrap()
            ]
        );
    }

    #[test]
    fn test_candidates_ipv4_keeps_only_ipv4() {
        assert_eq!(
            IpAddressFamily::Ipv4.candidates(dual_stack_addrs()),
            vec!["192.0.2.1:443".parse().unwrap()]
        );
    }

    #[test]
    fn test_candidates_ipv6_keeps_only_ipv6() {
        assert_eq!(
            IpAddressFamily::Ipv6.candidates(dual_stack_addrs()),
            vec!["[2001:db8::1]:443".parse().unwrap()]
        );
    }

    #[test]
    fn test_candidates_is_empty_when_ipv6_is_missing() {
        let ipv4_only = endpoint_with_addrs(Some("192.0.2.1"), None, 443).socket_addrs();
        assert!(IpAddressFamily::Ipv6.candidates(ipv4_only).is_empty());
    }

    #[test]
    fn test_candidates_is_empty_when_ipv4_is_missing() {
        let ipv6_only = endpoint_with_addrs(None, Some("2001:db8::1"), 443).socket_addrs();
        assert!(IpAddressFamily::Ipv4.candidates(ipv6_only).is_empty());
    }

    #[test]
    fn test_socket_addrs_skips_malformed_addresses() {
        let endpoint = endpoint_with_addrs(
            Some("not-an-ipv4-address"),
            Some("not-an-ipv6-address"),
            2049,
        );

        assert!(endpoint.socket_addrs().is_empty());
    }

    /// A malformed address is skipped without discarding the usable one.
    #[test]
    fn test_socket_addrs_keeps_the_valid_address_of_a_mixed_pair() {
        let endpoint = endpoint_with_addrs(Some("10.0.0.1"), Some("not-an-ipv6-address"), 443);

        assert_eq!(
            endpoint.socket_addrs(),
            vec!["10.0.0.1:443".parse().unwrap()]
        );
    }

    #[test]
    fn test_socket_addrs_is_empty_without_addresses() {
        assert!(endpoint_with_addrs(None, None, 2049)
            .socket_addrs()
            .is_empty());
    }

    /// The port comes from the endpoint, not a default.
    #[test]
    fn test_socket_addrs_uses_the_endpoint_port() {
        let endpoint = endpoint_with_addrs(Some("192.0.2.1"), None, 12345);

        assert_eq!(
            endpoint.socket_addrs(),
            vec!["192.0.2.1:12345".parse().unwrap()]
        );
    }

    #[test]
    fn test_is_access_denied() {
        let denied = [
            (StatusCode::FORBIDDEN, Some("AccessDeniedException")),
            (StatusCode::UNAUTHORIZED, Some("AccessDeniedException")),
        ];
        for (status, code) in denied {
            assert!(is_access_denied(status, code), "{status} {code:?}");
        }

        let not_denied = [
            (StatusCode::FORBIDDEN, None),
            (StatusCode::UNAUTHORIZED, None),
            (StatusCode::FORBIDDEN, Some("")),
            (StatusCode::FORBIDDEN, Some("ExpiredTokenException")),
            (StatusCode::FORBIDDEN, Some("ExpiredToken")),
            (StatusCode::FORBIDDEN, Some("RequestExpired")),
            (StatusCode::FORBIDDEN, Some("InvalidSignatureException")),
            (StatusCode::FORBIDDEN, Some("SignatureDoesNotMatch")),
            (StatusCode::FORBIDDEN, Some("UnrecognizedClientException")),
            (StatusCode::FORBIDDEN, Some("InvalidClientTokenId")),
            (StatusCode::BAD_REQUEST, Some("AccessDeniedException")),
            (StatusCode::TOO_MANY_REQUESTS, Some("AccessDeniedException")),
            (StatusCode::INTERNAL_SERVER_ERROR, None),
        ];
        for (status, code) in not_denied {
            assert!(!is_access_denied(status, code), "{status} {code:?}");
        }
    }

    #[test]
    fn test_api_error() {
        assert!(matches!(
            api_error(
                StatusCode::FORBIDDEN,
                Some("AccessDeniedException"),
                String::new()
            ),
            CreateMountSessionError::AccessDenied(_)
        ));
        assert!(matches!(
            api_error(StatusCode::FORBIDDEN, None, String::new()),
            CreateMountSessionError::ApiError { status: 403, .. }
        ));
        assert!(matches!(
            api_error(
                StatusCode::NOT_FOUND,
                Some("FileSystemNotFound"),
                String::new()
            ),
            CreateMountSessionError::ApiError { status: 404, .. }
        ));
        assert!(matches!(
            api_error(
                StatusCode::FORBIDDEN,
                Some("ExpiredTokenException"),
                String::new()
            ),
            CreateMountSessionError::ApiError { status: 403, .. }
        ));
        assert!(matches!(
            api_error(StatusCode::TOO_MANY_REQUESTS, None, String::new()),
            CreateMountSessionError::ApiError { status: 429, .. }
        ));
    }

    /// Both TLS providers build; FIPS mode selects AWS-LC FIPS.
    #[test]
    fn test_https_client_builds_in_both_crypto_modes() {
        let _ = https_client(true);
        let _ = https_client(false);
    }

    // --- Wire tests: the SDK client against a replayed HTTP exchange. ---

    use aws_smithy_http_client::test_util::{ReplayEvent, StaticReplayClient};
    use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
    use aws_smithy_types::body::SdkBody;

    const TEST_ENDPOINT: &str = "https://api.example.test";
    const EFS_ARN: &str = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-abc123";
    const S3FILES_ARN: &str = "arn:aws:s3files:us-east-1:123456789012:file-system/fs-abc123";

    const EFS_SUCCESS_BODY: &str = r#"{
        "FileSystemId": "fs-abc123",
        "PreferredAvailabilityZoneId": "use1-az1",
        "Endpoints": [
            {
                "AvailabilityZoneId": "use1-az1",
                "Ipv4Address": "54.1.2.3",
                "Ipv6Address": "2600:1f18::1",
                "Port": 443,
                "MountToken": "dGVzdHRva2Vu",
                "IssuedAt": 1780686009.655
            },
            {
                "AvailabilityZoneId": "use1-az2",
                "Ipv4Address": "54.1.2.4",
                "Port": 443,
                "MountToken": "dGVzdHRva2VuMg==",
                "IssuedAt": 1780686009.655
            }
        ]
    }"#;

    const S3FILES_SUCCESS_BODY: &str = r#"{
        "endpoints": [{
            "availabilityZoneId": "use1-az2",
            "ipv4Address": "192.0.2.1",
            "ipv6Address": "2001:db8::1",
            "port": 443,
            "mountToken": "fake-mount-token-for-testing",
            "issuedAt": 1780718163.622
        }],
        "fileSystemId": "fs-fakefilesystemid1",
        "preferredAvailabilityZoneId": "use1-az2"
    }"#;

    fn wire_request(service_type: &str, file_system_id: &str) -> MountSessionRequest {
        MountSessionRequest {
            file_system_id: file_system_id.to_string(),
            service_type: service_type.to_string(),
            region: "us-east-1".to_string(),
            client_az: None,
            network_origin: None,
            service_api_endpoint_url: Some(TEST_ENDPOINT.to_string()),
            endpoint_options: EndpointOptions::default(),
        }
    }

    fn credentials() -> aws_credential_types::Credentials {
        aws_credential_types::Credentials::new("AKID", "SECRET", None, None, "test")
    }

    fn http_response(status: StatusCode, error_type: Option<&str>, body: &str) -> HttpResponse {
        let mut response = HttpResponse::new(status.into(), SdkBody::from(body.to_owned()));
        response
            .headers_mut()
            .insert("content-type", "application/json");
        if let Some(error_type) = error_type {
            response
                .headers_mut()
                .insert("x-amzn-errortype", error_type.to_owned());
        }
        response
    }

    /// A replay client answering each attempt with the given responses in order.
    fn replay(responses: Vec<HttpResponse>) -> StaticReplayClient {
        StaticReplayClient::new(
            responses
                .into_iter()
                .map(|response| ReplayEvent::new(HttpRequest::new(SdkBody::empty()), response))
                .collect(),
        )
    }

    async fn call(
        request: &MountSessionRequest,
        http: &StaticReplayClient,
    ) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
        create_mount_session_with_http_client(
            request,
            &credentials(),
            SharedHttpClient::new(http.clone()),
        )
        .await
    }

    fn only_request(http: &StaticReplayClient) -> &HttpRequest {
        let requests: Vec<_> = http.actual_requests().collect();
        assert_eq!(requests.len(), 1, "expected one attempt");
        requests[0]
    }

    fn body_json(request: &HttpRequest) -> serde_json::Value {
        serde_json::from_slice(request.body().bytes().expect("in-memory body")).unwrap()
    }

    fn authorization(request: &HttpRequest) -> &str {
        request
            .headers()
            .get("authorization")
            .expect("request must be SigV4 signed")
    }

    /// EFS: encoded ARN path, PascalCase fields, `elasticfilesystem` signing.
    #[tokio::test]
    async fn test_efs_wire_request_and_response() {
        let http = replay(vec![http_response(StatusCode::OK, None, EFS_SUCCESS_BODY)]);
        let mut request = wire_request("", EFS_ARN);
        request.client_az = Some("use1-az1".to_string());
        request.network_origin = Some("AWS_NETWORK".to_string());

        let response = call(&request, &http).await.expect("200 should succeed");

        let sent = only_request(&http);
        assert_eq!(sent.method(), "POST");
        assert_eq!(
            sent.uri(),
            "https://api.example.test/2015-02-01/file-systems/arn%3Aaws%3Aelasticfilesystem%3Aus-east-1%3A123456789012%3Afile-system%2Ffs-abc123/mount-sessions"
        );
        assert_eq!(
            body_json(sent),
            serde_json::json!({
                "PreferredAvailabilityZoneId": "use1-az1",
                "NetworkOrigin": "AWS_NETWORK",
            })
        );
        let auth = authorization(sent);
        assert!(
            auth.contains("/us-east-1/elasticfilesystem/aws4_request"),
            "{auth}"
        );

        assert_eq!(response.file_system_id, "fs-abc123");
        assert_eq!(
            response.preferred_availability_zone_id.as_deref(),
            Some("use1-az1")
        );
        assert_eq!(response.endpoints.len(), 2);
        let first = &response.endpoints[0];
        assert_eq!(first.availability_zone_id, "use1-az1");
        assert_eq!(first.ipv4_address.as_deref(), Some("54.1.2.3"));
        assert_eq!(first.ipv6_address.as_deref(), Some("2600:1f18::1"));
        assert_eq!(first.port, 443);
        assert_eq!(first.mount_token, "dGVzdHRva2Vu");
        assert_eq!(first.issued_at, 1780686009.655);
        assert_eq!(response.endpoints[1].ipv6_address, None);
    }

    /// S3 Files: unversioned path, camelCase fields, `s3files` signing.
    #[tokio::test]
    async fn test_s3files_wire_request_and_response() {
        let http = replay(vec![http_response(
            StatusCode::OK,
            None,
            S3FILES_SUCCESS_BODY,
        )]);
        let mut request = wire_request(S3FILES_SERVICE_TYPE, S3FILES_ARN);
        request.client_az = Some("use1-az2".to_string());
        request.network_origin = Some("EXTERNAL_NETWORK".to_string());

        let response = call(&request, &http).await.expect("200 should succeed");

        let sent = only_request(&http);
        assert_eq!(
            sent.uri(),
            "https://api.example.test/file-systems/arn%3Aaws%3As3files%3Aus-east-1%3A123456789012%3Afile-system%2Ffs-abc123/mount-sessions"
        );
        assert_eq!(
            body_json(sent),
            serde_json::json!({
                "preferredAvailabilityZoneId": "use1-az2",
                "networkOrigin": "EXTERNAL_NETWORK",
            })
        );
        let auth = authorization(sent);
        assert!(auth.contains("/us-east-1/s3files/aws4_request"), "{auth}");

        assert_eq!(response.file_system_id, "fs-fakefilesystemid1");
        assert_eq!(response.endpoints.len(), 1);
        let endpoint = &response.endpoints[0];
        assert_eq!(endpoint.availability_zone_id, "use1-az2");
        assert_eq!(endpoint.ipv4_address.as_deref(), Some("192.0.2.1"));
        assert_eq!(endpoint.ipv6_address.as_deref(), Some("2001:db8::1"));
        assert_eq!(endpoint.port, 443);
        assert_eq!(endpoint.mount_token, "fake-mount-token-for-testing");
        assert_eq!(endpoint.issued_at, 1780718163.622);
    }

    /// Unset optional fields are omitted from the body rather than sent empty.
    #[tokio::test]
    async fn test_unset_fields_are_omitted_from_the_body() {
        for (service_type, body) in [
            ("", EFS_SUCCESS_BODY),
            (S3FILES_SERVICE_TYPE, S3FILES_SUCCESS_BODY),
        ] {
            let http = replay(vec![http_response(StatusCode::OK, None, body)]);
            call(&wire_request(service_type, "fs-abc123"), &http)
                .await
                .expect("200 should succeed");
            let sent = only_request(&http);
            assert!(
                sent.uri()
                    .ends_with("/file-systems/fs-abc123/mount-sessions"),
                "{}",
                sent.uri()
            );
            assert_eq!(body_json(sent), serde_json::json!({}), "{service_type:?}");
        }
    }

    /// A denial on every attempt fails the mount with the service's message, for
    /// every error-type spelling.
    #[tokio::test(start_paused = true)]
    async fn test_denial_on_every_attempt_is_access_denied() {
        for error_type in [
            "AccessDeniedException",
            "AccessDeniedException:http://example.com/doc/",
            "example.namespace#AccessDeniedException",
        ] {
            let denied = || {
                http_response(
                    StatusCode::FORBIDDEN,
                    Some(error_type),
                    r#"{"message":"not authorized"}"#,
                )
            };
            let http = replay(vec![denied(), denied(), denied()]);

            let error = call(&wire_request("", "fs-abc123"), &http)
                .await
                .expect_err("a denial should not succeed");

            assert_eq!(http.actual_requests().count(), MAX_RETRIES as usize);
            match error {
                CreateMountSessionError::AccessDenied(body) => {
                    assert!(body.contains("not authorized"), "{body}")
                }
                other => panic!("{error_type}: expected AccessDenied, got {other:?}"),
            }
        }
    }

    /// A transient denial followed by success mounts.
    #[tokio::test(start_paused = true)]
    async fn test_transient_denial_then_success() {
        let http = replay(vec![
            http_response(StatusCode::FORBIDDEN, Some("AccessDeniedException"), "{}"),
            http_response(StatusCode::OK, None, EFS_SUCCESS_BODY),
        ]);

        let response = call(&wire_request("", "fs-abc123"), &http)
            .await
            .expect("second attempt should succeed");

        assert_eq!(response.file_system_id, "fs-abc123");
        assert_eq!(http.actual_requests().count(), 2);
    }

    /// Credential, clock and proxy 403s, throttling and 5xx are retried and end
    /// as RetriesExhausted, never AccessDenied.
    #[tokio::test(start_paused = true)]
    async fn test_retryable_errors_exhaust_retries() {
        let cases: [(StatusCode, Option<&str>); 5] = [
            (StatusCode::FORBIDDEN, Some("ExpiredTokenException")),
            (StatusCode::FORBIDDEN, Some("InvalidSignatureException")),
            (StatusCode::FORBIDDEN, None),
            (StatusCode::TOO_MANY_REQUESTS, Some("ThrottlingException")),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("InternalServerError"),
            ),
        ];
        for (status, error_type) in cases {
            let response = || http_response(status, error_type, "{}");
            let http = replay(vec![response(), response(), response()]);

            let error = call(&wire_request("", "fs-abc123"), &http)
                .await
                .expect_err("should not succeed");

            assert_eq!(http.actual_requests().count(), MAX_RETRIES as usize);
            match error {
                CreateMountSessionError::RetriesExhausted(last) => {
                    assert!(
                        last.contains(&status.as_u16().to_string()),
                        "{status}: {last}"
                    )
                }
                other => {
                    panic!("{status} {error_type:?}: expected RetriesExhausted, got {other:?}")
                }
            }
        }
    }

    async fn send_once(service_type: &str, body: &str) -> CreateMountSessionError {
        let http = replay(vec![http_response(StatusCode::OK, None, body)]);
        let request = wire_request(service_type, "fs-abc123");
        let client = MountSessionClient::new(
            &request,
            &credentials(),
            TEST_ENDPOINT.to_string(),
            SharedHttpClient::new(http),
        );
        client
            .send(&request)
            .await
            .expect_err("response should be rejected")
    }

    /// A 200 that is not the expected shape is a parse failure, not a success.
    #[tokio::test]
    async fn test_malformed_success_body_is_a_parse_error() {
        for service_type in ["", S3FILES_SERVICE_TYPE] {
            let error = send_once(service_type, "not json").await;
            assert!(
                matches!(error, CreateMountSessionError::Parse(_)),
                "{service_type:?}: {error:?}"
            );
        }
    }

    /// Required response members that are missing or unusable are parse failures.
    #[tokio::test]
    async fn test_incomplete_success_body_is_a_parse_error() {
        let cases = [
            ("", r#"{"Endpoints": []}"#),
            ("", r#"{"FileSystemId": "fs-1"}"#),
            (
                "",
                r#"{"FileSystemId": "fs-1", "Endpoints": [{"AvailabilityZoneId": "use1-az1", "Port": 443, "IssuedAt": 1.0}]}"#,
            ),
            (
                "",
                r#"{"FileSystemId": "fs-1", "Endpoints": [{"AvailabilityZoneId": "use1-az1", "MountToken": "t", "IssuedAt": 1.0}]}"#,
            ),
            (
                "",
                r#"{"FileSystemId": "fs-1", "Endpoints": [{"AvailabilityZoneId": "use1-az1", "Port": 70000, "MountToken": "t", "IssuedAt": 1.0}]}"#,
            ),
            (
                S3FILES_SERVICE_TYPE,
                r#"{"fileSystemId": "fs-1", "endpoints": [{"availabilityZoneId": "use1-az1", "mountToken": "t", "issuedAt": 1.0}]}"#,
            ),
            (
                S3FILES_SERVICE_TYPE,
                r#"{"fileSystemId": "fs-1", "endpoints": [{"availabilityZoneId": "use1-az1", "port": 443, "mountToken": "t"}]}"#,
            ),
        ];
        for (service_type, body) in cases {
            let error = send_once(service_type, body).await;
            assert!(
                matches!(error, CreateMountSessionError::Parse(_)),
                "{body}: {error:?}"
            );
        }
    }

    /// A plaintext endpoint override is refused before any request is sent.
    #[tokio::test]
    async fn test_http_endpoint_override_is_refused() {
        let http = replay(vec![]);
        let mut request = wire_request("", "fs-abc123");
        request.service_api_endpoint_url = Some("http://api.example.test".to_string());

        let error = call(&request, &http)
            .await
            .expect_err("http must be refused");

        assert!(
            matches!(error, CreateMountSessionError::Endpoint(_)),
            "{error:?}"
        );
        assert_eq!(http.actual_requests().count(), 0);
    }

    /// An empty region fails before any request is sent.
    #[tokio::test]
    async fn test_empty_region_is_an_endpoint_error() {
        let http = replay(vec![]);
        let mut request = wire_request("", "fs-abc123");
        request.region = String::new();
        request.service_api_endpoint_url = None;

        let error = call(&request, &http).await.expect_err("no region");

        assert!(
            matches!(error, CreateMountSessionError::Endpoint(_)),
            "{error:?}"
        );
        assert_eq!(http.actual_requests().count(), 0);
    }
}
