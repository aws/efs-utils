use aws_credential_types::provider::ProvideCredentials;
use aws_sigv4::http_request::{sign, SignableBody, SignableRequest, SigningSettings};
use aws_sigv4::sign::v4::SigningParams;
use aws_smithy_runtime_api::client::identity::Identity;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, Response, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use log::{debug, info, warn};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::time::sleep;

use crate::aws::create_mount_session::{
    create_mount_session_endpoint, endpoint_options_from_sdk_config, EndpointOptions,
};
use crate::aws::credentials::get_aws_config_loader;
use crate::aws::sni::conn_id_from_token;
use crate::config_parser::{ProxyConfig, S3FILES_SERVICE_TYPE};

/// Characters that must be percent-encoded in a URI path segment per RFC 3986.
/// This encodes `:`, `/`, `?`, `#`, `[`, `]`, `@`, and other gen-delims/sub-delims
/// that are not valid unencoded in a path segment.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b':')
    .add(b'/')
    .add(b'?')
    .add(b'#')
    .add(b'[')
    .add(b']')
    .add(b'@');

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

/// Build, sign and send `CreateMountSession` with caller-supplied credentials,
/// under the same retry policy as [`create_mount_session`].
pub async fn create_mount_session_with_credentials(
    request: &MountSessionRequest,
    credentials: &aws_credential_types::Credentials,
) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
    // The endpoint is resolved from the target region (partition, FIPS, dual-stack)
    // unless efs-utils passed an explicit override.
    let endpoint_url = create_mount_session_endpoint(
        request.service_api_endpoint_url.as_deref().unwrap_or(""),
        &request.service_type,
        &request.region,
        request.endpoint_options,
    )
    .await
    .map_err(|e| CreateMountSessionError::Endpoint(e.to_string()))?;
    debug!(
        "Using CreateMountSession endpoint {} for region {}",
        endpoint_url, request.region
    );

    let fs_id = request.file_system_id.as_str();
    let client_az = request.client_az.as_deref();
    let network_origin = request.network_origin.as_deref();

    let (url, body, service_name) = if request.service_type == S3FILES_SERVICE_TYPE {
        build_s3files_request(&endpoint_url, fs_id, client_az, network_origin)?
    } else {
        build_efs_request(&endpoint_url, fs_id, client_az, network_origin)?
    };

    call_with_retries(
        &url,
        &body,
        &request.region,
        credentials,
        service_name,
        fs_id,
    )
    .await
}

fn build_efs_request(
    endpoint_url: &str,
    fs_id: &str,
    client_az: Option<&str>,
    network_origin: Option<&str>,
) -> Result<(String, Vec<u8>, &'static str), CreateMountSessionError> {
    let mut request = serde_json::Map::new();
    request.insert("FileSystemId".to_string(), fs_id.into());
    if let Some(az) = client_az {
        request.insert("PreferredAvailabilityZoneId".to_string(), az.into());
    }
    if let Some(origin) = network_origin {
        request.insert("NetworkOrigin".to_string(), origin.into());
    }
    let body = serde_json::to_vec(&serde_json::Value::Object(request))
        .map_err(|e| CreateMountSessionError::Parse(e.to_string()))?;

    let encoded_fs_id = utf8_percent_encode(fs_id, PATH_SEGMENT_ENCODE_SET).to_string();
    let url = format!(
        "{}/2015-02-01/file-systems/{}/mount-sessions",
        endpoint_url.trim_end_matches('/'),
        encoded_fs_id
    );

    Ok((url, body, "elasticfilesystem"))
}

fn build_s3files_request(
    endpoint_url: &str,
    fs_id: &str,
    client_az: Option<&str>,
    network_origin: Option<&str>,
) -> Result<(String, Vec<u8>, &'static str), CreateMountSessionError> {
    let mut request = serde_json::Map::new();
    request.insert("fileSystemId".to_string(), fs_id.into());
    if let Some(az) = client_az {
        request.insert("preferredAvailabilityZoneId".to_string(), az.into());
    }
    if let Some(origin) = network_origin {
        request.insert("networkOrigin".to_string(), origin.into());
    }
    let body = serde_json::to_vec(&serde_json::Value::Object(request))
        .map_err(|e| CreateMountSessionError::Parse(e.to_string()))?;

    let encoded_fs_id = utf8_percent_encode(fs_id, PATH_SEGMENT_ENCODE_SET).to_string();
    let url = format!(
        "{}/file-systems/{}/mount-sessions",
        endpoint_url.trim_end_matches('/'),
        encoded_fs_id
    );

    Ok((url, body, "s3files"))
}

async fn call_with_retries(
    url: &str,
    body: &[u8],
    region: &str,
    credentials: &aws_credential_types::Credentials,
    service_name: &str,
    fs_id: &str,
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

        match send_signed_request(url, body, region, credentials, service_name).await {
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
                    fs_id,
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

async fn send_signed_request(
    url: &str,
    body: &[u8],
    region: &str,
    credentials: &aws_credential_types::Credentials,
    service_name: &str,
) -> Result<CreateMountSessionResponse, CreateMountSessionError> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body.to_vec())))
        .map_err(|e| CreateMountSessionError::Http(e.to_string()))?;

    // Sign with SigV4
    let identity: Identity = credentials.clone().into();
    let signing_settings = SigningSettings::default();
    let signing_params = SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service_name)
        .time(SystemTime::now())
        .settings(signing_settings)
        .build()
        .map_err(|e| CreateMountSessionError::Credentials(e.to_string()))?
        .into();

    let signable_request = SignableRequest::new(
        request.method().as_str(),
        request.uri().to_string(),
        request
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap_or(""))),
        SignableBody::Bytes(body),
    )
    .map_err(|e| CreateMountSessionError::Http(e.to_string()))?;

    let (signing_instructions, _signature) = sign(signable_request, &signing_params)
        .map_err(|e| CreateMountSessionError::Http(e.to_string()))?
        .into_parts();

    // Apply signing headers to the request
    signing_instructions.apply_to_request_http1x(&mut request);

    // Send HTTPS request
    let https = HttpsConnectorBuilder::new()
        .with_native_roots()
        .map_err(|e| CreateMountSessionError::Http(e.to_string()))?
        .https_only()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build(https);

    let response = tokio::time::timeout(Duration::from_secs(5), client.request(request))
        .await
        .map_err(|e| CreateMountSessionError::Http(e.to_string()))?
        .map_err(|e| CreateMountSessionError::Http(e.to_string()))?;

    read_mount_session_response(response).await
}

/// Turns a CreateMountSession HTTP response into the parsed response or an error. The
/// error type travels in a header and the body is needed by both branches, so both are
/// taken before the status decides which branch runs. Generic over the body so it can be
/// read without a connection.
async fn read_mount_session_response<B>(
    response: Response<B>,
) -> Result<CreateMountSessionResponse, CreateMountSessionError>
where
    B: hyper::body::Body,
    B::Error: fmt::Display,
{
    let status = response.status();
    let error_type = response
        .headers()
        .get("x-amzn-errortype")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let response_bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|e| CreateMountSessionError::Http(e.to_string()))?
        .to_bytes();

    // The success body carries mount tokens (credential material), so it is
    // never logged; error bodies (non-200) are token-free and surface below.
    debug!(
        "CreateMountSession response status={} bytes={}",
        status,
        response_bytes.len()
    );

    if status != StatusCode::OK {
        let body = String::from_utf8_lossy(&response_bytes).to_string();
        return Err(api_error(status, error_type.as_deref(), body));
    }

    serde_json::from_slice(&response_bytes)
        .map_err(|e| CreateMountSessionError::Parse(e.to_string()))
}

/// Maps a non-200 CreateMountSession response to an error. `AccessDenied` fails the mount;
/// `ApiError` is retried.
fn api_error(
    status: StatusCode,
    error_type: Option<&str>,
    body: String,
) -> CreateMountSessionError {
    let name = error_name(error_type);
    if is_access_denied(status, name) {
        CreateMountSessionError::AccessDenied(body)
    } else {
        CreateMountSessionError::ApiError {
            status: status.as_u16(),
            body,
        }
    }
}

/// 401 and 403 from CMS, except errors that new credentials, credential propagation or a
/// correct clock can fix. A response without an error type did not come from CMS, e.g. from a
/// load balancer or proxy in between, so it is retried.
fn is_access_denied(status: StatusCode, name: Option<&str>) -> bool {
    let retryable = matches!(
        name,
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
    matches!(status.as_u16(), 401 | 403) && name.is_some() && !retryable
}

/// The error name from an `x-amzn-ErrorType` header, e.g. `AccessDeniedException` from
/// `AccessDeniedException:http://example.com/doc/` or `example.namespace#AccessDeniedException`.
fn error_name(error_type: Option<&str>) -> Option<&str> {
    error_type
        .and_then(|error_type| error_type.split(':').next())
        .and_then(|error_type| error_type.rsplit('#').next())
        .filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::sni::tests::token_with_id;

    const SUCCESS_BODY: &str = r#"{
        "FileSystemId": "fs-12341234",
        "Endpoints": [
            {
                "AvailabilityZoneId": "use1-az1",
                "Ipv4Address": "10.0.0.1",
                "Port": 2049,
                "MountToken": "mount-token",
                "IssuedAt": 1700000000.0
            }
        ]
    }"#;

    fn response_with(status: u16, error_type: Option<&str>, body: &str) -> Response<Full<Bytes>> {
        let mut builder = Response::builder().status(status);
        if let Some(error_type) = error_type {
            builder = builder.header("x-amzn-errortype", error_type);
        }
        builder
            .body(Full::new(Bytes::from(body.to_owned())))
            .unwrap()
    }

    /// A 200 body is collected and parsed; the mount token reaches the caller.
    #[tokio::test]
    async fn test_read_response_parses_success_body() {
        let response = read_mount_session_response(response_with(200, None, SUCCESS_BODY))
            .await
            .expect("a 200 with a well-formed body should parse");

        assert_eq!(response.file_system_id, "fs-12341234");
        assert_eq!(response.endpoints.len(), 1);
        assert_eq!(response.endpoints[0].mount_token, "mount-token");
        assert_eq!(response.endpoints[0].port, 2049);
    }

    /// A 403 carrying a CMS error type fails the mount rather than being retried, and the
    /// body is carried into the error so the operator sees what the service said.
    #[tokio::test]
    async fn test_read_response_maps_403_with_error_type_to_access_denied() {
        let error = read_mount_session_response(response_with(
            403,
            Some("AccessDeniedException:http://example.com/doc/"),
            "not authorized",
        ))
        .await
        .expect_err("a 403 with an error type should not succeed");

        match error {
            CreateMountSessionError::AccessDenied(body) => assert_eq!(body, "not authorized"),
            other => panic!("expected AccessDenied, got {other:?}"),
        }
    }

    /// A 500 is retryable, so it maps to ApiError carrying the status and body.
    #[tokio::test]
    async fn test_read_response_maps_500_to_api_error() {
        let error = read_mount_session_response(response_with(500, None, "internal error"))
            .await
            .expect_err("a 500 should not succeed");

        match error {
            CreateMountSessionError::ApiError { status, body } => {
                assert_eq!(status, 500);
                assert_eq!(body, "internal error");
            }
            other => panic!("expected ApiError, got {other:?}"),
        }
    }

    /// A 200 whose body is not the expected shape is a parse failure, not a success.
    #[tokio::test]
    async fn test_read_response_maps_malformed_success_body_to_parse_error() {
        let error = read_mount_session_response(response_with(200, None, "{\"Unexpected\": 1}"))
            .await
            .expect_err("a 200 with the wrong body shape should not succeed");

        assert!(
            matches!(error, CreateMountSessionError::Parse(_)),
            "expected Parse, got {error:?}"
        );
    }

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
        let mut request = MountSessionRequest::from_proxy_config(
            &ProxyConfig::default(),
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
    fn test_build_efs_request_with_fs_id() {
        let (url, body, service) = build_efs_request(
            "https://elasticfilesystem.us-east-1.amazonaws.com",
            "fs-abc123",
            None,
            None,
        )
        .unwrap();
        assert_eq!(service, "elasticfilesystem");
        // Plain fs_id has no unsafe chars, encoding is a no-op
        assert!(url.contains("/file-systems/fs-abc123/mount-sessions"));
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["FileSystemId"], "fs-abc123");
        assert!(body_json.get("NetworkOrigin").is_none());
    }

    #[test]
    fn test_build_efs_request_with_arn() {
        let arn = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-abc123";
        let (url, body, _) = build_efs_request(
            "https://elasticfilesystem.us-east-1.amazonaws.com",
            arn,
            Some("use1-az1"),
            None,
        )
        .unwrap();
        // ARN colons and slashes are percent-encoded in URL path
        assert!(url.contains("/file-systems/arn%3Aaws%3Aelasticfilesystem%3Aus-east-1%3A123456789012%3Afile-system%2Ffs-abc123/mount-sessions"));
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["FileSystemId"], arn);
        assert_eq!(body_json["PreferredAvailabilityZoneId"], "use1-az1");
    }

    #[test]
    fn test_build_efs_request_with_network_origin() {
        let (_url, body, _) = build_efs_request(
            "https://elasticfilesystem.us-east-1.amazonaws.com",
            "fs-abc123",
            Some("use1-az1"),
            Some("AWS_NETWORK"),
        )
        .unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["NetworkOrigin"], "AWS_NETWORK");
        assert_eq!(body_json["PreferredAvailabilityZoneId"], "use1-az1");
    }

    #[test]
    fn test_build_efs_request_external_network_without_az() {
        let (_url, body, _) = build_efs_request(
            "https://elasticfilesystem.us-east-1.amazonaws.com",
            "fs-abc123",
            None,
            Some("EXTERNAL_NETWORK"),
        )
        .unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["NetworkOrigin"], "EXTERNAL_NETWORK");
        assert!(body_json.get("PreferredAvailabilityZoneId").is_none());
    }

    #[test]
    fn test_build_s3files_request_with_fs_id() {
        let (url, body, service) =
            build_s3files_request("https://s3files.us-east-1.api.aws", "fs-abc123", None, None)
                .unwrap();
        assert_eq!(service, "s3files");
        assert!(url.contains("/file-systems/fs-abc123/mount-sessions"));
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["fileSystemId"], "fs-abc123");
        assert!(body_json.get("networkOrigin").is_none());
    }

    #[test]
    fn test_build_s3files_request_with_arn() {
        let arn = "arn:aws:s3files:us-west-2:123456789012:file-system/fs-abc123";
        let (url, body, _) = build_s3files_request(
            "https://s3files.us-west-2.api.aws",
            arn,
            Some("usw2-az1"),
            None,
        )
        .unwrap();
        // ARN colons and slashes are percent-encoded in URL path
        assert!(url.contains("/file-systems/arn%3Aaws%3As3files%3Aus-west-2%3A123456789012%3Afile-system%2Ffs-abc123/mount-sessions"));
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["fileSystemId"], arn);
        assert_eq!(body_json["preferredAvailabilityZoneId"], "usw2-az1");
    }

    #[test]
    fn test_build_s3files_request_uses_camel_case_network_origin() {
        let (_url, body, _) = build_s3files_request(
            "https://s3files.us-east-1.api.aws",
            "fs-abc123",
            None,
            Some("EXTERNAL_NETWORK"),
        )
        .unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["networkOrigin"], "EXTERNAL_NETWORK");
        assert!(body_json.get("NetworkOrigin").is_none());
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
        for (status, name) in denied {
            assert!(is_access_denied(status, name), "{status} {name:?}");
        }

        let not_denied = [
            (StatusCode::FORBIDDEN, None),
            (StatusCode::UNAUTHORIZED, None),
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
        for (status, name) in not_denied {
            assert!(!is_access_denied(status, name), "{status} {name:?}");
        }
    }

    #[test]
    fn test_error_name() {
        assert_eq!(
            error_name(Some("AccessDeniedException:http://example.com/doc/")),
            Some("AccessDeniedException")
        );
        assert_eq!(
            error_name(Some("example.namespace#AccessDeniedException")),
            Some("AccessDeniedException")
        );
        assert_eq!(
            error_name(Some("FileSystemNotFound")),
            Some("FileSystemNotFound")
        );
        assert_eq!(
            error_name(Some("FileSystemNotFound:")),
            Some("FileSystemNotFound")
        );
        assert_eq!(error_name(Some(":")), None);
        assert_eq!(error_name(Some("")), None);
        assert_eq!(error_name(None), None);
    }

    #[test]
    fn test_api_error() {
        assert!(matches!(
            api_error(
                StatusCode::FORBIDDEN,
                Some("AccessDeniedException:http://example.com/doc/"),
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
}
