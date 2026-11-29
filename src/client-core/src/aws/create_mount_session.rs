//! Functions to call `CreateMountSession` API and construct endpoint urls.
//!
//! efs-utils supplies the target region and, for dev/test, an optional endpoint
//! override. Otherwise the endpoint is derived from the AWS SDK's endpoint rules
//! for `elasticfilesystem` and `s3files`, so that every partition and the FIPS
//! and dual-stack variants resolve correctly.

use aws_config::SdkConfig;
use aws_sdk_efs::config::endpoint::ResolveEndpoint as ResolveEfsEndpoint;
use aws_sdk_s3files::config::endpoint::ResolveEndpoint as ResolveS3FilesEndpoint;
use thiserror::Error;

use crate::config_parser::{EFS_SERVICE_TYPE, S3FILES_SERVICE_TYPE};

/// Endpoint variant selectors, resolved by `aws-config` from the standard AWS
/// configuration chain (`AWS_USE_FIPS_ENDPOINT` / `use_fips_endpoint` and
/// `AWS_USE_DUALSTACK_ENDPOINT` / `use_dualstack_endpoint`). `use_fips` is also
/// forced on by the efs-utils `fips_mode_enabled` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndpointOptions {
    /// Resolve the FIPS endpoint (`*-fips.*`).
    pub use_fips: bool,
    /// Resolve the dual-stack (IPv4 + IPv6) endpoint. Ignored for S3 Files,
    /// whose endpoints are dual-stack by construction.
    pub use_dual_stack: bool,
}

#[derive(Debug, Error)]
#[error("Failed to resolve {service} endpoint for region '{region}' (fips={use_fips}, dual_stack={use_dual_stack}): {message}")]
pub struct ResolveEndpointError {
    service: String,
    region: String,
    use_fips: bool,
    use_dual_stack: bool,
    message: String,
}

impl ResolveEndpointError {
    fn new(
        service: &str,
        region: &str,
        options: EndpointOptions,
        message: impl std::fmt::Display,
    ) -> Self {
        Self {
            service: service.to_string(),
            region: region.to_string(),
            use_fips: options.use_fips,
            use_dual_stack: options.use_dual_stack,
            message: message.to_string(),
        }
    }
}

/// Endpoint options taken from the resolved AWS configuration.
///
/// Dual-stack defaults to **on** so that IPv6-only hosts can reach the API at
/// all; the endpoint serves both A and AAAA records, so IPv4-only hosts are
/// unaffected. An explicit `AWS_USE_DUALSTACK_ENDPOINT` /
/// `use_dualstack_endpoint` setting always wins.
pub fn endpoint_options_from_sdk_config(sdk_config: &SdkConfig) -> EndpointOptions {
    EndpointOptions {
        use_fips: sdk_config.use_fips().unwrap_or(false),
        use_dual_stack: sdk_config.use_dual_stack().unwrap_or(true),
    }
}

/// Pick the base URL for `CreateMountSession`: an endpoint override from
/// efs-utils wins, otherwise the endpoint is resolved from the region.
pub async fn create_mount_session_endpoint(
    override_url: &str,
    service_type: &str,
    region: &str,
    options: EndpointOptions,
) -> Result<String, ResolveEndpointError> {
    if !override_url.is_empty() {
        return Ok(override_url.to_string());
    }
    resolve_create_mount_session_endpoint(service_type, region, options).await
}

/// Resolve the base URL to use for `CreateMountSession`, e.g.
/// `https://elasticfilesystem.us-east-1.amazonaws.com` or
/// `https://s3files.cn-north-1.api.amazonwebservices.com.cn`.
pub async fn resolve_create_mount_session_endpoint(
    service_type: &str,
    region: &str,
    options: EndpointOptions,
) -> Result<String, ResolveEndpointError> {
    if region.is_empty() {
        return Err(ResolveEndpointError::new(
            service_type,
            region,
            options,
            "no region configured",
        ));
    }

    if service_type == S3FILES_SERVICE_TYPE {
        resolve_s3files_endpoint(region, options).await
    } else {
        resolve_efs_endpoint(region, options).await
    }
}

async fn resolve_efs_endpoint(
    region: &str,
    options: EndpointOptions,
) -> Result<String, ResolveEndpointError> {
    let params = aws_sdk_efs::config::endpoint::Params::builder()
        .region(region.to_string())
        .use_fips(options.use_fips)
        .use_dual_stack(options.use_dual_stack)
        .build()
        .map_err(|e| ResolveEndpointError::new(EFS_SERVICE_TYPE, region, options, e))?;

    let endpoint = aws_sdk_efs::config::endpoint::DefaultResolver::new()
        .resolve_endpoint(&params)
        .await
        .map_err(|e| ResolveEndpointError::new(EFS_SERVICE_TYPE, region, options, e))?;

    Ok(endpoint.url().to_string())
}

async fn resolve_s3files_endpoint(
    region: &str,
    options: EndpointOptions,
) -> Result<String, ResolveEndpointError> {
    // The S3 Files endpoint rules have no dual-stack parameter - every endpoint
    // already uses the partition's dual-stack DNS suffix - so use_dual_stack is
    // intentionally not passed here.
    let params = aws_sdk_s3files::config::endpoint::Params::builder()
        .region(region.to_string())
        .use_fips(options.use_fips)
        .build()
        .map_err(|e| ResolveEndpointError::new(S3FILES_SERVICE_TYPE, region, options, e))?;

    let endpoint = aws_sdk_s3files::config::endpoint::DefaultResolver::new()
        .resolve_endpoint(&params)
        .await
        .map_err(|e| ResolveEndpointError::new(S3FILES_SERVICE_TYPE, region, options, e))?;

    Ok(endpoint.url().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EFS: &str = EFS_SERVICE_TYPE;

    fn fips() -> EndpointOptions {
        EndpointOptions {
            use_fips: true,
            use_dual_stack: false,
        }
    }

    fn dual_stack() -> EndpointOptions {
        EndpointOptions {
            use_fips: false,
            use_dual_stack: true,
        }
    }

    async fn resolve(service: &str, region: &str, options: EndpointOptions) -> String {
        resolve_create_mount_session_endpoint(service, region, options)
            .await
            .expect("endpoint should resolve")
    }

    #[tokio::test]
    async fn test_efs_commercial() {
        assert_eq!(
            resolve(EFS, "us-east-1", EndpointOptions::default()).await,
            "https://elasticfilesystem.us-east-1.amazonaws.com"
        );
    }

    #[tokio::test]
    async fn test_efs_non_commercial_partitions() {
        assert_eq!(
            resolve(EFS, "cn-north-1", EndpointOptions::default()).await,
            "https://elasticfilesystem.cn-north-1.amazonaws.com.cn"
        );
        assert_eq!(
            resolve(EFS, "us-gov-west-1", EndpointOptions::default()).await,
            "https://elasticfilesystem.us-gov-west-1.amazonaws.com"
        );
        assert_eq!(
            resolve(EFS, "us-iso-east-1", EndpointOptions::default()).await,
            "https://elasticfilesystem.us-iso-east-1.c2s.ic.gov"
        );
        assert_eq!(
            resolve(EFS, "eusc-de-east-1", EndpointOptions::default()).await,
            "https://elasticfilesystem.eusc-de-east-1.amazonaws.eu"
        );
    }

    #[tokio::test]
    async fn test_efs_fips() {
        assert_eq!(
            resolve(EFS, "us-east-1", fips()).await,
            "https://elasticfilesystem-fips.us-east-1.amazonaws.com"
        );
        assert_eq!(
            resolve(EFS, "us-gov-west-1", fips()).await,
            "https://elasticfilesystem-fips.us-gov-west-1.amazonaws.com"
        );
    }

    #[tokio::test]
    async fn test_efs_dual_stack_uses_short_host() {
        // The dual-stack EFS endpoint is `efs.*`, not `elasticfilesystem.*`.
        assert_eq!(
            resolve(EFS, "us-east-1", dual_stack()).await,
            "https://efs.us-east-1.api.aws"
        );
        assert_eq!(
            resolve(
                EFS,
                "us-east-1",
                EndpointOptions {
                    use_fips: true,
                    use_dual_stack: true,
                }
            )
            .await,
            "https://efs-fips.us-east-1.api.aws"
        );
    }

    #[tokio::test]
    async fn test_s3files_uses_dual_stack_suffix_in_every_partition() {
        assert_eq!(
            resolve(
                S3FILES_SERVICE_TYPE,
                "us-east-1",
                EndpointOptions::default()
            )
            .await,
            "https://s3files.us-east-1.api.aws"
        );
        assert_eq!(
            resolve(
                S3FILES_SERVICE_TYPE,
                "cn-north-1",
                EndpointOptions::default()
            )
            .await,
            "https://s3files.cn-north-1.api.amazonwebservices.com.cn"
        );
        assert_eq!(
            resolve(
                S3FILES_SERVICE_TYPE,
                "us-iso-east-1",
                EndpointOptions::default()
            )
            .await,
            "https://s3files.us-iso-east-1.api.aws.ic.gov"
        );
    }

    #[tokio::test]
    async fn test_s3files_fips() {
        assert_eq!(
            resolve(S3FILES_SERVICE_TYPE, "us-gov-west-1", fips()).await,
            "https://s3files-fips.us-gov-west-1.api.aws"
        );
    }

    #[tokio::test]
    async fn test_s3files_ignores_dual_stack_flag() {
        assert_eq!(
            resolve(S3FILES_SERVICE_TYPE, "us-east-1", dual_stack()).await,
            resolve(
                S3FILES_SERVICE_TYPE,
                "us-east-1",
                EndpointOptions::default()
            )
            .await
        );
    }

    #[tokio::test]
    async fn test_unset_service_type_resolves_as_efs() {
        assert_eq!(
            resolve("", "us-east-1", EndpointOptions::default()).await,
            "https://elasticfilesystem.us-east-1.amazonaws.com"
        );
    }

    #[tokio::test]
    async fn test_empty_region_is_an_error() {
        let err = resolve_create_mount_session_endpoint(EFS, "", EndpointOptions::default())
            .await
            .expect_err("empty region should not resolve");
        assert!(err.to_string().contains("no region configured"), "{}", err);
    }

    #[tokio::test]
    async fn test_override_wins_over_resolution() {
        let override_url = "https://elasticfilesystem.us-east-1.example.com";
        assert_eq!(
            create_mount_session_endpoint(
                override_url,
                EFS,
                "us-east-1",
                EndpointOptions {
                    use_fips: true,
                    use_dual_stack: true,
                }
            )
            .await
            .expect("override should be used as-is"),
            override_url
        );
    }

    #[tokio::test]
    async fn test_no_override_falls_back_to_resolution() {
        assert_eq!(
            create_mount_session_endpoint("", EFS, "us-west-2", EndpointOptions::default())
                .await
                .expect("endpoint should resolve"),
            "https://elasticfilesystem.us-west-2.amazonaws.com"
        );
    }

    #[test]
    fn test_dual_stack_defaults_on_when_unset() {
        let options = endpoint_options_from_sdk_config(&SdkConfig::builder().build());
        assert!(options.use_dual_stack);
        assert!(!options.use_fips);
    }

    #[test]
    fn test_explicit_dual_stack_setting_wins() {
        let disabled =
            endpoint_options_from_sdk_config(&SdkConfig::builder().use_dual_stack(false).build());
        assert!(!disabled.use_dual_stack);

        let enabled =
            endpoint_options_from_sdk_config(&SdkConfig::builder().use_dual_stack(true).build());
        assert!(enabled.use_dual_stack);
    }

    #[test]
    fn test_fips_setting_is_carried_through() {
        let options =
            endpoint_options_from_sdk_config(&SdkConfig::builder().use_fips(true).build());
        assert!(options.use_fips);
    }

    #[tokio::test]
    async fn test_default_efs_endpoint_is_dual_stack() {
        let options = endpoint_options_from_sdk_config(&SdkConfig::builder().build());
        assert_eq!(
            resolve_create_mount_session_endpoint(EFS, "us-east-1", options)
                .await
                .expect("endpoint should resolve"),
            "https://efs.us-east-1.api.aws"
        );
    }
}
