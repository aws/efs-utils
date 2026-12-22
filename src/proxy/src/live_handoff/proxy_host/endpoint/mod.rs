//! The handoff target on an endpoint: endpoints from CreateMountSession, which is persisted
//! to the mount session cache as a reconnect does, or from that cache when CreateMountSession fails.

use std::{net::IpAddr, path::Path};

use log::{info, warn};

use super::{CreateMountSessionFailure, ProxyHost};
use crate::{
    aws::{
        mount_session_cache::{load_cached_mount_session, persist_mount_session},
        utils::{
            create_mount_session, CreateMountSessionError, CreateMountSessionResponse,
            IpAddressFamily,
        },
    },
    connections::{ProxyStream, UpstreamTarget},
};

/// Endpoints to dial for the target: every endpoint not at `avoid`, in
/// the address family allowed.
pub fn endpoint_targets(
    session: &CreateMountSessionResponse,
    avoid: Option<IpAddr>,
    family: IpAddressFamily,
) -> Vec<UpstreamTarget> {
    let mut targets = Vec::new();
    for endpoint in &session.endpoints {
        let addrs = endpoint.socket_addrs();
        if avoid.is_some_and(|ip| addrs.iter().any(|a| a.ip() == ip)) {
            continue;
        }
        for addr in family.candidates(addrs) {
            targets.push(UpstreamTarget {
                remote_addr: addr.to_string(),
                mount_token: Some(endpoint.mount_token.clone()),
            });
        }
    }
    targets
}

impl<S: ProxyStream> ProxyHost<S> {
    fn family(&self) -> IpAddressFamily {
        IpAddressFamily::from_config(&self.config.nested_config.endpoint_ip_address_family)
    }

    /// Targets from the mount session cache, if it has any besides the source.
    pub(super) async fn cached_targets(
        &self,
        source_ip: Option<IpAddr>,
    ) -> Option<Vec<UpstreamTarget>> {
        let cache_path = &self.config.nested_config.mount_session_cache_path;
        if cache_path.is_empty() {
            return None;
        }
        let session = load_cached_mount_session(Path::new(cache_path)).await?;
        let targets = endpoint_targets(&session, source_ip, self.family());
        info!(
            "event=live_handoff_targets source=cache endpoints={} candidates={}",
            session.endpoints.len(),
            targets.len()
        );
        (!targets.is_empty()).then_some(targets)
    }

    /// Targets from a new mount session, which is persisted to the cache as a reconnect does.
    pub(super) async fn created_targets(
        &self,
        source_ip: Option<IpAddr>,
    ) -> Result<Vec<UpstreamTarget>, CreateMountSessionFailure> {
        let session = create_mount_session(&self.config).await.map_err(|e| {
            let why = format!("CreateMountSession failed: {e}");
            match e {
                CreateMountSessionError::AccessDenied(_) => CreateMountSessionFailure::Denied(why),
                _ => CreateMountSessionFailure::Failed(why),
            }
        })?;
        let cache_path = &self.config.nested_config.mount_session_cache_path;
        if !cache_path.is_empty() {
            if let Err(e) = persist_mount_session(Path::new(cache_path), &session).await {
                warn!("Failed to persist mount session cache: {}", e);
            }
        }
        let targets = endpoint_targets(&session, source_ip, self.family());
        info!(
            "event=live_handoff_targets source=create_mount_session endpoints={} candidates={}",
            session.endpoints.len(),
            targets.len()
        );
        Ok(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::utils::Endpoint;

    fn endpoint(v4: &str, v6: Option<&str>, token: &str) -> Endpoint {
        Endpoint {
            availability_zone_id: "use1-az1".into(),
            ipv4_address: Some(v4.into()),
            ipv6_address: v6.map(str::to_string),
            port: 443,
            mount_token: token.into(),
            issued_at: 0.0,
        }
    }

    #[test]
    fn endpoint_targets_skip_the_source_server() {
        let session = CreateMountSessionResponse {
            file_system_id: "fs-1".into(),
            preferred_availability_zone_id: None,
            endpoints: vec![
                endpoint("192.0.2.1", Some("2001:db8::1"), "a"),
                endpoint("192.0.2.2", None, "b"),
                endpoint("192.0.2.3", Some("2001:db8::3"), "c"),
            ],
        };
        // The source is matched by any of its addresses.
        let source: IpAddr = "2001:db8::1".parse().unwrap();
        let targets = endpoint_targets(&session, Some(source), IpAddressFamily::Ipv4);
        assert_eq!(
            targets,
            vec![
                UpstreamTarget {
                    remote_addr: "192.0.2.2:443".into(),
                    mount_token: Some("b".into())
                },
                UpstreamTarget {
                    remote_addr: "192.0.2.3:443".into(),
                    mount_token: Some("c".into())
                },
            ]
        );
        let all = endpoint_targets(&session, None, IpAddressFamily::Auto);
        assert_eq!(all.len(), 5);
        assert_eq!(all[0].remote_addr, "[2001:db8::1]:443");
    }
}
