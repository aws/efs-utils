//! The handoff target on an endpoint in a build without the `endpoint` feature.
//! Config validation rejects `endpoint_mode = endpoint`; a config that skips validation
//! gets no targets, so the handoff is declined like one whose CreateMountSession failed.

use std::net::IpAddr;

use super::{CreateMountSessionFailure, ProxyHost};
use crate::connections::{ProxyStream, UpstreamTarget};

impl<S: ProxyStream> ProxyHost<S> {
    pub(super) async fn cached_targets(
        &self,
        _source_ip: Option<IpAddr>,
    ) -> Option<Vec<UpstreamTarget>> {
        None
    }

    pub(super) async fn created_targets(
        &self,
        _source_ip: Option<IpAddr>,
    ) -> Result<Vec<UpstreamTarget>, CreateMountSessionFailure> {
        Err(CreateMountSessionFailure::Failed(
            "endpoint_mode = endpoint needs the endpoint feature".into(),
        ))
    }
}
