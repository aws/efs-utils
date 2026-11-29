//! On-disk cache for the most recent `CreateMountSession` response.
//!
//! The cached endpoints let a reconnecting client reuse a mount session instead
//! of calling the API again, so the cache is shared by every client that mounts
//! through an endpoint.

use log::{debug, info, warn};
use std::path::Path;
use tokio::io::AsyncWriteExt;

use crate::aws::utils::CreateMountSessionResponse;

/// Persist the mount session response to disk using atomic write (write to temp, then rename).
/// This prevents partial reads if the process crashes mid-write.
pub async fn persist_mount_session(
    path: &Path,
    response: &CreateMountSessionResponse,
) -> std::io::Result<()> {
    let json = serde_json::to_string(response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let tmp_path = path.with_extension("tmp");
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .await?;
    file.write_all(json.as_bytes()).await?;
    file.write_all(b"\n").await?;
    file.flush().await?;
    drop(file);

    tokio::fs::rename(&tmp_path, path).await?;
    info!("Persisted mount session cache to {:?}", path);
    Ok(())
}

/// Load a previously persisted mount session response from disk.
/// Returns None if the file doesn't exist or cannot be parsed.
pub async fn load_cached_mount_session(path: &Path) -> Option<CreateMountSessionResponse> {
    match tokio::fs::read_to_string(path).await {
        Ok(contents) => match serde_json::from_str(&contents) {
            Ok(response) => {
                info!("Loaded cached mount session from {:?}", path);
                Some(response)
            }
            Err(e) => {
                warn!(
                    "Failed to parse cached mount session from {:?}: {}",
                    path, e
                );
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            debug!("No cached mount session found at {:?}", path);
            None
        }
        Err(e) => {
            warn!("Failed to read cached mount session from {:?}: {}", path, e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aws::utils::Endpoint;

    #[tokio::test]
    async fn test_persist_and_load_mount_session() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("mount_session_cache.json");

        let response = CreateMountSessionResponse {
            file_system_id: "fs-abc123".to_string(),
            preferred_availability_zone_id: Some("use1-az1".to_string()),
            endpoints: vec![Endpoint {
                availability_zone_id: "use1-az1".to_string(),
                ipv4_address: Some("10.0.0.1".to_string()),
                ipv6_address: None,
                port: 2049,
                mount_token: "token-xyz".to_string(),
                issued_at: 1234567890.0,
            }],
        };

        // Persist should succeed
        persist_mount_session(&cache_path, &response).await.unwrap();

        // File should exist and be readable
        assert!(cache_path.exists());

        // Load should return the same data
        let loaded = load_cached_mount_session(&cache_path).await.unwrap();
        assert_eq!(loaded.file_system_id, "fs-abc123");
        assert_eq!(
            loaded.preferred_availability_zone_id.as_deref(),
            Some("use1-az1")
        );
        assert_eq!(loaded.endpoints.len(), 1);
        assert_eq!(
            loaded.endpoints[0].ipv4_address,
            Some("10.0.0.1".to_string())
        );
        assert_eq!(loaded.endpoints[0].port, 2049);
        assert_eq!(loaded.endpoints[0].mount_token, "token-xyz");
    }

    #[tokio::test]
    async fn test_load_cached_mount_session_file_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("nonexistent.json");

        let result = load_cached_mount_session(&cache_path).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_load_cached_mount_session_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("invalid.json");
        tokio::fs::write(&cache_path, "not valid json")
            .await
            .unwrap();

        let result = load_cached_mount_session(&cache_path).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_persist_mount_session_atomic_no_partial_file() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("mount_session_cache.json");
        let tmp_path = cache_path.with_extension("tmp");

        let response = CreateMountSessionResponse {
            file_system_id: "fs-def456".to_string(),
            preferred_availability_zone_id: Some("use1-az2".to_string()),
            endpoints: vec![Endpoint {
                availability_zone_id: "use1-az2".to_string(),
                ipv4_address: Some("10.0.0.2".to_string()),
                ipv6_address: None,
                port: 2049,
                mount_token: "token-abc".to_string(),
                issued_at: 9876543210.0,
            }],
        };

        persist_mount_session(&cache_path, &response).await.unwrap();

        // Temp file should not remain after successful persist
        assert!(!tmp_path.exists());
        // Final file should exist
        assert!(cache_path.exists());
    }

    #[tokio::test]
    async fn test_persist_mount_session_overwrites_existing() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("mount_session_cache.json");

        let response1 = CreateMountSessionResponse {
            file_system_id: "fs-first".to_string(),
            preferred_availability_zone_id: Some("use1-az1".to_string()),
            endpoints: vec![Endpoint {
                availability_zone_id: "use1-az1".to_string(),
                ipv4_address: Some("10.0.0.1".to_string()),
                ipv6_address: None,
                port: 2049,
                mount_token: "token-1".to_string(),
                issued_at: 1000.0,
            }],
        };

        let response2 = CreateMountSessionResponse {
            file_system_id: "fs-second".to_string(),
            preferred_availability_zone_id: Some("use1-az2".to_string()),
            endpoints: vec![Endpoint {
                availability_zone_id: "use1-az2".to_string(),
                ipv4_address: Some("10.0.0.2".to_string()),
                ipv6_address: None,
                port: 2050,
                mount_token: "token-2".to_string(),
                issued_at: 2000.0,
            }],
        };

        persist_mount_session(&cache_path, &response1)
            .await
            .unwrap();
        persist_mount_session(&cache_path, &response2)
            .await
            .unwrap();

        let loaded = load_cached_mount_session(&cache_path).await.unwrap();
        assert_eq!(loaded.file_system_id, "fs-second");
        assert_eq!(loaded.endpoints[0].port, 2050);
    }
}
