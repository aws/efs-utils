# v4.0.2
- Fix efs-proxy reconnects when loopback traffic is NATed
- Keep renewing the TLS certificate of IAM mounts after a failed efs-proxy config reload
- Fix an efs-proxy stack overflow on large directories with S3 Files read bypass
- Fix TLS mounts on mountpoints with spaces or a leading dash

# v4.0.1
- Add Debian 12 and 13 to supported distributions
- Keep a TLS mount's port reserved while efs-proxy restarts
- Remove stale TLS certificate files on renewal

# v4.0.0
- Add endpoint mounts: mount EFS and S3 Files without a mount target, with the tls and iam mount options
- Add connection_mode to pick mount targets, endpoints, or auto (mount target first, then endpoint), and endpoint_ip_address_family to pick IPv4 or IPv6 for endpoint mounts
- Make efs-proxy reconnects more resilient, with backoff, jitter and dead-peer detection
- Fix web identity credential expiry parsing and the macOS FIPS library lookup

