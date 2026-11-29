# v4.0.0
- Add endpoint mounts: mount EFS and S3 Files without a mount target, with the tls and iam mount options
- Add connection_mode to pick mount targets, endpoints, or auto (mount target first, then endpoint), and endpoint_ip_address_family to pick IPv4 or IPv6 for endpoint mounts
- Make efs-proxy reconnects more resilient, with backoff, jitter and dead-peer detection
- Fix web identity credential expiry parsing and the macOS FIPS library lookup

