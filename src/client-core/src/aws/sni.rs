//! Server-name (SNI) construction and certificate hostname verification for
//! endpoint connections.
//!
//! Endpoint connections carry the mount token in the TLS server name, so the name
//! sent on the wire is unrelated to the name on the server's certificate. This
//! module builds that server name and supplies the verifier that compares
//! certificate names against the hostname the client actually expects. Both are
//! shared by every client that mounts in endpoint mode.

use log::warn;

/// Arbitrary well-formed fallback; see [`endpoint_sni_base_domain`].
pub const ENDPOINT_SNI_FALLBACK_BASE: &str = "efs.amazonaws.com";

/// Base domain appended after `.r0.` in the server name (SNI): `server_domain` with its first
/// label stripped. Only the token labels are meaningful — the base merely keeps the name
/// well-formed — so when `stunnel_check_cert_hostname = false` omits the expected hostname, any
/// fixed base works, for EFS and S3 Files alike.
pub fn endpoint_sni_base_domain(server_domain: &str) -> &str {
    let base = server_domain
        .split_once('.')
        .map(|(_, base)| base)
        .unwrap_or("");
    if base.is_empty() {
        ENDPOINT_SNI_FALLBACK_BASE
    } else {
        base
    }
}

/// Builds the SNI domain by splitting the token into DNS-compliant labels (≤ 63 chars each).
pub fn build_sni_domain(token: &str, base_domain: &str) -> String {
    let labels: Vec<&str> = token
        .as_bytes()
        .chunks(63)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!("{}.r0.{}", labels.join("."), base_domain)
}

/// Matches a certificate DNS name against the expected hostname with the rules
/// of s2n's default host verifier (`s2n_default_verify_host`): exact
/// case-insensitive match, or a single leftmost wildcard label per RFC 6125.
pub fn cert_name_matches_expected(cert_name: &str, expected: &str) -> bool {
    if cert_name.eq_ignore_ascii_case(expected) {
        return true;
    }
    if let Some(cert_suffix) = cert_name.strip_prefix("*.") {
        if let Some((_, expected_suffix)) = expected.split_once('.') {
            return cert_suffix.eq_ignore_ascii_case(expected_suffix);
        }
    }
    false
}

/// Verifies the server certificate for endpoint connections. The
/// server name we send carries the mount token, so s2n's default verification
/// (certificate names vs server name) can never succeed; compare against the
/// expected server hostname instead, as Mount Target mode does.
pub struct EndpointHostnameVerifier {
    pub expected_hostname: String,
}

impl s2n_tls::callbacks::VerifyHostNameCallback for EndpointHostnameVerifier {
    fn verify_host_name(&self, host_name: &str) -> bool {
        if cert_name_matches_expected(host_name, &self.expected_hostname) {
            return true;
        }
        // s2n tries each certificate name until one matches, so this WARN does
        // not necessarily mean the handshake failed.
        warn!(
            "event=tls_hostname_mismatch expected={} got={}",
            self.expected_hostname, host_name
        );
        false
    }
}

/// Byte offset of the connection trace id within the base32-decoded mount token.
const CONN_ID_OFFSET: usize = 2;
/// Length in bytes of the connection trace id (16 lowercase-hex chars).
const CONN_ID_LEN: usize = 8;

/// Derive the connection trace id from a mount token: a fixed slice of the
/// base32-decoded token, serialized as lowercase hex. Returns `None` for
/// malformed or truncated tokens.
pub fn conn_id_from_token(mount_token: &str) -> Option<String> {
    let bytes = data_encoding::BASE32_NOPAD_NOCASE
        .decode(mount_token.as_bytes())
        .ok()?;
    let end = CONN_ID_OFFSET + CONN_ID_LEN;
    if bytes.len() < end {
        return None;
    }
    let mut hex = String::with_capacity(CONN_ID_LEN * 2);
    for b in &bytes[CONN_ID_OFFSET..end] {
        hex.push_str(&format!("{:02x}", b));
    }
    Some(hex)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use s2n_tls::callbacks::VerifyHostNameCallback;

    #[test]
    fn test_build_sni_domain_short_token() {
        let token = "abcdefghij"; // 10 chars, fits in one label
        let domain = build_sni_domain(token, "efs.us-east-2.amazonaws.com");
        assert_eq!(domain, "abcdefghij.r0.efs.us-east-2.amazonaws.com");
    }

    #[test]
    fn test_build_sni_domain_exactly_63_chars() {
        let token = "a".repeat(63);
        let domain = build_sni_domain(&token, "efs.us-east-2.amazonaws.com");
        assert_eq!(
            domain,
            format!("{}.r0.efs.us-east-2.amazonaws.com", "a".repeat(63))
        );
    }

    #[test]
    fn test_build_sni_domain_splits_at_63() {
        let token = "a".repeat(64); // should split into 63 + 1
        let domain = build_sni_domain(&token, "efs.us-east-2.amazonaws.com");
        let labels: Vec<&str> = domain.split(".r0.").next().unwrap().split('.').collect();
        assert_eq!(labels.len(), 2);
        assert_eq!(labels[0].len(), 63);
        assert_eq!(labels[1].len(), 1);
    }

    #[test]
    fn test_build_sni_domain_long_token_all_labels_within_limit() {
        // Simulate a long token (~156 chars)
        let token = "a".repeat(63) + &"b".repeat(63) + &"c".repeat(30);
        let domain = build_sni_domain(&token, "efs.us-east-2.amazonaws.com");

        // Verify every label before r0 is ≤ 63 chars
        let sni_part = domain.split(".r0.").next().unwrap();
        for label in sni_part.split('.') {
            assert!(
                label.len() <= 63,
                "Label '{}' is {} chars, exceeds 63",
                label,
                label.len()
            );
        }

        // Verify total hostname ≤ 256
        assert!(
            domain.len() <= 256,
            "Total domain {} chars, exceeds 256",
            domain.len()
        );
    }

    #[test]
    fn test_endpoint_hostname_verifier_matching() {
        let verifier = EndpointHostnameVerifier {
            expected_hostname: "fs-12341234.efs.us-east-1.amazonaws.com".to_string(),
        };
        assert!(verifier.verify_host_name("fs-12341234.efs.us-east-1.amazonaws.com"));
    }

    #[test]
    fn test_endpoint_hostname_verifier_non_matching() {
        let verifier = EndpointHostnameVerifier {
            expected_hostname: "fs-12341234.efs.us-east-1.amazonaws.com".to_string(),
        };
        assert!(!verifier.verify_host_name("fs-99999999.efs.us-east-1.amazonaws.com"));
    }

    #[test]
    fn test_endpoint_hostname_verifier_wildcard_matching() {
        // A wildcard certificate must match the dns_name_format-derived expected
        // hostname, as it does in Mount Target mode via s2n's default verifier.
        let verifier = EndpointHostnameVerifier {
            expected_hostname: "fs-12341234.efs.us-east-1.amazonaws.com".to_string(),
        };
        assert!(verifier.verify_host_name("*.efs.us-east-1.amazonaws.com"));
    }

    #[test]
    fn test_endpoint_hostname_verifier_wildcard_matching_override_shape() {
        // An overridden dns_name_format yields a differently shaped expected
        // hostname, which must match that endpoint's certificate.
        let verifier = EndpointHostnameVerifier {
            expected_hostname: "fs-12341234.internal.efs.ap-southeast-2.amazonaws.com".to_string(),
        };
        assert!(verifier.verify_host_name("*.internal.efs.ap-southeast-2.amazonaws.com"));
    }

    #[test]
    fn test_cert_name_matches_expected_case_insensitive() {
        assert!(cert_name_matches_expected(
            "FS-12341234.EFS.US-EAST-1.AMAZONAWS.COM",
            "fs-12341234.efs.us-east-1.amazonaws.com"
        ));
        assert!(cert_name_matches_expected(
            "*.EFS.us-east-1.amazonaws.com",
            "fs-12341234.efs.US-EAST-1.amazonaws.com"
        ));
    }

    #[test]
    fn test_cert_name_matches_expected_wildcard_covers_exactly_one_label() {
        // *.amazonaws.com must not match a name two labels deeper (RFC 6125
        // single-label wildcard, same as s2n's default verifier).
        assert!(!cert_name_matches_expected(
            "*.amazonaws.com",
            "fs-12341234.efs.us-east-1.amazonaws.com"
        ));
        // A single-label expected name has nothing for the wildcard to cover.
        assert!(!cert_name_matches_expected("*.amazonaws.com", "localhost"));
    }

    #[test]
    fn test_cert_name_matches_expected_wrong_suffix() {
        assert!(!cert_name_matches_expected(
            "*.internal.efs.ap-southeast-2.amazonaws.com",
            "fs-12341234.efs.ap-southeast-2.amazonaws.com"
        ));
    }

    #[test]
    fn test_endpoint_sni_base_domain_derived_from_check_host() {
        assert_eq!(
            endpoint_sni_base_domain("fs-12341234.efs.us-east-2.amazonaws.com"),
            "efs.us-east-2.amazonaws.com"
        );
        // An overridden dns_name_format shape derives the same way.
        assert_eq!(
            endpoint_sni_base_domain("fs-12341234.internal.efs.ap-southeast-2.amazonaws.com"),
            "internal.efs.ap-southeast-2.amazonaws.com"
        );
    }

    #[test]
    fn test_endpoint_sni_base_domain_falls_back_when_check_host_absent() {
        // stunnel_check_cert_hostname = false omits the expected hostname; the
        // server name must still end in a well-formed base, not a trailing dot.
        assert_eq!(endpoint_sni_base_domain(""), ENDPOINT_SNI_FALLBACK_BASE);
        assert_eq!(
            build_sni_domain("abcdefghij", endpoint_sni_base_domain("")),
            "abcdefghij.r0.efs.amazonaws.com"
        );
    }

    /// Build a base32-encoded token whose connection trace id bytes are `id`.
    pub(crate) fn token_with_id(id: [u8; 8]) -> String {
        let mut raw = vec![0x01u8, 0x02u8];
        raw.extend_from_slice(&id);
        raw.extend_from_slice(&[0xAAu8; 36]);
        data_encoding::BASE32_NOPAD.encode(&raw)
    }

    #[test]
    fn test_conn_id_from_token_happy_path() {
        let token = token_with_id([0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18]);
        assert_eq!(
            conn_id_from_token(&token),
            Some("a1b2c3d4e5f60718".to_string())
        );
    }

    #[test]
    fn test_conn_id_is_16_lowercase_hex_chars() {
        let token = token_with_id([0xff, 0x00, 0x0a, 0x10, 0x20, 0x30, 0x40, 0x50]);
        let conn = conn_id_from_token(&token).unwrap();
        assert_eq!(conn.len(), 16);
        assert!(conn
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn test_conn_id_case_insensitive_base32() {
        let token = token_with_id([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        assert_eq!(
            conn_id_from_token(&token.to_lowercase()),
            Some("0123456789abcdef".to_string())
        );
    }

    #[test]
    fn test_conn_id_token_too_short_returns_none() {
        let short = data_encoding::BASE32_NOPAD.encode(&[1u8, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(conn_id_from_token(&short), None);
    }

    #[test]
    fn test_conn_id_invalid_base32_returns_none() {
        assert_eq!(conn_id_from_token("0189!!!!"), None);
        assert_eq!(conn_id_from_token(""), None);
    }
}
