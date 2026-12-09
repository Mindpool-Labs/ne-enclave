// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Egress privacy-router policy validation for isolated browser workspaces.
//!
//! Ensures that a browser workspace's host-side privacy router enforces active
//! PII redaction/blocking, strict non-local canonical `https://` allowlisted
//! origins, and TLS-only credential rewrite rules whose destinations are a
//! strict subset of the workspace's allowlisted origins.
//!
//! Note: Hostname syntax validation rejects loopback/local/internal names and
//! IPv4/numeric-IP literals. The outbound proxy transport must additionally
//! validate resolved IPv4/IPv6 addresses at connect time to prevent DNS
//! rebinding into private networks.

use thiserror::Error;

use crate::policy_loader::LoadedPolicy;

/// Maximum number of allowed `https://` origins permitted on one browser workspace policy.
pub const MAX_BROWSER_ALLOWED_ORIGINS: usize = 256;

/// Validation errors for browser workspace egress policies.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BrowserPolicyError {
    /// Allowed origin list was empty or exceeded [`MAX_BROWSER_ALLOWED_ORIGINS`].
    #[error("browser egress policy requires 1..=256 allowed https:// origins")]
    InvalidOriginCount,
    /// An allowed origin failed canonical `https://` DNS validation (never echoes raw input).
    #[error("browser egress origin at index {index} rejected: {reason}")]
    InvalidOrigin {
        /// Zero-based index of the rejected origin.
        index: usize,
        /// Fixed static rejection reason.
        reason: &'static str,
    },
    /// The PII policy must actively redact or block outbound sensitive data.
    #[error("browser egress PII policy must enforce redact or block mode")]
    WeakPiiEnforcement,
    /// A credential rewrite rule violated TLS-only or allowlist-subset constraints.
    #[error("browser egress credential rule {rule_index} rejected: {reason}")]
    UnsafeCredentialRule {
        /// Zero-based index of the rejected credential rule.
        rule_index: usize,
        /// Fixed static rejection reason.
        reason: &'static str,
    },
}

/// Validate that a loaded host-side privacy router policy is safe to attach to an
/// isolated browser workspace.
///
/// Enforces:
/// 1. `allowed_origins` contains `1..=256` canonical non-local `https://` DNS origins.
/// 2. `policy.pii.enforcement` is `"redact"` or `"block"`.
/// 3. Every `CredentialRule` in `policy.credentials` requires TLS (`require_tls = true`),
///    forbids cleartext `http://` entries, and only targets `(host, port)` destinations
///    explicitly listed in `allowed_origins`.
///
/// # Errors
/// Returns [`BrowserPolicyError`] if any invariant fails.
pub fn validate_browser_egress_policy(
    policy: &LoadedPolicy,
    allowed_origins: &[String],
) -> Result<(), BrowserPolicyError> {
    if allowed_origins.is_empty() || allowed_origins.len() > MAX_BROWSER_ALLOWED_ORIGINS {
        return Err(BrowserPolicyError::InvalidOriginCount);
    }
    let enforcement = policy.pii.enforcement.as_str();
    if enforcement != "redact" && enforcement != "block" {
        return Err(BrowserPolicyError::WeakPiiEnforcement);
    }

    let mut parsed_origins = Vec::with_capacity(allowed_origins.len());
    for (index, origin) in allowed_origins.iter().enumerate() {
        let Some((host, port)) = parse_strict_https_origin(origin) else {
            return Err(BrowserPolicyError::InvalidOrigin {
                index,
                reason: "must be a canonical non-local https:// DNS origin",
            });
        };
        parsed_origins.push((host.to_owned(), port));
    }

    for (rule_index, rule) in policy.credentials.iter().enumerate() {
        if let Err(reason) = rule.validate_for_browser_origins(&parsed_origins) {
            return Err(BrowserPolicyError::UnsafeCredentialRule { rule_index, reason });
        }
    }
    Ok(())
}

/// Parse a canonical non-local `https://host[:port]` origin (rejecting explicit `:443`,
/// single-label hosts, `.localhost`/`.local`/`.internal`/`.arpa`, and IPv4/numeric literals).
fn parse_strict_https_origin(origin: &str) -> Option<(&str, u16)> {
    if origin.len() > 128 || origin.contains('*') {
        return None;
    }
    let rest = origin.strip_prefix("https://")?;
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let port = if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.starts_with('0')
        {
            return None;
        }
        let parsed = port_str.parse::<u16>().ok()?;
        // Reject port 0 and non-canonical explicit :443.
        if parsed == 0 || parsed == 443 {
            return None;
        }
        parsed
    } else {
        443
    };

    if host.is_empty() || host.len() > 118 {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    // Require at least two DNS labels (blocks `localhost`, `metadata`, single-label intranet).
    if labels.len() < 2 {
        return None;
    }
    for &label in &labels {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return None;
        }
        let first_ok = lb
            .first()
            .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let last_ok = lb
            .last()
            .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !first_ok || !last_ok {
            return None;
        }
        if !lb
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    // Require a strictly alphabetic TLD (len >= 2) or punycode `xn--` TLD.
    // This rejects all decimal, octal, hexadecimal (`0x...`), and mixed-base IPv4 forms.
    let last = *labels.last()?;
    let valid_tld = (last.len() >= 2 && last.bytes().all(|b| b.is_ascii_lowercase()))
        || (last.len() > 4 && last.starts_with("xn--"));
    if !valid_tld {
        return None;
    }
    // Reject reserved local/private DNS suffixes.
    if matches!(last, "localhost" | "local" | "internal" | "arpa") {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PiiPolicy;
    use crate::credentials::{CredentialRuleConfig, SecretSourceConfig, build_rules};

    fn loaded_with_mode(mode: &str) -> LoadedPolicy {
        LoadedPolicy {
            pii: PiiPolicy {
                enforcement: mode.to_owned(),
                ..PiiPolicy::default()
            },
            credentials: Vec::new(),
            supply_chain: None,
        }
    }

    #[test]
    fn accepts_strict_https_origins_with_redact_or_block() {
        let policy = loaded_with_mode("redact");
        assert!(
            validate_browser_egress_policy(&policy, &["https://tickets.example.gov".into()])
                .is_ok()
        );
        let block_policy = loaded_with_mode("block");
        assert!(
            validate_browser_egress_policy(
                &block_policy,
                &["https://tickets.example.gov:8443".into()]
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_local_ipv4_explicit_443_and_excess_origins() {
        let redact = loaded_with_mode("redact");
        assert_eq!(
            validate_browser_egress_policy(&redact, &[]),
            Err(BrowserPolicyError::InvalidOriginCount)
        );
        for bad in [
            "https://localhost",
            "https://api.localhost",
            "https://127.0.0.1",
            "https://127.0.0.0x1",
            "https://0x7f.0x0.0x0.0x1",
            "https://169.254.169.254",
            "https://metadata.internal",
            "https://tickets.example.gov:443",
            "https://*.example.gov",
            "http://tickets.example.gov",
        ] {
            assert!(
                matches!(
                    validate_browser_egress_policy(&redact, &[bad.to_owned()]),
                    Err(BrowserPolicyError::InvalidOrigin { index: 0, .. })
                ),
                "expected rejection for {bad}"
            );
        }
        let too_many: Vec<String> = (0..=MAX_BROWSER_ALLOWED_ORIGINS)
            .map(|i| format!("https://host-{i}.example.gov"))
            .collect();
        assert_eq!(
            validate_browser_egress_policy(&redact, &too_many),
            Err(BrowserPolicyError::InvalidOriginCount)
        );
    }

    #[test]
    fn rejects_credential_rule_without_tls_or_outside_allowed_origins() {
        let secret_path = std::env::temp_dir().join(format!(
            "ne-browser-policy-test-{}.secret",
            std::process::id()
        ));
        std::fs::write(&secret_path, "secret-token").expect("write secret");

        let cfg = CredentialRuleConfig {
            name: "portal-api".to_owned(),
            header_name: "authorization".to_owned(),
            placeholder: "NE_PLACEHOLDER_1".to_owned(),
            allowed_hosts: vec!["https://other.example.gov".to_owned()],
            require_tls: true,
            secret: SecretSourceConfig {
                env: None,
                file: Some(secret_path.clone()),
            },
        };
        let rules = build_rules(&[cfg]).expect("load rules");
        let policy = LoadedPolicy {
            pii: PiiPolicy {
                enforcement: "redact".to_owned(),
                ..PiiPolicy::default()
            },
            credentials: rules,
            supply_chain: None,
        };
        // Destination outside allowed_origins fails closed.
        assert!(matches!(
            validate_browser_egress_policy(&policy, &["https://tickets.example.gov".into()]),
            Err(BrowserPolicyError::UnsafeCredentialRule { rule_index: 0, .. })
        ));
        // Matching destination succeeds.
        assert!(
            validate_browser_egress_policy(&policy, &["https://other.example.gov".into()]).is_ok()
        );

        // require_tls = false fails closed even when host matches.
        let insecure_cfg = CredentialRuleConfig {
            name: "portal-api".to_owned(),
            header_name: "authorization".to_owned(),
            placeholder: "NE_PLACEHOLDER_1".to_owned(),
            allowed_hosts: vec!["https://other.example.gov".to_owned()],
            require_tls: false,
            secret: SecretSourceConfig {
                env: None,
                file: Some(secret_path.clone()),
            },
        };
        let insecure_rules = build_rules(&[insecure_cfg]).expect("load rules");
        let insecure_policy = LoadedPolicy {
            pii: PiiPolicy {
                enforcement: "redact".to_owned(),
                ..PiiPolicy::default()
            },
            credentials: insecure_rules,
            supply_chain: None,
        };
        assert!(matches!(
            validate_browser_egress_policy(&insecure_policy, &["https://other.example.gov".into()]),
            Err(BrowserPolicyError::UnsafeCredentialRule { rule_index: 0, .. })
        ));
        let _ = std::fs::remove_file(&secret_path);
    }
}
