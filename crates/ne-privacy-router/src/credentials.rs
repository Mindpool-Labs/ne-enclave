// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Host-side egress credential rewriting.
//!
//! A workspace never holds the real credential. It sends an opaque
//! placeholder token in a configured header. The proxy replaces the
//! placeholder with the secret only when the request targets an exact
//! `(host, port)` on that rule's allowlist. Every other case fails closed:
//!
//! - the placeholder appears on a destination outside the allowlist: 403;
//! - the configured header appears more than once and one copy carries
//!   the placeholder (smuggling defense): 403;
//! - two rules would rewrite the same header in one request: 403;
//! - the rewritten value is not a valid header value: 403.
//!
//! Every rule reads the inbound headers, never the output of an earlier
//! rule, so a secret written by one rule is never scanned by another.
//!
//! Secrets come from a host-only environment variable or file and are
//! loaded once at startup. [`CredentialRule`] redacts its secret in
//! `Debug` output, and the type does not implement `Serialize`, so the
//! secret cannot reach an audit line through this crate.

use std::fmt;
use std::path::PathBuf;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use thiserror::Error;

use crate::host::{self, Authority};

const REDACTED: &str = "[REDACTED]";

/// Header names a credential rule may not name. They carry routing or
/// message framing, and a rewrite there would change how the request is
/// delivered rather than who it authenticates as.
const FORBIDDEN_HEADER_NAMES: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
];

/// Secret bytes held by a [`CredentialRule`]. Its `Debug` output never
/// shows the value.
#[derive(Clone, PartialEq, Eq)]
struct SecretValue(String);

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// One egress credential rewrite rule, validated and ready for use.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialRule {
    /// Operator-chosen rule name. Safe to log and to place in audit lines.
    pub name: String,
    /// Header whose value may carry the placeholder. Matched case-insensitively.
    header_name: HeaderName,
    /// Opaque token the workspace sends in place of the secret.
    placeholder: String,
    /// Exact `(host, port)` destinations that may receive the secret.
    allowed_hosts: Vec<Authority>,
    /// Real credential. Never logged, never serialized.
    secret_value: SecretValue,
}

impl fmt::Debug for CredentialRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRule")
            .field("name", &self.name)
            .field("header_name", &self.header_name.as_str())
            .field("placeholder", &REDACTED)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("secret_value", &REDACTED)
            .finish()
    }
}

impl CredentialRule {
    /// Return true when `authority` (already normalized) is on the allowlist.
    /// Host and port must both match exactly.
    fn allows(&self, authority: &Authority) -> bool {
        self.allowed_hosts.contains(authority)
    }
}

/// Where the secret for a rule is read from. Exactly one field is set.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSourceConfig {
    /// Name of a host environment variable that holds the secret.
    #[serde(default)]
    pub env: Option<String>,
    /// Path to a file whose contents are the secret. One trailing newline is removed.
    #[serde(default)]
    pub file: Option<PathBuf>,
}

/// One `credentials:` entry as written in the policy YAML.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRuleConfig {
    /// Operator-chosen rule name. Must be unique.
    pub name: String,
    /// Header that carries the placeholder, for example `authorization`.
    pub header_name: String,
    /// Exact placeholder token the workspace sends.
    pub placeholder: String,
    /// Destinations allowed to receive the secret, as `host` or `host:port`.
    /// An omitted port means 80. Wildcards are rejected.
    pub allowed_hosts: Vec<String>,
    /// Where the secret is loaded from.
    pub secret: SecretSourceConfig,
}

impl fmt::Debug for CredentialRuleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialRuleConfig")
            .field("name", &self.name)
            .field("header_name", &self.header_name)
            .field("placeholder", &REDACTED)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("secret", &self.secret)
            .finish()
    }
}

/// Failure to build a credential rule from its configuration.
///
/// Messages name the rule and the field only. They never include a
/// secret, a placeholder, or the contents of a secret file.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CredentialConfigError {
    /// Two rules share a name.
    #[error("credential rule name {0:?} is used more than once")]
    DuplicateName(String),
    /// The rule name is empty.
    #[error("credential rule name must not be empty")]
    EmptyName,
    /// The header name is not a valid HTTP header name.
    #[error("credential rule {rule:?}: header_name is not a valid HTTP header name")]
    InvalidHeaderName {
        /// Rule that failed.
        rule: String,
    },
    /// The header name is a routing or framing header that a rule may not rewrite.
    #[error("credential rule {rule:?}: header_name names a routing or framing header")]
    ForbiddenHeaderName {
        /// Rule that failed.
        rule: String,
    },
    /// The placeholder is empty or contains whitespace or control characters.
    #[error("credential rule {rule:?}: placeholder must be non-empty and contain no whitespace")]
    InvalidPlaceholder {
        /// Rule that failed.
        rule: String,
    },
    /// The placeholder is equal to, or contains, or is contained in, another
    /// placeholder for the same header name.
    #[error(
        "credential rule {rule:?}: placeholder overlaps another rule's placeholder on the same header"
    )]
    OverlappingPlaceholder {
        /// Rule that failed.
        rule: String,
    },
    /// The allowlist is empty.
    #[error("credential rule {rule:?}: allowed_hosts must list at least one host")]
    NoAllowedHosts {
        /// Rule that failed.
        rule: String,
    },
    /// An allowlist entry is not an exact hostname with an optional port.
    #[error("credential rule {rule:?}: allowed_hosts entry is not an exact host or host:port")]
    InvalidAllowedHost {
        /// Rule that failed.
        rule: String,
    },
    /// Both or neither of `secret.env` and `secret.file` are set.
    #[error("credential rule {rule:?}: set exactly one of secret.env or secret.file")]
    AmbiguousSecretSource {
        /// Rule that failed.
        rule: String,
    },
    /// The named environment variable is unset or not valid Unicode.
    #[error("credential rule {rule:?}: environment variable {var} is unset or not valid Unicode")]
    EnvUnavailable {
        /// Rule that failed.
        rule: String,
        /// Name of the environment variable (not its value).
        var: String,
    },
    /// The secret file could not be read.
    #[error("credential rule {rule:?}: cannot read secret file {path}")]
    SecretFileUnreadable {
        /// Rule that failed.
        rule: String,
        /// Path of the secret file.
        path: String,
    },
    /// The secret is empty or cannot be sent as a header value.
    #[error("credential rule {rule:?}: secret is empty or not a valid header value")]
    InvalidSecret {
        /// Rule that failed.
        rule: String,
    },
}

/// Validate config entries and load their secrets.
///
/// Fails on the first invalid entry. Secret sources are read here, once.
pub fn build_rules(
    configs: &[CredentialRuleConfig],
) -> Result<Vec<CredentialRule>, CredentialConfigError> {
    let mut rules: Vec<CredentialRule> = Vec::with_capacity(configs.len());
    for cfg in configs {
        if cfg.name.is_empty() {
            return Err(CredentialConfigError::EmptyName);
        }
        if rules.iter().any(|r| r.name == cfg.name) {
            return Err(CredentialConfigError::DuplicateName(cfg.name.clone()));
        }
        let rule = cfg.name.as_str();

        let header_name = HeaderName::from_bytes(cfg.header_name.to_ascii_lowercase().as_bytes())
            .map_err(|_| CredentialConfigError::InvalidHeaderName {
            rule: rule.to_string(),
        })?;
        if FORBIDDEN_HEADER_NAMES.contains(&header_name.as_str()) {
            return Err(CredentialConfigError::ForbiddenHeaderName {
                rule: rule.to_string(),
            });
        }

        if cfg.placeholder.is_empty()
            || cfg
                .placeholder
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(CredentialConfigError::InvalidPlaceholder {
                rule: rule.to_string(),
            });
        }
        if rules.iter().any(|r| {
            r.header_name == header_name
                && (r.placeholder.contains(&cfg.placeholder)
                    || cfg.placeholder.contains(&r.placeholder))
        }) {
            return Err(CredentialConfigError::OverlappingPlaceholder {
                rule: rule.to_string(),
            });
        }

        if cfg.allowed_hosts.is_empty() {
            return Err(CredentialConfigError::NoAllowedHosts {
                rule: rule.to_string(),
            });
        }
        let mut allowed_hosts: Vec<Authority> = Vec::with_capacity(cfg.allowed_hosts.len());
        for entry in &cfg.allowed_hosts {
            let authority =
                host::authority(entry).map_err(|_| CredentialConfigError::InvalidAllowedHost {
                    rule: rule.to_string(),
                })?;
            if !allowed_hosts.contains(&authority) {
                allowed_hosts.push(authority);
            }
        }

        let secret = load_secret(rule, &cfg.secret)?;
        if HeaderValue::from_str(&secret).is_err() {
            return Err(CredentialConfigError::InvalidSecret {
                rule: rule.to_string(),
            });
        }

        rules.push(CredentialRule {
            name: cfg.name.clone(),
            header_name,
            placeholder: cfg.placeholder.clone(),
            allowed_hosts,
            secret_value: SecretValue(secret),
        });
    }
    Ok(rules)
}

fn load_secret(rule: &str, source: &SecretSourceConfig) -> Result<String, CredentialConfigError> {
    let secret = match (&source.env, &source.file) {
        (Some(var), None) => {
            std::env::var(var).map_err(|_| CredentialConfigError::EnvUnavailable {
                rule: rule.to_string(),
                var: var.clone(),
            })?
        }
        (None, Some(path)) => {
            let raw = std::fs::read_to_string(path).map_err(|_| {
                CredentialConfigError::SecretFileUnreadable {
                    rule: rule.to_string(),
                    path: path.display().to_string(),
                }
            })?;
            raw.strip_suffix('\n').map_or_else(
                || raw.clone(),
                |s| s.strip_suffix('\r').unwrap_or(s).to_string(),
            )
        }
        _ => {
            return Err(CredentialConfigError::AmbiguousSecretSource {
                rule: rule.to_string(),
            });
        }
    };
    if secret.is_empty() {
        return Err(CredentialConfigError::InvalidSecret {
            rule: rule.to_string(),
        });
    }
    Ok(secret)
}

/// Why a request was refused by the credential gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialDenial {
    /// The configured header appears more than once and one copy carries the placeholder.
    DuplicateHeader,
    /// The placeholder was sent to a destination that is not on the rule's allowlist.
    HostNotAllowed,
    /// Two rules would rewrite the same header in one request.
    ConflictingRules,
    /// The rewritten header value could not be built.
    InvalidRewrite,
}

impl CredentialDenial {
    /// Stable `snake_case` reason for logs. Carries no secret or placeholder.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::DuplicateHeader => "duplicate_header",
            Self::HostNotAllowed => "host_not_allowed",
            Self::ConflictingRules => "conflicting_rules",
            Self::InvalidRewrite => "invalid_rewrite",
        }
    }
}

/// Result of running the credential gate over one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialOutcome {
    /// No placeholder was present. Headers are unchanged.
    NoMatch,
    /// One or more placeholders were replaced. Holds the rule names used.
    Rewritten {
        /// Names of the rules that rewrote a header, in rule order.
        rules: Vec<String>,
    },
    /// The request must not be forwarded. Headers are unchanged.
    Denied {
        /// Rule that refused the request.
        rule: String,
        /// Why it was refused.
        reason: CredentialDenial,
    },
}

/// Replacements computed for one request, not yet written to its headers.
struct Plan {
    rules: Vec<String>,
    replacements: Vec<(HeaderName, HeaderValue)>,
}

/// Ordered set of credential rules applied to every proxied request.
#[derive(Debug, Clone, Default)]
pub struct CredentialGate {
    rules: Vec<CredentialRule>,
}

impl CredentialGate {
    /// Build a gate from validated rules.
    #[must_use]
    pub fn new(rules: Vec<CredentialRule>) -> Self {
        Self { rules }
    }

    /// Return true when no rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Apply every rule to `headers` for a request to `authority`.
    ///
    /// `authority` must come from the strict `Host:` parser. Every rule
    /// reads the headers as they arrived. The replacements are written only
    /// after all rules pass. On denial the headers are left unchanged and
    /// the caller must not forward the request.
    pub fn apply(&self, authority: &Authority, headers: &mut HeaderMap) -> CredentialOutcome {
        match self.plan(authority, headers) {
            Err(denied) => denied,
            Ok(plan) if plan.rules.is_empty() => CredentialOutcome::NoMatch,
            Ok(plan) => {
                for (name, value) in plan.replacements {
                    headers.insert(name, value);
                }
                CredentialOutcome::Rewritten { rules: plan.rules }
            }
        }
    }

    /// Compute the rewrites for one request without touching `inbound`.
    fn plan(&self, authority: &Authority, inbound: &HeaderMap) -> Result<Plan, CredentialOutcome> {
        let mut plan = Plan {
            rules: Vec::new(),
            replacements: Vec::new(),
        };

        for rule in &self.rules {
            let values: Vec<&HeaderValue> = inbound.get_all(&rule.header_name).iter().collect();
            let carries_placeholder = values
                .iter()
                .any(|v| contains_bytes(v.as_bytes(), rule.placeholder.as_bytes()));
            if !carries_placeholder {
                continue;
            }
            let denied = |reason| CredentialOutcome::Denied {
                rule: rule.name.clone(),
                reason,
            };
            if values.len() > 1 {
                return Err(denied(CredentialDenial::DuplicateHeader));
            }
            if !rule.allows(authority) {
                return Err(denied(CredentialDenial::HostNotAllowed));
            }
            if plan
                .replacements
                .iter()
                .any(|(name, _)| *name == rule.header_name)
            {
                return Err(denied(CredentialDenial::ConflictingRules));
            }
            let Some(original) = values.first() else {
                return Err(denied(CredentialDenial::InvalidRewrite));
            };
            let rewritten = replace_bytes(
                original.as_bytes(),
                rule.placeholder.as_bytes(),
                rule.secret_value.0.as_bytes(),
            );
            let Ok(mut new_value) = HeaderValue::from_bytes(&rewritten) else {
                return Err(denied(CredentialDenial::InvalidRewrite));
            };
            new_value.set_sensitive(true);
            plan.replacements
                .push((rule.header_name.clone(), new_value));
            plan.rules.push(rule.name.clone());
        }

        Ok(plan)
    }
}

/// Byte-substring test. `needle` must be non-empty (guaranteed at load).
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Replace every occurrence of `needle` in `haystack` with `replacement`.
fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::AUTHORIZATION;

    const PLACEHOLDER: &str = "ne-placeholder-openai-7f3a9c";
    const SECRET: &str = "sk-live-REAL-SECRET-value-42";

    fn auth(raw: &str) -> Authority {
        host::authority(raw).expect("valid authority")
    }

    fn config(name: &str, hosts: &[&str]) -> CredentialRuleConfig {
        CredentialRuleConfig {
            name: name.to_string(),
            header_name: "Authorization".to_string(),
            placeholder: PLACEHOLDER.to_string(),
            allowed_hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
            secret: SecretSourceConfig {
                env: None,
                file: Some(secret_file(SECRET)),
            },
        }
    }

    /// Write the secret to a unique temp file and return its path.
    ///
    /// Names come from a process-wide counter. A clock-based name can
    /// collide when parallel tests start in the same clock tick.
    fn secret_file(contents: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut p = std::env::temp_dir();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        p.push(format!(
            "ne-credentials-test-{}-{seq}.secret",
            std::process::id()
        ));
        std::fs::write(&p, contents).expect("write secret file");
        p
    }

    fn gate_for(hosts: &[&str]) -> CredentialGate {
        let rules = build_rules(&[config("openai", hosts)]).expect("valid rule");
        CredentialGate::new(rules)
    }

    fn bearer(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_str(token).expect("value"));
        h
    }

    #[test]
    fn allowed_host_rewrites_placeholder_to_secret() {
        let gate = gate_for(&["api.openai.com"]);
        let mut headers = bearer(&format!("Bearer {PLACEHOLDER}"));
        let outcome = gate.apply(&auth("api.openai.com"), &mut headers);

        assert_eq!(
            outcome,
            CredentialOutcome::Rewritten {
                rules: vec!["openai".to_string()]
            }
        );
        assert_eq!(
            headers
                .get(AUTHORIZATION)
                .expect("header")
                .to_str()
                .expect("ascii"),
            format!("Bearer {SECRET}"),
        );
    }

    #[test]
    fn rewritten_value_is_marked_sensitive() {
        let gate = gate_for(&["api.openai.com"]);
        let mut headers = bearer(PLACEHOLDER);
        gate.apply(&auth("api.openai.com"), &mut headers);
        assert!(headers.get(AUTHORIZATION).expect("header").is_sensitive());
    }

    #[test]
    fn disallowed_host_fails_closed_and_keeps_placeholder() {
        let gate = gate_for(&["api.openai.com"]);
        let mut headers = bearer(&format!("Bearer {PLACEHOLDER}"));
        let outcome = gate.apply(&auth("evil.example"), &mut headers);

        assert_eq!(
            outcome,
            CredentialOutcome::Denied {
                rule: "openai".to_string(),
                reason: CredentialDenial::HostNotAllowed,
            }
        );
        assert_eq!(
            headers
                .get(AUTHORIZATION)
                .expect("header")
                .to_str()
                .expect("ascii"),
            format!("Bearer {PLACEHOLDER}"),
            "denied request must not carry the secret",
        );
    }

    #[test]
    fn subdomain_of_allowed_host_is_not_allowed() {
        let gate = gate_for(&["openai.com"]);
        let mut headers = bearer(PLACEHOLDER);
        assert!(matches!(
            gate.apply(&auth("api.openai.com"), &mut headers),
            CredentialOutcome::Denied {
                reason: CredentialDenial::HostNotAllowed,
                ..
            }
        ));
    }

    #[test]
    fn port_mismatch_fails_closed() {
        let gate = gate_for(&["api.openai.com:443"]);
        let mut headers = bearer(PLACEHOLDER);
        assert_eq!(
            gate.apply(&auth("api.openai.com:8443"), &mut headers),
            CredentialOutcome::Denied {
                rule: "openai".to_string(),
                reason: CredentialDenial::HostNotAllowed,
            }
        );
        assert_eq!(
            headers.get(AUTHORIZATION).expect("header"),
            PLACEHOLDER,
            "port mismatch must keep the placeholder",
        );
    }

    #[test]
    fn same_host_on_other_ports_does_not_match_portless_or_8080_entry() {
        let gate = gate_for(&["api.example.com", "api.example.com:8080"]);
        let mut headers = bearer(PLACEHOLDER);
        assert!(matches!(
            gate.apply(&auth("api.example.com:9090"), &mut headers),
            CredentialOutcome::Denied {
                reason: CredentialDenial::HostNotAllowed,
                ..
            }
        ));
        assert!(matches!(
            gate.apply(&auth("api.example.com:443"), &mut headers),
            CredentialOutcome::Denied {
                reason: CredentialDenial::HostNotAllowed,
                ..
            }
        ));
    }

    #[test]
    fn omitted_port_matches_only_port_80() {
        let gate = gate_for(&["api.example.com"]);
        let mut headers = bearer(PLACEHOLDER);
        assert!(matches!(
            gate.apply(&auth("api.example.com:80"), &mut headers),
            CredentialOutcome::Rewritten { .. }
        ));
        let mut headers = bearer(PLACEHOLDER);
        assert!(matches!(
            gate.apply(&auth("api.example.com:8080"), &mut headers),
            CredentialOutcome::Denied { .. }
        ));
    }

    #[test]
    fn exact_host_and_port_match_succeeds() {
        let gate = gate_for(&["api.example.com:9090"]);
        let mut headers = bearer(PLACEHOLDER);
        assert!(matches!(
            gate.apply(&auth("API.example.com:9090"), &mut headers),
            CredentialOutcome::Rewritten { .. }
        ));
    }

    #[test]
    fn host_match_is_case_insensitive_via_parser() {
        let gate = gate_for(&["API.OpenAI.com"]);
        let mut headers = bearer(PLACEHOLDER);
        assert!(matches!(
            gate.apply(&auth("api.openai.COM"), &mut headers),
            CredentialOutcome::Rewritten { .. }
        ));
    }

    #[test]
    fn duplicate_header_carrying_placeholder_fails_closed() {
        let gate = gate_for(&["api.openai.com"]);
        let mut headers = HeaderMap::new();
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer clean"));
        headers.append(
            AUTHORIZATION,
            HeaderValue::from_str(PLACEHOLDER).expect("value"),
        );
        let outcome = gate.apply(&auth("api.openai.com"), &mut headers);

        assert_eq!(
            outcome,
            CredentialOutcome::Denied {
                rule: "openai".to_string(),
                reason: CredentialDenial::DuplicateHeader,
            }
        );
        assert_eq!(headers.get_all(AUTHORIZATION).iter().count(), 2);
    }

    #[test]
    fn duplicate_header_without_placeholder_is_left_alone() {
        let gate = gate_for(&["api.openai.com"]);
        let mut headers = HeaderMap::new();
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer a"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer b"));
        assert_eq!(
            gate.apply(&auth("api.openai.com"), &mut headers),
            CredentialOutcome::NoMatch
        );
    }

    #[test]
    fn header_name_match_is_case_insensitive() {
        let mut cfg = config("openai", &["api.openai.com"]);
        cfg.header_name = "X-API-KEY".to_string();
        let gate = CredentialGate::new(build_rules(&[cfg]).expect("rule"));
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_str(PLACEHOLDER).expect("v"));
        assert!(matches!(
            gate.apply(&auth("api.openai.com"), &mut headers),
            CredentialOutcome::Rewritten { .. }
        ));
    }

    #[test]
    fn request_without_placeholder_is_untouched() {
        let gate = gate_for(&["evil.example"]);
        let mut headers = bearer("Bearer something-else");
        assert_eq!(
            gate.apply(&auth("evil.example"), &mut headers),
            CredentialOutcome::NoMatch
        );
    }

    #[test]
    fn later_rule_does_not_inspect_secret_written_by_earlier_rule() {
        // Rule "first" writes the text of rule "second"'s placeholder into
        // the shared header. Rule "second" must not see that text, so it
        // does not match and nothing else is rewritten.
        const FIRST_PLACEHOLDER: &str = "ne-first-placeholder-aa11";
        const SECOND_PLACEHOLDER: &str = "ne-second-placeholder-bb22";
        let mut first = config("first", &["api.openai.com"]);
        first.header_name = "X-Shared".to_string();
        first.placeholder = FIRST_PLACEHOLDER.to_string();
        first.secret = SecretSourceConfig {
            env: None,
            file: Some(secret_file(SECOND_PLACEHOLDER)),
        };
        let mut second = config("second", &["api.openai.com"]);
        second.header_name = "X-Shared".to_string();
        second.placeholder = SECOND_PLACEHOLDER.to_string();
        let gate = CredentialGate::new(build_rules(&[first, second]).expect("rules"));

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-shared",
            HeaderValue::from_str(FIRST_PLACEHOLDER).expect("v"),
        );
        assert_eq!(
            gate.apply(&auth("api.openai.com"), &mut headers),
            CredentialOutcome::Rewritten {
                rules: vec!["first".to_string()]
            },
        );
        assert_eq!(
            headers.get("x-shared").expect("header"),
            SECOND_PLACEHOLDER,
            "second rule must not rewrite text written by the first rule",
        );
    }

    #[test]
    fn two_placeholders_in_one_header_are_denied_as_conflict() {
        const PA: &str = "ne-conflict-a-cc33";
        const PB: &str = "ne-conflict-b-dd44";
        let mut a = config("a", &["api.openai.com"]);
        a.header_name = "X-Shared".to_string();
        a.placeholder = PA.to_string();
        let mut b = config("b", &["api.openai.com"]);
        b.header_name = "X-Shared".to_string();
        b.placeholder = PB.to_string();
        let gate = CredentialGate::new(build_rules(&[a, b]).expect("rules"));

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-shared",
            HeaderValue::from_str(&format!("{PA} {PB}")).expect("v"),
        );
        let before = headers.clone();
        assert_eq!(
            gate.apply(&auth("api.openai.com"), &mut headers),
            CredentialOutcome::Denied {
                rule: "b".to_string(),
                reason: CredentialDenial::ConflictingRules,
            },
        );
        assert_eq!(headers, before, "denied request must keep its headers");
    }

    #[test]
    fn rejects_wildcard_allowlist_entry() {
        let err = build_rules(&[config("openai", &["*.openai.com"])]).unwrap_err();
        assert!(matches!(
            err,
            CredentialConfigError::InvalidAllowedHost { .. }
        ));
    }

    #[test]
    fn rejects_allowlist_entry_with_bad_port() {
        let err = build_rules(&[config("openai", &["api.openai.com:0"])]).unwrap_err();
        assert!(matches!(
            err,
            CredentialConfigError::InvalidAllowedHost { .. }
        ));
    }

    #[test]
    fn rejects_empty_allowlist() {
        let err = build_rules(&[config("openai", &[])]).unwrap_err();
        assert!(matches!(err, CredentialConfigError::NoAllowedHosts { .. }));
    }

    #[test]
    fn rejects_forbidden_header_names() {
        for name in FORBIDDEN_HEADER_NAMES {
            let mut cfg = config("openai", &["api.openai.com"]);
            cfg.header_name = (*name).to_string();
            let err = build_rules(&[cfg]).unwrap_err();
            assert!(
                matches!(err, CredentialConfigError::ForbiddenHeaderName { .. }),
                "{name} should be forbidden, got {err:?}",
            );
        }
    }

    #[test]
    fn rejects_overlapping_placeholders_on_same_header() {
        let mut a = config("a", &["api.openai.com"]);
        a.placeholder = "tok".to_string();
        let mut b = config("b", &["api.openai.com"]);
        b.placeholder = "tok-2".to_string();
        let err = build_rules(&[a.clone(), b.clone()]).unwrap_err();
        assert!(matches!(
            err,
            CredentialConfigError::OverlappingPlaceholder { .. }
        ));

        let err = build_rules(&[b, a]).unwrap_err();
        assert!(matches!(
            err,
            CredentialConfigError::OverlappingPlaceholder { .. }
        ));
    }

    #[test]
    fn equal_placeholders_on_same_header_are_rejected() {
        let mut a = config("a", &["api.openai.com"]);
        a.placeholder = "same-token".to_string();
        let mut b = config("b", &["api.openai.com"]);
        b.placeholder = "same-token".to_string();
        let err = build_rules(&[a, b]).unwrap_err();
        assert!(matches!(
            err,
            CredentialConfigError::OverlappingPlaceholder { .. }
        ));
    }

    #[test]
    fn overlapping_placeholders_on_different_headers_are_allowed() {
        let mut a = config("a", &["api.openai.com"]);
        a.placeholder = "tok".to_string();
        let mut b = config("b", &["api.openai.com"]);
        b.placeholder = "tok-2".to_string();
        b.header_name = "X-Other".to_string();
        assert!(build_rules(&[a, b]).is_ok());
    }

    #[test]
    fn rejects_placeholder_with_whitespace() {
        let mut cfg = config("openai", &["api.openai.com"]);
        cfg.placeholder = "has space".to_string();
        let err = build_rules(&[cfg]).unwrap_err();
        assert!(matches!(
            err,
            CredentialConfigError::InvalidPlaceholder { .. }
        ));
    }

    #[test]
    fn rejects_duplicate_rule_names() {
        let err = build_rules(&[
            config("openai", &["api.openai.com"]),
            config("openai", &["api.openai.com"]),
        ])
        .unwrap_err();
        assert_eq!(err, CredentialConfigError::DuplicateName("openai".into()));
    }

    #[test]
    fn rejects_ambiguous_secret_source() {
        let mut cfg = config("openai", &["api.openai.com"]);
        cfg.secret.env = Some("NE_TEST_UNUSED".to_string());
        let err = build_rules(&[cfg]).unwrap_err();
        assert!(matches!(
            err,
            CredentialConfigError::AmbiguousSecretSource { .. }
        ));
    }

    #[test]
    fn missing_env_var_names_variable_not_value() {
        let mut cfg = config("openai", &["api.openai.com"]);
        cfg.secret = SecretSourceConfig {
            env: Some("NE_TEST_DEFINITELY_UNSET_9f2e".to_string()),
            file: None,
        };
        let err = build_rules(&[cfg]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("NE_TEST_DEFINITELY_UNSET_9f2e"));
        assert!(!msg.contains(SECRET));
    }

    #[test]
    fn secret_file_trailing_newline_is_removed() {
        let mut cfg = config("openai", &["api.openai.com"]);
        cfg.secret.file = Some(secret_file(&format!("{SECRET}\n")));
        let rules = build_rules(&[cfg]).expect("rule");
        assert_eq!(rules[0].secret_value.0, SECRET);
    }

    #[test]
    fn empty_secret_file_is_rejected() {
        let mut cfg = config("openai", &["api.openai.com"]);
        cfg.secret.file = Some(secret_file("\n"));
        let err = build_rules(&[cfg]).unwrap_err();
        assert!(matches!(err, CredentialConfigError::InvalidSecret { .. }));
    }

    #[test]
    fn debug_output_redacts_secret() {
        let rules = build_rules(&[config("openai", &["api.openai.com"])]).expect("rule");
        let dbg = format!("{:?}", rules[0]);
        assert!(dbg.contains("secret_value: \"[REDACTED]\""), "{dbg}");
        assert!(!dbg.contains(SECRET), "secret leaked in Debug: {dbg}");
        assert!(
            !dbg.contains(PLACEHOLDER),
            "placeholder leaked in Debug: {dbg}"
        );

        let gate_dbg = format!("{:?}", CredentialGate::new(rules));
        assert!(
            !gate_dbg.contains(SECRET),
            "secret leaked via gate: {gate_dbg}"
        );
    }

    #[test]
    fn config_debug_redacts_placeholder() {
        let cfg = config("openai", &["api.openai.com"]);
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("placeholder: \"[REDACTED]\""), "{dbg}");
        assert!(
            !dbg.contains(PLACEHOLDER),
            "placeholder leaked in config Debug: {dbg}"
        );
    }

    #[test]
    fn denial_reasons_are_stable_and_carry_no_values() {
        for reason in [
            CredentialDenial::DuplicateHeader,
            CredentialDenial::HostNotAllowed,
            CredentialDenial::ConflictingRules,
            CredentialDenial::InvalidRewrite,
        ] {
            assert!(!reason.reason().contains(SECRET));
            assert!(!reason.reason().contains(PLACEHOLDER));
        }
    }

    #[test]
    fn replace_bytes_replaces_every_occurrence() {
        assert_eq!(
            replace_bytes(b"a-X-b-X", b"X", b"YY"),
            b"a-YY-b-YY".to_vec()
        );
        assert_eq!(replace_bytes(b"none", b"X", b"YY"), b"none".to_vec());
    }
}
