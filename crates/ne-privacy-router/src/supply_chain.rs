// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Package-registry supply-chain gate for the egress proxy.
//!
//! Wraps the OpenShell supply-chain engine (`openshell-supply-chain`,
//! same SHA pin as `openshell-pii`). For each proxied request whose host
//! names a known package registry, the gate first checks that the path is
//! one the engine can classify. A request the engine cannot classify, or a
//! path with traversal or encoded-dot segments, fails closed. Otherwise the
//! engine runs the denylist, version-pin, and OSV vulnerability checks.
//! Requests to any other host pass through unchanged.
//!
//! The engine reports three outcomes:
//!
//! - `Allowed`: no rule matched.
//! - `Audited`: a rule matched in audit mode. The request is forwarded
//!   and the event is logged.
//! - `Denied`: a rule matched in enforce mode. The proxy returns 403.
//!
//! The OSV lookup is part of the engine. It runs whenever the request
//! names a version. In enforce mode an unreachable OSV service denies
//! the request (fail closed). The engine's license check is still a
//! placeholder upstream, so enforce mode refuses a `license_policy` that
//! lists any license instead of ignoring it.

use openshell_supply_chain::{
    Decision, SupplyChainEngine, SupplyChainPolicy, detect_registry_pattern,
};
use thiserror::Error;

/// Hosts that serve package registry traffic. A request to one of these
/// hosts must match a recognized registry path or it fails closed.
pub const KNOWN_REGISTRY_HOSTS: &[&str] = &[
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "proxy.golang.org",
    "repo1.maven.org",
    "repo.maven.apache.org",
    "api.nuget.org",
];

/// Reason recorded when a registry path contains traversal or encoded-dot
/// segments, or a double slash.
const REASON_UNSAFE_PATH: &str = "unsafe_registry_path";
/// Reason recorded when a registry host serves a path the engine cannot classify.
const REASON_UNRECOGNIZED_PATH: &str = "unrecognized_registry_path";

/// Why a supply-chain policy could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SupplyChainConfigError {
    /// `enforcement` is neither `audit` nor `enforce`. Any other value
    /// would silently behave as audit, so it is rejected.
    #[error("supply_chain.enforcement must be \"audit\" or \"enforce\", got {0:?}")]
    UnknownEnforcement(String),
    /// `license_policy` lists licenses, but the engine does not enforce
    /// them yet. Enforce mode refuses the policy instead of ignoring it.
    #[error(
        "supply_chain.license_policy is not enforced yet; remove its allowed and denied lists or use enforcement \"audit\""
    )]
    LicensePolicyNotEnforced,
}

/// Outcome of one registry request as seen by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryOutcome {
    /// No rule matched. Forwarded.
    Allowed,
    /// A rule matched in audit mode. Forwarded and logged.
    Audited,
    /// A rule matched in enforce mode. Must not be forwarded.
    Denied,
}

impl RegistryOutcome {
    /// Value for the `decision` field of an audit line. Uses the pinned
    /// vocabulary the supervisor relay reads (`allowed`, `audited`,
    /// `blocked`); a denied request is reported as `blocked`.
    #[must_use]
    pub const fn audit_decision(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Audited => "audited",
            Self::Denied => "blocked",
        }
    }
}

/// Evaluation of one package-registry request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryDecision {
    /// OSV ecosystem name, for example `npm` or `PyPI`.
    pub ecosystem: String,
    /// Package name as parsed from the request path. Empty when the path
    /// was not classified.
    pub package: String,
    /// Version as parsed from the request path. May be empty.
    pub version: String,
    /// What the proxy must do with the request.
    pub outcome: RegistryOutcome,
    /// Engine reason, or the gate reason for a path it could not classify.
    pub reason: Option<String>,
}

/// Validated supply-chain gate, ready to attach to the proxy state.
pub struct SupplyChainGate {
    engine: SupplyChainEngine,
    enforce: bool,
}

impl std::fmt::Debug for SupplyChainGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupplyChainGate").finish_non_exhaustive()
    }
}

impl SupplyChainGate {
    /// Validate `policy` and build the engine.
    pub fn new(policy: &SupplyChainPolicy) -> Result<Self, SupplyChainConfigError> {
        let enforce = match policy.enforcement.as_str() {
            "audit" => false,
            "enforce" => true,
            other => {
                return Err(SupplyChainConfigError::UnknownEnforcement(
                    other.to_string(),
                ));
            }
        };
        let license = &policy.license_policy;
        if enforce && (!license.allowed.is_empty() || !license.denied.is_empty()) {
            return Err(SupplyChainConfigError::LicensePolicyNotEnforced);
        }
        Ok(Self {
            engine: SupplyChainEngine::new(policy),
            enforce,
        })
    }

    /// Evaluate a request by its hostname and path.
    ///
    /// `hostname` must come from the strict `Host:` parser (lowercase,
    /// no port). `path` is the URI path only, without the query string.
    /// Returns `None` when the request does not target a known package
    /// registry host, or targets the registry root.
    pub async fn check(&self, hostname: &str, path: &str) -> Option<RegistryDecision> {
        if !is_known_registry_host(hostname) || is_root_path(path) {
            return None;
        }
        let clean = path_is_clean(path);
        let Some(matched) = detect_registry_pattern(hostname, path).filter(|_| clean) else {
            let reason = if clean {
                REASON_UNRECOGNIZED_PATH
            } else {
                REASON_UNSAFE_PATH
            };
            return Some(self.fail_closed(hostname, reason));
        };
        let result = self.engine.evaluate(&matched).await;
        let outcome = match result.decision {
            Decision::Allow => RegistryOutcome::Allowed,
            Decision::Audit => RegistryOutcome::Audited,
            Decision::Deny => RegistryOutcome::Denied,
        };
        Some(RegistryDecision {
            ecosystem: matched.ecosystem.to_string(),
            package: matched.package,
            version: matched.version,
            outcome,
            reason: result.denial_reason,
        })
    }

    /// Decision for a registry request the gate will not classify. Denied in
    /// enforce mode, audited in audit mode.
    fn fail_closed(&self, hostname: &str, reason: &str) -> RegistryDecision {
        RegistryDecision {
            ecosystem: registry_ecosystem(hostname).to_string(),
            package: String::new(),
            version: String::new(),
            outcome: if self.enforce {
                RegistryOutcome::Denied
            } else {
                RegistryOutcome::Audited
            },
            reason: Some(reason.to_string()),
        }
    }
}

/// Return true when `hostname` (lowercase, no port) is a known registry host.
#[must_use]
pub fn is_known_registry_host(hostname: &str) -> bool {
    KNOWN_REGISTRY_HOSTS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(hostname))
}

fn is_root_path(path: &str) -> bool {
    path.is_empty() || path == "/"
}

/// Reject traversal segments, encoded dots, and empty path segments.
fn path_is_clean(path: &str) -> bool {
    !(path.contains("..") || path.to_ascii_lowercase().contains("%2e") || path.contains("//"))
}

/// OSV ecosystem name for a known registry host. Used only when the path is
/// not classified, so the audit line still names the registry.
fn registry_ecosystem(hostname: &str) -> &'static str {
    match hostname {
        "registry.npmjs.org" => "npm",
        "pypi.org" | "files.pythonhosted.org" => "PyPI",
        "crates.io" | "static.crates.io" | "index.crates.io" => "crates.io",
        "proxy.golang.org" => "Go",
        "repo1.maven.org" | "repo.maven.apache.org" => "Maven",
        "api.nuget.org" => "NuGet",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_supply_chain::{DenylistEntry, LicensePolicy, VulnThresholds};

    fn policy(enforcement: &str, denylist: Vec<DenylistEntry>) -> SupplyChainPolicy {
        SupplyChainPolicy {
            enforcement: enforcement.to_string(),
            vulnerability_thresholds: VulnThresholds::default(),
            license_policy: LicensePolicy::default(),
            denylist,
            version_pinning: Vec::new(),
            osv_cache_ttl_hours: 1,
        }
    }

    fn denied(package: &str) -> DenylistEntry {
        DenylistEntry {
            package: package.to_string(),
            ecosystem: "npm".to_string(),
            reason: "incident".to_string(),
        }
    }

    fn with_license(enforcement: &str, allowed: &[&str], denied: &[&str]) -> SupplyChainPolicy {
        let mut p = policy(enforcement, Vec::new());
        p.license_policy = LicensePolicy {
            allowed: allowed.iter().map(|s| (*s).to_string()).collect(),
            denied: denied.iter().map(|s| (*s).to_string()).collect(),
        };
        p
    }

    #[test]
    fn rejects_unknown_enforcement_value() {
        let err = SupplyChainGate::new(&policy("enfroce", Vec::new())).unwrap_err();
        assert_eq!(
            err,
            SupplyChainConfigError::UnknownEnforcement("enfroce".to_string())
        );
    }

    #[test]
    fn accepts_audit_and_enforce() {
        assert!(SupplyChainGate::new(&policy("audit", Vec::new())).is_ok());
        assert!(SupplyChainGate::new(&policy("enforce", Vec::new())).is_ok());
    }

    #[test]
    fn enforce_mode_rejects_allowed_license_list() {
        let err = SupplyChainGate::new(&with_license("enforce", &["MIT"], &[])).unwrap_err();
        assert_eq!(err, SupplyChainConfigError::LicensePolicyNotEnforced);
    }

    #[test]
    fn enforce_mode_rejects_denied_license_list() {
        let err = SupplyChainGate::new(&with_license("enforce", &[], &["GPL-3.0"])).unwrap_err();
        assert_eq!(err, SupplyChainConfigError::LicensePolicyNotEnforced);
    }

    #[test]
    fn audit_mode_accepts_license_lists_without_enforcing_them() {
        assert!(SupplyChainGate::new(&with_license("audit", &["MIT"], &["GPL-3.0"])).is_ok());
    }

    #[test]
    fn enforce_mode_accepts_empty_license_policy() {
        assert!(SupplyChainGate::new(&with_license("enforce", &[], &[])).is_ok());
    }

    #[test]
    fn known_registry_hosts_are_recognized() {
        for host in KNOWN_REGISTRY_HOSTS {
            assert!(is_known_registry_host(host), "{host}");
        }
        assert!(is_known_registry_host("Registry.NPMJS.org"));
        assert!(!is_known_registry_host("api.example.com"));
        assert!(!is_known_registry_host("evil-pypi.org.example"));
    }

    #[test]
    fn path_safety_rules() {
        assert!(path_is_clean("/left-pad/-/left-pad-1.3.0.tgz"));
        assert!(!path_is_clean("/left-pad/../x"));
        assert!(!path_is_clean("/left-pad/%2e%2e/x"));
        assert!(!path_is_clean("/left-pad/%2E%2e/x"));
        assert!(!path_is_clean("//left-pad"));
        assert!(!path_is_clean("/left-pad//-/x.tgz"));
    }

    #[tokio::test]
    async fn non_registry_host_passes_through() {
        let gate = SupplyChainGate::new(&policy("enforce", vec![denied("left-pad")])).unwrap();
        assert!(gate.check("api.example.com", "/v1/x").await.is_none());
        assert!(gate.check("api.example.com", "/../../etc").await.is_none());
    }

    #[tokio::test]
    async fn registry_root_passes_through() {
        let gate = SupplyChainGate::new(&policy("enforce", Vec::new())).unwrap();
        assert!(gate.check("pypi.org", "/").await.is_none());
        assert!(gate.check("registry.npmjs.org", "").await.is_none());
    }

    #[tokio::test]
    async fn denylisted_package_is_denied_in_enforce_mode() {
        let gate = SupplyChainGate::new(&policy("enforce", vec![denied("left-pad")])).unwrap();
        let d = gate
            .check("registry.npmjs.org", "/left-pad/-/left-pad-1.3.0.tgz")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Denied);
        assert_eq!(d.ecosystem, "npm");
        assert_eq!(d.package, "left-pad");
        assert_eq!(d.version, "1.3.0");
        assert!(d.reason.is_some_and(|r| r.contains("denylisted")));
    }

    #[tokio::test]
    async fn denylisted_package_is_audited_in_audit_mode() {
        let gate = SupplyChainGate::new(&policy("audit", vec![denied("left-pad")])).unwrap();
        let d = gate
            .check("registry.npmjs.org", "/left-pad/-/left-pad-1.3.0.tgz")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Audited);
    }

    #[tokio::test]
    async fn denylist_match_is_case_insensitive_on_ecosystem() {
        let entry = DenylistEntry {
            package: "left-pad".to_string(),
            ecosystem: "NPM".to_string(),
            reason: "incident".to_string(),
        };
        let gate = SupplyChainGate::new(&policy("enforce", vec![entry])).unwrap();
        let d = gate
            .check("registry.npmjs.org", "/left-pad/-/left-pad-1.3.0.tgz")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Denied);
    }

    #[tokio::test]
    async fn unrecognized_path_on_known_host_fails_closed_in_enforce_mode() {
        let gate = SupplyChainGate::new(&policy("enforce", Vec::new())).unwrap();
        let d = gate
            .check("pypi.org", "/simple/requests/")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Denied);
        assert_eq!(d.ecosystem, "PyPI");
        assert_eq!(d.reason.as_deref(), Some(REASON_UNRECOGNIZED_PATH));
    }

    #[tokio::test]
    async fn unrecognized_path_on_known_host_is_audited_in_audit_mode() {
        let gate = SupplyChainGate::new(&policy("audit", Vec::new())).unwrap();
        let d = gate
            .check("repo1.maven.org", "/somewhere/else")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Audited);
        assert_eq!(d.ecosystem, "Maven");
    }

    #[tokio::test]
    async fn traversal_on_registry_path_fails_closed() {
        let gate = SupplyChainGate::new(&policy("enforce", vec![denied("left-pad")])).unwrap();
        let d = gate
            .check("registry.npmjs.org", "/left-pad/../other/-/other-1.0.0.tgz")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Denied);
        assert_eq!(d.reason.as_deref(), Some(REASON_UNSAFE_PATH));
    }

    #[tokio::test]
    async fn encoded_dot_on_registry_path_fails_closed() {
        let gate = SupplyChainGate::new(&policy("enforce", Vec::new())).unwrap();
        for path in [
            "/left-pad/%2e%2e/x/-/x-1.0.0.tgz",
            "/left-pad/%2E%2E/x/-/x-1.0.0.tgz",
        ] {
            let d = gate
                .check("registry.npmjs.org", path)
                .await
                .expect("registry request");
            assert_eq!(d.outcome, RegistryOutcome::Denied, "{path}");
        }
    }

    #[tokio::test]
    async fn double_slash_on_registry_path_fails_closed() {
        let gate = SupplyChainGate::new(&policy("enforce", Vec::new())).unwrap();
        let d = gate
            .check("registry.npmjs.org", "/left-pad//-/left-pad-1.3.0.tgz")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Denied);
        assert_eq!(d.reason.as_deref(), Some(REASON_UNSAFE_PATH));
    }

    #[tokio::test]
    async fn unsafe_path_on_known_host_is_audited_in_audit_mode() {
        let gate = SupplyChainGate::new(&policy("audit", Vec::new())).unwrap();
        let d = gate
            .check("crates.io", "/api/../v1/crates/x")
            .await
            .expect("registry request");
        assert_eq!(d.outcome, RegistryOutcome::Audited);
        assert_eq!(d.reason.as_deref(), Some(REASON_UNSAFE_PATH));
    }

    #[test]
    fn audit_decisions_use_the_pinned_relay_vocabulary() {
        assert_eq!(RegistryOutcome::Allowed.audit_decision(), "allowed");
        assert_eq!(RegistryOutcome::Audited.audit_decision(), "audited");
        assert_eq!(RegistryOutcome::Denied.audit_decision(), "blocked");
    }
}
