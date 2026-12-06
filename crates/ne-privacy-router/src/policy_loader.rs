// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! YAML policy loader for the privacy-router binary.
//!
//! `PiiPolicy` is `serde::Deserialize` (from the openshell-pii crate),
//! so the loader is a thin file-read + `serde_yaml` deserialize. It
//! lives in its own module so the binary's policy plumbing is
//! independent of where the policy bytes originate — future wedges
//! that drive policy from gRPC config or a fetched file can substitute
//! `from_bytes` without touching the proxy code.

use std::path::Path;

use openshell_supply_chain::SupplyChainPolicy;
use serde::Deserialize;
use thiserror::Error;

use crate::PiiPolicy;
use crate::credentials::{self, CredentialConfigError, CredentialRule, CredentialRuleConfig};
use crate::supply_chain::{SupplyChainConfigError, SupplyChainGate};

/// Failure modes for [`load_from_path`] and [`load_policy_from_path`].
#[derive(Debug, Error)]
pub enum LoadError {
    /// The policy file could not be opened or read.
    #[error("read policy file {path}: {source}")]
    Io {
        /// The path we attempted to read.
        path: String,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The policy file contents did not deserialize as a `PiiPolicy`.
    #[error("parse policy YAML at {path}: {source}")]
    Parse {
        /// The path we attempted to parse.
        path: String,
        /// The underlying deserializer error.
        #[source]
        source: serde_yaml::Error,
    },

    /// A `credentials:` entry is invalid or its secret could not be loaded.
    #[error("credentials section: {0}")]
    Credentials(#[source] CredentialConfigError),

    /// The `supply_chain:` section is invalid.
    #[error("supply_chain section: {0}")]
    SupplyChain(#[source] SupplyChainConfigError),
}

/// Everything a policy file configures, ready for the proxy.
///
/// `credentials` and `supply_chain` are optional in the YAML. A file
/// that omits both loads exactly as a PII-only policy did before.
#[derive(Debug)]
pub struct LoadedPolicy {
    /// PII detection policy (the top-level YAML keys).
    pub pii: PiiPolicy,
    /// Validated credential rules with secrets already loaded. Empty when omitted.
    pub credentials: Vec<CredentialRule>,
    /// Supply-chain policy, when the `supply_chain:` section is present.
    pub supply_chain: Option<SupplyChainPolicy>,
}

/// On-disk shape: PII keys at the top level, plus two optional sections.
#[derive(Debug, Deserialize)]
struct PolicyDocument {
    #[serde(flatten)]
    pii: PiiPolicy,
    #[serde(default)]
    credentials: Vec<CredentialRuleConfig>,
    #[serde(default)]
    supply_chain: Option<SupplyChainPolicy>,
}

/// Load a full policy (PII, credentials, supply chain) from a YAML file.
///
/// Secret sources named by `credentials` are read here. The function
/// fails if a referenced environment variable or secret file is missing.
pub fn load_policy_from_path(path: &Path) -> Result<LoadedPolicy, LoadError> {
    let bytes = std::fs::read(path).map_err(|source| LoadError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let doc: PolicyDocument =
        serde_yaml::from_slice(&bytes).map_err(|source| LoadError::Parse {
            path: path.display().to_string(),
            source,
        })?;
    let credentials = credentials::build_rules(&doc.credentials).map_err(LoadError::Credentials)?;
    if let Some(sc) = &doc.supply_chain {
        SupplyChainGate::new(sc).map_err(LoadError::SupplyChain)?;
    }
    Ok(LoadedPolicy {
        pii: doc.pii,
        credentials,
        supply_chain: doc.supply_chain,
    })
}

/// Load a [`PiiPolicy`] from a YAML file on disk.
pub fn load_from_path(path: &Path) -> Result<PiiPolicy, LoadError> {
    let bytes = std::fs::read(path).map_err(|source| LoadError::Io {
        path: path.display().to_string(),
        source,
    })?;
    from_bytes(&bytes).map_err(|source| LoadError::Parse {
        path: path.display().to_string(),
        source,
    })
}

/// Deserialize a [`PiiPolicy`] from a YAML byte buffer.
pub fn from_bytes(bytes: &[u8]) -> Result<PiiPolicy, serde_yaml::Error> {
    serde_yaml::from_slice(bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Write;

    use super::*;
    use crate::{EntityType, PiiAction};

    #[test]
    fn from_bytes_parses_full_policy() {
        let yaml = r#"
enforcement: redact
entities:
  ssn: block
  credit_card: redact
custom_patterns:
  - name: employee_id
    pattern: "EMP-\\d{6}"
    action: redact
"#;
        let policy = from_bytes(yaml.as_bytes()).unwrap();
        assert_eq!(policy.enforcement, "redact");
        assert_eq!(
            policy.entities.get(&EntityType::Ssn),
            Some(&PiiAction::Block)
        );
        assert_eq!(
            policy.entities.get(&EntityType::CreditCard),
            Some(&PiiAction::Redact)
        );
        assert_eq!(policy.custom_patterns.len(), 1);
        assert_eq!(policy.custom_patterns[0].name, "employee_id");
    }

    #[test]
    fn from_bytes_accepts_minimal_policy() {
        // Only `enforcement` is required; everything else has a serde default.
        let policy = from_bytes(b"enforcement: audit\n").unwrap();
        assert_eq!(policy.enforcement, "audit");
        assert!(policy.entities.is_empty());
        assert!(policy.custom_patterns.is_empty());
    }

    #[test]
    fn from_bytes_rejects_malformed_yaml() {
        let err = from_bytes(b"not: [valid yaml").unwrap_err();
        // Just confirm we got a parse error; serde_yaml's exact message is
        // version-dependent.
        let _ = err.to_string();
    }

    #[test]
    fn load_from_path_round_trip() {
        let mut tmp = tempfile_path("ne-privacy-router-policy");
        {
            let mut f = std::fs::File::create(&tmp).unwrap();
            writeln!(f, "enforcement: block").unwrap();
        }
        let policy = load_from_path(&tmp).unwrap();
        assert_eq!(policy.enforcement, "block");
        // action_for falls back to enforcement for unconfigured entities.
        let entities: HashMap<EntityType, PiiAction> = policy.entities.clone();
        assert!(entities.is_empty());
        assert_eq!(policy.action_for(EntityType::Email), PiiAction::Block);

        let _ = std::fs::remove_file(&tmp);
        tmp.pop();
    }

    #[test]
    fn load_from_path_surfaces_missing_file() {
        let err =
            load_from_path(Path::new("/nonexistent/ne-privacy-router/policy.yaml")).unwrap_err();
        assert!(matches!(err, LoadError::Io { .. }));
    }

    fn write_policy(prefix: &str, yaml: &str) -> std::path::PathBuf {
        let path = tempfile_path(prefix);
        std::fs::write(&path, yaml).expect("write policy");
        path
    }

    #[test]
    fn pii_only_policy_loads_with_no_credentials_or_supply_chain() {
        let path = write_policy("ne-pr-pii-only", "enforcement: audit\n");
        let loaded = load_policy_from_path(&path).expect("load");
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded.pii.enforcement, "audit");
        assert!(loaded.credentials.is_empty());
        assert!(loaded.supply_chain.is_none());
    }

    #[test]
    fn full_policy_loads_credentials_and_supply_chain() {
        let secret_path = write_policy("ne-pr-secret", "sk-test-LOADED-SECRET\n");
        let yaml = format!(
            r"enforcement: audit
credentials:
  - name: openai
    header_name: Authorization
    placeholder: ne-placeholder-openai-1
    allowed_hosts: [API.OpenAI.com:443]
    secret:
      file: {}
supply_chain:
  enforcement: enforce
  denylist:
    - package: left-pad
      ecosystem: npm
      reason: incident
",
            secret_path.display()
        );
        let path = write_policy("ne-pr-full", &yaml);
        let loaded = load_policy_from_path(&path).expect("load");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&secret_path);

        assert_eq!(loaded.credentials.len(), 1);
        assert_eq!(loaded.credentials[0].name, "openai");
        let sc = loaded.supply_chain.expect("supply_chain section");
        assert_eq!(sc.enforcement, "enforce");
        assert_eq!(sc.denylist.len(), 1);
    }

    #[test]
    fn credentials_section_rejects_unknown_key() {
        let yaml = "enforcement: audit\ncredentials:\n  - name: x\n    header_name: a\n    placeholder: p\n    allowed_hosts: [a.test]\n    secret:\n      env: X\n    bogus: 1\n";
        let path = write_policy("ne-pr-unknown", yaml);
        let err = load_policy_from_path(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(matches!(err, LoadError::Parse { .. }), "{err:?}");
    }

    #[test]
    fn missing_secret_source_fails_load_without_echoing_value() {
        let yaml = "enforcement: audit\ncredentials:\n  - name: openai\n    header_name: Authorization\n    placeholder: ne-placeholder-openai-2\n    allowed_hosts: [api.openai.com]\n    secret:\n      env: NE_PR_TEST_UNSET_VAR_77ab\n";
        let path = write_policy("ne-pr-missing-env", yaml);
        let err = load_policy_from_path(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(matches!(err, LoadError::Credentials(_)), "{err:?}");
        assert!(err.to_string().contains("NE_PR_TEST_UNSET_VAR_77ab"));
    }

    #[test]
    fn unknown_supply_chain_enforcement_fails_load() {
        let yaml = "enforcement: audit\nsupply_chain:\n  enforcement: enfroce\n";
        let path = write_policy("ne-pr-bad-sc", yaml);
        let err = load_policy_from_path(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(matches!(err, LoadError::SupplyChain(_)), "{err:?}");
    }

    /// Minimal `tempfile`-free temp-path helper to avoid pulling another
    /// dev-dep in for two tests.
    fn tempfile_path(prefix: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut p = std::env::temp_dir();
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        p.push(format!("{prefix}-{pid}-{seq}.yaml"));
        p
    }
}
