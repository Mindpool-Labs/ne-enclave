// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! NeuronEdge Enclave workspace-egress privacy router.
//!
//! Privacy-router substrate. Wraps the NVIDIA OpenShell PII detection engine
//! (consumed as a SHA-pinned git dep from our OpenShell fork) and
//! exposes:
//!
//! - **Re-exports** of the engine surface — downstream NeuronEdge Enclave crates
//!   import `EntityType`, `PiiEngine`, `PiiPolicy`, `PiiAction`, etc.
//!   from `ne_privacy_router`, never from `openshell_pii` directly.
//!   This keeps the fork bump a single-`Cargo.toml` change.
//! - **A reusable HTTP reverse proxy** (`proxy` module) that scans
//!   request bodies via the engine and forwards / redacts / blocks
//!   per the active policy. The supervisor spawns one
//!   instance per workspace inside the workspace netns.
//! - **A YAML policy loader** (`policy_loader` module) for the binary.
//!
//! ## Current scope
//!
//! Cleartext HTTP/1.1 is inspected directly. The destination comes from
//! the inbound `Host:` header, so the proxy sits behind an iptables DNAT
//! without needing `SO_ORIGINAL_DST` recovery. HTTPS is inspected through
//! `CONNECT`: the proxy terminates TLS with a leaf from an ephemeral
//! per-workspace CA ([`tls::EphemeralCa`]) and runs the same pipeline on
//! the plaintext. Tier-1 (regex) detection only; NER is deferred to later
//! releases. Request-direction scanning only; response-direction scanning
//! is outside the current scope.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod browser_ctrl;
pub mod browser_gate;
pub mod browser_policy;
pub mod credentials;
pub mod host;
pub mod policy_loader;
pub mod proxy;
pub mod supply_chain;
pub mod tls;

pub use openshell_pii::{
    CustomPattern, EntityType, PiiAction, PiiApplyResult, PiiDetection, PiiEngine, PiiPolicy,
    merge_detections, redact,
};

use anyhow::Context as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Resolved privacy-router configuration, ready for `run()`.
///
/// The binary's `main()` maps `Cli` fields onto this struct so that a
/// future fused `nee` binary (or integration tests) can drive the
/// same startup path without going through `clap`.
#[derive(Debug, Clone)]
pub struct RouterConfig {
    /// Address the HTTP listener binds on.
    pub listen: SocketAddr,
    /// Path to the PII policy YAML file.
    pub policy: PathBuf,
    /// Hard cap on bodies the proxy will buffer for scanning.
    pub max_body_bytes: usize,
    /// Emit one JSON audit line per scan decision on stdout.
    pub emit_audit_stdout: bool,
    /// Write the public CA certificate (PEM, never the key) to this path at
    /// startup, so the workspace can trust the proxy's CONNECT leaves.
    pub ca_cert_out: Option<PathBuf>,
}

/// Load the PII policy, build the engine + proxy state, bind the
/// listener, and drive the serve loop.
///
/// The proxy always enables TLS interception. It creates a fresh
/// [`tls::EphemeralCa`] on each start, so the CA is per process and its
/// key is never written to disk.
///
/// The caller is responsible for initialising tracing before calling
/// `run()`.  This design keeps tracing initialisation in `main()` (or
/// the fused binary's startup) where global subscriber registration
/// belongs, while allowing integration tests and future callers to
/// substitute their own subscriber.
pub async fn run(cfg: RouterConfig) -> anyhow::Result<()> {
    let loaded = policy_loader::load_policy_from_path(&cfg.policy)
        .with_context(|| format!("load privacy policy from {}", cfg.policy.display()))?;
    let engine = Arc::new(PiiEngine::new(&loaded.pii));
    let ca = Arc::new(tls::EphemeralCa::generate().context("generate workspace CA")?);
    let mut proxy_state = proxy::ProxyState::new(engine, cfg.max_body_bytes)
        .with_audit_stdout(cfg.emit_audit_stdout)
        .with_credentials(loaded.credentials)
        .with_tls_mitm(Arc::clone(&ca))
        .context("TLS interception client")?;
    if let Some(sc) = &loaded.supply_chain {
        proxy_state = proxy_state
            .with_supply_chain(sc)
            .context("supply_chain section")?;
    }
    let state = Arc::new(proxy_state);
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("binding privacy-router listener on {}", cfg.listen))?;
    // The CA certificate is published only after the listener is bound, so a
    // workspace never finds a CA for a proxy that failed to start.
    if let Some(path) = &cfg.ca_cert_out {
        publish_ca_cert(path, ca.ca_cert_pem())
            .with_context(|| format!("publish CA certificate to {}", path.display()))?;
    }
    tracing::info!(
        listen = %cfg.listen,
        policy = %cfg.policy.display(),
        max_body_bytes = cfg.max_body_bytes,
        emit_audit_stdout = cfg.emit_audit_stdout,
        "ne-privacy-router listening",
    );
    proxy::serve(listener, state)
        .await
        .map_err(|e| anyhow::anyhow!("privacy-router serve loop terminated: {e}"))
}

/// Attempts at a unique temporary name before publication gives up.
const PUBLISH_NAME_ATTEMPTS: u32 = 16;

/// Write `pem` to `path` atomically.
///
/// The bytes go to a new temporary file in the same directory. The file is
/// created with `create_new`, so an existing name or symlink is never
/// followed. The file is synced, given mode `0o644` on Unix, and renamed
/// over `path`. A reader sees either the old file or the complete new one.
fn publish_ca_cert(path: &Path, pem: &str) -> anyhow::Result<()> {
    let file_name = path
        .file_name()
        .context("CA certificate path has no file name")?;
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let (tmp_path, mut file) = create_unique_temp(dir, file_name)?;
    let staged = write_and_stage(&mut file, pem);
    drop(file);
    let result = staged.and_then(|()| std::fs::rename(&tmp_path, path).map_err(Into::into));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

fn create_unique_temp(
    dir: &Path,
    file_name: &std::ffi::OsStr,
) -> anyhow::Result<(PathBuf, std::fs::File)> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for attempt in 0..PUBLISH_NAME_ATTEMPTS {
        let mut name = std::ffi::OsString::from(".");
        name.push(file_name);
        name.push(format!(".{}.{stamp}.{attempt}.tmp", std::process::id()));
        let candidate = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!(
        "could not create a unique temporary file in {}",
        dir.display()
    )
}

fn write_and_stage(file: &mut std::fs::File, pem: &str) -> anyhow::Result<()> {
    use std::io::Write as _;
    file.write_all(pem.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{EntityType, PiiAction, PiiEngine, PiiPolicy};
    use std::collections::HashMap;

    #[test]
    fn engine_detects_ssn_through_reexport() {
        let mut entities = HashMap::new();
        entities.insert(EntityType::Ssn, PiiAction::Redact);
        let policy = PiiPolicy {
            enforcement: "audit".to_string(),
            entities,
            ..PiiPolicy::default()
        };

        let engine = PiiEngine::new(&policy);
        let body = b"my ssn is 123-45-6789";
        let detections = engine.detect(body);

        assert!(
            detections.iter().any(|d| d.entity_type == EntityType::Ssn),
            "expected SSN detection through re-export, got {detections:?}",
        );
    }

    #[test]
    fn policy_action_for_block_enforcement_through_reexport() {
        let policy = PiiPolicy {
            enforcement: "block".to_string(),
            ..PiiPolicy::default()
        };
        assert_eq!(policy.action_for(EntityType::Email), PiiAction::Block);
    }

    /// A fresh empty directory under the system temp dir, unique per call.
    fn scratch_dir() -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ne-ca-publish-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn sample_pem() -> String {
        crate::tls::EphemeralCa::generate()
            .expect("ca")
            .ca_cert_pem()
            .to_string()
    }

    #[test]
    fn publish_writes_the_complete_pem_and_leaves_no_temp_file() {
        let dir = scratch_dir();
        let path = dir.join("ca.pem");
        let pem = sample_pem();

        super::publish_ca_cert(&path, &pem).expect("publish");

        assert_eq!(std::fs::read_to_string(&path).expect("read"), pem);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("ca.pem")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_replaces_an_existing_file_in_one_step() {
        let dir = scratch_dir();
        let path = dir.join("ca.pem");
        std::fs::write(&path, "old contents").expect("seed");
        let pem = sample_pem();

        super::publish_ca_cert(&path, &pem).expect("publish");

        assert_eq!(std::fs::read_to_string(&path).expect("read"), pem);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn publish_sets_mode_0644() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch_dir();
        let path = dir.join("ca.pem");

        super::publish_ca_cert(&path, &sample_pem()).expect("publish");

        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn publish_never_writes_through_a_symlink() {
        let dir = scratch_dir();
        let victim = dir.join("victim.txt");
        let path = dir.join("ca.pem");
        std::fs::write(&victim, "KEEP").expect("victim");
        std::os::unix::fs::symlink(&victim, &path).expect("symlink");
        let pem = sample_pem();

        super::publish_ca_cert(&path, &pem).expect("publish");

        assert_eq!(std::fs::read_to_string(&victim).expect("victim"), "KEEP");
        let meta = std::fs::symlink_metadata(&path).expect("meta");
        assert!(meta.file_type().is_file(), "the link is replaced by a file");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), pem);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_fails_when_the_directory_is_missing() {
        let dir = scratch_dir();
        let path = dir.join("missing").join("ca.pem");
        assert!(super::publish_ca_cert(&path, &sample_pem()).is_err());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
