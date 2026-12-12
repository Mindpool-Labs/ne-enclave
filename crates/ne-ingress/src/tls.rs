// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! TLS termination for the NeuronEdge Enclave ingress edge.
//!
//! Exposes [`load_server_config`] to build a rustls [`ServerConfig`] from
//! operator-supplied PEM files, and [`plaintext_listener_allowed`] to enforce
//! the loopback-only plaintext guard (mirrors the ne-api TLS guard from
//! TLS integration).
//!
//! The default build uses the **ring** crypto provider, which supports the
//! static musl release target and offers classical key exchange only. The
//! opt-in `pqc-tls` feature switches to the aws-lc-rs provider and the hybrid
//! post-quantum group X25519MLKEM768; see [`PqTlsPolicy`].

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use thiserror::Error;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::CryptoProvider;

/// Errors from TLS material loading or the plaintext-guard check.
#[derive(Debug, Error)]
pub enum TlsError {
    /// Plaintext ingress was requested on a non-loopback address in production.
    #[error("plaintext ingress refused on non-loopback bind in production")]
    PlaintextRefused,
    /// A PEM file could not be read from disk.
    #[error("read {path}: {source}")]
    Read {
        /// Path of the file that failed.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The certificate PEM file contained no certificates.
    #[error("no certificates in {0}")]
    NoCerts(String),
    /// The private-key PEM file contained no usable key.
    #[error("no private key in {0}")]
    NoKey(String),
    /// rustls rejected the cert/key combination.
    #[error("rustls: {0}")]
    Rustls(#[from] rustls::Error),
    /// [`PqTlsPolicy::RequirePq`] was requested in a build without `pqc-tls`.
    #[error("post-quantum TLS required, but this build lacks the `pqc-tls` feature")]
    PqUnavailable,
}

/// Post-quantum key-exchange policy for the ingress TLS listener.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PqTlsPolicy {
    /// Offer X25519MLKEM768 first when the build has it, and keep the
    /// classical groups for older clients. A build without `pqc-tls`
    /// negotiates classical key exchange only.
    #[default]
    PreferPq,
    /// Accept only TLS 1.3 with X25519MLKEM768. Resumption and early data
    /// are off. A build without `pqc-tls` refuses this policy.
    RequirePq,
}

/// Build the crypto provider for `policy` (aws-lc-rs, post-quantum).
#[cfg(feature = "pqc-tls")]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same signature as the ring build, which fails closed on RequirePq"
)]
fn crypto_provider(policy: PqTlsPolicy) -> Result<Arc<CryptoProvider>, TlsError> {
    use rustls::crypto::aws_lc_rs::{self, kx_group};

    let mut provider = aws_lc_rs::default_provider();
    match policy {
        PqTlsPolicy::PreferPq => {
            provider
                .kx_groups
                .retain(|g| g.name() != kx_group::X25519MLKEM768.name());
            provider.kx_groups.insert(0, kx_group::X25519MLKEM768);
        }
        PqTlsPolicy::RequirePq => {
            provider.kx_groups = vec![kx_group::X25519MLKEM768];
            provider
                .cipher_suites
                .retain(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)));
        }
    }
    Ok(Arc::new(provider))
}

/// Build the crypto provider for `policy` (ring, classical only).
#[cfg(not(feature = "pqc-tls"))]
fn crypto_provider(policy: PqTlsPolicy) -> Result<Arc<CryptoProvider>, TlsError> {
    match policy {
        PqTlsPolicy::RequirePq => Err(TlsError::PqUnavailable),
        PqTlsPolicy::PreferPq => {
            // rustls >=0.23.48 deprecates the ring provider because it has
            // no post-quantum key exchange. It stays the default because the
            // static musl release build cannot link aws-lc-rs.
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            Ok(Arc::new(provider))
        }
    }
}

/// TLS 1.3 only, for [`PqTlsPolicy::RequirePq`].
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Protocol versions the listener may negotiate under `policy`.
fn protocol_versions(policy: PqTlsPolicy) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match policy {
        PqTlsPolicy::PreferPq => rustls::DEFAULT_VERSIONS,
        PqTlsPolicy::RequirePq => TLS13_ONLY,
    }
}

/// Refuse to serve plaintext ingress off-loopback.
///
/// Mirrors the ne-api TLS guard (S4-F1/S7-F3): loopback binds are always
/// allowed (local testing). A non-loopback plaintext bind exposes cleartext
/// ingress to the network and is refused even in dev mode, unless the operator
/// explicitly opts in with `NE_DEV_ALLOW_PUBLIC_BIND` — so a single
/// `NE_DEV_MODE` flag can no longer silently enable public plaintext.
pub fn plaintext_listener_allowed(bind: IpAddr, dev_mode: bool) -> Result<(), TlsError> {
    let dev_public_override = dev_mode && std::env::var_os("NE_DEV_ALLOW_PUBLIC_BIND").is_some();
    if bind.is_loopback() || dev_public_override {
        Ok(())
    } else {
        Err(TlsError::PlaintextRefused)
    }
}

/// Build a rustls `ServerConfig` from an operator cert + key (PEM files)
/// with the default [`PqTlsPolicy::PreferPq`] policy.
pub fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>, TlsError> {
    load_server_config_with_policy(cert_path, key_path, PqTlsPolicy::default())
}

/// Build a rustls `ServerConfig` from an operator cert + key (PEM files)
/// under an explicit post-quantum policy.
///
/// Binds the provider explicitly via `ServerConfig::builder_with_provider`,
/// never the process-default provider, so the result does not depend on a
/// global install and does not panic when Cargo feature unification
/// compiles both ring and aws-lc-rs into rustls.
///
/// Validates:
/// - the cert PEM file is readable and contains ≥ 1 certificate
/// - the key PEM file is readable and contains a usable private key
/// - `policy` is available in this build (fail closed otherwise)
///
/// Key↔cert correspondence is enforced by rustls inside
/// `with_single_cert`; we do not re-verify it here.
pub fn load_server_config_with_policy(
    cert_path: &Path,
    key_path: &Path,
    policy: PqTlsPolicy,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = crypto_provider(policy)?;

    let cert_pem = std::fs::read(cert_path).map_err(|source| TlsError::Read {
        path: cert_path.display().to_string(),
        source,
    })?;
    let key_pem = std::fs::read(key_path).map_err(|source| TlsError::Read {
        path: key_path.display().to_string(),
        source,
    })?;

    let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| TlsError::Read {
            path: cert_path.display().to_string(),
            source,
        })?;
    if certs.is_empty() {
        return Err(TlsError::NoCerts(cert_path.display().to_string()));
    }

    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|source| TlsError::Read {
            path: key_path.display().to_string(),
            source,
        })?
        .ok_or_else(|| TlsError::NoKey(key_path.display().to_string()))?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions(policy))
        .map_err(TlsError::Rustls)?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    if policy == PqTlsPolicy::RequirePq {
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
        cfg.max_early_data_size = 0;
    }

    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn plaintext_allowed_only_on_loopback() {
        // S7-F3: loopback is always allowed; a non-loopback plaintext bind is
        // refused in BOTH prod and dev (absent the explicit override env, which
        // this test environment does not set).
        // prod + non-loopback => refused
        assert!(plaintext_listener_allowed(IpAddr::V4(Ipv4Addr::UNSPECIFIED), false).is_err());
        // prod + loopback => allowed
        assert!(plaintext_listener_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), false).is_ok());
        // dev + non-loopback => refused (no longer silently allowed by the flag)
        assert!(plaintext_listener_allowed(IpAddr::V4(Ipv4Addr::UNSPECIFIED), true).is_err());
        // dev + loopback => allowed
        assert!(plaintext_listener_allowed(IpAddr::V4(Ipv4Addr::LOCALHOST), true).is_ok());
    }

    #[test]
    fn load_server_config_rejects_missing_files() {
        let err = load_server_config(
            Path::new("/no/such/cert.pem"),
            Path::new("/no/such/key.pem"),
        );
        assert!(err.is_err());
    }

    #[test]
    fn load_server_config_accepts_a_generated_self_signed_pair() {
        // Generate an ephemeral cert+key with rcgen, write to temp files,
        // load them, and confirm a ServerConfig is produced.
        //
        // rcgen 0.13.x: `generate_simple_self_signed` returns
        // `CertifiedKey { cert, key_pair }`. Field is `key_pair` (NOT
        // `signing_key`), as confirmed from ne-api tls.rs.
        let cert = rcgen::generate_simple_self_signed(vec!["apps.example.com".to_string()])
            .expect("gen cert");
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).expect("write key");
        let cfg = load_server_config(&cert_path, &key_path);
        assert!(cfg.is_ok(), "expected Ok, got {:?}", cfg.err());
    }

    /// Write a fresh self-signed pair for `localhost`; return the temp dir,
    /// both paths, and the certificate DER for a client trust store.
    fn self_signed_files() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        std::path::PathBuf,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("gen cert");
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).expect("write key");
        let der = cert.cert.der().clone();
        (dir, cert_path, key_path, der)
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn default_build_refuses_require_pq() {
        let (_dir, cert_path, key_path, _) = self_signed_files();
        let err = load_server_config_with_policy(&cert_path, &key_path, PqTlsPolicy::RequirePq)
            .expect_err("ring build must fail closed");
        assert!(matches!(err, TlsError::PqUnavailable), "got: {err}");
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn default_build_prefer_pq_is_classical_ring() {
        let (_dir, cert_path, key_path, _) = self_signed_files();
        let cfg = load_server_config_with_policy(&cert_path, &key_path, PqTlsPolicy::PreferPq)
            .expect("ring build serves PreferPq");
        assert!(
            cfg.crypto_provider()
                .kx_groups
                .iter()
                .all(|g| g.name() != rustls::NamedGroup::X25519MLKEM768),
            "ring offers no post-quantum group"
        );
    }

    #[cfg(feature = "pqc-tls")]
    mod pqc {
        use super::*;
        use rustls::crypto::aws_lc_rs::{self, kx_group};
        use rustls::{
            ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, ServerConnection,
        };

        /// Drive a client/server handshake in memory. Returns the negotiated
        /// protocol version and key-exchange group, or the first error.
        fn handshake(
            server: Arc<ServerConfig>,
            client: ClientConfig,
        ) -> Result<(ProtocolVersion, NamedGroup), rustls::Error> {
            let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
            let mut c = ClientConnection::new(Arc::new(client), name)?;
            let mut s = ServerConnection::new(server)?;
            let mut buf = Vec::new();
            for _ in 0..16 {
                if !c.is_handshaking() && !s.is_handshaking() {
                    break;
                }
                buf.clear();
                c.write_tls(&mut buf).expect("client write");
                if !buf.is_empty() {
                    s.read_tls(&mut buf.as_slice()).expect("server read");
                    s.process_new_packets()?;
                }
                buf.clear();
                s.write_tls(&mut buf).expect("server write");
                if !buf.is_empty() {
                    c.read_tls(&mut buf.as_slice()).expect("client read");
                    c.process_new_packets()?;
                }
            }
            let version = s.protocol_version().expect("version");
            let group = s.negotiated_key_exchange_group().expect("group").name();
            Ok((version, group))
        }

        fn client(
            der: &rustls::pki_types::CertificateDer<'static>,
            groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> ClientConfig {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der.clone()).expect("add root");
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = groups;
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .expect("client versions")
                .with_root_certificates(roots)
                .with_no_client_auth()
        }

        #[test]
        fn require_pq_config_is_tls13_mlkem_only_without_resumption() {
            let (_dir, cert_path, key_path, _) = self_signed_files();
            let cfg = load_server_config_with_policy(&cert_path, &key_path, PqTlsPolicy::RequirePq)
                .expect("pqc build accepts RequirePq");
            let groups: Vec<_> = cfg
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect();
            assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
            assert!(
                cfg.crypto_provider()
                    .cipher_suites
                    .iter()
                    .all(|s| s.version() == &rustls::version::TLS13)
            );
            assert!(!cfg.session_storage.can_cache());
            assert_eq!(cfg.send_tls13_tickets, 0);
            assert_eq!(cfg.max_early_data_size, 0);
        }

        #[test]
        fn require_pq_negotiates_tls13_x25519mlkem768() {
            let (_dir, cert_path, key_path, der) = self_signed_files();
            let cfg = load_server_config_with_policy(&cert_path, &key_path, PqTlsPolicy::RequirePq)
                .expect("server");
            // The client lists a classical group first; the server still
            // settles on the hybrid group.
            let c = client(
                &der,
                vec![kx_group::X25519, kx_group::X25519MLKEM768],
                rustls::ALL_VERSIONS,
            );
            let (version, group) = handshake(cfg, c).expect("handshake");
            assert_eq!(version, ProtocolVersion::TLSv1_3);
            assert_eq!(group, NamedGroup::X25519MLKEM768);
        }

        #[test]
        fn require_pq_refuses_classical_only_client() {
            let (_dir, cert_path, key_path, der) = self_signed_files();
            let cfg = load_server_config_with_policy(&cert_path, &key_path, PqTlsPolicy::RequirePq)
                .expect("server");
            let c = client(
                &der,
                vec![kx_group::X25519, kx_group::SECP256R1],
                rustls::ALL_VERSIONS,
            );
            assert!(handshake(cfg, c).is_err());
        }

        #[test]
        fn require_pq_refuses_tls12_client() {
            let (_dir, cert_path, key_path, der) = self_signed_files();
            let cfg = load_server_config_with_policy(&cert_path, &key_path, PqTlsPolicy::RequirePq)
                .expect("server");
            let c = client(
                &der,
                aws_lc_rs::default_provider().kx_groups,
                &[&rustls::version::TLS12],
            );
            assert!(handshake(cfg, c).is_err());
        }

        #[test]
        fn prefer_pq_negotiates_hybrid_and_keeps_classical_fallback() {
            let (_dir, cert_path, key_path, der) = self_signed_files();
            let cfg = load_server_config_with_policy(&cert_path, &key_path, PqTlsPolicy::PreferPq)
                .expect("server");
            assert_eq!(
                cfg.crypto_provider().kx_groups.first().map(|g| g.name()),
                Some(NamedGroup::X25519MLKEM768)
            );
            let pq = client(
                &der,
                aws_lc_rs::default_provider().kx_groups,
                rustls::ALL_VERSIONS,
            );
            let (_, group) = handshake(Arc::clone(&cfg), pq).expect("pq handshake");
            assert_eq!(group, NamedGroup::X25519MLKEM768);
            let classical = client(&der, vec![kx_group::X25519], rustls::ALL_VERSIONS);
            let (_, group) = handshake(cfg, classical).expect("classical handshake");
            assert_eq!(group, NamedGroup::X25519);
        }
    }
}
