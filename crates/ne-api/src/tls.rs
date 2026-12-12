// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! TLS material for the runtime API surfaces.
//!
//! Single owner of the server certificate + private key. Loads and
//! validates operator-supplied PEM at startup (fail-fast) and builds one
//! rustls `ServerConfig` per transport from an explicit crypto provider:
//! the gRPC listener through a `tokio_rustls` acceptor, and axum through
//! `axum_server`'s `RustlsConfig`.
//!
//! The default build uses the **ring** provider, which supports the static
//! musl release target and offers classical key exchange only. The opt-in
//! `pqc-tls` feature switches to the aws-lc-rs provider and the hybrid
//! post-quantum group X25519MLKEM768; see [`PqTlsPolicy`].

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Once};
use std::time::Duration;

use anyhow::Context as _;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;

/// ALPN identifier for HTTP/2 (gRPC and REST).
const ALPN_H2: &[u8] = b"h2";
/// ALPN identifier for HTTP/1.1 (REST).
const ALPN_HTTP1: &[u8] = b"http/1.1";
/// Upper bound on one gRPC TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause after a failed `accept` so a persistent error cannot spin the loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
/// Completed handshakes queued for the gRPC server.
const ACCEPTED_QUEUE: usize = 64;

/// Post-quantum key-exchange policy for the API listeners.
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

/// [`PqTlsPolicy::RequirePq`] was requested in a build without `pqc-tls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("post-quantum TLS required, but this build lacks the `pqc-tls` feature")]
pub struct PqUnavailable;

/// TLS 1.3 only, for [`PqTlsPolicy::RequirePq`].
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Protocol versions a listener may negotiate under `policy`.
fn protocol_versions(policy: PqTlsPolicy) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match policy {
        PqTlsPolicy::PreferPq => rustls::DEFAULT_VERSIONS,
        PqTlsPolicy::RequirePq => TLS13_ONLY,
    }
}

/// Build the crypto provider for `policy` (aws-lc-rs, post-quantum).
#[cfg(feature = "pqc-tls")]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same signature as the ring build, which fails closed on RequirePq"
)]
fn crypto_provider(policy: PqTlsPolicy) -> Result<CryptoProvider, PqUnavailable> {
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
    Ok(provider)
}

/// Build the crypto provider for `policy` (ring, classical only). rustls
/// deprecates the ring constructor because it lacks post-quantum key
/// exchange; it stays the default because the static musl release build
/// cannot link aws-lc-rs.
#[cfg(not(feature = "pqc-tls"))]
#[allow(
    deprecated,
    reason = "ring provider is the musl-safe default; post-quantum key exchange is opt-in via pqc-tls"
)]
fn crypto_provider(policy: PqTlsPolicy) -> Result<CryptoProvider, PqUnavailable> {
    match policy {
        PqTlsPolicy::RequirePq => Err(PqUnavailable),
        PqTlsPolicy::PreferPq => Ok(rustls::crypto::ring::default_provider()),
    }
}

/// Validated server TLS material (cert chain + private key), held as PEM bytes.
///
/// Both transports consume it without re-reading disk. `from_pem_files` has
/// already proven the cert chain has ≥1 certificate and the key PEM has a
/// usable key.
#[derive(Clone)]
pub struct TlsConfig {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    policy: PqTlsPolicy,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("TlsConfig")
            .field("cert_bytes", &self.cert_pem.len())
            .field("policy", &self.policy)
            .finish()
    }
}

/// Install this build's [`PqTlsPolicy::PreferPq`] provider (ring by default,
/// aws-lc-rs with `pqc-tls`) as the rustls process default exactly once.
///
/// The API listeners never read the process default; they build from an
/// explicit provider. Dependencies that call `ClientConfig::builder()`
/// (the tonic and reqwest clients) do read it, and with `pqc-tls` both
/// providers are compiled in, so such a call panics unless a default is
/// installed first. Idempotent and panic-free on repeat; if another caller
/// installed a default first, that default stays.
pub fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if let Ok(provider) = crypto_provider(PqTlsPolicy::PreferPq) {
            let _ = provider.install_default();
        }
    });
}

impl TlsConfig {
    /// Load the server cert chain + private key from PEM files.
    ///
    /// Validates that the certificate chain parses with ≥1 certificate and
    /// that a usable private key is present. It does NOT verify that the key
    /// corresponds to the cert — that key↔cert correspondence is enforced
    /// later by rustls when each transport builds its config, not here.
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> anyhow::Result<Self> {
        let cert_pem = std::fs::read(cert_path)
            .with_context(|| format!("reading TLS certificate {}", cert_path.display()))?;
        let key_pem = std::fs::read(key_path)
            .with_context(|| format!("reading TLS private key {}", key_path.display()))?;

        let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("parsing TLS certificate {}", cert_path.display()))?;
        anyhow::ensure!(
            !certs.is_empty(),
            "no certificate found in {}",
            cert_path.display()
        );

        let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
            .with_context(|| format!("parsing TLS private key {}", key_path.display()))?;
        anyhow::ensure!(
            key.is_some(),
            "no usable private key found in {}",
            key_path.display()
        );

        Ok(Self {
            cert_pem,
            key_pem,
            policy: PqTlsPolicy::default(),
        })
    }

    /// Select the post-quantum policy both listeners use. The default is
    /// [`PqTlsPolicy::PreferPq`]. A policy this build cannot honor makes the
    /// config builders fail closed.
    #[must_use]
    pub fn with_pq_policy(mut self, policy: PqTlsPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The post-quantum policy both listeners use.
    pub fn pq_policy(&self) -> PqTlsPolicy {
        self.policy
    }

    /// Build a rustls `ServerConfig` from the held PEM with an explicit
    /// provider for the configured policy, advertising `alpn`.
    ///
    /// Never uses the process-default provider, so the result does not
    /// depend on a global install and does not panic when Cargo feature
    /// unification compiles both ring and aws-lc-rs into rustls.
    pub fn server_config(&self, alpn: &[&[u8]]) -> anyhow::Result<Arc<ServerConfig>> {
        let provider = crypto_provider(self.policy)?;
        let certs = rustls_pemfile::certs(&mut self.cert_pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .context("parsing TLS certificate")?;
        let key = rustls_pemfile::private_key(&mut self.key_pem.as_slice())
            .context("parsing TLS private key")?
            .context("no usable private key")?;

        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(protocol_versions(self.policy))
            .context("selecting TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("TLS certificate and key")?;
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        if self.policy == PqTlsPolicy::RequirePq {
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            config.max_early_data_size = 0;
        }
        Ok(Arc::new(config))
    }

    /// Build the TLS acceptor for the gRPC listener (ALPN `h2`).
    pub fn grpc_acceptor(&self) -> anyhow::Result<TlsAcceptor> {
        Ok(TlsAcceptor::from(self.server_config(&[ALPN_H2])?))
    }

    /// Build an `axum_server` `RustlsConfig` for the REST listener (ALPN
    /// `h2`, then `http/1.1`).
    pub fn axum_rustls_config(&self) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
        Ok(axum_server::tls_rustls::RustlsConfig::from_config(
            self.server_config(&[ALPN_H2, ALPN_HTTP1])?,
        ))
    }
}

/// Bind `bind` and yield TLS streams that completed a handshake.
///
/// Each handshake runs in its own task under [`HANDSHAKE_TIMEOUT`], so a
/// slow client cannot stall the accept loop. Failed handshakes are logged
/// and dropped. The loop stops once the returned stream is dropped.
pub(crate) async fn tls_incoming(
    bind: SocketAddr,
    acceptor: TlsAcceptor,
) -> anyhow::Result<ReceiverStream<std::io::Result<TlsStream<TcpStream>>>> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("failed to bind gRPC listener on {bind}"))?;
    let (tx, rx) = tokio::sync::mpsc::channel(ACCEPTED_QUEUE);
    let handshake_sem = Arc::new(tokio::sync::Semaphore::new(ACCEPTED_QUEUE));
    tokio::spawn(async move {
        loop {
            let permit = tokio::select! {
                () = tx.closed() => break,
                acquired = Arc::clone(&handshake_sem).acquire_owned() => match acquired {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };
            let stream = tokio::select! {
                () = tx.closed() => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        tracing::debug!(error = %e, "gRPC accept failed");
                        drop(permit);
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                },
            };
            let _ = stream.set_nodelay(true);
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(tls)) => {
                        let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, tx.send(Ok(tls))).await;
                    }
                    Ok(Err(e)) => tracing::debug!(error = %e, "gRPC TLS handshake failed"),
                    Err(_) => tracing::debug!("gRPC TLS handshake timed out"),
                }
            });
        }
    });
    Ok(ReceiverStream::new(rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal valid self-signed cert+key PEM generated via rcgen, shared
    // with the integration tests through the nee crate's helper. Here we
    // generate inline to keep this unit test self-contained.
    //
    // rcgen 0.13.x API: `generate_simple_self_signed` returns
    // `CertifiedKey { cert, key_pair }`. The plan's original code used
    // `signing_key` — corrected to `key_pair` to match the actual API.
    fn cert_and_key() -> (String, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        (cert.cert.pem(), cert.key_pair.serialize_pem())
    }

    fn write(dir: &Path, name: &str, contents: &str) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, contents).unwrap();
        p
    }

    #[test]
    fn loads_valid_pem() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = cert_and_key();
        let cp = write(dir.path(), "cert.pem", &cert);
        let kp = write(dir.path(), "key.pem", &key);
        TlsConfig::from_pem_files(&cp, &kp).expect("valid PEM loads");
    }

    #[test]
    fn missing_cert_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (_, key) = cert_and_key();
        let kp = write(dir.path(), "key.pem", &key);
        let err = TlsConfig::from_pem_files(&dir.path().join("absent.pem"), &kp).unwrap_err();
        assert!(
            err.to_string().contains("reading TLS certificate"),
            "got: {err}"
        );
    }

    #[test]
    fn missing_key_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _) = cert_and_key();
        let cp = write(dir.path(), "cert.pem", &cert);
        let err = TlsConfig::from_pem_files(&cp, &dir.path().join("absent.pem")).unwrap_err();
        assert!(
            err.to_string().contains("reading TLS private key"),
            "got: {err}"
        );
    }

    #[test]
    fn empty_cert_pem_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (_, key) = cert_and_key();
        let cp = write(dir.path(), "cert.pem", "not a pem\n");
        let kp = write(dir.path(), "key.pem", &key);
        let err = TlsConfig::from_pem_files(&cp, &kp).unwrap_err();
        assert!(
            err.to_string().contains("no certificate found"),
            "got: {err}"
        );
    }

    #[test]
    fn no_key_in_pem_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _) = cert_and_key();
        let cp = write(dir.path(), "cert.pem", &cert);
        let kp = write(dir.path(), "key.pem", "not a key\n");
        let err = TlsConfig::from_pem_files(&cp, &kp).unwrap_err();
        assert!(
            err.to_string().contains("no usable private key"),
            "got: {err}"
        );
    }

    #[test]
    fn install_provider_is_idempotent() {
        install_crypto_provider();
        install_crypto_provider(); // must not panic
    }

    fn loaded(policy: PqTlsPolicy) -> (TlsConfig, rustls::pki_types::CertificateDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cp = write(dir.path(), "cert.pem", &cert.cert.pem());
        let kp = write(dir.path(), "key.pem", &cert.key_pair.serialize_pem());
        let cfg = TlsConfig::from_pem_files(&cp, &kp)
            .unwrap()
            .with_pq_policy(policy);
        (cfg, cert.cert.der().clone())
    }

    #[test]
    fn listener_configs_carry_their_alpn() {
        let (cfg, _) = loaded(PqTlsPolicy::PreferPq);
        let grpc = cfg.server_config(&[ALPN_H2]).unwrap();
        assert_eq!(grpc.alpn_protocols, vec![b"h2".to_vec()]);
        let rest = cfg.server_config(&[ALPN_H2, ALPN_HTTP1]).unwrap();
        assert_eq!(
            rest.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        cfg.grpc_acceptor().unwrap();
        cfg.axum_rustls_config().unwrap();
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn default_build_refuses_require_pq() {
        let (cfg, _) = loaded(PqTlsPolicy::RequirePq);
        let err = cfg.server_config(&[ALPN_H2]).unwrap_err();
        assert!(err.downcast_ref::<PqUnavailable>().is_some(), "got: {err}");
        assert!(cfg.grpc_acceptor().is_err());
        assert!(cfg.axum_rustls_config().is_err());
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn default_build_prefer_pq_is_classical_ring() {
        let (cfg, _) = loaded(PqTlsPolicy::PreferPq);
        let server = cfg.server_config(&[ALPN_H2]).unwrap();
        assert!(
            server
                .crypto_provider()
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
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut c = ClientConnection::new(Arc::new(client), name)?;
            let mut s = ServerConnection::new(server)?;
            let mut buf = Vec::new();
            for _ in 0..16 {
                if !c.is_handshaking() && !s.is_handshaking() {
                    break;
                }
                buf.clear();
                c.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    s.read_tls(&mut buf.as_slice()).unwrap();
                    s.process_new_packets()?;
                }
                buf.clear();
                s.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    c.read_tls(&mut buf.as_slice()).unwrap();
                    c.process_new_packets()?;
                }
            }
            let version = s.protocol_version().unwrap();
            let group = s.negotiated_key_exchange_group().unwrap().name();
            Ok((version, group))
        }

        fn client(
            der: &rustls::pki_types::CertificateDer<'static>,
            groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> ClientConfig {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der.clone()).unwrap();
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = groups;
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth()
        }

        #[test]
        fn require_pq_config_is_tls13_mlkem_only_without_resumption() {
            let (cfg, _) = loaded(PqTlsPolicy::RequirePq);
            let server = cfg.server_config(&[ALPN_H2]).unwrap();
            let groups: Vec<_> = server
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect();
            assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
            assert!(
                server
                    .crypto_provider()
                    .cipher_suites
                    .iter()
                    .all(|s| s.version() == &rustls::version::TLS13)
            );
            assert!(!server.session_storage.can_cache());
            assert_eq!(server.send_tls13_tickets, 0);
            assert_eq!(server.max_early_data_size, 0);
            cfg.grpc_acceptor().unwrap();
            cfg.axum_rustls_config().unwrap();
        }

        #[test]
        fn require_pq_negotiates_tls13_x25519mlkem768() {
            let (cfg, der) = loaded(PqTlsPolicy::RequirePq);
            let server = cfg.server_config(&[ALPN_H2]).unwrap();
            let c = client(
                &der,
                vec![kx_group::X25519, kx_group::X25519MLKEM768],
                rustls::ALL_VERSIONS,
            );
            let (version, group) = handshake(server, c).unwrap();
            assert_eq!(version, ProtocolVersion::TLSv1_3);
            assert_eq!(group, NamedGroup::X25519MLKEM768);
        }

        #[test]
        fn require_pq_refuses_classical_only_and_tls12_clients() {
            let (cfg, der) = loaded(PqTlsPolicy::RequirePq);
            let server = cfg.server_config(&[ALPN_H2]).unwrap();
            let classical = client(
                &der,
                vec![kx_group::X25519, kx_group::SECP256R1],
                rustls::ALL_VERSIONS,
            );
            assert!(handshake(Arc::clone(&server), classical).is_err());
            let tls12 = client(
                &der,
                aws_lc_rs::default_provider().kx_groups,
                &[&rustls::version::TLS12],
            );
            assert!(handshake(server, tls12).is_err());
        }

        #[test]
        fn prefer_pq_negotiates_hybrid_and_keeps_classical_fallback() {
            let (cfg, der) = loaded(PqTlsPolicy::PreferPq);
            let server = cfg.server_config(&[ALPN_H2]).unwrap();
            assert_eq!(
                server.crypto_provider().kx_groups.first().map(|g| g.name()),
                Some(NamedGroup::X25519MLKEM768)
            );
            let pq = client(
                &der,
                aws_lc_rs::default_provider().kx_groups,
                rustls::ALL_VERSIONS,
            );
            let (_, group) = handshake(Arc::clone(&server), pq).unwrap();
            assert_eq!(group, NamedGroup::X25519MLKEM768);
            let classical = client(&der, vec![kx_group::X25519], rustls::ALL_VERSIONS);
            let (_, group) = handshake(server, classical).unwrap();
            assert_eq!(group, NamedGroup::X25519);
        }
    }
}
