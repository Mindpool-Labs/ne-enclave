// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Ephemeral per-workspace certificate authority for CONNECT interception.
//!
//! The proxy terminates TLS for a CONNECT tunnel with a leaf certificate
//! that the workspace trusts through the public CA certificate. The CA
//! exists only in memory. Its private key is never written to disk, and
//! a new CA is made each time the proxy starts.
//!
//! - [`EphemeralCa`] holds the root and mints one leaf per exact host.
//! - Leaves are cached in a bounded map. A full cache is cleared, so a
//!   workspace that names many hosts cannot grow the proxy without limit.
//! - [`build_https_client`] makes the upstream client. It verifies the
//!   upstream certificate against the webpki roots (or a test root store)
//!   and never accepts an invalid certificate.
//!
//! The default build uses the ring provider, so the static musl release
//! build stays valid; it offers classical key exchange only. The opt-in
//! `pqc-tls` feature switches to the aws-lc-rs provider and the hybrid
//! post-quantum group X25519MLKEM768; see [`PqTlsPolicy`]. Every config is
//! built with an explicit provider, never the process default.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use time::{Duration, OffsetDateTime};

use crate::host;

/// Maximum number of leaf configurations held at once. A full cache is
/// cleared before the next insert.
pub const LEAF_CACHE_CAPACITY: usize = 256;

/// Lifetime of the ephemeral root, in hours. Leaves end with the root.
pub const CA_VALIDITY_HOURS: i64 = 24;

/// Allowance for clock skew at issue time, in minutes.
const BACKDATE_MINUTES: i64 = 5;

/// ALPN protocol the intercepted inner connection speaks.
const ALPN_HTTP1: &[u8] = b"http/1.1";

/// Verified HTTPS client used to forward inspected requests upstream.
pub type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Failure to create certificate or TLS material.
#[derive(Debug, Error)]
pub enum TlsError {
    /// rcgen could not create a key or certificate.
    #[error("certificate generation failed: {0}")]
    Generate(#[source] rcgen::Error),
    /// The host cannot name a leaf certificate. Wildcards and malformed
    /// names are refused.
    #[error("host cannot be used as a leaf certificate name")]
    InvalidHost,
    /// rustls rejected the TLS configuration.
    #[error("TLS configuration failed: {0}")]
    Config(#[source] rustls::Error),
    /// The leaf cache lock was poisoned by an earlier panic.
    #[error("leaf certificate cache is unavailable")]
    CachePoisoned,
    /// The CA's validity window has ended, so it signs no more leaves.
    #[error("workspace CA has expired")]
    CaExpired,
    /// [`PqTlsPolicy::RequirePq`] was requested in a build without `pqc-tls`.
    #[error("post-quantum TLS required, but this build lacks the `pqc-tls` feature")]
    PqUnavailable,
}

/// Post-quantum key-exchange policy for intercepted and upstream TLS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PqTlsPolicy {
    /// Offer X25519MLKEM768 first when the build has it, and keep the
    /// classical groups and TLS 1.2 for peers without it. A build without
    /// `pqc-tls` negotiates classical key exchange only.
    #[default]
    PreferPq,
    /// Accept only TLS 1.3 with X25519MLKEM768. Resumption and early data
    /// are off. A build without `pqc-tls` refuses this policy.
    RequirePq,
}

/// In-memory root CA that signs one leaf per intercepted host.
pub struct EphemeralCa {
    cert: Certificate,
    key: KeyPair,
    cert_pem: String,
    not_after: OffsetDateTime,
    policy: PqTlsPolicy,
    leaves: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl fmt::Debug for EphemeralCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The signing key is never printed. Only public facts appear.
        f.debug_struct("EphemeralCa")
            .field("not_after", &self.not_after)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl EphemeralCa {
    /// Create a fresh ECDSA P-256 root CA under the default
    /// [`PqTlsPolicy::PreferPq`] policy. It is valid from a few minutes ago
    /// until [`CA_VALIDITY_HOURS`] from now.
    pub fn generate() -> Result<Self, TlsError> {
        Self::generate_with_policy(PqTlsPolicy::default())
    }

    /// Create a fresh root CA whose leaves serve TLS under `policy`.
    ///
    /// Fails closed with [`TlsError::PqUnavailable`] when `policy` needs a
    /// provider this build does not have.
    pub fn generate_with_policy(policy: PqTlsPolicy) -> Result<Self, TlsError> {
        crypto_provider(policy)?;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(TlsError::Generate)?;
        let now = OffsetDateTime::now_utc();
        let not_after = now + Duration::hours(CA_VALIDITY_HOURS);

        let mut params = CertificateParams::default();
        params.not_before = now - Duration::minutes(BACKDATE_MINUTES);
        params.not_after = not_after;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "NeuronEdge Enclave workspace CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let cert = params.self_signed(&key).map_err(TlsError::Generate)?;
        let cert_pem = cert.pem();
        Ok(Self {
            cert,
            key,
            cert_pem,
            not_after,
            policy,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// PEM text of the public CA certificate. Holds no key material.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// DER bytes of the public CA certificate, for building a trust store.
    #[must_use]
    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    /// Return a TLS server configuration whose leaf names `host` exactly.
    ///
    /// `host` is a DNS name or an IP literal, bracketed for IPv6. It is
    /// canonicalized first, so the cache keys on the canonical form. A
    /// wildcard is refused. The result is cached, and the cache holds at
    /// most [`LEAF_CACHE_CAPACITY`] hosts.
    ///
    /// The cache lock is held only for lookups and inserts. The key
    /// generation and signing run without it.
    pub fn mint_leaf(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, TlsError> {
        self.ensure_unexpired()?;
        let canonical = canonical_host(host)?;
        {
            let cache = self.leaves.lock().map_err(|_| TlsError::CachePoisoned)?;
            if let Some(config) = cache.get(&canonical) {
                return Ok(Arc::clone(config));
            }
        }

        let san = san_for(&canonical)?;
        let config = Arc::new(self.issue_leaf(&canonical, san)?);

        let mut cache = self.leaves.lock().map_err(|_| TlsError::CachePoisoned)?;
        if let Some(existing) = cache.get(&canonical) {
            return Ok(Arc::clone(existing));
        }
        if cache.len() >= LEAF_CACHE_CAPACITY {
            cache.clear();
        }
        cache.insert(canonical, Arc::clone(&config));
        Ok(config)
    }

    /// Refuse to sign once the CA's validity window has ended.
    fn ensure_unexpired(&self) -> Result<(), TlsError> {
        if OffsetDateTime::now_utc() >= self.not_after {
            return Err(TlsError::CaExpired);
        }
        Ok(())
    }

    /// Number of hosts with a cached leaf.
    #[cfg(test)]
    fn cached_leaf_count(&self) -> usize {
        self.leaves.lock().map(|c| c.len()).unwrap_or_default()
    }

    fn issue_leaf(&self, host: &str, san: SanType) -> Result<rustls::ServerConfig, TlsError> {
        self.ensure_unexpired()?;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(TlsError::Generate)?;

        let mut params = CertificateParams::default();
        params.not_before = OffsetDateTime::now_utc() - Duration::minutes(BACKDATE_MINUTES);
        params.not_after = self.not_after;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.subject_alt_names = vec![san];
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        let leaf = params
            .signed_by(&key, &self.cert, &self.key)
            .map_err(TlsError::Generate)?;
        let chain = vec![leaf.der().clone(), self.cert.der().clone()];
        let private_key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));

        let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider(self.policy)?)
            .with_protocol_versions(protocol_versions(self.policy))
            .map_err(TlsError::Config)?
            .with_no_client_auth()
            .with_single_cert(chain, private_key)
            .map_err(TlsError::Config)?;
        config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
        if self.policy == PqTlsPolicy::RequirePq {
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            config.max_early_data_size = 0;
        }
        Ok(config)
    }
}

/// Protocol versions both sides may negotiate under [`PqTlsPolicy::PreferPq`].
static PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// TLS 1.3 only, for [`PqTlsPolicy::RequirePq`].
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Protocol versions both sides may negotiate under `policy`.
fn protocol_versions(policy: PqTlsPolicy) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match policy {
        PqTlsPolicy::PreferPq => PROTOCOL_VERSIONS,
        PqTlsPolicy::RequirePq => TLS13_ONLY,
    }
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

/// Build the crypto provider for `policy` (ring, classical only). rustls
/// deprecates the ring constructor because it lacks post-quantum key
/// exchange; it stays the default because the static musl release build
/// cannot link aws-lc-rs.
#[cfg(not(feature = "pqc-tls"))]
#[allow(
    deprecated,
    reason = "ring provider is the musl-safe default; post-quantum key exchange is opt-in via pqc-tls"
)]
fn crypto_provider(policy: PqTlsPolicy) -> Result<Arc<CryptoProvider>, TlsError> {
    match policy {
        PqTlsPolicy::RequirePq => Err(TlsError::PqUnavailable),
        PqTlsPolicy::PreferPq => Ok(Arc::new(rustls::crypto::ring::default_provider())),
    }
}

/// Canonical form of a leaf host: lowercase, with brackets kept around IPv6
/// literals and no port. Malformed names, wildcards, and bracketed IPv4
/// are refused.
fn canonical_host(host: &str) -> Result<String, TlsError> {
    let (name, port) = host::split_host_port(host).map_err(|_| TlsError::InvalidHost)?;
    if port.is_some() {
        return Err(TlsError::InvalidHost);
    }
    Ok(name)
}

/// Build the subject alternative name for `host`, refusing wildcards.
fn san_for(host: &str) -> Result<SanType, TlsError> {
    if host.is_empty() || host.contains('*') {
        return Err(TlsError::InvalidHost);
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(SanType::IpAddress(ip));
    }
    let dns_ok = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if !dns_ok {
        return Err(TlsError::InvalidHost);
    }
    let name = rcgen::Ia5String::try_from(host.to_string()).map_err(|_| TlsError::InvalidHost)?;
    Ok(SanType::DnsName(name))
}

/// Client TLS configuration that verifies servers against `roots`, under
/// the default [`PqTlsPolicy::PreferPq`] policy.
pub fn client_config(roots: RootCertStore) -> Result<rustls::ClientConfig, TlsError> {
    client_config_with_policy(roots, PqTlsPolicy::default())
}

/// Client TLS configuration that verifies servers against `roots` under
/// `policy`. [`PqTlsPolicy::RequirePq`] also turns off resumption and early
/// data, and fails closed in a build without `pqc-tls`.
pub fn client_config_with_policy(
    roots: RootCertStore,
    policy: PqTlsPolicy,
) -> Result<rustls::ClientConfig, TlsError> {
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider(policy)?)
        .with_protocol_versions(protocol_versions(policy))
        .map_err(TlsError::Config)?;
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    if policy == PqTlsPolicy::RequirePq {
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
    }
    Ok(config)
}

/// HTTPS client that verifies upstream certificates against the webpki roots.
pub fn build_https_client() -> Result<HttpsClient, TlsError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_https_client_with_roots(roots)
}

/// HTTPS client that verifies upstream certificates against `roots`.
///
/// Use this for loopback tests, where the upstream certificate comes from
/// a test CA. Production code uses [`build_https_client`].
pub fn build_https_client_with_roots(roots: RootCertStore) -> Result<HttpsClient, TlsError> {
    let config = client_config(roots)?;
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_only()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use tokio::io::duplex;

    /// Run a TLS handshake over an in-memory pipe. Returns the server
    /// result and the client result, so a test can check both.
    async fn handshake(
        server: Arc<rustls::ServerConfig>,
        client: rustls::ClientConfig,
        name: ServerName<'static>,
    ) -> (bool, bool) {
        let (c_io, s_io) = duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let server_task = tokio::spawn(async move { acceptor.accept(s_io).await.is_ok() });
        // Keep the client stream open until the server finishes. Dropping it
        // early closes the pipe while the server still writes session tickets.
        let client_stream = connector.connect(name, c_io).await;
        let client_ok = client_stream.is_ok();
        let server_ok = server_task.await.unwrap_or(false);
        drop(client_stream);
        (server_ok, client_ok)
    }

    fn trusting(ca: &EphemeralCa) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(ca.ca_cert_der()).expect("add CA root");
        roots
    }

    #[test]
    fn generated_ca_pem_is_a_certificate_without_key_material() {
        let ca = EphemeralCa::generate().expect("generate");
        let pem = ca.ca_cert_pem();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");
        assert!(!pem.contains("PRIVATE"), "CA PEM must hold no key");
    }

    #[test]
    fn debug_output_never_shows_key_material() {
        let ca = EphemeralCa::generate().expect("generate");
        let dbg = format!("{ca:?}");
        assert!(dbg.contains("EphemeralCa"));
        assert!(!dbg.contains("PRIVATE"));
        assert!(!dbg.contains("BEGIN"));
    }

    #[test]
    fn generated_ca_is_not_the_same_each_time() {
        let a = EphemeralCa::generate().expect("a");
        let b = EphemeralCa::generate().expect("b");
        assert_ne!(a.ca_cert_pem(), b.ca_cert_pem());
    }

    #[test]
    fn san_accepts_dns_ipv4_and_bracketed_ipv6_and_refuses_wildcards() {
        assert!(matches!(
            san_for("api.example.com"),
            Ok(SanType::DnsName(_))
        ));
        assert!(matches!(san_for("127.0.0.1"), Ok(SanType::IpAddress(_))));
        assert!(matches!(san_for("[::1]"), Ok(SanType::IpAddress(_))));
        assert!(matches!(
            san_for("*.example.com"),
            Err(TlsError::InvalidHost)
        ));
        assert!(matches!(san_for(""), Err(TlsError::InvalidHost)));
        assert!(matches!(san_for("a b.example"), Err(TlsError::InvalidHost)));
    }

    #[test]
    fn mint_leaf_refuses_wildcard_host() {
        let ca = EphemeralCa::generate().expect("generate");
        assert!(matches!(
            ca.mint_leaf("*.example.com"),
            Err(TlsError::InvalidHost)
        ));
        assert_eq!(ca.cached_leaf_count(), 0);
    }

    #[test]
    fn canonical_host_lowercases_and_refuses_ports_and_bracketed_ipv4() {
        assert_eq!(
            canonical_host("API.Example.com").ok().as_deref(),
            Some("api.example.com")
        );
        assert_eq!(canonical_host("[::1]").ok().as_deref(), Some("[::1]"));
        assert_eq!(
            canonical_host("127.0.0.1").ok().as_deref(),
            Some("127.0.0.1")
        );
        assert!(matches!(
            canonical_host("api.example.com:443"),
            Err(TlsError::InvalidHost)
        ));
        assert!(matches!(
            canonical_host("[127.0.0.1]"),
            Err(TlsError::InvalidHost)
        ));
        assert!(matches!(
            canonical_host("bad..label.example"),
            Err(TlsError::InvalidHost)
        ));
        let long_label = format!("{}.example.com", "a".repeat(64));
        assert!(matches!(
            canonical_host(&long_label),
            Err(TlsError::InvalidHost)
        ));
    }

    #[test]
    fn mint_leaf_keys_the_cache_on_the_canonical_host() {
        let ca = EphemeralCa::generate().expect("generate");
        let first = ca.mint_leaf("API.example.com").expect("first");
        let second = ca.mint_leaf("api.example.com").expect("second");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(ca.cached_leaf_count(), 1);
    }

    #[test]
    fn mint_leaf_refuses_once_the_ca_has_expired() {
        let mut ca = EphemeralCa::generate().expect("generate");
        ca.mint_leaf("api.example.com").expect("leaf while valid");

        ca.not_after = OffsetDateTime::now_utc() - Duration::seconds(1);

        assert!(
            matches!(ca.mint_leaf("api.example.com"), Err(TlsError::CaExpired)),
            "a cached leaf must not be served from an expired CA"
        );
        assert!(matches!(
            ca.mint_leaf("new.example.com"),
            Err(TlsError::CaExpired)
        ));
        assert_eq!(
            ca.cached_leaf_count(),
            1,
            "no new leaf is cached once expired"
        );
    }

    #[test]
    fn mint_leaf_advertises_http1_alpn() {
        let ca = EphemeralCa::generate().expect("generate");
        let cfg = ca.mint_leaf("api.example.com").expect("leaf");
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn mint_leaf_returns_cached_config_for_same_host() {
        let ca = EphemeralCa::generate().expect("generate");
        let first = ca.mint_leaf("api.example.com").expect("first");
        let second = ca.mint_leaf("api.example.com").expect("second");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(ca.cached_leaf_count(), 1);
    }

    #[test]
    fn cache_clears_when_full_and_never_exceeds_capacity() {
        let ca = EphemeralCa::generate().expect("generate");
        for i in 0..LEAF_CACHE_CAPACITY {
            ca.mint_leaf(&format!("h{i}.example.com")).expect("leaf");
        }
        assert_eq!(ca.cached_leaf_count(), LEAF_CACHE_CAPACITY);

        ca.mint_leaf("overflow.example.com").expect("leaf");
        assert_eq!(
            ca.cached_leaf_count(),
            1,
            "a full cache is cleared before the next insert"
        );
        assert!(ca.cached_leaf_count() <= LEAF_CACHE_CAPACITY);
    }

    #[tokio::test]
    async fn leaf_verifies_for_its_exact_host_under_the_ca() {
        let ca = EphemeralCa::generate().expect("generate");
        let server = ca.mint_leaf("api.example.com").expect("leaf");
        let client = client_config(trusting(&ca)).expect("client config");
        let name = ServerName::try_from("api.example.com").expect("name");
        let (server_ok, client_ok) = handshake(server, client, name).await;
        assert!(server_ok, "server side of the handshake failed");
        assert!(client_ok, "client did not accept the leaf for its host");
    }

    #[tokio::test]
    async fn leaf_is_refused_for_a_different_host() {
        let ca = EphemeralCa::generate().expect("generate");
        let server = ca.mint_leaf("api.example.com").expect("leaf");
        let client = client_config(trusting(&ca)).expect("client config");
        let name = ServerName::try_from("other.example.com").expect("name");
        let (_, client_ok) = handshake(server, client, name).await;
        assert!(!client_ok, "leaf for one host must not verify for another");
    }

    #[tokio::test]
    async fn leaf_is_refused_by_a_client_that_does_not_trust_the_ca() {
        let ca = EphemeralCa::generate().expect("generate");
        let other = EphemeralCa::generate().expect("other");
        let server = ca.mint_leaf("api.example.com").expect("leaf");
        let client = client_config(trusting(&other)).expect("client config");
        let name = ServerName::try_from("api.example.com").expect("name");
        let (_, client_ok) = handshake(server, client, name).await;
        assert!(!client_ok, "an untrusted CA must not verify");
    }

    #[test]
    fn default_https_client_builds_with_webpki_roots() {
        assert!(build_https_client().is_ok());
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn default_build_refuses_require_pq() {
        assert!(matches!(
            EphemeralCa::generate_with_policy(PqTlsPolicy::RequirePq),
            Err(TlsError::PqUnavailable)
        ));
        assert!(matches!(
            client_config_with_policy(RootCertStore::empty(), PqTlsPolicy::RequirePq),
            Err(TlsError::PqUnavailable)
        ));
    }

    #[cfg(not(feature = "pqc-tls"))]
    #[test]
    fn default_build_prefer_pq_is_classical_ring() {
        let ca = EphemeralCa::generate().expect("generate");
        let cfg = ca.mint_leaf("api.example.com").expect("leaf");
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
        fn sync_handshake(
            server: Arc<rustls::ServerConfig>,
            client: ClientConfig,
        ) -> Result<(ProtocolVersion, NamedGroup), rustls::Error> {
            let name = ServerName::try_from("api.example.com").expect("name");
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

        fn peer_client(
            ca: &EphemeralCa,
            groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> ClientConfig {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = groups;
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .expect("client versions")
                .with_root_certificates(trusting(ca))
                .with_no_client_auth()
        }

        #[test]
        fn require_pq_leaf_is_tls13_mlkem_only_without_resumption() {
            let ca = EphemeralCa::generate_with_policy(PqTlsPolicy::RequirePq).expect("ca");
            let cfg = ca.mint_leaf("api.example.com").expect("leaf");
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
        fn require_pq_leaf_negotiates_tls13_x25519mlkem768() {
            let ca = EphemeralCa::generate_with_policy(PqTlsPolicy::RequirePq).expect("ca");
            let cfg = ca.mint_leaf("api.example.com").expect("leaf");
            let c = peer_client(
                &ca,
                vec![kx_group::X25519, kx_group::X25519MLKEM768],
                rustls::ALL_VERSIONS,
            );
            let (version, group) = sync_handshake(cfg, c).expect("handshake");
            assert_eq!(version, ProtocolVersion::TLSv1_3);
            assert_eq!(group, NamedGroup::X25519MLKEM768);
        }

        #[test]
        fn require_pq_leaf_refuses_classical_only_and_tls12_clients() {
            let ca = EphemeralCa::generate_with_policy(PqTlsPolicy::RequirePq).expect("ca");
            let cfg = ca.mint_leaf("api.example.com").expect("leaf");
            let classical = peer_client(
                &ca,
                vec![kx_group::X25519, kx_group::SECP256R1],
                rustls::ALL_VERSIONS,
            );
            assert!(sync_handshake(Arc::clone(&cfg), classical).is_err());
            let tls12 = peer_client(
                &ca,
                aws_lc_rs::default_provider().kx_groups,
                &[&rustls::version::TLS12],
            );
            assert!(sync_handshake(cfg, tls12).is_err());
        }

        #[test]
        fn require_pq_client_refuses_a_classical_only_server() {
            let ca = EphemeralCa::generate().expect("ca");
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![kx_group::X25519];
            let leaf = ca.mint_leaf("api.example.com").expect("leaf");
            let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(rustls::ALL_VERSIONS)
                .expect("versions")
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(&leaf.cert_resolver));
            let client = client_config_with_policy(trusting(&ca), PqTlsPolicy::RequirePq)
                .expect("pqc build accepts RequirePq");
            assert!(sync_handshake(Arc::new(server), client).is_err());
        }

        #[test]
        fn require_pq_client_and_leaf_agree_on_x25519mlkem768() {
            let ca = EphemeralCa::generate_with_policy(PqTlsPolicy::RequirePq).expect("ca");
            let cfg = ca.mint_leaf("api.example.com").expect("leaf");
            let client =
                client_config_with_policy(trusting(&ca), PqTlsPolicy::RequirePq).expect("client");
            let (version, group) = sync_handshake(cfg, client).expect("handshake");
            assert_eq!(version, ProtocolVersion::TLSv1_3);
            assert_eq!(group, NamedGroup::X25519MLKEM768);
        }

        #[test]
        fn prefer_pq_leaf_puts_x25519mlkem768_first() {
            let ca = EphemeralCa::generate().expect("ca");
            let cfg = ca.mint_leaf("api.example.com").expect("leaf");
            assert_eq!(
                cfg.crypto_provider().kx_groups.first().map(|g| g.name()),
                Some(NamedGroup::X25519MLKEM768)
            );
            let client = client_config(trusting(&ca)).expect("client");
            let (_, group) = sync_handshake(cfg, client).expect("handshake");
            assert_eq!(group, NamedGroup::X25519MLKEM768);
        }
    }
}
