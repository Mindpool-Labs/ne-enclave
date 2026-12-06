// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Loopback end-to-end tests for CONNECT TLS interception.
//!
//! Each test starts the proxy on an ephemeral port with a fresh
//! [`EphemeralCa`]. The client opens a CONNECT tunnel, trusts the CA, and
//! sends HTTP/1.1 inside the TLS session. The upstream is a loopback TLS
//! server whose leaf the same CA signed. These tests bind 127.0.0.1 and
//! need local bind permission.
//!
//! The registry test needs no upstream: the supply-chain gate refuses the
//! request before any connection is made.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::header::{AUTHORIZATION, HOST};
use http_body_util::{BodyExt, Collected, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ne_privacy_router::credentials::{
    CredentialRule, CredentialRuleConfig, SecretSourceConfig, build_rules,
};
use ne_privacy_router::proxy::{ProxyState, serve};
use ne_privacy_router::tls::{EphemeralCa, client_config};
use ne_privacy_router::{EntityType, PiiAction, PiiEngine, PiiPolicy};
use openshell_supply_chain::{DenylistEntry, LicensePolicy, SupplyChainPolicy, VulnThresholds};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PLACEHOLDER: &str = "ne-placeholder-e2e-5b1f";
const SECRET: &str = "sk-e2e-REAL-SECRET-7c4a";
const SSN_BODY: &[u8] = b"my ssn is 123-45-6789";

/// Shared record of the request bodies a loopback upstream received.
type Received = Arc<Mutex<Vec<Vec<u8>>>>;

fn engine_with(enforcement: &str) -> PiiEngine {
    let action = if enforcement == "block" {
        PiiAction::Block
    } else {
        PiiAction::Redact
    };
    let mut entities = HashMap::new();
    entities.insert(EntityType::Ssn, action);
    PiiEngine::new(&PiiPolicy {
        enforcement: enforcement.to_string(),
        entities,
        ..PiiPolicy::default()
    })
}

/// Trust store holding only the proxy's ephemeral CA.
fn roots_for(ca: &EphemeralCa) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_cert_der()).expect("add CA root");
    roots
}

/// Loopback TLS upstream. It records each request body, answers with the
/// same body, and echoes the `authorization` header it received in
/// `x-seen-authorization`.
async fn spawn_tls_upstream(ca: &EphemeralCa) -> (SocketAddr, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(ca.mint_leaf("127.0.0.1").unwrap());
    let received: Received = Arc::new(Mutex::new(Vec::new()));
    let rec = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let rec = Arc::clone(&rec);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rec = Arc::clone(&rec);
                    async move {
                        let seen = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none")
                            .to_string();
                        let body = req
                            .collect()
                            .await
                            .map(Collected::to_bytes)
                            .unwrap_or_default();
                        rec.lock().unwrap().push(body.to_vec());
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-seen-authorization", seen)
                            .body(Full::new(body))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, received)
}

/// Start the proxy with `state` on an ephemeral loopback port.
async fn spawn_proxy(state: ProxyState) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, Arc::new(state)).await;
    });
    addr
}

/// Read a CONNECT response head one byte at a time, so no tunnel bytes are
/// consumed.
async fn read_head(tcp: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0_u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = tcp.read(&mut byte).await.unwrap();
        assert!(n == 1, "proxy closed before the CONNECT head");
        buf.push(byte[0]);
    }
    String::from_utf8_lossy(&buf).to_string()
}

/// Open a CONNECT tunnel to `target`, verify the proxy leaf as
/// `server_name` against `roots`, then send `req` inside the tunnel.
async fn tunnel_send(
    proxy: SocketAddr,
    target: &str,
    server_name: &str,
    roots: RootCertStore,
    req: Request<Full<Bytes>>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    let connect = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    tcp.write_all(connect.as_bytes()).await.unwrap();
    let head = read_head(&mut tcp).await;
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "CONNECT not accepted: {head}"
    );

    let connector = TlsConnector::from(Arc::new(client_config(roots).unwrap()));
    let name = ServerName::try_from(server_name.to_string()).unwrap();
    let tls = connector.connect(name, tcp).await.expect("tls to proxy");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.collect().await.unwrap().to_bytes().to_vec();
    (status, headers, body)
}

fn inner_post(host: &str, body: &'static [u8], auth: Option<&str>) -> Request<Full<Bytes>> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/v1/x")
        .header(HOST, host);
    if let Some(value) = auth {
        b = b.header(AUTHORIZATION, value);
    }
    b.body(Full::new(Bytes::from_static(body))).unwrap()
}

static SECRET_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Build credential rules whose secret comes from a fresh temp file.
fn credential_rules(allowed: &[&str], require_tls: bool) -> Vec<CredentialRule> {
    let seq = SECRET_SEQ.fetch_add(1, Ordering::SeqCst);
    let path =
        std::env::temp_dir().join(format!("ne-https-e2e-{}-{seq}.secret", std::process::id()));
    std::fs::write(&path, format!("{SECRET}\n")).unwrap();
    let cfg = CredentialRuleConfig {
        name: "e2e-api".to_string(),
        header_name: "Authorization".to_string(),
        placeholder: PLACEHOLDER.to_string(),
        allowed_hosts: allowed.iter().map(|h| (*h).to_string()).collect(),
        require_tls,
        secret: SecretSourceConfig {
            env: None,
            file: Some(path),
        },
    };
    build_rules(&[cfg]).unwrap()
}

fn mitm_state(engine: PiiEngine, ca: &Arc<EphemeralCa>) -> ProxyState {
    ProxyState::new(Arc::new(engine), 64 * 1024)
        .with_tls_mitm_and_roots(Arc::clone(ca), roots_for(ca))
        .unwrap()
}

#[tokio::test]
async fn https_pii_is_redacted_before_the_upstream_sees_it() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let (upstream, received) = spawn_tls_upstream(&ca).await;
    let proxy = spawn_proxy(mitm_state(engine_with("redact"), &ca)).await;

    let target = format!("127.0.0.1:{}", upstream.port());
    let (status, _, _) = tunnel_send(
        proxy,
        &target,
        "127.0.0.1",
        roots_for(&ca),
        inner_post(&target, SSN_BODY, None),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let got = received.lock().unwrap();
    assert_eq!(got.len(), 1, "upstream should see one request");
    let text = String::from_utf8_lossy(&got[0]).to_string();
    assert!(
        !text.contains("123-45-6789"),
        "raw SSN reached upstream: {text}"
    );
}

#[tokio::test]
async fn https_pii_block_returns_403_and_upstream_is_not_called() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let (upstream, received) = spawn_tls_upstream(&ca).await;
    let proxy = spawn_proxy(mitm_state(engine_with("block"), &ca)).await;

    let target = format!("127.0.0.1:{}", upstream.port());
    let (status, _, body) = tunnel_send(
        proxy,
        &target,
        "127.0.0.1",
        roots_for(&ca),
        inner_post(&target, SSN_BODY, None),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("pii_blocked"));
    assert!(received.lock().unwrap().is_empty(), "upstream was called");
}

#[tokio::test]
async fn https_supply_chain_denylist_blocks_registry_request_without_dialing() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let policy = SupplyChainPolicy {
        enforcement: "enforce".to_string(),
        vulnerability_thresholds: VulnThresholds::default(),
        license_policy: LicensePolicy::default(),
        denylist: vec![DenylistEntry {
            package: "left-pad".to_string(),
            ecosystem: "npm".to_string(),
            reason: "incident".to_string(),
        }],
        version_pinning: Vec::new(),
        osv_cache_ttl_hours: 1,
    };
    let state = mitm_state(engine_with("audit"), &ca)
        .with_supply_chain(&policy)
        .unwrap();
    let proxy = spawn_proxy(state).await;

    let req = Request::builder()
        .method(Method::GET)
        .uri("/left-pad/-/left-pad-1.3.0.tgz")
        .header(HOST, "registry.npmjs.org")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (status, _, body) = tunnel_send(
        proxy,
        "registry.npmjs.org:443",
        "registry.npmjs.org",
        roots_for(&ca),
        req,
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], "supply_chain_blocked");
}

#[tokio::test]
async fn https_credential_is_rewritten_for_an_allowed_tunnel_target() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let (upstream, _) = spawn_tls_upstream(&ca).await;
    let target = format!("127.0.0.1:{}", upstream.port());
    let rules = credential_rules(&[&format!("https://{target}")], false);
    let state = mitm_state(engine_with("audit"), &ca).with_credentials(rules);
    let proxy = spawn_proxy(state).await;

    let auth = format!("Bearer {PLACEHOLDER}");
    let (status, headers, _) = tunnel_send(
        proxy,
        &target,
        "127.0.0.1",
        roots_for(&ca),
        inner_post(&target, b"hi", Some(&auth)),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("x-seen-authorization").unwrap(),
        format!("Bearer {SECRET}").as_str(),
    );
}

#[tokio::test]
async fn https_credential_is_refused_for_a_disallowed_tunnel_host() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let (upstream, received) = spawn_tls_upstream(&ca).await;
    let target = format!("127.0.0.1:{}", upstream.port());
    // The allowlist names the same port on another host, so the tunnel to 127.0.0.1 is refused.
    let rules = credential_rules(&[&format!("https://localhost:{}", upstream.port())], false);
    let state = mitm_state(engine_with("audit"), &ca).with_credentials(rules);
    let proxy = spawn_proxy(state).await;

    let auth = format!("Bearer {PLACEHOLDER}");
    let (status, _, body) = tunnel_send(
        proxy,
        &target,
        "127.0.0.1",
        roots_for(&ca),
        inner_post(&target, b"hi", Some(&auth)),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("credential_blocked"));
    assert!(received.lock().unwrap().is_empty(), "upstream was called");
}

#[tokio::test]
async fn https_credential_is_refused_for_a_disallowed_tunnel_port() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let (upstream, received) = spawn_tls_upstream(&ca).await;
    let target = format!("127.0.0.1:{}", upstream.port());
    // The allowlist names port 9, so the request to the real upstream port is refused.
    let rules = credential_rules(&["https://127.0.0.1:9"], false);
    let state = mitm_state(engine_with("audit"), &ca).with_credentials(rules);
    let proxy = spawn_proxy(state).await;

    let auth = format!("Bearer {PLACEHOLDER}");
    let (status, _, body) = tunnel_send(
        proxy,
        &target,
        "127.0.0.1",
        roots_for(&ca),
        inner_post(&target, b"hi", Some(&auth)),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("credential_blocked"));
    assert!(!String::from_utf8_lossy(&body).contains(SECRET));
    assert!(received.lock().unwrap().is_empty(), "upstream was called");
}

#[tokio::test]
async fn require_tls_refuses_cleartext_and_releases_the_secret_only_over_tls() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let (upstream, _) = spawn_tls_upstream(&ca).await;
    let target = format!("127.0.0.1:{}", upstream.port());
    let rules = credential_rules(&[&target], true);
    let state = mitm_state(engine_with("audit"), &ca).with_credentials(rules);
    let proxy = spawn_proxy(state).await;

    // Cleartext HTTP to the proxy: refused with 403 before any forward.
    let plain: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let auth = format!("Bearer {PLACEHOLDER}");
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy}/v1/x"))
        .header(HOST, target.as_str())
        .header(AUTHORIZATION, auth.as_str())
        .body(Full::new(Bytes::from_static(b"hi")))
        .unwrap();
    let resp = plain.request(req).await.expect("cleartext request");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // The same rule releases the secret inside a verified TLS tunnel.
    let (status, headers, _) = tunnel_send(
        proxy,
        &target,
        "127.0.0.1",
        roots_for(&ca),
        inner_post(&target, b"hi", Some(&auth)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("x-seen-authorization").unwrap(),
        format!("Bearer {SECRET}").as_str(),
    );
}

#[tokio::test]
async fn domain_fronting_host_mismatch_returns_421_and_is_not_forwarded() {
    let ca = Arc::new(EphemeralCa::generate().unwrap());
    let (upstream, received) = spawn_tls_upstream(&ca).await;
    let proxy = spawn_proxy(mitm_state(engine_with("audit"), &ca)).await;

    let target = format!("127.0.0.1:{}", upstream.port());
    let (status, _, _) = tunnel_send(
        proxy,
        &target,
        "127.0.0.1",
        roots_for(&ca),
        inner_post("evil.example", b"hi", None),
    )
    .await;

    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert!(received.lock().unwrap().is_empty(), "upstream was called");
}

#[tokio::test]
async fn connect_without_interception_is_refused_with_405() {
    let proxy = spawn_proxy(ProxyState::new(Arc::new(engine_with("audit")), 1024)).await;

    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
        .await
        .unwrap();
    let head = read_head(&mut tcp).await;
    assert!(
        head.starts_with("HTTP/1.1 405"),
        "expected 405, got: {head}"
    );
}
