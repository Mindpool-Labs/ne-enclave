// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Host half of the privacy test. Only this process receives the secret.
#![forbid(unsafe_code)]

use std::{path::Path, sync::Arc};

use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use ne_privacy_router::{
    PiiEngine, policy_loader,
    proxy::{self, ProxyState},
    tls::EphemeralCa,
};
use rustls::RootCertStore;
use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn record(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, tls: bool) {
    let service = service_fn(move |request: Request<Incoming>| async move {
        let (parts, body) = request.into_parts();
        let body = body.collect().await?.to_bytes();
        let secret = std::env::var("NE_TEST_CREDENTIAL").ok();
        let auth = parts
            .headers
            .get("authorization")
            .and_then(|h| h.to_str().ok());
        // Report only comparisons. Never reflect the injected header to the client.
        println!(
            "{}",
            json!({
                "kind": "upstream", "path": parts.uri.path(), "tls": tls,
                "host": parts.headers.get("host").and_then(|h| h.to_str().ok()),
                "injected": auth.is_some() && auth == secret.as_deref(),
                "redacted": body == "my ssn is [REDACTED:ssn]",
                "leak": body.windows(11).any(|s| s == b"123-45-6789")
                    || parts.headers.values().any(|h| h.as_bytes().windows(11).any(|s| s == b"123-45-6789")),
            })
        );
        Ok::<_, hyper::Error>(Response::new(Empty::<Bytes>::new()))
    });
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(io), service)
        .await;
}

async fn upstream(tls: Option<TlsAcceptor>) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind upstream: {e}"))?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                if let Some(acceptor) = tls {
                    if let Ok(stream) = acceptor.accept(tcp).await {
                        record(stream, true).await;
                    }
                } else {
                    record(tcp, false).await;
                }
            });
        }
    });
    Ok(addr.to_string())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let ip = std::env::args().nth(1).ok_or("missing bind IP")?;
    let mode = std::env::args().nth(2).ok_or("missing PII mode")?;
    let origin = EphemeralCa::generate()?;
    let mut roots = RootCertStore::empty();
    roots.add(origin.ca_cert_der())?;
    let https = upstream(Some(TlsAcceptor::from(origin.mint_leaf("127.0.0.1")?))).await?;
    let http = upstream(None).await?;
    let registry = if ip == "127.0.0.1" {
        "registry.npmjs.org:443".to_owned()
    } else {
        let addr = upstream(Some(TlsAcceptor::from(
            origin.mint_leaf("registry.npmjs.org")?,
        )))
        .await?;
        format!(
            "registry.npmjs.org:{}",
            addr.parse::<std::net::SocketAddr>()?.port()
        )
    };
    let policy = format!(
        r#"enforcement: {mode}
entities:
  ssn: {mode}
credentials:
  - name: test-token
    header_name: Authorization
    placeholder: opaque-slot-7c4a
    require_tls: true
    allowed_hosts: ["{https}"]
    secret:
      env: NE_TEST_CREDENTIAL
supply_chain:
  enforcement: enforce
  denylist:
    - package: left-pad
      ecosystem: npm
      reason: test
"#
    );
    let path = Path::new("policy.yaml");
    std::fs::write(path, policy)?;
    let loaded = policy_loader::load_policy_from_path(path)?;
    let ca = Arc::new(EphemeralCa::generate()?);
    let state = ProxyState::new(Arc::new(PiiEngine::new(&loaded.pii)), 65536)
        .with_audit_stdout(true)
        .with_credentials(loaded.credentials)
        .with_supply_chain(&loaded.supply_chain.ok_or("missing supply chain policy")?)?
        .with_tls_mitm_and_roots(ca.clone(), roots)?;
    let listener = TcpListener::bind((ip.as_str(), 0)).await?;
    std::fs::write("ca.der", ca.ca_cert_der())?;
    println!("{} {http} {https} {registry}", listener.local_addr()?);
    proxy::serve(listener, Arc::new(state)).await?;
    Ok(())
}
