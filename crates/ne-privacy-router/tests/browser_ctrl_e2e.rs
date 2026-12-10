// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `BrowserControlServer`, `BrowserProxyRuntime`, and `ProxyState`
//! Wave E1 browser egress wiring.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Request, StatusCode};
use ne_privacy_router::browser_ctrl::{
    BrowserControlRequest, BrowserControlResponse, BrowserControlServer, BrowserProxyRuntime,
};
use ne_privacy_router::browser_gate::{IncomingMutationRequest, RegisteredMutationIntent};
use ne_privacy_router::proxy::{ProxyState, handle_request};
use ne_privacy_router::tls::EphemeralCa;
use ne_privacy_router::{PiiEngine, PiiPolicy};
use ne_protocol::browser_tool::{
    INTENT_TOKEN_HEADER, ReadRouteMethod, ReadRouteSchema, ValueConstraint,
};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn sample_read_route() -> ReadRouteSchema {
    let mut query_params = BTreeMap::new();
    query_params.insert(
        "status".to_owned(),
        ValueConstraint::ExactEnum {
            values: vec!["open".to_owned(), "closed".to_owned()],
        },
    );
    ReadRouteSchema {
        canonical_origin: "https://itsm.example.gov".to_owned(),
        exact_canonical_path: "/tickets".to_owned(),
        allowed_methods: vec![ReadRouteMethod::Get, ReadRouteMethod::Head],
        allowed_query_params: query_params,
        allowed_request_headers: BTreeMap::new(),
    }
}

async fn ctrl_rpc(
    sock_path: &std::path::Path,
    req: &BrowserControlRequest,
) -> BrowserControlResponse {
    let mut stream = UnixStream::connect(sock_path).await.expect("connect ctrl");
    let mut payload = serde_json::to_vec(req).expect("serialize");
    payload.push(b'\n');
    stream.write_all(&payload).await.expect("write");
    stream.flush().await.expect("flush");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read line");
    serde_json::from_str(line.trim()).expect("parse resp")
}

#[tokio::test]
async fn control_socket_rejects_world_accessible_parent_dir() {
    let dir = std::env::temp_dir().join(format!("ne-bctrl-perm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let uid = std::fs::metadata(&dir).expect("meta").uid();
    let sock = dir.join("ctrl.sock");
    let err = BrowserControlServer::bind(&sock, uid)
        .await
        .expect_err("must fail closed when parent dir grants group/world access");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxy_browser_runtime_rejects_cleartext_and_disallowed_connect_origins() {
    let runtime = Arc::new(BrowserProxyRuntime::new(
        "ws-1",
        "enc-1",
        vec![sample_read_route()],
    ));
    let engine = Arc::new(PiiEngine::new(&PiiPolicy::default()));
    let ca = Arc::new(EphemeralCa::generate().expect("ca"));
    let state = Arc::new(
        ProxyState::new(engine, 1024 * 1024)
            .with_tls_mitm(ca)
            .expect("mitm")
            .with_browser_runtime(runtime),
    );

    // 1. Cleartext HTTP is rejected fail-closed (https:// only per OD-E1-7).
    let cleartext_req = Request::builder()
        .method(Method::GET)
        .uri("/tickets?status=open")
        .header("host", "itsm.example.gov")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = handle_request(Arc::clone(&state), cleartext_req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. CONNECT to metadata.google.internal or IP literal is rejected fail-closed.
    for target in ["metadata.google.internal:443", "169.254.169.254:443"] {
        let connect_req = Request::builder()
            .method(Method::CONNECT)
            .uri(target)
            .body(Full::new(Bytes::new()))
            .expect("connect req");
        let resp = handle_request(Arc::clone(&state), connect_req).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "CONNECT to {target} must be rejected"
        );
    }
}

#[tokio::test]
async fn control_socket_end_to_end_hold_approve_and_replay_rejection() {
    let dir = std::env::temp_dir().join(format!(
        "ne-bctrl-e2e-{}-{}",
        std::process::id(),
        now_unix()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let current_uid = std::fs::metadata(&dir).expect("meta").uid();
    let sock = dir.join("ctrl.sock");
    let runtime = Arc::new(
        BrowserProxyRuntime::new("ws-1", "enc-1", vec![sample_read_route()])
            .with_hold_timeout(Duration::from_secs(5)),
    );
    let server = BrowserControlServer::bind(&sock, current_uid)
        .await
        .expect("bind private ctrl sock");
    let srv_runtime = Arc::clone(&runtime);
    let srv_task = tokio::spawn(async move {
        let _ = server.serve(srv_runtime).await;
    });

    // Register typed mutation intent over UDS.
    let secret = "e1-live-intent-secret-1234567890abcdef";
    let reg = ctrl_rpc(
        &sock,
        &BrowserControlRequest::RegisterIntent {
            intent: RegisteredMutationIntent {
                intent_id: "intent-live-1".to_owned(),
                intent_secret: secret.to_owned(),
                exact_origin: "https://itsm.example.gov".to_owned(),
                exact_canonical_path: "/tickets/new".to_owned(),
                method: "POST".to_owned(),
                expected_content_type: "application/json".to_owned(),
                expected_field_keys: vec!["title".to_owned()],
                expected_upload_sha256: None,
                route_csrf_headers: vec![],
                expires_at_unix: now_unix() + 10,
                takeover_lease_scoped: false,
            },
        },
    )
    .await;
    assert_eq!(reg, BrowserControlResponse::Ok);

    // Launch awaiting mutation capture in background task.
    let cap_runtime = Arc::clone(&runtime);
    let capture_task = tokio::spawn(async move {
        let headers = vec![
            ("Host".to_owned(), "itsm.example.gov".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            (INTENT_TOKEN_HEADER.to_owned(), secret.to_owned()),
        ];
        let body = br#"{"title":"rotate key"}"#;
        let incoming = IncomingMutationRequest {
            method: "POST",
            canonical_origin: "https://itsm.example.gov",
            raw_path: "/tickets/new",
            raw_query: "",
            headers: &headers,
            body,
            selected_credential_id: None,
            now_unix: now_unix(),
        };
        cap_runtime.capture_and_await_release(&incoming).await
    });

    // Wait briefly for capture to appear in ListPendingCaptures.
    let summary = loop {
        let resp = ctrl_rpc(&sock, &BrowserControlRequest::ListPendingCaptures).await;
        if let BrowserControlResponse::PendingCaptures { captures } = resp
            && let Some(first) = captures.into_iter().next()
        {
            break first;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    // Approve capture with exact V1 commitment over UDS.
    let approve = ctrl_rpc(
        &sock,
        &BrowserControlRequest::ApproveCapture {
            capture_id: summary.capture_id.clone(),
            expected_commitment_v1_hex: summary.commitment_v1_hex.clone(),
        },
    )
    .await;
    assert_eq!(approve, BrowserControlResponse::Ok);

    // The awaiting capture task receives the exact immutable held buffer with X-NE-Intent-Token stripped!
    let held = capture_task
        .await
        .expect("join")
        .expect("approved held request");
    assert_eq!(held.body(), br#"{"title":"rotate key"}"#);
    assert!(
        held.sanitized_headers()
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case(INTENT_TOKEN_HEADER))
    );

    // Replaying the same ApproveCapture fails closed.
    let replay = ctrl_rpc(
        &sock,
        &BrowserControlRequest::ApproveCapture {
            capture_id: summary.capture_id,
            expected_commitment_v1_hex: summary.commitment_v1_hex,
        },
    )
    .await;
    assert!(matches!(replay, BrowserControlResponse::Error { .. }));

    srv_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
