// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Privacy-router HTTP reverse proxy.
//!
//! Reads an inbound HTTP/1.1 request, buffers the body up to a hard cap,
//! runs it through the PII engine, then either forwards the (possibly
//! redacted) body to the upstream destination or returns a 403 to the
//! client. A body larger than the cap is never buffered in full and is
//! never forwarded: the proxy answers 413 and records a blocked
//! decision. The upstream destination is taken from the inbound `Host:`
//! header — the iptables DNAT rule rewrites the
//! kernel-level destination to the proxy without touching the
//! application-level URI, so `Host:` still names the workspace's
//! intended endpoint.
//!
//! The module is split into a small pure core ([`scan_body`]) and the
//! hyper-driven I/O ([`serve`], [`handle_request`], [`forward`]) so the
//! detection / redaction / block branches can be unit-tested without
//! standing up a TCP listener. This implementation covers the request-direction
//! path only; response-direction scanning is intentionally out of scope
//! for the current implementation (the model output that comes back is not customer
//! PII).

use std::convert::Infallible;
use std::io::Write;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Body;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use thiserror::Error;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::{PiiApplyResult, PiiEngine};

/// Default hard cap on body buffering. The effective cap for a request
/// is the smaller of this value and the engine's
/// `policy.max_body_bytes`. A body larger than the effective cap is
/// rejected with 413 and is never forwarded, because the engine cannot
/// scan it.
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Why the proxy could not buffer an inbound request body.
#[derive(Debug, Error)]
pub enum BodyReadError {
    /// The body is larger than the buffering cap.
    #[error("request body exceeds the {limit}-byte limit")]
    TooLarge {
        /// The cap that the body exceeded, in bytes.
        limit: usize,
    },
    /// The body stream failed before the end of the body.
    #[error("failed to read request body: {0}")]
    Read(#[source] BoxError),
}

/// Buffer `body` in memory, reading at most `limit` bytes.
///
/// The declared length is checked first, so a request that announces an
/// oversize body is rejected before the proxy reads any of it. A body
/// with no declared length is read through a length-limited wrapper,
/// which stops at the first frame that crosses `limit`. In both cases
/// the proxy holds at most `limit` bytes of the body.
pub async fn read_body_bounded<B>(body: B, limit: usize) -> Result<Bytes, BodyReadError>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    if body.size_hint().lower() > limit_u64 {
        return Err(BodyReadError::TooLarge { limit });
    }
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
            Err(BodyReadError::TooLarge { limit })
        }
        Err(e) => Err(BodyReadError::Read(e)),
    }
}

/// Outcome of scanning a request body against a [`PiiEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Body is unmodified — forward as-is.
    Passthrough,
    /// Detections in audit mode — body unmodified, count surfaced
    /// for the eventual audit chain.
    Audited {
        /// Number of detections in this body.
        count: usize,
    },
    /// At least one detection was in redact mode and no detection
    /// triggered block; the returned body has the matches redacted.
    Redacted {
        /// The redacted body bytes.
        body: Vec<u8>,
        /// Number of redactions actually applied to the body.
        count: usize,
    },
    /// At least one detection's policy action was block; the engine
    /// refused to process this body.
    Blocked {
        /// Number of detections found in the body.
        detection_count: usize,
    },
}

/// Scan `body` against `engine` and reduce the engine's
/// [`PiiApplyResult`] to a forward / modify / reject [`ScanOutcome`].
pub fn scan_body(engine: &PiiEngine, body: &[u8]) -> ScanOutcome {
    let mut buf = body.to_vec();
    let detections = engine.detect(&buf);
    if detections.is_empty() {
        return ScanOutcome::Passthrough;
    }
    let count = detections.len();
    match engine.apply(&mut buf, &detections) {
        PiiApplyResult::Clean => ScanOutcome::Passthrough,
        PiiApplyResult::Audited(_) => ScanOutcome::Audited { count },
        PiiApplyResult::Redacted {
            count: redacted, ..
        } => ScanOutcome::Redacted {
            body: buf,
            count: redacted,
        },
        PiiApplyResult::Blocked { detections } => ScanOutcome::Blocked {
            detection_count: detections.len(),
        },
    }
}

/// Shared state held across all request handlers driven by [`serve`].
pub struct ProxyState {
    engine: Arc<PiiEngine>,
    client: Client<HttpConnector, Full<Bytes>>,
    max_body_bytes: usize,
    audit_stdout: bool,
    #[cfg(test)]
    recorded_decisions: std::sync::Mutex<Vec<Decision>>,
}

impl ProxyState {
    /// Build new state with a freshly-constructed HTTP client (HTTP-only,
    /// matching the cleartext-only scope). Audit-stdout emission defaults
    /// off; the supervisor flips it on via [`Self::with_audit_stdout`]
    /// when spawning the binary inside a workspace netns so each
    /// decision lands as a JSON line in the signed audit chain.
    #[must_use]
    pub fn new(engine: Arc<PiiEngine>, max_body_bytes: usize) -> Self {
        let client = Client::builder(TokioExecutor::new()).build_http();
        Self {
            engine,
            client,
            max_body_bytes,
            audit_stdout: false,
            #[cfg(test)]
            recorded_decisions: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Enable stdout audit emission. One JSON line per request,
    /// shape pinned by [`emit_decision`]; the supervisor's stdout
    /// relay (`relay_privacy_audit_lines`) signs each line into the
    /// audit chain. Off-by-default keeps the binary usable
    /// standalone without polluting stdout for non-supervised
    /// consumers.
    #[must_use]
    pub fn with_audit_stdout(mut self, on: bool) -> Self {
        self.audit_stdout = on;
        self
    }

    /// Engine accessor — primarily intended for tests and audit hooks.
    #[must_use]
    pub fn engine(&self) -> &PiiEngine {
        &self.engine
    }

    /// Effective body cap for one request: the smaller of the proxy cap
    /// and the engine's `policy.max_body_bytes`. The proxy never buffers
    /// more than this, and the engine never sees a body it would skip.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        self.max_body_bytes.min(self.engine.policy().max_body_bytes)
    }

    /// Surface one decision for audit. Every request that reaches a
    /// decision passes through here exactly once.
    fn record_decision(&self, host: &str, path: &str, method: &str, decision: Decision) {
        #[cfg(test)]
        if let Ok(mut recorded) = self.recorded_decisions.lock() {
            recorded.push(decision);
        }
        if self.audit_stdout
            && let Err(e) = emit_decision(host, path, method, decision)
        {
            warn!(error = %e, "failed to write audit decision to stdout");
        }
    }
}

/// Errors surfaced by the proxy's accept loop. Per-request and
/// per-connection errors are logged and absorbed; only listener-level
/// failures bubble out of [`serve`].
#[derive(Debug, Error)]
pub enum ServeError {
    /// A non-transient `accept(2)` failure on the listener socket.
    #[error("accept on listener: {0}")]
    Accept(#[source] std::io::Error),
}

/// Drive the proxy on a pre-bound [`TcpListener`]. Loops accepting
/// connections and dispatching each to [`handle_request`].
pub async fn serve(listener: TcpListener, state: Arc<ProxyState>) -> Result<(), ServeError> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) if is_transient_accept_error(&e) => {
                warn!(error = %e, "accept failed (transient); continuing");
                continue;
            }
            Err(e) => return Err(ServeError::Accept(e)),
        };

        let state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(handle_request(state, req).await) }
            });
            if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                debug!(peer = %peer, error = %e, "connection closed with error");
            }
        });
    }
}

fn is_transient_accept_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock,
    )
}

/// Handle a single inbound request: recover destination from `Host:`,
/// buffer the body up to [`ProxyState::body_limit`], scan it, then
/// forward or block. A body over the limit fails closed with 413 and a
/// blocked decision; the proxy does not forward what it cannot scan.
pub async fn handle_request<B>(state: Arc<ProxyState>, req: Request<B>) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_default();
    let headers = req.headers().clone();

    let host = match headers.get(HOST).and_then(|v| v.to_str().ok()) {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            warn!("missing or invalid Host header on inbound request; rejecting");
            return error_response(StatusCode::BAD_REQUEST, "missing Host header");
        }
    };

    let method_str = method.as_str().to_string();
    let body_bytes = match read_body_bounded(req.into_body(), state.body_limit()).await {
        Ok(bytes) => bytes,
        Err(BodyReadError::TooLarge { limit }) => {
            warn!(host = %host, limit, "request body exceeds the scan limit; rejecting");
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return payload_too_large_response(limit);
        }
        Err(BodyReadError::Read(e)) => {
            warn!(error = %e, "failed to read inbound body");
            return error_response(StatusCode::BAD_REQUEST, "could not read body");
        }
    };

    let outcome = if body_bytes.is_empty() {
        ScanOutcome::Passthrough
    } else {
        scan_body(&state.engine, &body_bytes)
    };

    let decision = match &outcome {
        ScanOutcome::Passthrough => Decision::Allowed { detection_count: 0 },
        ScanOutcome::Audited { count } => Decision::Audited {
            detection_count: *count,
        },
        ScanOutcome::Redacted { count, .. } => Decision::Redacted {
            redaction_count: *count,
        },
        ScanOutcome::Blocked { detection_count } => Decision::Blocked {
            detection_count: *detection_count,
        },
    };
    state.record_decision(&host, &path, &method_str, decision);

    match outcome {
        ScanOutcome::Passthrough => {
            forward(&state, method, &host, &path, &headers, body_bytes).await
        }
        ScanOutcome::Audited { count } => {
            info!(host = %host, pii_action = "audit", detections = count, "PII audited");
            forward(&state, method, &host, &path, &headers, body_bytes).await
        }
        ScanOutcome::Redacted { body, count } => {
            info!(host = %host, pii_action = "redact", redactions = count, "PII redacted");
            forward(&state, method, &host, &path, &headers, Bytes::from(body)).await
        }
        ScanOutcome::Blocked { detection_count } => {
            info!(host = %host, pii_action = "block", detections = detection_count, "PII blocked");
            blocked_response(detection_count)
        }
    }
}

/// Decision categories surfaced for audit emission.
///
/// The discriminator landing in the JSON `decision` field is one of
/// `allowed`, `audited`, `redacted`, `blocked` — pinned so the
/// supervisor's stdout relay can match on the exact strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// No detections in the body — request forwarded unmodified.
    Allowed {
        /// Always zero in this variant; held for shape symmetry with
        /// the audited / blocked variants the supervisor consumes.
        detection_count: usize,
    },
    /// Detections found but the policy enforcement is `audit` — body
    /// forwarded unmodified, detection count surfaced for the chain.
    Audited {
        /// Number of detections in this body.
        detection_count: usize,
    },
    /// At least one detection was in redact mode and no detection
    /// triggered block; the body was redacted in place before forward.
    Redacted {
        /// Number of redactions actually applied to the body.
        redaction_count: usize,
    },
    /// The request was refused and not forwarded. Either at least one
    /// detection's policy action was block (the client got a 403), or
    /// the body was larger than the scan limit (the client got a 413).
    Blocked {
        /// Number of detections found in the body. Zero when the body
        /// was refused for its size, because it was never scanned.
        detection_count: usize,
    },
}

/// Serialize one decision as a JSON line on stdout.
///
/// Shape pinned so the supervisor's stdout relay
/// (`relay_privacy_audit_lines`) can rely on the exact field set; new
/// fields land additively. Mirrors the `ne-dns-filter` decision-line
/// shape.
pub fn emit_decision(
    host: &str,
    path: &str,
    method: &str,
    decision: Decision,
) -> std::io::Result<()> {
    let timestamp_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let line = decision_line(host, path, method, decision, timestamp_ms)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

/// Pure JSON-line builder. Split out from [`emit_decision`] so tests
/// can assert the exact shape without intercepting stdout, and so the
/// `timestamp_ms` field is injectable for deterministic assertions.
pub fn decision_line(
    host: &str,
    path: &str,
    method: &str,
    decision: Decision,
    timestamp_ms: u64,
) -> Result<String, serde_json::Error> {
    let (decision_str, detection_count, redaction_count) = match decision {
        Decision::Allowed { detection_count } => ("allowed", detection_count, 0_usize),
        Decision::Audited { detection_count } => ("audited", detection_count, 0_usize),
        Decision::Redacted { redaction_count } => ("redacted", redaction_count, redaction_count),
        Decision::Blocked { detection_count } => ("blocked", detection_count, 0_usize),
    };
    serde_json::to_string(&serde_json::json!({
        "kind": "privacy_decision",
        "timestamp_ms": timestamp_ms,
        "host": host,
        "path": path,
        "method": method,
        "decision": decision_str,
        "detection_count": detection_count,
        "redaction_count": redaction_count,
    }))
}

async fn forward(
    state: &ProxyState,
    method: Method,
    host: &str,
    path: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let uri = format!("http://{host}{path}");
    let mut builder = Request::builder().method(method).uri(&uri);
    for (key, value) in headers {
        if key != HOST {
            builder = builder.header(key, value);
        }
    }
    // Replace Content-Length in case redaction modified the body.
    builder = builder.header(CONTENT_LENGTH, body.len());

    let req = match builder.body(Full::new(body)) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, uri = %uri, "failed to build upstream request");
            return error_response(StatusCode::BAD_GATEWAY, "could not build upstream request");
        }
    };

    match state.client.request(req).await {
        Ok(resp) => {
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let resp_body = resp
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            let mut out = Response::builder().status(status);
            for (key, value) in &resp_headers {
                out = out.header(key, value);
            }
            match out.body(Full::new(resp_body)) {
                Ok(r) => r,
                Err(e) => {
                    warn!(error = %e, "failed to build response back to client");
                    error_response(StatusCode::BAD_GATEWAY, "could not build response")
                }
            }
        }
        Err(e) => {
            warn!(error = %e, uri = %uri, "upstream request failed");
            error_response(StatusCode::BAD_GATEWAY, "upstream request failed")
        }
    }
}

fn error_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    json_response(status, &format!(r#"{{"error":"{message}"}}"#))
}

fn blocked_response(detection_count: usize) -> Response<Full<Bytes>> {
    let body = format!(
        r#"{{"error":{{"type":"pii_policy_violation","code":"pii_blocked","detections":{detection_count}}}}}"#
    );
    json_response(StatusCode::FORBIDDEN, &body)
}

fn payload_too_large_response(limit: usize) -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "error": {
            "type": "pii_policy_violation",
            "code": "body_too_large",
            "max_body_bytes": limit,
        }
    })
    .to_string();
    json_response(StatusCode::PAYLOAD_TOO_LARGE, &body)
}

fn json_response(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    // Builder failures here are structurally impossible (status known,
    // headers known, body known), but we still avoid expect/unwrap.
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap_or_else(|_| {
            let mut r = Response::new(Full::new(Bytes::new()));
            *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            r
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::{EntityType, PiiAction, PiiPolicy};

    fn engine_with(enforcement: &str, overrides: &[(EntityType, PiiAction)]) -> PiiEngine {
        let mut entities = HashMap::new();
        for (et, action) in overrides {
            entities.insert(*et, *action);
        }
        let policy = PiiPolicy {
            enforcement: enforcement.to_string(),
            entities,
            ..PiiPolicy::default()
        };
        PiiEngine::new(&policy)
    }

    #[test]
    fn scan_body_clean_returns_passthrough() {
        let engine = engine_with("audit", &[]);
        assert_eq!(
            scan_body(&engine, b"no pii here, just regular text"),
            ScanOutcome::Passthrough,
        );
    }

    #[test]
    fn scan_body_audit_mode_keeps_body_unchanged() {
        let engine = engine_with("audit", &[]);
        match scan_body(&engine, b"my ssn is 123-45-6789") {
            ScanOutcome::Audited { count } => assert!(count >= 1),
            other => panic!("expected Audited, got {other:?}"),
        }
    }

    #[test]
    fn scan_body_redact_mode_modifies_body_in_place() {
        let engine = engine_with("redact", &[]);
        let body = b"my ssn is 123-45-6789";
        match scan_body(&engine, body) {
            ScanOutcome::Redacted {
                body: redacted,
                count,
            } => {
                assert!(count >= 1);
                assert_ne!(redacted, body.to_vec(), "redacted body should differ");
                let s = String::from_utf8_lossy(&redacted);
                assert!(
                    !s.contains("123-45-6789"),
                    "redacted body still has raw SSN: {s}"
                );
            }
            other => panic!("expected Redacted, got {other:?}"),
        }
    }

    #[test]
    fn scan_body_block_mode_yields_blocked() {
        let engine = engine_with("block", &[]);
        match scan_body(&engine, b"my ssn is 123-45-6789") {
            ScanOutcome::Blocked { detection_count } => assert!(detection_count >= 1),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    fn state_with(engine: PiiEngine, max_body_bytes: usize) -> Arc<ProxyState> {
        Arc::new(ProxyState::new(Arc::new(engine), max_body_bytes))
    }

    fn engine_with_policy_cap(enforcement: &str, max_body_bytes: usize) -> PiiEngine {
        let policy = PiiPolicy {
            enforcement: enforcement.to_string(),
            max_body_bytes,
            ..PiiPolicy::default()
        };
        PiiEngine::new(&policy)
    }

    fn post(host: &str, body: Vec<u8>) -> Request<Full<Bytes>> {
        Request::builder()
            .method("POST")
            .uri("/v1/x")
            .header(HOST, host)
            .body(Full::new(Bytes::from(body)))
            .expect("request")
    }

    fn recorded(state: &ProxyState) -> Vec<Decision> {
        state.recorded_decisions.lock().expect("lock").clone()
    }

    /// A body that yields fixed-size chunks forever and declares no
    /// length, like a chunked upload that never ends.
    struct EndlessBody {
        polls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Body for EndlessBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
            self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
                &[b'a'; 64],
            )))))
        }
    }

    #[tokio::test]
    async fn read_body_bounded_accepts_body_at_limit() {
        let body = Full::new(Bytes::from_static(b"12345678"));
        let bytes = read_body_bounded(body, 8).await.expect("in bounds");
        assert_eq!(&bytes[..], b"12345678");
    }

    #[tokio::test]
    async fn read_body_bounded_rejects_body_one_byte_over_limit() {
        let body = Full::new(Bytes::from_static(b"123456789"));
        match read_body_bounded(body, 8).await {
            Err(BodyReadError::TooLarge { limit }) => assert_eq!(limit, 8),
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_body_bounded_stops_reading_unsized_body_at_limit() {
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let body = EndlessBody {
            polls: polls.clone(),
        };
        match read_body_bounded(body, 256).await {
            Err(BodyReadError::TooLarge { limit }) => assert_eq!(limit, 256),
            other => panic!("expected TooLarge, got {other:?}"),
        }
        // 256 bytes of 64-byte chunks fit in four polls; the fifth
        // crosses the limit and ends the read.
        assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn oversize_body_returns_413_and_records_blocked() {
        let state = state_with(engine_with("audit", &[]), 32);
        let resp = handle_request(state.clone(), post("127.0.0.1:1", vec![b'a'; 33])).await;

        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = resp.collect().await.expect("body").to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(v["error"]["code"], "body_too_large");
        assert_eq!(v["error"]["max_body_bytes"], 32);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn oversize_body_with_pii_is_not_forwarded_in_audit_mode() {
        // Audit mode forwards a scanned body. An oversize body must not
        // take that path: it is refused before the scan.
        let state = state_with(engine_with("audit", &[]), 32);
        let mut body = b"my ssn is 123-45-6789 ".to_vec();
        body.resize(64, b'a');
        let resp = handle_request(state.clone(), post("127.0.0.1:1", body)).await;

        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn policy_cap_below_proxy_cap_sets_the_limit() {
        let state = state_with(engine_with_policy_cap("audit", 16), DEFAULT_MAX_BODY_BYTES);
        assert_eq!(state.body_limit(), 16);
        let resp = handle_request(state.clone(), post("127.0.0.1:1", vec![b'a'; 17])).await;

        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn proxy_cap_below_policy_cap_sets_the_limit() {
        let state = state_with(engine_with_policy_cap("audit", 1024), 16);
        assert_eq!(state.body_limit(), 16);
        let resp = handle_request(state.clone(), post("127.0.0.1:1", vec![b'a'; 17])).await;

        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn unsized_oversize_body_returns_413_and_records_blocked() {
        let state = state_with(engine_with("audit", &[]), 256);
        let req = Request::builder()
            .method("POST")
            .uri("/v1/x")
            .header(HOST, "127.0.0.1:1")
            .body(EndlessBody {
                polls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            })
            .expect("request");
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn in_bounds_body_with_blocked_pii_still_returns_403() {
        let state = state_with(engine_with("block", &[]), 64);
        let resp = handle_request(
            state.clone(),
            post("127.0.0.1:1", b"my ssn is 123-45-6789".to_vec()),
        )
        .await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        match recorded(&state).as_slice() {
            [Decision::Blocked { detection_count }] => assert!(*detection_count >= 1),
            other => panic!("expected one Blocked decision, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn in_bounds_clean_body_at_limit_is_allowed_and_forwarded() {
        // Port 1 has no listener, so the forward attempt fails with 502.
        // The status proves the request reached the forward step.
        let state = state_with(engine_with("block", &[]), 32);
        let resp = handle_request(state.clone(), post("127.0.0.1:1", vec![b'a'; 32])).await;

        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            recorded(&state),
            vec![Decision::Allowed { detection_count: 0 }],
        );
    }

    #[test]
    fn decision_line_pins_field_set_for_each_variant() {
        // Pin the JSON shape so the supervisor's stdout relay
        // (`relay_privacy_audit_lines`) can rely on the exact field
        // names. New fields land additively; renames break the chain.
        let cases = [
            (
                Decision::Allowed { detection_count: 0 },
                "allowed",
                0_usize,
                0_usize,
            ),
            (Decision::Audited { detection_count: 3 }, "audited", 3, 0),
            (Decision::Redacted { redaction_count: 2 }, "redacted", 2, 2),
            (Decision::Blocked { detection_count: 5 }, "blocked", 5, 0),
        ];
        for (decision, expected_decision, expected_detection, expected_redaction) in cases {
            let line = decision_line(
                "api.example.com",
                "/v1/x",
                "POST",
                decision,
                1_715_000_000_000,
            )
            .expect("serialize");
            let v: serde_json::Value = serde_json::from_str(&line).expect("parse");
            assert_eq!(v["kind"], "privacy_decision");
            assert_eq!(v["timestamp_ms"], 1_715_000_000_000_u64);
            assert_eq!(v["host"], "api.example.com");
            assert_eq!(v["path"], "/v1/x");
            assert_eq!(v["method"], "POST");
            assert_eq!(v["decision"], expected_decision);
            assert_eq!(v["detection_count"], expected_detection);
            assert_eq!(v["redaction_count"], expected_redaction);
        }
    }

    #[test]
    fn scan_body_per_entity_override_blocks_only_target() {
        // Note: the engine only loads patterns for entity types that
        // appear in the policy's `entities` map (engine.rs filter on
        // line 33). To exercise "SSN audited but CC blocked," BOTH
        // entities must be configured — listing only one would silently
        // disable scanning for the other.
        let engine = engine_with(
            "audit",
            &[
                (EntityType::Ssn, PiiAction::Audit),
                (EntityType::CreditCard, PiiAction::Block),
            ],
        );

        match scan_body(&engine, b"ssn is 123-45-6789") {
            ScanOutcome::Audited { .. } => {}
            other => panic!("ssn under audit override should Audit, got {other:?}"),
        }

        match scan_body(&engine, b"card 4111-1111-1111-1111 please") {
            ScanOutcome::Blocked { .. } => {}
            other => panic!("credit_card override should block, got {other:?}"),
        }
    }
}
