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
//! intended endpoint. Only origin-form request targets are accepted.
//!
//! Audit lines and log fields carry the URI path, never the query string,
//! because a query can hold signed URLs or tokens. The upstream request
//! keeps the query so the upstream sees the same target the client sent.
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
use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Body;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use openshell_supply_chain::SupplyChainPolicy;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::credentials::{CredentialGate, CredentialOutcome, CredentialRule};
use crate::host::{self, Authority};
use crate::supply_chain::{
    RegistryDecision, RegistryOutcome, SupplyChainConfigError, SupplyChainGate,
};
use crate::{PiiApplyResult, PiiEngine};

/// Default hard cap on body buffering. The effective cap for a request
/// is the smaller of this value and the engine's
/// `policy.max_body_bytes`. A body larger than the effective cap is
/// rejected with 413 and is never forwarded, because the engine cannot
/// scan it.
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Reason text for a `Host:` header that is missing, repeated, or malformed.
const HOST_REJECTED: &str = "invalid Host header";
/// Reason text for a request target that carries its own authority.
const ABSOLUTE_FORM_REJECTED: &str = "absolute-form request target is not accepted";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Why the proxy could not buffer a message body.
#[derive(Debug, Error)]
pub enum BodyReadError {
    /// The body is larger than the buffering cap.
    #[error("body exceeds the {limit}-byte limit")]
    TooLarge {
        /// The cap that the body exceeded, in bytes.
        limit: usize,
    },
    /// The body stream failed before the end of the body.
    #[error("failed to read body: {0}")]
    Read(#[source] BoxError),
}

/// Buffer `body` in memory, reading at most `limit` bytes.
///
/// The declared length is checked first, so a message that announces an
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
    credentials: CredentialGate,
    supply_chain: Option<SupplyChainGate>,
    #[cfg(test)]
    recorded_decisions: std::sync::Mutex<Vec<Decision>>,
    #[cfg(test)]
    recorded_lines: std::sync::Mutex<Vec<String>>,
}

impl ProxyState {
    /// Build new state with a freshly-constructed HTTP client (HTTP-only,
    /// matching the cleartext-only scope). Audit-stdout emission defaults
    /// off; the supervisor flips it on via [`Self::with_audit_stdout`]
    /// when spawning the binary inside a workspace netns so each
    /// decision lands as a JSON line in the signed audit chain.
    /// No credential rules and no supply-chain gate are active until
    /// [`Self::with_credentials`] or [`Self::with_supply_chain`] is called.
    #[must_use]
    pub fn new(engine: Arc<PiiEngine>, max_body_bytes: usize) -> Self {
        let client = Client::builder(TokioExecutor::new()).build_http();
        Self {
            engine,
            client,
            max_body_bytes,
            audit_stdout: false,
            credentials: CredentialGate::default(),
            supply_chain: None,
            #[cfg(test)]
            recorded_decisions: std::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            recorded_lines: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Enable stdout audit emission. One JSON line per request,
    /// shape pinned by [`decision_line`]; the supervisor's stdout
    /// relay (`relay_privacy_audit_lines`) signs each line into the
    /// audit chain. Off-by-default keeps the binary usable
    /// standalone without polluting stdout for non-supervised
    /// consumers.
    #[must_use]
    pub fn with_audit_stdout(mut self, on: bool) -> Self {
        self.audit_stdout = on;
        self
    }

    /// Attach egress credential rewrite rules. Rules are validated and
    /// their secrets loaded by [`crate::credentials::build_rules`].
    #[must_use]
    pub fn with_credentials(mut self, rules: Vec<CredentialRule>) -> Self {
        self.credentials = CredentialGate::new(rules);
        self
    }

    /// Attach the package-registry supply-chain gate built from `policy`.
    ///
    /// Fails when the policy's enforcement mode is not `audit` or `enforce`,
    /// or when enforce mode is combined with an unenforced license policy.
    pub fn with_supply_chain(
        mut self,
        policy: &SupplyChainPolicy,
    ) -> Result<Self, SupplyChainConfigError> {
        self.supply_chain = Some(SupplyChainGate::new(policy)?);
        Ok(self)
    }

    /// Write one audit JSON line. The line is already built; this only
    /// records it (tests) and writes it to stdout when audit output is on.
    fn emit_line(&self, built: Result<String, serde_json::Error>) {
        match built {
            Ok(line) => {
                #[cfg(test)]
                if let Ok(mut lines) = self.recorded_lines.lock() {
                    lines.push(line.clone());
                }
                if self.audit_stdout
                    && let Err(e) = write_stdout_line(&line)
                {
                    warn!(error = %e, "failed to write audit line to stdout");
                }
            }
            Err(e) => warn!(error = %e, "failed to serialize audit line"),
        }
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
        self.emit_line(decision_line(host, path, method, decision, now_ms()));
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

/// Handle a single inbound request.
///
/// Order of checks:
///
/// 1. Require exactly one `Host:` header, parse it strictly, and reject
///    absolute-form request targets. A failure gets 400.
/// 2. Buffer the body up to [`ProxyState::body_limit`]. Oversize gets 413.
/// 3. PII scan. A blocked body gets 403.
/// 4. Package-registry supply-chain gate, run on the URI path only. A denied
///    registry request gets 403.
/// 5. Credential rewrite. A placeholder sent to a destination outside its
///    allowlist, or a duplicated credential header, gets 403.
/// 6. Forward upstream with the rewritten headers and the scanned body.
///
/// A request stopped at any step is never forwarded.
pub async fn handle_request<B>(state: Arc<ProxyState>, req: Request<B>) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let method = req.method().clone();
    let method_str = method.as_str().to_string();
    // Audit and logs use the path only. The query can carry secrets.
    let path = req.uri().path().to_string();
    // The upstream request keeps the query so the upstream sees the target.
    let target = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_default();
    let mut headers = req.headers().clone();

    let (host, authority) = match destination(&req) {
        Ok(found) => found,
        Err(message) => {
            warn!(reason = message, "rejecting inbound request");
            state.record_decision(
                &safe_audit_host(&req),
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(StatusCode::BAD_REQUEST, message);
        }
    };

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

    let (pii_decision, forwarded_body) = match outcome {
        ScanOutcome::Passthrough => (Decision::Allowed { detection_count: 0 }, body_bytes),
        ScanOutcome::Audited { count } => {
            info!(host = %host, pii_action = "audit", detections = count, "PII audited");
            (
                Decision::Audited {
                    detection_count: count,
                },
                body_bytes,
            )
        }
        ScanOutcome::Redacted { body, count } => {
            info!(host = %host, pii_action = "redact", redactions = count, "PII redacted");
            (
                Decision::Redacted {
                    redaction_count: count,
                },
                Bytes::from(body),
            )
        }
        ScanOutcome::Blocked { detection_count } => {
            info!(host = %host, pii_action = "block", detections = detection_count, "PII blocked");
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count },
            );
            return blocked_response(detection_count);
        }
    };

    if let Some(gate) = &state.supply_chain
        && let Some(registry) = gate.check(&authority.host, &path).await
    {
        state.emit_line(supply_chain_decision_line(
            &host,
            &path,
            &method_str,
            &registry,
            now_ms(),
        ));
        match registry.outcome {
            RegistryOutcome::Denied => {
                warn!(
                    host = %host,
                    ecosystem = %registry.ecosystem,
                    package = %registry.package,
                    "supply-chain policy denied registry request"
                );
                return supply_chain_blocked_response(&registry);
            }
            RegistryOutcome::Audited => {
                info!(
                    host = %host,
                    ecosystem = %registry.ecosystem,
                    package = %registry.package,
                    "supply-chain policy violation audited; forwarding"
                );
            }
            RegistryOutcome::Allowed => {}
        }
    }

    match state.credentials.apply(&authority, &mut headers) {
        CredentialOutcome::NoMatch => {}
        CredentialOutcome::Rewritten { rules } => {
            let names: Vec<&str> = rules.iter().map(String::as_str).collect();
            state.emit_line(credential_decision_line(
                &host,
                &path,
                &method_str,
                &names,
                now_ms(),
            ));
        }
        CredentialOutcome::Denied { rule, reason } => {
            warn!(
                host = %host,
                rule = %rule,
                reason = reason.reason(),
                "credential rewrite refused; request blocked"
            );
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return credential_blocked_response();
        }
    }

    state.record_decision(&host, &path, &method_str, pii_decision);
    forward(&state, method, &host, &target, &headers, forwarded_body).await
}

/// Read the single `Host:` header and the request target. Returns the raw
/// header value and its parsed `(host, port)`.
fn destination<B>(req: &Request<B>) -> Result<(String, Authority), &'static str> {
    let mut values = req.headers().get_all(HOST).iter();
    let (Some(first), None) = (values.next(), values.next()) else {
        return Err(HOST_REJECTED);
    };
    if req.uri().authority().is_some() {
        return Err(ABSOLUTE_FORM_REJECTED);
    }
    let raw = first.to_str().map_err(|_| HOST_REJECTED)?;
    let authority = host::authority(raw).map_err(|_| HOST_REJECTED)?;
    Ok((raw.to_string(), authority))
}

/// The `Host:` value for an audit line on a rejected request. Empty unless
/// the first value parses, so a malformed value never reaches the audit chain.
fn safe_audit_host<B>(req: &Request<B>) -> String {
    req.headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| host::authority(h).is_ok())
        .unwrap_or("")
        .to_string()
}

/// Remove hop-by-hop headers, headers named by `Connection`, and any stale
/// `Content-Length`. The proxy re-frames every message it forwards.
pub fn strip_hop_by_hop(headers: &mut hyper::HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        CONNECTION,
        CONTENT_LENGTH,
        HeaderName::from_static("keep-alive"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
}

/// Current wall-clock time in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Write one audit line to stdout and flush it.
fn write_stdout_line(line: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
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
    let line = decision_line(host, path, method, decision, now_ms())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_stdout_line(&line)
}

/// Audit line for a credential placeholder that was rewritten.
///
/// Carries the host, path, method, and rule names only. It never
/// carries the placeholder or the secret, and no field is taken from the
/// header values. The `decision` is `allowed`, because the request was
/// forwarded; `kind` tells this line apart from a PII decision.
pub fn credential_decision_line(
    host: &str,
    path: &str,
    method: &str,
    rules: &[&str],
    timestamp_ms: u64,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&serde_json::json!({
        "kind": "credential_decision",
        "timestamp_ms": timestamp_ms,
        "host": host,
        "path": path,
        "method": method,
        "decision": "allowed",
        "rules": rules,
    }))
}

/// Audit line for one package-registry supply-chain evaluation.
pub fn supply_chain_decision_line(
    host: &str,
    path: &str,
    method: &str,
    registry: &RegistryDecision,
    timestamp_ms: u64,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&serde_json::json!({
        "kind": "supply_chain_decision",
        "timestamp_ms": timestamp_ms,
        "host": host,
        "path": path,
        "method": method,
        "decision": registry.outcome.audit_decision(),
        "ecosystem": registry.ecosystem,
        "package": registry.package,
        "version": registry.version,
        "reason": registry.reason,
    }))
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
    target: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let uri = format!("http://{host}{target}");
    let mut outbound = headers.clone();
    strip_hop_by_hop(&mut outbound);
    let mut builder = Request::builder().method(method).uri(&uri);
    for (key, value) in &outbound {
        if key != HOST {
            builder = builder.header(key, value);
        }
    }
    // The body may have been redacted, so the length is always recomputed.
    builder = builder.header(CONTENT_LENGTH, body.len());

    let req = match builder.body(Full::new(body)) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, host = %host, "failed to build upstream request");
            return error_response(StatusCode::BAD_GATEWAY, "could not build upstream request");
        }
    };

    match state.client.request(req).await {
        Ok(resp) => relay_response(resp, state.max_body_bytes).await,
        Err(e) => {
            warn!(error = %e, host = %host, "upstream request failed");
            error_response(StatusCode::BAD_GATEWAY, "upstream request failed")
        }
    }
}

/// Turn an upstream response into the response sent to the client.
///
/// The body is read up to `limit` bytes. A body over the cap, or one that
/// fails to read, gets 502 rather than an empty success.
async fn relay_response<B>(resp: Response<B>, limit: usize) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let (parts, body) = resp.into_parts();
    let mut headers = parts.headers;
    strip_hop_by_hop(&mut headers);
    let bytes = match read_body_bounded(body, limit).await {
        Ok(bytes) => bytes,
        Err(e) => {
            warn!(error = %e, "upstream response body was not relayed");
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream response could not be relayed",
            );
        }
    };
    let mut out = Response::new(Full::new(bytes));
    *out.status_mut() = parts.status;
    *out.headers_mut() = headers;
    out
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

/// 403 for a credential rewrite refused. The body names no rule, host,
/// or header, so a probing workspace learns nothing about the policy.
fn credential_blocked_response() -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "error": {
            "type": "credential_policy_violation",
            "code": "credential_blocked",
        }
    })
    .to_string();
    json_response(StatusCode::FORBIDDEN, &body)
}

/// 403 for a package-registry request denied by the supply-chain policy.
fn supply_chain_blocked_response(registry: &RegistryDecision) -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "error": {
            "type": "supply_chain_policy_violation",
            "code": "supply_chain_blocked",
            "ecosystem": registry.ecosystem,
            "reason": registry.reason,
        }
    })
    .to_string();
    json_response(StatusCode::FORBIDDEN, &body)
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
    use std::net::SocketAddr;

    use http::header::{AUTHORIZATION, HeaderValue};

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

    /// A body whose stream fails on the first poll.
    struct FailingBody;

    impl Body for FailingBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
            std::task::Poll::Ready(Some(Err(std::io::Error::other("stream broke"))))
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

    const CRED_PLACEHOLDER: &str = "ne-placeholder-proxy-test-4d1c";
    const CRED_SECRET: &str = "sk-proxy-test-REAL-SECRET-9e8d";

    fn recorded_lines(state: &ProxyState) -> Vec<String> {
        state.recorded_lines.lock().expect("lock").clone()
    }

    fn credential_rules(allowed_hosts: &[&str]) -> Vec<CredentialRule> {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut secret = std::env::temp_dir();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        secret.push(format!("ne-proxy-test-{}-{seq}.secret", std::process::id()));
        std::fs::write(&secret, format!("{CRED_SECRET}\n")).expect("write secret");
        let cfg = crate::credentials::CredentialRuleConfig {
            name: "test-api".to_string(),
            header_name: "Authorization".to_string(),
            placeholder: CRED_PLACEHOLDER.to_string(),
            allowed_hosts: allowed_hosts.iter().map(|h| (*h).to_string()).collect(),
            secret: crate::credentials::SecretSourceConfig {
                env: None,
                file: Some(secret),
            },
        };
        crate::credentials::build_rules(&[cfg]).expect("rules")
    }

    /// Local upstream that answers every request with the raw request text
    /// it received. Lets a test read the headers the proxy forwarded.
    async fn spawn_echo_upstream() -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0_u8; 1024];
                    // Read the head, then the declared body, so the socket
                    // closes with nothing unread (an unread body would
                    // reset the connection before the proxy reads the reply).
                    let head_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break buf.len(),
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end.min(buf.len())])
                        .to_ascii_lowercase();
                    let content_length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + content_length {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body = String::from_utf8_lossy(&buf).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        addr
    }

    fn post_with_auth(host: &str, auth: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method("POST")
            .uri("/v1/x")
            .header(HOST, host)
            .header(AUTHORIZATION, auth)
            .body(Full::new(Bytes::from_static(b"hi")))
            .expect("request")
    }

    #[tokio::test]
    async fn allowed_host_gets_secret_on_the_wire_and_no_secret_in_audit() {
        let upstream = spawn_echo_upstream().await;
        let allowed = upstream.to_string();
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_credentials(credential_rules(&[allowed.as_str()])),
        );
        let req = post_with_auth(&allowed, &format!("Bearer {CRED_PLACEHOLDER}"));
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.collect().await.expect("body").to_bytes();
        let echoed = String::from_utf8_lossy(&body).to_string();
        assert!(
            echoed.contains(&format!("Bearer {CRED_SECRET}")),
            "upstream did not receive the rewritten secret: {echoed}",
        );
        assert!(!echoed.contains(CRED_PLACEHOLDER));

        let lines = recorded_lines(&state);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"kind\":\"credential_decision\"")
                    && l.contains("\"decision\":\"allowed\"")),
            "no rewritten credential decision recorded: {lines:?}",
        );
        for line in &lines {
            assert!(!line.contains(CRED_SECRET), "secret in audit line: {line}");
            assert!(
                !line.contains(CRED_PLACEHOLDER),
                "placeholder in audit line: {line}"
            );
        }
    }

    #[tokio::test]
    async fn disallowed_host_with_placeholder_is_403_and_not_forwarded() {
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_credentials(credential_rules(&["api.allowed.example"])),
        );
        // Port 1 has no listener. A 403 proves the request never reached forward.
        let req = post_with_auth("evil.example:1", &format!("Bearer {CRED_PLACEHOLDER}"));
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.collect().await.expect("body").to_bytes();
        let text = String::from_utf8_lossy(&body).to_string();
        assert!(text.contains("credential_blocked"));
        assert!(!text.contains(CRED_SECRET));
        assert!(
            !text.contains("test-api"),
            "rule name leaked to client: {text}"
        );
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
        for line in recorded_lines(&state) {
            assert!(!line.contains(CRED_SECRET) && !line.contains(CRED_PLACEHOLDER));
        }
    }

    #[tokio::test]
    async fn allowed_host_match_requires_exact_port() {
        let upstream = spawn_echo_upstream().await;
        let exact = upstream.to_string();

        // Same host and port: the secret is released.
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_credentials(credential_rules(&[exact.as_str()])),
        );
        assert_eq!(
            handle_request(
                state.clone(),
                post_with_auth(&exact, &format!("Bearer {CRED_PLACEHOLDER}")),
            )
            .await
            .status(),
            StatusCode::OK,
        );

        // Same host, allowlist entry without this port (port 80): fail closed.
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_credentials(credential_rules(&["127.0.0.1"])),
        );
        assert_eq!(
            handle_request(
                state.clone(),
                post_with_auth(&exact, &format!("Bearer {CRED_PLACEHOLDER}")),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
        );
    }

    #[tokio::test]
    async fn request_to_other_port_is_403_without_forward() {
        // The allowlist names api.example.com on port 80 and on port 8080.
        // Port 9090 matches neither, so the request is refused before any
        // connection is made.
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024).with_credentials(
                credential_rules(&["api.example.com", "api.example.com:8080"]),
            ),
        );
        let resp = handle_request(
            state.clone(),
            post_with_auth(
                "api.example.com:9090",
                &format!("Bearer {CRED_PLACEHOLDER}"),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn duplicate_credential_header_with_placeholder_is_403() {
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_credentials(credential_rules(&["127.0.0.1"])),
        );
        let req = Request::builder()
            .method("POST")
            .uri("/v1/x")
            .header(HOST, "127.0.0.1:1")
            .header(AUTHORIZATION, "Bearer clean-value")
            .header(AUTHORIZATION, format!("Bearer {CRED_PLACEHOLDER}"))
            .body(Full::new(Bytes::from_static(b"hi")))
            .expect("request");
        assert_eq!(
            handle_request(state.clone(), req).await.status(),
            StatusCode::FORBIDDEN,
        );
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn malformed_host_header_is_400_before_any_rule_runs() {
        let state = state_with(engine_with("audit", &[]), 1024);
        let resp = handle_request(state.clone(), post("user@127.0.0.1:1", b"hi".to_vec())).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn duplicate_host_header_is_400_and_recorded_blocked() {
        let state = state_with(engine_with("audit", &[]), 1024);
        let req = Request::builder()
            .method("POST")
            .uri("/v1/x")
            .header(HOST, "127.0.0.1:1")
            .header(HOST, "evil.example:1")
            .body(Full::new(Bytes::from_static(b"hi")))
            .expect("request");
        assert_eq!(
            handle_request(state.clone(), req).await.status(),
            StatusCode::BAD_REQUEST,
        );
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn missing_host_header_is_400() {
        let state = state_with(engine_with("audit", &[]), 1024);
        let req = Request::builder()
            .method("POST")
            .uri("/v1/x")
            .body(Full::new(Bytes::from_static(b"hi")))
            .expect("request");
        assert_eq!(
            handle_request(state, req).await.status(),
            StatusCode::BAD_REQUEST,
        );
    }

    #[tokio::test]
    async fn absolute_form_target_is_400_and_not_forwarded() {
        let state = state_with(engine_with("audit", &[]), 1024);
        let req = Request::builder()
            .method("POST")
            .uri("http://127.0.0.1:1/v1/x")
            .header(HOST, "127.0.0.1:1")
            .body(Full::new(Bytes::from_static(b"hi")))
            .expect("request");
        let resp = handle_request(state.clone(), req).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn non_registry_request_passes_supply_chain_gate() {
        use openshell_supply_chain::{DenylistEntry, LicensePolicy, VulnThresholds};
        let upstream = spawn_echo_upstream().await;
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
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_supply_chain(&policy)
                .expect("gate"),
        );
        let req = post(&upstream.to_string(), b"hi".to_vec());
        assert_eq!(
            handle_request(state.clone(), req).await.status(),
            StatusCode::OK
        );
        assert!(
            recorded_lines(&state)
                .iter()
                .all(|l| !l.contains("supply_chain_decision")),
            "non-registry request must not produce a supply-chain line",
        );
    }

    fn enforce_policy(denylist_package: &str) -> SupplyChainPolicy {
        use openshell_supply_chain::{DenylistEntry, LicensePolicy, VulnThresholds};
        SupplyChainPolicy {
            enforcement: "enforce".to_string(),
            vulnerability_thresholds: VulnThresholds::default(),
            license_policy: LicensePolicy::default(),
            denylist: vec![DenylistEntry {
                package: denylist_package.to_string(),
                ecosystem: "npm".to_string(),
                reason: "incident".to_string(),
            }],
            version_pinning: Vec::new(),
            osv_cache_ttl_hours: 1,
        }
    }

    #[tokio::test]
    async fn denylisted_registry_request_is_403_and_audited_in_enforce_mode() {
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_supply_chain(&enforce_policy("left-pad"))
                .expect("gate"),
        );
        let req = Request::builder()
            .method("GET")
            .uri("/left-pad/-/left-pad-1.3.0.tgz")
            .header(HOST, "registry.npmjs.org")
            .body(Full::new(Bytes::new()))
            .expect("request");
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.collect().await.expect("body").to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(v["error"]["code"], "supply_chain_blocked");
        let lines = recorded_lines(&state);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"kind\":\"supply_chain_decision\"")
                    && l.contains("\"decision\":\"blocked\"")
                    && l.contains("\"package\":\"left-pad\"")),
            "no denied supply-chain line: {lines:?}",
        );
    }

    #[tokio::test]
    async fn unrecognized_path_on_registry_host_is_403_in_enforce_mode() {
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_supply_chain(&enforce_policy("left-pad"))
                .expect("gate"),
        );
        let req = Request::builder()
            .method("GET")
            .uri("/simple/requests/")
            .header(HOST, "pypi.org")
            .body(Full::new(Bytes::new()))
            .expect("request");
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.collect().await.expect("body").to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(v["error"]["code"], "supply_chain_blocked");
        assert_eq!(v["error"]["reason"], "unrecognized_registry_path");
        assert!(
            recorded_lines(&state)
                .iter()
                .any(|l| l.contains("\"decision\":\"blocked\"")
                    && l.contains("\"ecosystem\":\"PyPI\"")),
            "no blocked PyPI line recorded",
        );
    }

    #[tokio::test]
    async fn traversal_on_registry_path_is_403_in_enforce_mode() {
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_supply_chain(&enforce_policy("left-pad"))
                .expect("gate"),
        );
        let req = Request::builder()
            .method("GET")
            .uri("/left-pad/../other/-/other-1.0.0.tgz")
            .header(HOST, "registry.npmjs.org")
            .body(Full::new(Bytes::new()))
            .expect("request");
        assert_eq!(
            handle_request(state, req).await.status(),
            StatusCode::FORBIDDEN,
        );
    }

    #[tokio::test]
    async fn query_string_is_not_part_of_the_supply_chain_path() {
        // A query that contains traversal text must not change the path
        // check. The denylist match alone decides this request.
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_supply_chain(&enforce_policy("left-pad"))
                .expect("gate"),
        );
        let req = Request::builder()
            .method("GET")
            .uri("/left-pad/-/left-pad-1.3.0.tgz?next=../%2e%2e//x")
            .header(HOST, "registry.npmjs.org")
            .body(Full::new(Bytes::new()))
            .expect("request");
        assert_eq!(
            handle_request(state.clone(), req).await.status(),
            StatusCode::FORBIDDEN,
        );
        let lines = recorded_lines(&state);
        assert!(
            lines.iter().any(|l| l.contains("denylisted")),
            "expected the denylist reason, got {lines:?}",
        );
        assert!(
            lines.iter().all(|l| !l.contains("unsafe_registry_path")),
            "query text reached the path check: {lines:?}",
        );
    }

    #[tokio::test]
    async fn audit_lines_never_carry_the_query_string() {
        const QUERY_TOKEN: &str = "QQQ-QUERY-TOKEN-7c2b";
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("block", &[])), 1024)
                .with_supply_chain(&enforce_policy("left-pad"))
                .expect("gate"),
        );

        // Supply-chain denial: the audit line names the path only.
        let req = Request::builder()
            .method("GET")
            .uri(format!("/left-pad/-/left-pad-1.3.0.tgz?sig={QUERY_TOKEN}"))
            .header(HOST, "registry.npmjs.org")
            .body(Full::new(Bytes::new()))
            .expect("request");
        assert_eq!(
            handle_request(state.clone(), req).await.status(),
            StatusCode::FORBIDDEN,
        );

        // PII block: the privacy decision line names the path only.
        let req = Request::builder()
            .method("POST")
            .uri(format!("/v1/x?sig={QUERY_TOKEN}"))
            .header(HOST, "127.0.0.1:1")
            .body(Full::new(Bytes::from_static(b"my ssn is 123-45-6789")))
            .expect("request");
        assert_eq!(
            handle_request(state.clone(), req).await.status(),
            StatusCode::FORBIDDEN,
        );

        let lines = recorded_lines(&state);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"path\":\"/left-pad/-/left-pad-1.3.0.tgz\"")),
            "supply-chain line missing: {lines:?}",
        );
        assert!(
            lines.iter().any(|l| l.contains("\"path\":\"/v1/x\"")),
            "privacy line missing: {lines:?}",
        );
        for line in &lines {
            assert!(
                !line.contains(QUERY_TOKEN),
                "query leaked into audit: {line}"
            );
        }
    }

    #[test]
    fn strip_hop_by_hop_drops_framing_and_listed_headers() {
        let mut h = hyper::HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("x-private, close"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert(TE, HeaderValue::from_static("trailers"));
        h.insert(TRAILER, HeaderValue::from_static("x-end"));
        h.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        h.insert(UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("p"));
        h.insert(PROXY_AUTHENTICATE, HeaderValue::from_static("q"));
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        h.insert("x-private", HeaderValue::from_static("1"));
        h.insert(AUTHORIZATION, HeaderValue::from_static("Bearer a"));
        h.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));

        strip_hop_by_hop(&mut h);

        let mut kept: Vec<&str> = h.keys().map(HeaderName::as_str).collect();
        kept.sort_unstable();
        assert_eq!(kept, vec!["authorization", "content-type"]);
    }

    #[tokio::test]
    async fn upstream_body_over_cap_becomes_502() {
        let resp = Response::new(Full::new(Bytes::from(vec![b'a'; 33])));
        let out = relay_response(resp, 32).await;
        assert_eq!(out.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn upstream_body_read_error_becomes_502() {
        let resp = Response::new(FailingBody);
        let out = relay_response(resp, 1024).await;
        assert_eq!(out.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn upstream_body_within_cap_is_relayed_with_one_framing_source() {
        let mut resp = Response::new(Full::new(Bytes::from_static(b"hi")));
        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let out = relay_response(resp, 1024).await;

        assert_eq!(out.status(), StatusCode::OK);
        assert!(out.headers().get(CONTENT_LENGTH).is_none());
        assert!(out.headers().get(CONNECTION).is_none());
        assert_eq!(out.headers().get(CONTENT_TYPE).expect("type"), "text/plain");
        let body = out.collect().await.expect("body").to_bytes();
        assert_eq!(&body[..], b"hi");
    }

    #[test]
    fn credential_decision_line_pins_shape_without_values() {
        let line = credential_decision_line("api.example.com", "/v1/x", "POST", &["openai"], 7)
            .expect("serialize");
        let v: serde_json::Value = serde_json::from_str(&line).expect("parse");
        assert_eq!(v["kind"], "credential_decision");
        assert_eq!(v["decision"], "allowed");
        assert_eq!(v["rules"][0], "openai");
        assert_eq!(v["host"], "api.example.com");
    }

    #[test]
    fn supply_chain_decision_line_pins_shape() {
        let d = RegistryDecision {
            ecosystem: "npm".to_string(),
            package: "left-pad".to_string(),
            version: "1.3.0".to_string(),
            outcome: RegistryOutcome::Audited,
            reason: Some("denylisted: incident".to_string()),
        };
        let line = supply_chain_decision_line("registry.npmjs.org", "/p", "GET", &d, 9)
            .expect("serialize");
        let v: serde_json::Value = serde_json::from_str(&line).expect("parse");
        assert_eq!(v["kind"], "supply_chain_decision");
        assert_eq!(v["decision"], "audited");
        assert_eq!(v["ecosystem"], "npm");
        assert_eq!(v["package"], "left-pad");
        assert_eq!(v["version"], "1.3.0");
    }

    #[test]
    fn new_audit_lines_use_only_the_relay_decision_vocabulary() {
        // The supervisor relay maps exactly these four strings onto audit
        // event types and skips any other value.
        const RELAY_DECISIONS: [&str; 4] = ["allowed", "audited", "redacted", "blocked"];
        let cred = credential_decision_line("h", "/p", "GET", &["r"], 1).expect("serialize");
        let cred: serde_json::Value = serde_json::from_str(&cred).expect("parse");
        assert!(RELAY_DECISIONS.contains(&cred["decision"].as_str().unwrap_or_default()));

        for outcome in [
            RegistryOutcome::Allowed,
            RegistryOutcome::Audited,
            RegistryOutcome::Denied,
        ] {
            let d = RegistryDecision {
                ecosystem: "npm".to_string(),
                package: "p".to_string(),
                version: String::new(),
                outcome,
                reason: None,
            };
            let line = supply_chain_decision_line("h", "/p", "GET", &d, 1).expect("serialize");
            let v: serde_json::Value = serde_json::from_str(&line).expect("parse");
            assert!(
                RELAY_DECISIONS.contains(&v["decision"].as_str().unwrap_or_default()),
                "decision {} is not relay vocabulary",
                v["decision"],
            );
        }
    }
}
