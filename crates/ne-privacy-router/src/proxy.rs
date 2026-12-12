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
//! A `CONNECT` request opens a TLS tunnel. The proxy answers 200, then
//! terminates TLS with a leaf certificate from the per-workspace
//! [`EphemeralCa`]. Requests inside the tunnel take the same inspection
//! path as cleartext requests. Each inner `Host:` header must name the
//! tunnel's own `(host, port)`, or the request gets 421. Without TLS
//! interception configured, every `CONNECT` is refused with 405. The proxy
//! never forwards bytes it has not inspected.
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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::Uri;
use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connect, HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use openshell_supply_chain::SupplyChainPolicy;
use rustls::RootCertStore;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::browser_ctrl::BrowserProxyRuntime;
use crate::browser_gate::{
    IncomingMutationRequest, reject_protocol_upgrades, validate_options_preflight,
    validate_unattended_read, verify_connect_host_match,
};
use crate::credentials::{Channel, CredentialGate, CredentialOutcome, CredentialRule};
use crate::host::{self, Authority};
use crate::supply_chain::{
    RegistryDecision, RegistryOutcome, SupplyChainConfigError, SupplyChainGate,
};
use crate::tls::{self, EphemeralCa, HttpsClient, TlsError};
use crate::{PiiApplyResult, PiiEngine};

/// Default hard cap on body buffering. The effective cap for a request
/// is the smaller of this value and the engine's
/// `policy.max_body_bytes`. A body larger than the effective cap is
/// rejected with 413 and is never forwarded, because the engine cannot
/// scan it.
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of client connections served at once. A connection holds
/// its slot until it closes, and a CONNECT tunnel keeps its slot for its
/// whole lifetime.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Reason text for a `Host:` header that is missing, repeated, or malformed.
const HOST_REJECTED: &str = "invalid Host header";
/// Reason text for a request target that carries its own authority.
const ABSOLUTE_FORM_REJECTED: &str = "absolute-form request target is not accepted";
/// Reason text for a request target that is not origin-form (`/...`).
const ORIGIN_FORM_REJECTED: &str = "request target must be origin-form";
/// Reason text for a TRACE request, refused on every transport.
const TRACE_REJECTED: &str = "method not allowed";
/// Pause after a descriptor-exhaustion accept failure, so the loop does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// Budget for the 200 response to finish and the connection to upgrade.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);
/// Budget for reading one inbound request body.
const INBOUND_BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Budget for one upstream request and its response body.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
/// Budget for one CONNECT tunnel, from upgrade to close.
const TUNNEL_LIFETIME: Duration = Duration::from_secs(600);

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

/// Budget for the TLS handshake with the workspace inside a CONNECT tunnel.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Reason text for a CONNECT target that is malformed or has no explicit port.
const CONNECT_REJECTED: &str = "invalid CONNECT authority";
/// Reason text for a tunnel request whose Host names another destination.
const MISDIRECTED_REJECTED: &str = "Host header does not match the CONNECT tunnel";
/// Method name written to audit lines for a CONNECT request.
const CONNECT_METHOD: &str = "CONNECT";

/// TLS interception material: the CA that mints leaves, and the verified
/// client that forwards inspected requests upstream.
struct TlsMitm {
    ca: Arc<EphemeralCa>,
    client: HttpsClient,
}

/// Shared state held across all request handlers driven by [`serve`].
pub struct ProxyState {
    engine: Arc<PiiEngine>,
    client: Client<HttpConnector, Full<Bytes>>,
    max_body_bytes: usize,
    audit_stdout: bool,
    credentials: CredentialGate,
    supply_chain: Option<SupplyChainGate>,
    mitm: Option<TlsMitm>,
    browser_runtime: Option<Arc<BrowserProxyRuntime>>,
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
            mitm: None,
            browser_runtime: None,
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

    /// Enable TLS interception for CONNECT tunnels, signed by `ca`.
    ///
    /// Upstream certificates are verified against the webpki roots.
    pub fn with_tls_mitm(self, ca: Arc<EphemeralCa>) -> Result<Self, TlsError> {
        let client = tls::build_https_client()?;
        Ok(self.with_mitm(ca, client))
    }

    /// Enable TLS interception and verify upstream certificates against
    /// `roots`. Loopback tests use this when the upstream has a test
    /// certificate. Production code uses [`Self::with_tls_mitm`].
    pub fn with_tls_mitm_and_roots(
        self,
        ca: Arc<EphemeralCa>,
        roots: RootCertStore,
    ) -> Result<Self, TlsError> {
        let client = tls::build_https_client_with_roots(roots)?;
        Ok(self.with_mitm(ca, client))
    }

    fn with_mitm(mut self, ca: Arc<EphemeralCa>, client: HttpsClient) -> Self {
        self.mitm = Some(TlsMitm { ca, client });
        self
    }

    /// Attach the Wave E1 browser egress gate runtime (enforces HTTPS-only, protocol-upgrade
    /// ban, closed read-route schemas, and exact held-request capture-then-approve mutations).
    #[must_use]
    pub fn with_browser_runtime(mut self, runtime: Arc<BrowserProxyRuntime>) -> Self {
        self.browser_runtime = Some(runtime);
        self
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

/// Connection slot held for the life of one client connection. A CONNECT
/// tunnel takes a clone, so the slot outlives the HTTP/1.1 connection that
/// requested it.
#[derive(Clone)]
struct ConnectionSlot(
    #[allow(dead_code, reason = "the permit is held only for its drop")] Arc<OwnedSemaphorePermit>,
);

/// Drive the proxy on a pre-bound [`TcpListener`], serving at most
/// [`MAX_CONCURRENT_CONNECTIONS`] connections at once. Loops accepting
/// connections and dispatching each to [`handle_request`].
pub async fn serve(listener: TcpListener, state: Arc<ProxyState>) -> Result<(), ServeError> {
    serve_with_limit(listener, state, MAX_CONCURRENT_CONNECTIONS).await
}

/// [`serve`] with an explicit connection limit.
async fn serve_with_limit(
    listener: TcpListener,
    state: Arc<ProxyState>,
    max_connections: usize,
) -> Result<(), ServeError> {
    let slots = Arc::new(Semaphore::new(max_connections));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) if is_transient_accept_error(&e) => {
                warn!(error = %e, "accept failed (transient); continuing");
                if is_descriptor_exhaustion(&e) {
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
                continue;
            }
            Err(e) => return Err(ServeError::Accept(e)),
        };

        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            warn!(
                peer = %peer,
                limit = max_connections,
                "connection limit reached; dropping connection"
            );
            drop(stream);
            continue;
        };
        let permit = Arc::new(permit);

        let state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut()
                    .insert(ConnectionSlot(Arc::clone(&permit)));
                let state = state.clone();
                async move { Ok::<_, Infallible>(handle_request(state, req).await) }
            });
            if let Err(e) = http1::Builder::new()
                .serve_connection(io, svc)
                .with_upgrades()
                .await
            {
                debug!(peer = %peer, error = %e, "connection closed with error");
            }
        });
    }
}

/// Accept errors that mean the next accept may succeed. Descriptor
/// exhaustion is included, so FD pressure does not stop the serve loop.
fn is_transient_accept_error(e: &std::io::Error) -> bool {
    is_descriptor_exhaustion(e)
        || matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock,
        )
}

/// `ENFILE` (23) and `EMFILE` (24). These carry the same values on Linux
/// and macOS, so the check needs no `libc` dependency.
fn is_descriptor_exhaustion(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(23 | 24))
}

/// How a request reached the proxy, which decides how it is inspected and
/// forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Transport {
    /// Plain HTTP/1.1 on the listener. Forwarded as `http://`.
    Cleartext,
    /// HTTP/1.1 inside a TLS tunnel to this CONNECT target. Forwarded as
    /// `https://`, and every `Host:` must name this target.
    Tunnel(Authority),
}

impl Transport {
    fn channel(&self) -> Channel {
        match self {
            Self::Cleartext => Channel::Cleartext,
            Self::Tunnel(_) => Channel::Tls,
        }
    }
}

/// Handle a single inbound request.
///
/// A `CONNECT` request goes to the tunnel path (see the module docs). Any
/// other request is inspected as cleartext HTTP/1.1.
///
/// Order of checks:
///
/// 1. Require exactly one `Host:` header, parse it strictly, and accept only
///    origin-form request targets (`/...`). Inside a tunnel the `Host:` must
///    name the tunnel's `(host, port)`. A malformed value or target gets 400,
///    and a mismatch gets 421.
/// 2. Refuse TRACE with 405. Buffer the body up to [`ProxyState::body_limit`],
///    within [`INBOUND_BODY_TIMEOUT`]. Oversize gets 413.
/// 3. PII scan. A blocked body gets 403.
/// 4. Package-registry supply-chain gate, run on the URI path only. A denied
///    registry request gets 403.
/// 5. Credential rewrite. A placeholder sent to a destination outside its
///    allowlist, a duplicated credential header, or a TLS-only rule on
///    cleartext gets 403.
/// 6. Forward upstream with the rewritten headers and the scanned body.
///
/// A request stopped at any step is never forwarded.
pub async fn handle_request<B>(state: Arc<ProxyState>, req: Request<B>) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    if req.method() == Method::CONNECT {
        return handle_connect(state, req);
    }
    inspect(state, req, Transport::Cleartext).await
}

/// Inspect one request that arrived on `transport`.
async fn inspect<B>(
    state: Arc<ProxyState>,
    req: Request<B>,
    transport: Transport,
) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    let method = req.method().clone();
    let method_str = method.as_str().to_string();
    // Audit and logs use the path only. The query can carry secrets.
    let path = req.uri().path().to_string();
    let raw_query = req.uri().query().unwrap_or("").to_string();
    // The upstream request keeps the query so the upstream sees the target.
    let target = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_default();
    let mut headers = req.headers().clone();

    let (host, authority) = match destination(&req, &transport) {
        Ok(found) => found,
        Err((status, message)) => {
            warn!(reason = message, "rejecting inbound request");
            state.record_decision(
                &safe_audit_host(&req),
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(status, message);
        }
    };

    if method == Method::TRACE {
        warn!(host = %host, "TRACE refused");
        state.record_decision(
            &host,
            &path,
            &method_str,
            Decision::Blocked { detection_count: 0 },
        );
        return error_response(StatusCode::METHOD_NOT_ALLOWED, TRACE_REJECTED);
    }

    let body_limit = state.body_limit();
    let body_bytes = match tokio::time::timeout(
        INBOUND_BODY_TIMEOUT,
        read_body_bounded(req.into_body(), body_limit),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(BodyReadError::TooLarge { limit })) => {
            warn!(host = %host, limit, "request body exceeds the scan limit; rejecting");
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return payload_too_large_response(limit);
        }
        Ok(Err(BodyReadError::Read(e))) => {
            warn!(error = %e, "failed to read inbound body");
            return error_response(StatusCode::BAD_REQUEST, "could not read body");
        }
        Err(_) => {
            warn!(host = %host, "inbound body read timed out");
            return error_response(StatusCode::REQUEST_TIMEOUT, "request body read timed out");
        }
    };

    let outcome = if body_bytes.is_empty() {
        ScanOutcome::Passthrough
    } else {
        scan_body(&state.engine, &body_bytes)
    };

    let (pii_decision, mut forwarded_body) = match outcome {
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

    if let Some(browser_runtime) = state.browser_runtime.as_ref() {
        let Transport::Tunnel(ref tunnel) = transport else {
            warn!(host = %host, "cleartext HTTP rejected when browser egress gate is enabled");
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(
                StatusCode::FORBIDDEN,
                "https:// only when browser gate is enabled",
            );
        };
        let Some(header_pairs) = headers_to_pairs(&headers) else {
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(StatusCode::BAD_REQUEST, "non-UTF-8 request header rejected");
        };
        if reject_protocol_upgrades(&header_pairs).is_err() {
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(StatusCode::FORBIDDEN, "protocol upgrade denied fail-closed");
        }
        if verify_connect_host_match(&tunnel.host, tunnel.port, &host).is_err() {
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(StatusCode::MISDIRECTED_REQUEST, MISDIRECTED_REJECTED);
        }
        let canonical_origin = canonical_https_origin(tunnel);
        let sanitized_pairs = match method {
            Method::OPTIONS => {
                if let Ok(sanitized) = validate_options_preflight(
                    &canonical_origin,
                    &path,
                    &header_pairs,
                    forwarded_body.len(),
                    browser_runtime.read_routes(),
                ) {
                    sanitized
                } else {
                    state.record_decision(
                        &host,
                        &path,
                        &method_str,
                        Decision::Blocked { detection_count: 0 },
                    );
                    return error_response(StatusCode::FORBIDDEN, "OPTIONS preflight denied");
                }
            }
            Method::GET | Method::HEAD => {
                if let Ok(sanitized) = validate_unattended_read(
                    method.as_str(),
                    &canonical_origin,
                    &path,
                    &raw_query,
                    &header_pairs,
                    forwarded_body.len(),
                    browser_runtime.read_routes(),
                ) {
                    sanitized
                } else {
                    state.record_decision(
                        &host,
                        &path,
                        &method_str,
                        Decision::Blocked { detection_count: 0 },
                    );
                    return error_response(StatusCode::FORBIDDEN, "closed read route denied");
                }
            }
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE => {
                // Determine matching host credential rule(s) BEFORE capture so
                // `selected_credential_id` is cryptographically bound into the V1 commitment.
                let mut cred_preview = headers.clone();
                let pre_selected_cred: Option<String> = match state.credentials.apply(
                    &authority,
                    transport.channel(),
                    &mut cred_preview,
                ) {
                    CredentialOutcome::NoMatch => None,
                    CredentialOutcome::Rewritten { mut rules } => {
                        rules.sort();
                        Some(rules.join(","))
                    }
                    CredentialOutcome::Denied { rule, reason } => {
                        warn!(
                            host = %host,
                            rule = %rule,
                            reason = reason.reason(),
                            "credential rewrite refused prior to mutation capture"
                        );
                        state.record_decision(
                            &host,
                            &path,
                            &method_str,
                            Decision::Blocked { detection_count: 0 },
                        );
                        return credential_blocked_response();
                    }
                };

                let now_unix = now_ms() / 1000;
                let incoming = IncomingMutationRequest {
                    method: method.as_str(),
                    canonical_origin: &canonical_origin,
                    raw_path: &path,
                    raw_query: &raw_query,
                    headers: &header_pairs,
                    body: &forwarded_body,
                    selected_credential_id: pre_selected_cred.as_deref(),
                    now_unix,
                };
                let Ok(held) = browser_runtime.capture_and_await_release(&incoming).await else {
                    state.record_decision(
                        &host,
                        &path,
                        &method_str,
                        Decision::Blocked { detection_count: 0 },
                    );
                    return error_response(StatusCode::FORBIDDEN, "mutation denied");
                };
                forwarded_body = Bytes::from(held.body().to_vec());
                // Verify post-release credential selection matches the exact
                // `selected_credential_id` bound into the approved V1 commitment.
                let Some(mut rebuilt) = pairs_to_header_map(held.sanitized_headers()) else {
                    state.record_decision(
                        &host,
                        &path,
                        &method_str,
                        Decision::Blocked { detection_count: 0 },
                    );
                    return error_response(StatusCode::BAD_REQUEST, "invalid sanitized header");
                };
                let post_cred: Option<String> =
                    match state
                        .credentials
                        .apply(&authority, transport.channel(), &mut rebuilt)
                    {
                        CredentialOutcome::NoMatch => None,
                        CredentialOutcome::Rewritten { mut rules } => {
                            rules.sort();
                            Some(rules.join(","))
                        }
                        CredentialOutcome::Denied { .. } => {
                            state.record_decision(
                                &host,
                                &path,
                                &method_str,
                                Decision::Blocked { detection_count: 0 },
                            );
                            return credential_blocked_response();
                        }
                    };
                if post_cred.as_deref() != held.selected_credential_id() {
                    warn!(
                        host = %host,
                        "post-release credential selection diverged from committed credential_id"
                    );
                    state.record_decision(
                        &host,
                        &path,
                        &method_str,
                        Decision::Blocked { detection_count: 0 },
                    );
                    return credential_blocked_response();
                }
                headers = rebuilt;
                // Skip the trailing credential rewrite since it was already verified
                // and applied atomically against the committed `selected_credential_id`.
                state.record_decision(&host, &path, &method_str, pii_decision);
                return forward(
                    &state,
                    &transport,
                    method,
                    &host,
                    &target,
                    &headers,
                    forwarded_body,
                )
                .await;
            }
            _ => {
                state.record_decision(
                    &host,
                    &path,
                    &method_str,
                    Decision::Blocked { detection_count: 0 },
                );
                return error_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
        };
        let Some(rebuilt) = pairs_to_header_map(&sanitized_pairs) else {
            state.record_decision(
                &host,
                &path,
                &method_str,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(StatusCode::BAD_REQUEST, "invalid sanitized header");
        };
        headers = rebuilt;
    }

    match state
        .credentials
        .apply(&authority, transport.channel(), &mut headers)
    {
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
    forward(
        &state,
        &transport,
        method,
        &host,
        &target,
        &headers,
        forwarded_body,
    )
    .await
}

/// True when the request target is origin-form: a path that starts with
/// `/`. Asterisk-form (`OPTIONS *`) and any other form are not origin-form.
fn is_origin_form(uri: &Uri) -> bool {
    uri.path_and_query()
        .is_some_and(|pq| pq.as_str().starts_with('/'))
}

/// Read the single `Host:` header and the request target. Returns the raw
/// header value and its parsed `(host, port)`.
///
/// On a cleartext request an omitted port means 80. Inside a tunnel it
/// means 443, and the parsed destination must equal the tunnel target. A
/// mismatch returns 421 Misdirected Request.
fn destination<B>(
    req: &Request<B>,
    transport: &Transport,
) -> Result<(String, Authority), (StatusCode, &'static str)> {
    let mut values = req.headers().get_all(HOST).iter();
    let (Some(first), None) = (values.next(), values.next()) else {
        return Err((StatusCode::BAD_REQUEST, HOST_REJECTED));
    };
    if req.uri().authority().is_some() {
        return Err((StatusCode::BAD_REQUEST, ABSOLUTE_FORM_REJECTED));
    }
    if !is_origin_form(req.uri()) {
        return Err((StatusCode::BAD_REQUEST, ORIGIN_FORM_REJECTED));
    }
    let raw = first
        .to_str()
        .map_err(|_| (StatusCode::BAD_REQUEST, HOST_REJECTED))?;
    match transport {
        Transport::Cleartext => {
            let authority =
                host::authority(raw).map_err(|_| (StatusCode::BAD_REQUEST, HOST_REJECTED))?;
            Ok((raw.to_string(), authority))
        }
        Transport::Tunnel(tunnel) => {
            let authority = host::authority_with_default(raw, host::TLS_DEFAULT_PORT)
                .map_err(|_| (StatusCode::BAD_REQUEST, HOST_REJECTED))?;
            if authority != *tunnel {
                return Err((StatusCode::MISDIRECTED_REQUEST, MISDIRECTED_REJECTED));
            }
            Ok((raw.to_string(), authority))
        }
    }
}

/// Handle a CONNECT request.
///
/// Without TLS interception the tunnel is refused with 405, and the refusal
/// is audited. With interception, the proxy answers 200 and hands the
/// connection to a task that terminates TLS for the target. The proxy
/// never opens or relays an uninspected tunnel.
fn handle_connect<B>(state: Arc<ProxyState>, req: Request<B>) -> Response<Full<Bytes>> {
    let raw = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_default();
    if state.mitm.is_none() {
        warn!("CONNECT refused: TLS interception is not enabled");
        state.record_decision(
            &connect_audit_host(&raw),
            "",
            CONNECT_METHOD,
            Decision::Blocked { detection_count: 0 },
        );
        return connect_refused_response();
    }
    let tunnel = match connect_target(&req) {
        Ok(tunnel) => tunnel,
        Err(message) => {
            warn!(reason = message, "rejecting CONNECT request");
            state.record_decision(
                &connect_audit_host(&raw),
                "",
                CONNECT_METHOD,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(StatusCode::BAD_REQUEST, message);
        }
    };
    if state.browser_runtime.is_some() {
        let canonical_origin = canonical_https_origin(&tunnel);
        if !ne_protocol::browser_workspace::is_valid_https_origin(&canonical_origin) {
            warn!(origin = %canonical_origin, "CONNECT target rejected by browser origin policy");
            state.record_decision(
                &authority_label(&tunnel),
                "",
                CONNECT_METHOD,
                Decision::Blocked { detection_count: 0 },
            );
            return error_response(StatusCode::FORBIDDEN, "CONNECT target origin denied");
        }
    }
    info!(host = %tunnel.host, port = tunnel.port, "CONNECT accepted; terminating TLS");
    let slot = req.extensions().get::<ConnectionSlot>().cloned();
    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(run_tunnel(Arc::clone(&state), tunnel, on_upgrade, slot));
    connection_established_response()
}

/// Parse the CONNECT request target. It must be authority-form, carry an
/// explicit port, and hold no userinfo (RFC 9110 §9.3.6).
fn connect_target<B>(req: &Request<B>) -> Result<Authority, &'static str> {
    let bare_target = req.uri().scheme().is_none()
        && req
            .uri()
            .path_and_query()
            .is_none_or(|pq| pq.as_str().is_empty());
    if !bare_target {
        return Err(CONNECT_REJECTED);
    }
    let raw = req.uri().authority().ok_or(CONNECT_REJECTED)?;
    host::authority_explicit_port(raw.as_str()).map_err(|_| CONNECT_REJECTED)
}

/// Serve the inspected inner connection of one CONNECT tunnel.
///
/// Waits for the 200 response to finish, then runs the tunnel under
/// [`TUNNEL_LIFETIME`]. `_slot` keeps the connection slot until the tunnel
/// ends, so tunnels count against [`MAX_CONCURRENT_CONNECTIONS`].
async fn run_tunnel(
    state: Arc<ProxyState>,
    tunnel: Authority,
    on_upgrade: OnUpgrade,
    _slot: Option<ConnectionSlot>,
) {
    let Some(ca) = state.mitm.as_ref().map(|m| Arc::clone(&m.ca)) else {
        return;
    };
    let label = authority_label(&tunnel);
    let upgraded = match tokio::time::timeout(UPGRADE_TIMEOUT, on_upgrade).await {
        Ok(Ok(upgraded)) => upgraded,
        Ok(Err(e)) => {
            warn!(error = %e, host = %label, "CONNECT upgrade failed");
            return;
        }
        Err(_) => {
            warn!(host = %label, "CONNECT upgrade timed out");
            return;
        }
    };
    let serving = serve_tunnel(state, tunnel, ca, upgraded);
    if tokio::time::timeout(TUNNEL_LIFETIME, serving)
        .await
        .is_err()
    {
        warn!(host = %label, "CONNECT tunnel reached its lifetime limit; closing");
    }
}

/// Terminate TLS on an upgraded CONNECT connection, then inspect its
/// HTTP/1.1 requests.
async fn serve_tunnel(
    state: Arc<ProxyState>,
    tunnel: Authority,
    ca: Arc<EphemeralCa>,
    upgraded: hyper::upgrade::Upgraded,
) {
    let label = authority_label(&tunnel);
    let config = match ca.mint_leaf(&tunnel.host) {
        Ok(config) => config,
        Err(e) => {
            warn!(error = %e, host = %label, "leaf certificate not issued; tunnel refused");
            state.record_decision(
                &label,
                "",
                CONNECT_METHOD,
                Decision::Blocked { detection_count: 0 },
            );
            return;
        }
    };
    let acceptor = TlsAcceptor::from(config);
    let tls = match tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        acceptor.accept(TokioIo::new(upgraded)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            debug!(error = %e, host = %label, "TLS handshake with workspace failed");
            return;
        }
        Err(_) => {
            warn!(host = %label, "TLS handshake with workspace timed out");
            return;
        }
    };
    if !sni_matches(tls.get_ref().1.server_name(), &tunnel.host) {
        warn!(host = %label, "TLS server name does not match the CONNECT target; tunnel closed");
        return;
    }
    let svc = service_fn(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        let tunnel = tunnel.clone();
        async move { Ok::<_, Infallible>(tunnel_request(state, req, tunnel).await) }
    });
    if let Err(e) = http1::Builder::new()
        .serve_connection(TokioIo::new(tls), svc)
        .await
    {
        debug!(error = %e, host = %label, "tunnel connection closed with error");
    }
}

/// Inspect one request inside a tunnel. A nested CONNECT is refused.
async fn tunnel_request(
    state: Arc<ProxyState>,
    req: Request<Incoming>,
    tunnel: Authority,
) -> Response<Full<Bytes>> {
    if req.method() == Method::CONNECT {
        state.record_decision(
            &authority_label(&tunnel),
            "",
            CONNECT_METHOD,
            Decision::Blocked { detection_count: 0 },
        );
        return connect_refused_response();
    }
    inspect(state, req, Transport::Tunnel(tunnel)).await
}

/// True when the client sent no server name, or sent the CONNECT host.
/// A different name means the workspace asked for another origin.
fn sni_matches(server_name: Option<&str>, host: &str) -> bool {
    server_name.is_none_or(|sni| sni.eq_ignore_ascii_case(host))
}

/// `host:port` text for one authority, used in audit lines.
fn authority_label(authority: &Authority) -> String {
    format!("{}:{}", authority.host, authority.port)
}

/// Canonical `https://` origin string for a CONNECT tunnel authority (eliding default port 443).
fn canonical_https_origin(authority: &Authority) -> String {
    if authority.port == host::TLS_DEFAULT_PORT {
        format!("https://{}", authority.host)
    } else {
        format!("https://{}:{}", authority.host, authority.port)
    }
}

fn headers_to_pairs(headers: &http::HeaderMap) -> Option<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let val = value.to_str().ok()?;
        out.push((name.as_str().to_owned(), val.to_owned()));
    }
    Some(out)
}

fn pairs_to_header_map(pairs: &[(String, String)]) -> Option<http::HeaderMap> {
    let mut map = http::HeaderMap::with_capacity(pairs.len());
    for (name, value) in pairs {
        let header_name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        let header_value = http::HeaderValue::from_str(value).ok()?;
        map.append(header_name, header_value);
    }
    Some(map)
}

/// The CONNECT target for an audit line. Empty unless it parses.
fn connect_audit_host(raw: &str) -> String {
    host::authority_explicit_port(raw).map_or_else(|_| String::new(), |a| authority_label(&a))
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

/// Send an inspected request upstream. A cleartext request goes out as
/// `http://`. A tunnel request goes out as `https://`, to the tunnel target
/// over a verified TLS connection.
async fn forward(
    state: &ProxyState,
    transport: &Transport,
    method: Method,
    host: &str,
    target: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let mut outbound = headers.clone();
    strip_hop_by_hop(&mut outbound);
    let (scheme, authority) = match transport {
        Transport::Cleartext => ("http", host.to_string()),
        Transport::Tunnel(tunnel) if tunnel.port == host::TLS_DEFAULT_PORT => {
            ("https", tunnel.host.clone())
        }
        Transport::Tunnel(tunnel) => ("https", authority_label(tunnel)),
    };
    let uri = match outbound_uri(scheme, &authority, target) {
        Ok(uri) => uri,
        Err(e) => {
            warn!(error = %e, host = %host, "failed to build upstream URI");
            return error_response(StatusCode::BAD_GATEWAY, "could not build upstream request");
        }
    };
    let req = match upstream_request(method, uri, &outbound, body) {
        Ok(req) => req,
        Err(response) => return response,
    };
    match transport {
        Transport::Cleartext => send_upstream(&state.client, req, state.max_body_bytes, host).await,
        Transport::Tunnel(_) => {
            let Some(mitm) = state.mitm.as_ref() else {
                return error_response(StatusCode::BAD_GATEWAY, "upstream request failed");
            };
            send_upstream(&mitm.client, req, state.max_body_bytes, host).await
        }
    }
}

/// Build an outbound URI from typed parts. The target must be origin-form,
/// which [`destination`] guarantees before any forward.
fn outbound_uri(scheme: &'static str, authority: &str, target: &str) -> Result<Uri, http::Error> {
    Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(target)
        .build()
}

/// Build the upstream request. The body length is always recomputed,
/// because the body may have been redacted.
fn upstream_request(
    method: Method,
    uri: Uri,
    outbound: &hyper::HeaderMap,
    body: Bytes,
) -> Result<Request<Full<Bytes>>, Response<Full<Bytes>>> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (key, value) in outbound {
        if key != HOST {
            builder = builder.header(key, value);
        }
    }
    builder = builder.header(CONTENT_LENGTH, body.len());
    builder.body(Full::new(body)).map_err(|e| {
        warn!(error = %e, "failed to build upstream request");
        error_response(StatusCode::BAD_GATEWAY, "could not build upstream request")
    })
}

/// Send one request with `client` and relay the bounded response. The
/// exchange, including the response body read, has [`UPSTREAM_TIMEOUT`].
async fn send_upstream<C>(
    client: &Client<C, Full<Bytes>>,
    req: Request<Full<Bytes>>,
    limit: usize,
    host: &str,
) -> Response<Full<Bytes>>
where
    C: Connect + Clone + Send + Sync + 'static,
{
    let exchange = async {
        match client.request(req).await {
            Ok(resp) => Ok(relay_response(resp, limit).await),
            Err(e) => Err(e),
        }
    };
    match tokio::time::timeout(UPSTREAM_TIMEOUT, exchange).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => {
            warn!(error = %e, host = %host, "upstream request failed");
            error_response(StatusCode::BAD_GATEWAY, "upstream request failed")
        }
        Err(_) => {
            warn!(host = %host, "upstream request timed out");
            error_response(StatusCode::GATEWAY_TIMEOUT, "upstream request timed out")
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

/// The 200 that opens a CONNECT tunnel. It carries no body.
fn connection_established_response() -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::OK;
    response
}

/// 405 for a CONNECT the proxy will not open. Names no host or policy.
fn connect_refused_response() -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "error": {
            "type": "connect_policy_violation",
            "code": "connect_refused",
        }
    })
    .to_string();
    json_response(StatusCode::METHOD_NOT_ALLOWED, &body)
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
        credential_rules_with(allowed_hosts, false)
    }

    fn credential_rules_with(allowed_hosts: &[&str], require_tls: bool) -> Vec<CredentialRule> {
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
            require_tls,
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

    fn connect_req(uri: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .body(Full::new(Bytes::new()))
            .expect("request")
    }

    fn mitm_state() -> Arc<ProxyState> {
        let ca = Arc::new(EphemeralCa::generate().expect("ca"));
        Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_tls_mitm(ca)
                .expect("mitm"),
        )
    }

    #[tokio::test]
    async fn connect_without_mitm_is_405_and_audited() {
        let state = state_with(engine_with("audit", &[]), 1024);
        let resp = handle_request(state.clone(), connect_req("127.0.0.1:443")).await;

        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
        let lines = recorded_lines(&state);
        assert!(
            lines.iter().any(|l| l.contains("\"method\":\"CONNECT\"")
                && l.contains("\"decision\":\"blocked\"")
                && l.contains("127.0.0.1:443")),
            "no blocked CONNECT line: {lines:?}",
        );
    }

    #[tokio::test]
    async fn connect_with_malformed_authority_is_400_and_audited() {
        let state = mitm_state();
        for uri in [
            "user@127.0.0.1:443",
            "127.0.0.1:0",
            "https://api.example.com:443",
        ] {
            let resp = handle_request(state.clone(), connect_req(uri)).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        }
        assert_eq!(recorded(&state).len(), 3);
    }

    #[tokio::test]
    async fn connect_with_interception_answers_200_before_any_tls() {
        let state = mitm_state();
        let resp = handle_request(state.clone(), connect_req("127.0.0.1:443")).await;

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            recorded(&state).is_empty(),
            "an accepted tunnel records no decision at CONNECT time",
        );
    }

    #[test]
    fn tunnel_destination_defaults_to_443_and_mismatch_is_421() {
        let tunnel = host::authority_explicit_port("api.example.com:443").expect("tunnel");
        let transport = Transport::Tunnel(tunnel);

        let ok = Request::builder()
            .uri("/v1")
            .header(HOST, "API.example.com")
            .body(())
            .expect("request");
        let (_, authority) = destination(&ok, &transport).expect("match");
        assert_eq!(authority.port, 443);

        let other_host = Request::builder()
            .uri("/v1")
            .header(HOST, "evil.example")
            .body(())
            .expect("request");
        assert_eq!(
            destination(&other_host, &transport).unwrap_err().0,
            StatusCode::MISDIRECTED_REQUEST,
        );

        let other_port = Request::builder()
            .uri("/v1")
            .header(HOST, "api.example.com:8443")
            .body(())
            .expect("request");
        assert_eq!(
            destination(&other_port, &transport).unwrap_err().0,
            StatusCode::MISDIRECTED_REQUEST,
        );

        let missing = Request::builder().uri("/v1").body(()).expect("request");
        assert_eq!(
            destination(&missing, &transport).unwrap_err().0,
            StatusCode::BAD_REQUEST,
        );
    }

    /// The CONNECT path end to end, without a socket. The server side runs
    /// hyper's http1 connection with upgrades enabled, as [`serve`] does.
    /// The client trusts the ephemeral CA, so the inner requests reach the
    /// inspection path over a verified TLS session.
    #[tokio::test]
    async fn connect_tunnel_inspects_inner_requests_over_an_in_memory_pipe() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let ca = Arc::new(EphemeralCa::generate().expect("ca"));
        let mut roots = RootCertStore::empty();
        roots.add(ca.ca_cert_der()).expect("root");
        let engine = engine_with("block", &[(EntityType::Ssn, PiiAction::Block)]);
        let state = Arc::new(
            ProxyState::new(Arc::new(engine), 1024)
                .with_tls_mitm_and_roots(Arc::clone(&ca), roots.clone())
                .expect("mitm"),
        );

        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_state = Arc::clone(&state);
        let svc = service_fn(move |req: Request<Incoming>| {
            let state = Arc::clone(&server_state);
            async move { Ok::<_, Infallible>(handle_request(state, req).await) }
        });
        tokio::spawn(async move {
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), svc)
                .with_upgrades()
                .await;
        });

        client_io
            .write_all(b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
            .await
            .expect("write CONNECT");
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = client_io.read(&mut byte).await.expect("read head");
            assert_eq!(n, 1, "server closed before the CONNECT head");
            head.push(byte[0]);
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
            "CONNECT not accepted",
        );

        let connector =
            tokio_rustls::TlsConnector::from(Arc::new(tls::client_config(roots).expect("cfg")));
        let name = rustls::pki_types::ServerName::try_from("api.example.com").expect("name");
        let tls = connector
            .connect(name, client_io)
            .await
            .expect("tls to proxy");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let ssn = Request::builder()
            .method(Method::POST)
            .uri("/v1/x")
            .header(HOST, "api.example.com:443")
            .body(Full::new(Bytes::from_static(b"my ssn is 123-45-6789")))
            .expect("request");
        let resp = sender.send_request(ssn).await.expect("inner response");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "PII block inside tunnel"
        );

        let spoof = Request::builder()
            .method(Method::GET)
            .uri("/v1/x")
            .header(HOST, "evil.example")
            .body(Full::new(Bytes::new()))
            .expect("request");
        let resp = sender.send_request(spoof).await.expect("inner response");
        assert_eq!(
            resp.status(),
            StatusCode::MISDIRECTED_REQUEST,
            "Host mismatch"
        );

        assert_eq!(
            recorded(&state),
            vec![
                Decision::Blocked { detection_count: 1 },
                Decision::Blocked { detection_count: 0 },
            ],
        );
    }

    #[tokio::test]
    async fn require_tls_rule_refuses_cleartext_with_403_and_no_forward() {
        // Port 1 has no listener. A 403 proves the request never reached forward.
        let state = Arc::new(
            ProxyState::new(Arc::new(engine_with("audit", &[])), 1024)
                .with_credentials(credential_rules_with(&["127.0.0.1"], true)),
        );
        let req = post_with_auth("127.0.0.1:1", &format!("Bearer {CRED_PLACEHOLDER}"));
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.collect().await.expect("body").to_bytes();
        let text = String::from_utf8_lossy(&body).to_string();
        assert!(text.contains("credential_blocked"));
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    fn bodyless(method: Method, uri: &str, host: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(HOST, host)
            .body(Full::new(Bytes::new()))
            .expect("request")
    }

    #[tokio::test]
    async fn trace_request_is_405_audited_and_never_forwarded() {
        // Port 1 has no listener. A 405 proves the request never reached forward.
        let state = state_with(engine_with("audit", &[]), 1024);
        let req = bodyless(Method::TRACE, "/v1/x", "127.0.0.1:1");
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
        assert!(
            recorded_lines(&state)
                .iter()
                .any(|l| l.contains("\"decision\":\"blocked\"") && l.contains("TRACE")),
            "no blocked TRACE line",
        );
    }

    #[tokio::test]
    async fn trace_inside_a_tunnel_is_405_before_forwarding() {
        let state = state_with(engine_with("audit", &[]), 1024);
        let tunnel = host::authority_explicit_port("127.0.0.1:1").expect("tunnel");
        let req = bodyless(Method::TRACE, "/v1/x", "127.0.0.1:1");
        let resp = inspect(state.clone(), req, Transport::Tunnel(tunnel)).await;

        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[tokio::test]
    async fn asterisk_form_options_is_400_audited_and_never_forwarded() {
        let state = state_with(engine_with("audit", &[]), 1024);
        let req = bodyless(Method::OPTIONS, "*", "127.0.0.1:1");
        let resp = handle_request(state.clone(), req).await;

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            recorded(&state),
            vec![Decision::Blocked { detection_count: 0 }],
        );
    }

    #[test]
    fn origin_form_requires_a_leading_slash() {
        assert!(is_origin_form(&Uri::from_static("/v1/x?q=1")));
        assert!(!is_origin_form(&Uri::from_static("*")));
    }

    #[test]
    fn outbound_uri_is_built_from_typed_parts() {
        let uri = outbound_uri("https", "api.example.com:8443", "/v1/x?q=1").expect("uri");
        assert_eq!(uri.to_string(), "https://api.example.com:8443/v1/x?q=1");
        let plain = outbound_uri("http", "example.com", "/").expect("uri");
        assert_eq!(plain.to_string(), "http://example.com/");
    }

    #[test]
    fn sni_must_match_the_connect_host_when_present() {
        assert!(sni_matches(None, "api.example.com"));
        assert!(sni_matches(Some("api.example.com"), "api.example.com"));
        assert!(sni_matches(Some("API.example.com"), "api.example.com"));
        assert!(!sni_matches(Some("evil.example"), "api.example.com"));
    }

    #[test]
    fn descriptor_exhaustion_is_transient_and_other_errors_are_not() {
        use std::io;
        assert!(is_descriptor_exhaustion(&io::Error::from_raw_os_error(24)));
        assert!(is_descriptor_exhaustion(&io::Error::from_raw_os_error(23)));
        assert!(is_transient_accept_error(&io::Error::from_raw_os_error(24)));
        assert!(is_transient_accept_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!is_descriptor_exhaustion(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!is_transient_accept_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }

    #[tokio::test]
    async fn connection_beyond_the_limit_is_dropped_without_a_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let state = state_with(engine_with("audit", &[]), 1024);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(serve_with_limit(listener, state, 1));

        // A request with no Host header gets a local 400, so the first
        // connection stays open and keeps the only slot.
        let mut first = TcpStream::connect(addr).await.expect("first");
        first
            .write_all(b"GET /v1/x HTTP/1.1\r\n\r\n")
            .await
            .expect("write");
        let mut buf = vec![0_u8; 512];
        let n = first.read(&mut buf).await.expect("first response");
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 400"));

        let mut second = TcpStream::connect(addr).await.expect("second");
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), second.read_to_end(&mut rest))
            .await
            .expect("second connection must be closed, not held open");
        assert_eq!(read.expect("read"), 0, "over-limit connection got bytes");
        drop(first);
    }
}
