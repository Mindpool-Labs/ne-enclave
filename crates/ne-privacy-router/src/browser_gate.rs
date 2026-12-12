// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Host-side browser egress gate for isolated microVM browser workspaces.
//!
//! Enforces:
//! 1. **Connect-time resolved-IP DNS binding:** validates every resolved IPv4/IPv6
//!    address before dialing — unconditionally rejecting loopback, link-local,
//!    cloud metadata (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`),
//!    IPv4-mapped IPv6 addresses, documentation/benchmarking/CGNAT/multicast/unspecified
//!    ranges, and any non-allowlisted private/ULA or public IP — and requires strict
//!    `CONNECT` authority === inner HTTP `Host` equality before any credential rewrite.
//! 2. **Protocol-upgrade ban & strict `OPTIONS` preflight rule:** rejects any
//!    `Upgrade` header (blocking HTTP/1.1 `WebSocket` `GET` handshakes), extended
//!    `CONNECT`, or non-`http/1.1` inner ALPN; permits `OPTIONS` only with zero body,
//!    one valid `Access-Control-Request-Method`, and headers within the selected route's
//!    closed policy, returning sanitized headers with `X-NE-Intent-Token` stripped.
//! 3. **Closed read-route schema enforcement:** validates canonical path normalization,
//!    zero body, closed query/header [`ValueConstraint`] schemas, rejects duplicate
//!    singleton headers and undeclared headers, and returns sanitized headers with
//!    `X-NE-Intent-Token` stripped unconditionally on all methods.
//! 4. **Exact held-request capture-then-approve mutation gate:** bounds body size and
//!    held capture count before allocation/locking, requires exactly one canonical
//!    `X-NE-Intent-Token` matching an active registered intent in constant time, strips
//!    `X-NE-Intent-Token` and caller-supplied `Content-Length` unconditionally, derives
//!    exact framing from held bytes, rejects duplicate singleton headers, parses
//!    deterministic formats (`application/x-www-form-urlencoded` with strict decoding and
//!    duplicate-key rejection, `application/json` with duplicate-key rejection, and
//!    strict single-file `multipart/form-data` with mandatory expected SHA-256 and exact
//!    closing delimiter validation), computes a length-prefixed header digest + versioned
//!    V1 commitment, and retains `selected_credential_id` inside a non-cloneable private
//!    [`HeldMutationRequest`] released at most once.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};

use ne_protocol::browser_tool::{
    INTENT_TOKEN_HEADER, MAX_UPLOAD_BYTES, MutationCommitmentInputV1, ReadRouteMethod,
    ReadRouteSchema, compute_mutation_commitment_v1_hex, normalize_canonical_path,
};
use ne_protocol::browser_workspace::is_valid_https_origin;
use rand::RngCore as _;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Maximum hold duration for a captured mutating request awaiting approval (60 seconds).
pub const MAX_HELD_CAPTURE_TTL_SECS: u64 = 60;

/// Maximum TTL for an agent-registered typed mutation intent (15 seconds).
pub const MAX_AGENT_INTENT_TTL_SECS: u64 = 15;

/// Maximum body size accepted for JSON or form-urlencoded mutations (1 MiB).
pub const MAX_NON_UPLOAD_MUTATION_BYTES: usize = 1024 * 1024;

/// Maximum concurrent held captures retained per workspace.
pub const MAX_HELD_CAPTURES_PER_WORKSPACE: usize = 8;

/// Maximum number of form/JSON fields accepted on a single mutation body.
pub const MAX_MUTATION_FIELDS: usize = 128;

/// Safe Chromium header allowlist permitted on held mutating requests.
/// Route-declared CSRF headers (e.g., `x-csrf-token`) may be explicitly added per intent.
pub const SAFE_MUTATION_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "accept",
    "accept-language",
    "accept-encoding",
    "user-agent",
    "referer",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "cookie",
];

/// Safe baseline Chromium headers permitted on unattended `GET`/`HEAD` read requests.
pub const SAFE_READ_BASELINE_HEADERS: &[&str] = &[
    "host",
    "accept",
    "accept-language",
    "accept-encoding",
    "user-agent",
    "referer",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
    "cookie",
    "if-none-match",
    "if-modified-since",
    "cache-control",
];

/// Headers that MUST appear at most once on any request.
const SINGLETON_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "origin",
    "referer",
    "authorization",
    INTENT_TOKEN_HEADER,
];

/// Errors returned by the browser egress gate.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BrowserGateError {
    /// Resolved IP address is forbidden (loopback, link-local, metadata, mapped, reserved, or unlisted).
    #[error("resolved destination IP rejected: {0}")]
    ForbiddenResolvedIp(&'static str),
    /// `CONNECT` tunnel authority did not match inner HTTP `Host` authority.
    #[error("CONNECT authority does not match inner HTTP Host")]
    AuthorityMismatch,
    /// Protocol upgrade (`Upgrade` header, `WebSocket`, or non-HTTP/1.1 ALPN) denied fail-closed.
    #[error("protocol upgrade denied fail-closed")]
    ProtocolUpgradeDenied,
    /// `OPTIONS` preflight failed zero-body or route/method/header subset validation.
    #[error("OPTIONS preflight denied: {0}")]
    PreflightDenied(&'static str),
    /// Unattended read request violated canonical path, zero-body, or closed read-route schema.
    #[error("read route denied: {0}")]
    ReadRouteDenied(&'static str),
    /// Mutating request lacked an active matching intent or valid `X-NE-Intent-Token`.
    #[error("unrequested or unauthenticated mutation denied silently: {0}")]
    MutationDeniedSilently(&'static str),
    /// Mutating request violated header allowlist, deterministic format, or upload SHA-256 check.
    #[error("mutation request rejected: {0}")]
    InvalidMutationRequest(&'static str),
    /// Held capture was not found, expired, cancelled, or commitment mismatched.
    #[error("held capture cannot be released: {0}")]
    CaptureReleaseDenied(&'static str),
}

/// Optional allowlist of specific RFC 1918 / ULA / public IP addresses permitted for
/// resolved destinations. Loopback, link-local, cloud metadata, IPv4-mapped IPv6,
/// documentation, benchmarking, CGNAT, multicast, and unspecified addresses are ALWAYS
/// unconditionally blocked regardless of this allowlist.
#[derive(Debug, Clone, Default)]
pub struct ResolvedIpPolicy {
    /// Explicitly allowlisted private/VPC IPv4/IPv6 addresses.
    pub allow_private_ips: Vec<IpAddr>,
    /// Whether public routable IPs are permitted.
    pub allow_public_ips: bool,
}

/// Validate a resolved destination IP at connect time before opening the TCP socket.
///
/// # Errors
/// Returns [`BrowserGateError::ForbiddenResolvedIp`] if the IP is blocked.
pub fn validate_resolved_ip(
    ip: IpAddr,
    policy: &ResolvedIpPolicy,
) -> Result<IpAddr, BrowserGateError> {
    match ip {
        IpAddr::V4(v4) => validate_resolved_ipv4(v4, policy).map(IpAddr::V4),
        IpAddr::V6(v6) => {
            // Unconditionally reject IPv4-mapped IPv6 addresses (::ffff:0:0/96).
            if v6.to_ipv4_mapped().is_some() {
                return Err(BrowserGateError::ForbiddenResolvedIp(
                    "IPv4-mapped IPv6 address forbidden",
                ));
            }
            if v6.is_loopback() {
                return Err(BrowserGateError::ForbiddenResolvedIp("IPv6 loopback"));
            }
            if v6.is_unspecified() {
                return Err(BrowserGateError::ForbiddenResolvedIp("IPv6 unspecified"));
            }
            if v6.is_multicast() {
                return Err(BrowserGateError::ForbiddenResolvedIp("IPv6 multicast"));
            }
            let segs = v6.segments();
            // Link-local fe80::/10
            if (segs[0] & 0xffc0) == 0xfe80 {
                return Err(BrowserGateError::ForbiddenResolvedIp("IPv6 link-local"));
            }
            // Documentation 2001:db8::/32 and Benchmarking 2001:2::/48
            if segs[0] == 0x2001 && (segs[1] == 0x0db8 || (segs[1] == 0x0002 && segs[2] == 0x0000))
            {
                return Err(BrowserGateError::ForbiddenResolvedIp(
                    "IPv6 documentation or benchmarking range",
                ));
            }
            // AWS EC2 IPv6 IMDS fd00:ec2::254
            let ec2_imds = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if v6 == ec2_imds {
                return Err(BrowserGateError::ForbiddenResolvedIp(
                    "cloud metadata IPv6 address",
                ));
            }
            // Unique local fc00::/7
            if (segs[0] & 0xfe00) == 0xfc00 {
                if policy.allow_private_ips.contains(&IpAddr::V6(v6)) {
                    return Ok(IpAddr::V6(v6));
                }
                return Err(BrowserGateError::ForbiddenResolvedIp(
                    "unlisted IPv6 ULA private address",
                ));
            }
            if policy.allow_public_ips || policy.allow_private_ips.contains(&IpAddr::V6(v6)) {
                Ok(IpAddr::V6(v6))
            } else {
                Err(BrowserGateError::ForbiddenResolvedIp(
                    "public IPv6 egress not enabled",
                ))
            }
        }
    }
}

fn validate_resolved_ipv4(
    v4: Ipv4Addr,
    policy: &ResolvedIpPolicy,
) -> Result<Ipv4Addr, BrowserGateError> {
    let octets = v4.octets();
    if v4.is_loopback() {
        return Err(BrowserGateError::ForbiddenResolvedIp("IPv4 loopback"));
    }
    if v4.is_unspecified() || octets[0] == 0 {
        return Err(BrowserGateError::ForbiddenResolvedIp("IPv4 unspecified"));
    }
    if v4.is_link_local() {
        return Err(BrowserGateError::ForbiddenResolvedIp(
            "IPv4 link-local / cloud metadata",
        ));
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Err(BrowserGateError::ForbiddenResolvedIp(
            "IPv4 multicast or broadcast",
        ));
    }
    // Documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    {
        return Err(BrowserGateError::ForbiddenResolvedIp(
            "IPv4 documentation range",
        ));
    }
    // Benchmarking 198.18.0.0/15, CGNAT 100.64.0.0/10, IETF protocol 192.0.0.0/24, reserved >= 240
    if (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || octets[0] >= 240
    {
        return Err(BrowserGateError::ForbiddenResolvedIp(
            "IPv4 special-use or reserved range",
        ));
    }
    if v4.is_private() {
        if policy.allow_private_ips.contains(&IpAddr::V4(v4)) {
            return Ok(v4);
        }
        return Err(BrowserGateError::ForbiddenResolvedIp(
            "unlisted RFC 1918 private address",
        ));
    }
    if policy.allow_public_ips || policy.allow_private_ips.contains(&IpAddr::V4(v4)) {
        Ok(v4)
    } else {
        Err(BrowserGateError::ForbiddenResolvedIp(
            "public IPv4 egress not enabled",
        ))
    }
}

/// Verify strict equality between the outer `CONNECT` authority `(host, port)` and the unique
/// inner HTTP/1.1 `Host` header before any credential rewrite or upstream dispatch.
///
/// # Errors
/// Returns [`BrowserGateError::AuthorityMismatch`] on any mismatch or duplicate `Host`.
pub fn verify_connect_host_match(
    connect_host: &str,
    connect_port: u16,
    inner_host_header: &str,
) -> Result<(), BrowserGateError> {
    let trimmed = inner_host_header.trim().to_ascii_lowercase();
    let expected_host = connect_host.to_ascii_lowercase();
    let expected_with_port = format!("{expected_host}:{connect_port}");
    if connect_port == 443 {
        if trimmed == expected_host || trimmed == expected_with_port {
            return Ok(());
        }
    } else if trimmed == expected_with_port {
        return Ok(());
    }
    Err(BrowserGateError::AuthorityMismatch)
}

/// Check protocol-upgrade headers (`Upgrade` or `Connection: upgrade`) before method checks.
///
/// # Errors
/// Returns [`BrowserGateError::ProtocolUpgradeDenied`] if any upgrade attempt is detected.
pub fn reject_protocol_upgrades(headers: &[(String, String)]) -> Result<(), BrowserGateError> {
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "upgrade" {
            return Err(BrowserGateError::ProtocolUpgradeDenied);
        }
        if lower == "connection"
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        {
            return Err(BrowserGateError::ProtocolUpgradeDenied);
        }
    }
    Ok(())
}

/// Validate a CORS `OPTIONS` preflight request against reviewed read routes and return
/// sanitized upstream headers (with `X-NE-Intent-Token` unconditionally stripped).
///
/// Requires exactly one valid `Access-Control-Request-Method` header and at most one
/// `Access-Control-Request-Headers` header, strictly within the selected route's closed policy.
///
/// # Errors
/// Returns [`BrowserGateError::PreflightDenied`] on any violation.
pub fn validate_options_preflight(
    canonical_origin: &str,
    raw_path: &str,
    headers: &[(String, String)],
    body_len: usize,
    read_routes: &[ReadRouteSchema],
) -> Result<Vec<(String, String)>, BrowserGateError> {
    reject_protocol_upgrades(headers)?;
    if body_len != 0 {
        return Err(BrowserGateError::PreflightDenied(
            "OPTIONS preflight must have zero body",
        ));
    }
    let path = normalize_canonical_path(raw_path)
        .map_err(|_| BrowserGateError::PreflightDenied("non-canonical OPTIONS path"))?;
    let Some(route) = read_routes
        .iter()
        .find(|r| r.canonical_origin == canonical_origin && r.exact_canonical_path == path)
    else {
        return Err(BrowserGateError::PreflightDenied(
            "OPTIONS target is not a reviewed route",
        ));
    };

    let mut req_method_val: Option<String> = None;
    let mut req_headers_val: Option<String> = None;
    let mut seen_singletons = BTreeSet::new();
    let mut sanitized = Vec::with_capacity(headers.len());

    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if SINGLETON_HEADERS.contains(&lower.as_str()) && !seen_singletons.insert(lower.clone()) {
            return Err(BrowserGateError::PreflightDenied(
                "duplicate singleton header in OPTIONS preflight",
            ));
        }
        if lower == INTENT_TOKEN_HEADER {
            continue;
        }
        if lower == "access-control-request-method" {
            if req_method_val.is_some() {
                return Err(BrowserGateError::PreflightDenied(
                    "duplicate Access-Control-Request-Method header",
                ));
            }
            req_method_val = Some(value.trim().to_ascii_uppercase());
            sanitized.push((name.clone(), value.clone()));
            continue;
        }
        if lower == "access-control-request-headers" {
            if req_headers_val.is_some() {
                return Err(BrowserGateError::PreflightDenied(
                    "duplicate Access-Control-Request-Headers header",
                ));
            }
            req_headers_val = Some(value.clone());
            sanitized.push((name.clone(), value.clone()));
            continue;
        }
        if let Some(constraint) = route.allowed_request_headers.get(&lower) {
            if !constraint.matches(value) {
                return Err(BrowserGateError::PreflightDenied(
                    "declared OPTIONS header failed route constraint",
                ));
            }
            sanitized.push((name.clone(), value.clone()));
        } else if SAFE_READ_BASELINE_HEADERS.contains(&lower.as_str()) {
            sanitized.push((name.clone(), value.clone()));
        } else {
            return Err(BrowserGateError::PreflightDenied(
                "undeclared header in OPTIONS preflight",
            ));
        }
    }

    let Some(m) = req_method_val else {
        return Err(BrowserGateError::PreflightDenied(
            "OPTIONS preflight requires Access-Control-Request-Method",
        ));
    };
    let allowed = match m.as_str() {
        "GET" => route.allowed_methods.contains(&ReadRouteMethod::Get),
        "HEAD" => route.allowed_methods.contains(&ReadRouteMethod::Head),
        _ => false,
    };
    if !allowed {
        return Err(BrowserGateError::PreflightDenied(
            "Access-Control-Request-Method not permitted on route",
        ));
    }

    if let Some(req_headers) = req_headers_val {
        let mut seen_req_hdrs = BTreeSet::new();
        for raw_h in req_headers.split(',') {
            let h = raw_h.trim().to_ascii_lowercase();
            if h.is_empty() || !seen_req_hdrs.insert(h.clone()) {
                return Err(BrowserGateError::PreflightDenied(
                    "empty or duplicate header in Access-Control-Request-Headers",
                ));
            }
            let permitted = SAFE_READ_BASELINE_HEADERS.contains(&h.as_str())
                || route.allowed_request_headers.contains_key(&h);
            if !permitted {
                return Err(BrowserGateError::PreflightDenied(
                    "Access-Control-Request-Headers exceeds route policy",
                ));
            }
        }
    }
    Ok(sanitized)
}

/// Validate an unattended `GET`/`HEAD` request against the configured closed read-route
/// schemas and return sanitized upstream headers (stripping `X-NE-Intent-Token` unconditionally
/// and rejecting undeclared or duplicate singleton headers).
///
/// # Errors
/// Returns [`BrowserGateError::ReadRouteDenied`] if any check fails.
pub fn validate_unattended_read(
    method: &str,
    canonical_origin: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &[(String, String)],
    body_len: usize,
    read_routes: &[ReadRouteSchema],
) -> Result<Vec<(String, String)>, BrowserGateError> {
    reject_protocol_upgrades(headers)?;
    if body_len != 0 {
        return Err(BrowserGateError::ReadRouteDenied(
            "unattended GET/HEAD request must carry zero body",
        ));
    }
    let route_method = match method {
        "GET" => ReadRouteMethod::Get,
        "HEAD" => ReadRouteMethod::Head,
        _ => {
            return Err(BrowserGateError::ReadRouteDenied(
                "method is not GET or HEAD",
            ));
        }
    };
    let path = normalize_canonical_path(raw_path)
        .map_err(|_| BrowserGateError::ReadRouteDenied("non-canonical read path"))?;
    let Some(route) = read_routes.iter().find(|r| {
        r.canonical_origin == canonical_origin
            && r.exact_canonical_path == path
            && r.allowed_methods.contains(&route_method)
    }) else {
        return Err(BrowserGateError::ReadRouteDenied(
            "destination is not an admitted reviewed read route",
        ));
    };
    route
        .validate_query_string(raw_query)
        .map_err(|_| BrowserGateError::ReadRouteDenied("query string violated route schema"))?;

    let mut seen_singletons = BTreeSet::new();
    let mut sanitized = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if SINGLETON_HEADERS.contains(&lower.as_str()) && !seen_singletons.insert(lower.clone()) {
            return Err(BrowserGateError::ReadRouteDenied(
                "duplicate singleton header on read request",
            ));
        }
        if lower == INTENT_TOKEN_HEADER {
            // Strip unconditionally on all methods.
            continue;
        }
        if let Some(constraint) = route.allowed_request_headers.get(&lower) {
            if !constraint.matches(value) {
                return Err(BrowserGateError::ReadRouteDenied(
                    "declared read header failed route constraint",
                ));
            }
            sanitized.push((name.clone(), value.clone()));
        } else if SAFE_READ_BASELINE_HEADERS.contains(&lower.as_str()) {
            sanitized.push((name.clone(), value.clone()));
        } else {
            return Err(BrowserGateError::ReadRouteDenied(
                "undeclared header rejected on closed read route",
            ));
        }
    }
    Ok(sanitized)
}

/// Typed mutation intent registered over the control socket by `task-runtime` prior to
/// `browser_submit`, `browser_upload`, or active takeover auth-route submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredMutationIntent {
    /// Unique intent identifier.
    pub intent_id: String,
    /// Fresh 128-bit secret expected in `X-NE-Intent-Token` (stripped before upstream send).
    pub intent_secret: String,
    /// Exact canonical `https://` origin.
    pub exact_origin: String,
    /// Exact canonical URL path.
    pub exact_canonical_path: String,
    /// Expected HTTP mutation method (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: String,
    /// Expected MIME content type (`application/x-www-form-urlencoded`, `application/json`, or `multipart/form-data`).
    pub expected_content_type: String,
    /// Exact set of form/JSON field keys expected in the held body (closed schema, including empty).
    #[serde(default)]
    pub expected_field_keys: Vec<String>,
    /// Mandatory SHA-256 of the single uploaded file part when `expected_content_type == "multipart/form-data"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_upload_sha256: Option<String>,
    /// Additional explicitly route-declared CSRF headers permitted alongside `SAFE_MUTATION_HEADERS`.
    #[serde(default)]
    pub route_csrf_headers: Vec<String>,
    /// Unix expiry timestamp (seconds).
    pub expires_at_unix: u64,
    /// Whether this intent is a lease-scoped takeover auth-route intent.
    #[serde(default)]
    pub takeover_lease_scoped: bool,
}

/// Redacted Class X approval summary derived strictly from the held HTTP request bytes
/// (never from untrusted guest DOM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyDerivedApprovalSummary {
    /// Fresh 128-bit random capture identifier.
    pub capture_id: String,
    /// Versioned V1 canonical commitment SHA-256 hex.
    pub commitment_v1_hex: String,
    /// HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: String,
    /// Canonical `https://` origin.
    pub canonical_origin: String,
    /// Exact canonical URL path.
    pub exact_canonical_path: String,
    /// Parsed MIME content type.
    pub content_type: String,
    /// Sorted field keys extracted deterministically from the held body.
    pub field_keys: Vec<String>,
    /// Verified uploaded file part SHA-256 hex (when `multipart/form-data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_upload_part_sha256: Option<String>,
    /// Held body byte length.
    pub body_bytes: usize,
    /// Unix expiry timestamp (seconds).
    pub expires_at_unix: u64,
}

/// Non-cloneable, immutable held HTTP mutation request awaiting single-use FIDO2 approval release.
///
/// Private fields prevent caller tampering between release and upstream transmission; callers
/// consume the released object directly via accessor methods.
#[derive(Debug, PartialEq, Eq)]
pub struct HeldMutationRequest {
    capture_id: String,
    commitment_v1_hex: String,
    method: String,
    canonical_origin: String,
    exact_canonical_path: String,
    raw_query: String,
    sanitized_headers: Vec<(String, String)>,
    selected_credential_id: Option<String>,
    body: Vec<u8>,
    expires_at_unix: u64,
    summary: ProxyDerivedApprovalSummary,
}

impl HeldMutationRequest {
    /// Capture identifier.
    #[must_use]
    pub fn capture_id(&self) -> &str {
        &self.capture_id
    }

    /// Versioned V1 commitment hex.
    #[must_use]
    pub fn commitment_v1_hex(&self) -> &str {
        &self.commitment_v1_hex
    }

    /// HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Canonical origin.
    #[must_use]
    pub fn canonical_origin(&self) -> &str {
        &self.canonical_origin
    }

    /// Exact canonical path.
    #[must_use]
    pub fn exact_canonical_path(&self) -> &str {
        &self.exact_canonical_path
    }

    /// Raw query string.
    #[must_use]
    pub fn raw_query(&self) -> &str {
        &self.raw_query
    }

    /// Sanitized upstream headers (never contains `X-NE-Intent-Token`; `Content-Length` derived from body).
    #[must_use]
    pub fn sanitized_headers(&self) -> &[(String, String)] {
        &self.sanitized_headers
    }

    /// Host credential rule identifier bound into the commitment.
    #[must_use]
    pub fn selected_credential_id(&self) -> Option<&str> {
        self.selected_credential_id.as_deref()
    }

    /// Immutable held body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Proxy-derived approval summary.
    #[must_use]
    pub fn summary(&self) -> &ProxyDerivedApprovalSummary {
        &self.summary
    }
}

/// Incoming mutating HTTP request presented to [`BrowserMutationGate::intercept_mutation`].
#[derive(Debug, Clone)]
pub struct IncomingMutationRequest<'a> {
    /// HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: &'a str,
    /// Canonical `https://` origin.
    pub canonical_origin: &'a str,
    /// Raw URL path.
    pub raw_path: &'a str,
    /// Raw query string (without `?`).
    pub raw_query: &'a str,
    /// Request headers (including `X-NE-Intent-Token` if injected by guest CDP pipe).
    pub headers: &'a [(String, String)],
    /// Exact request body bytes.
    pub body: &'a [u8],
    /// Optional host credential rule identifier selected for this destination.
    pub selected_credential_id: Option<&'a str>,
    /// Current Unix timestamp (seconds).
    pub now_unix: u64,
}

/// Stateful per-workspace exact held-request mutation gate inside `ne-privacy-router`.
#[derive(Debug)]
pub struct BrowserMutationGate {
    workspace_id: String,
    enclave_id: String,
    state: Mutex<GateState>,
}

#[derive(Debug, Default)]
struct GateState {
    active_intents: HashMap<String, RegisteredMutationIntent>,
    held_captures: HashMap<String, HeldMutationRequest>,
}

impl BrowserMutationGate {
    /// Create a new per-workspace mutation gate bound to `(workspace_id, enclave_id)`.
    #[must_use]
    pub fn new(workspace_id: impl Into<String>, enclave_id: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            enclave_id: enclave_id.into(),
            state: Mutex::new(GateState::default()),
        }
    }

    /// Register a typed mutation intent from `task-runtime`.
    ///
    /// # Errors
    /// Returns [`BrowserGateError::InvalidMutationRequest`] if the intent is malformed or
    /// exceeds TTL bounds.
    pub fn register_intent(
        &self,
        intent: RegisteredMutationIntent,
        now_unix: u64,
    ) -> Result<(), BrowserGateError> {
        if !is_valid_https_origin(&intent.exact_origin) {
            return Err(BrowserGateError::InvalidMutationRequest(
                "intent exact_origin must be a valid https:// origin",
            ));
        }
        let normalized = normalize_canonical_path(&intent.exact_canonical_path).map_err(|_| {
            BrowserGateError::InvalidMutationRequest("intent exact_canonical_path is not canonical")
        })?;
        if normalized != intent.exact_canonical_path {
            return Err(BrowserGateError::InvalidMutationRequest(
                "intent exact_canonical_path is not canonical",
            ));
        }
        if intent.intent_secret.len() < 22 || intent.intent_secret.len() > 128 {
            return Err(BrowserGateError::InvalidMutationRequest(
                "intent_secret length out of bounds",
            ));
        }
        if intent.expected_content_type == "multipart/form-data" {
            let valid_sha = intent.expected_upload_sha256.as_deref().is_some_and(|s| {
                s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
            if !valid_sha {
                return Err(BrowserGateError::InvalidMutationRequest(
                    "multipart upload intent requires a 64-char lowercase hex expected_upload_sha256",
                ));
            }
        }
        if !intent.takeover_lease_scoped
            && (intent.expires_at_unix <= now_unix
                || intent.expires_at_unix - now_unix > MAX_AGENT_INTENT_TTL_SECS)
        {
            return Err(BrowserGateError::InvalidMutationRequest(
                "agent mutation intent TTL must be 1..=15s",
            ));
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .active_intents
            .insert(intent.intent_id.clone(), intent);
        Ok(())
    }

    /// Revoke all active intents and drop all held captures.
    pub fn clear_all(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.active_intents.clear();
        guard.held_captures.clear();
    }

    /// Intercept an outbound mutating HTTP request before a single byte is sent upstream.
    ///
    /// # Errors
    /// Returns [`BrowserGateError`] on any policy or validation failure.
    pub fn intercept_mutation(
        &self,
        req: &IncomingMutationRequest<'_>,
    ) -> Result<ProxyDerivedApprovalSummary, BrowserGateError> {
        reject_protocol_upgrades(req.headers)?;

        // Bound total body size BEFORE acquiring mutex or parsing.
        if req.body.len() > MAX_UPLOAD_BYTES + 65_536 {
            return Err(BrowserGateError::InvalidMutationRequest(
                "mutation body exceeds maximum bound",
            ));
        }

        // Enforce singleton headers and extract at most one canonical X-NE-Intent-Token.
        let mut presented_token: Option<&str> = None;
        let mut seen_singletons = BTreeSet::new();
        for (name, value) in req.headers {
            let lower = name.to_ascii_lowercase();
            if SINGLETON_HEADERS.contains(&lower.as_str()) && !seen_singletons.insert(lower.clone())
            {
                return Err(BrowserGateError::InvalidMutationRequest(
                    "duplicate singleton header on mutation request",
                ));
            }
            if lower == INTENT_TOKEN_HEADER {
                presented_token = Some(value.as_str());
            }
        }

        let Some(token_val) = presented_token else {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.held_captures.clear();
            return Err(BrowserGateError::MutationDeniedSilently(
                "missing X-NE-Intent-Token",
            ));
        };

        // Acquire mutex briefly to match & consume intent.
        let intent = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .active_intents
                .retain(|_, intent| intent.expires_at_unix > req.now_unix);
            guard
                .held_captures
                .retain(|_, held| held.expires_at_unix > req.now_unix);

            let matched_id = guard
                .active_intents
                .iter()
                .find(|(_, intent)| {
                    constant_time_eq(intent.intent_secret.as_bytes(), token_val.as_bytes())
                })
                .map(|(id, _)| id.clone());

            let Some(intent_id) = matched_id else {
                guard.held_captures.clear();
                return Err(BrowserGateError::MutationDeniedSilently(
                    "no active intent matched X-NE-Intent-Token",
                ));
            };

            match guard.active_intents.get(&intent_id) {
                Some(i) if i.takeover_lease_scoped => i.clone(),
                Some(_) => guard.active_intents.remove(&intent_id).unwrap_or_else(|| {
                    unreachable!("intent_id verified present in map");
                }),
                None => {
                    return Err(BrowserGateError::MutationDeniedSilently(
                        "intent disappeared",
                    ));
                }
            }
        };

        let normalized_path = normalize_canonical_path(req.raw_path)
            .map_err(|_| BrowserGateError::InvalidMutationRequest("non-canonical mutation path"))?;
        if req.canonical_origin != intent.exact_origin
            || normalized_path != intent.exact_canonical_path
            || req.method != intent.method
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.held_captures.clear();
            return Err(BrowserGateError::InvalidMutationRequest(
                "request origin, path, or method did not match registered intent",
            ));
        }

        // Enforce safe Chromium header allowlist + route-declared CSRF headers;
        // unconditionally strip X-NE-Intent-Token and caller-supplied Content-Length,
        // deriving Content-Length strictly from the exact held body length.
        let mut sanitized_headers = Vec::with_capacity(req.headers.len() + 1);
        let mut canonical_headers_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut raw_content_type: Option<&str> = None;

        for (name, value) in req.headers {
            let lower = name.to_ascii_lowercase();
            if lower == INTENT_TOKEN_HEADER || lower == "content-length" {
                continue;
            }
            let allowed = SAFE_MUTATION_HEADERS.contains(&lower.as_str())
                || intent
                    .route_csrf_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&lower));
            if !allowed {
                return Err(BrowserGateError::InvalidMutationRequest(
                    "header not in safe mutation allowlist",
                ));
            }
            if lower == "content-type" {
                raw_content_type = Some(value.as_str());
            }
            sanitized_headers.push((name.clone(), value.clone()));
            canonical_headers_map
                .entry(lower)
                .or_default()
                .push(value.trim().to_owned());
        }
        let derived_len = req.body.len().to_string();
        sanitized_headers.push(("Content-Length".to_owned(), derived_len.clone()));
        canonical_headers_map
            .entry("content-length".to_owned())
            .or_default()
            .push(derived_len);

        let content_type_header = raw_content_type.ok_or(
            BrowserGateError::InvalidMutationRequest("missing Content-Type header"),
        )?;
        let mime = content_type_header
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if mime != intent.expected_content_type {
            return Err(BrowserGateError::InvalidMutationRequest(
                "Content-Type did not match registered intent",
            ));
        }

        let (field_keys, verified_upload_part_sha256) = match mime.as_str() {
            "application/x-www-form-urlencoded" => {
                if req.body.len() > MAX_NON_UPLOAD_MUTATION_BYTES {
                    return Err(BrowserGateError::InvalidMutationRequest(
                        "form body exceeds 1 MiB limit",
                    ));
                }
                let keys = parse_form_urlencoded_keys_strict(req.body)?;
                ensure_exact_key_set(&keys, &intent.expected_field_keys)?;
                (keys, None)
            }
            "application/json" => {
                if req.body.len() > MAX_NON_UPLOAD_MUTATION_BYTES {
                    return Err(BrowserGateError::InvalidMutationRequest(
                        "JSON body exceeds 1 MiB limit",
                    ));
                }
                let keys = parse_json_object_keys_unique(req.body)?;
                ensure_exact_key_set(&keys, &intent.expected_field_keys)?;
                (keys, None)
            }
            "multipart/form-data" => {
                let expected_sha = intent.expected_upload_sha256.as_deref().ok_or(
                    BrowserGateError::InvalidMutationRequest(
                        "multipart upload requires registered expected_upload_sha256",
                    ),
                )?;
                let boundary = extract_multipart_boundary(content_type_header)?;
                let (keys, upload_sha) = parse_strict_single_file_multipart(req.body, &boundary)?;
                if !constant_time_eq(expected_sha.as_bytes(), upload_sha.as_bytes()) {
                    return Err(BrowserGateError::InvalidMutationRequest(
                        "uploaded multipart file SHA-256 did not match registered intent",
                    ));
                }
                (keys, Some(upload_sha))
            }
            _ => {
                return Err(BrowserGateError::InvalidMutationRequest(
                    "unsupported mutation Content-Type",
                ));
            }
        };

        let capture_id = generate_random_capture_id();
        let expires_at_unix = req.now_unix.saturating_add(MAX_HELD_CAPTURE_TTL_SECS);
        let canonical_query_sha256 = sha256_hex(req.raw_query.as_bytes());
        let allowlisted_headers_sha256 = hash_canonical_headers(&canonical_headers_map);
        let body_sha256 = sha256_hex(req.body);

        let commitment_input = MutationCommitmentInputV1 {
            workspace_id: self.workspace_id.clone(),
            enclave_id: self.enclave_id.clone(),
            capture_id: capture_id.clone(),
            expires_at_unix,
            method: req.method.to_owned(),
            canonical_origin: req.canonical_origin.to_owned(),
            exact_canonical_path: normalized_path.clone(),
            canonical_query_sha256,
            content_type: mime.clone(),
            allowlisted_headers_sha256,
            selected_credential_id: req.selected_credential_id.map(str::to_owned),
            body_sha256,
            verified_upload_part_sha256: verified_upload_part_sha256.clone(),
        };
        let commitment_v1_hex =
            compute_mutation_commitment_v1_hex(&commitment_input).map_err(|_| {
                BrowserGateError::InvalidMutationRequest("failed to compute V1 commitment")
            })?;

        let summary = ProxyDerivedApprovalSummary {
            capture_id: capture_id.clone(),
            commitment_v1_hex: commitment_v1_hex.clone(),
            method: req.method.to_owned(),
            canonical_origin: req.canonical_origin.to_owned(),
            exact_canonical_path: normalized_path.clone(),
            content_type: mime,
            field_keys,
            verified_upload_part_sha256,
            body_bytes: req.body.len(),
            expires_at_unix,
        };

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .held_captures
            .retain(|_, h| h.expires_at_unix > req.now_unix);
        if guard.held_captures.len() >= MAX_HELD_CAPTURES_PER_WORKSPACE {
            return Err(BrowserGateError::InvalidMutationRequest(
                "workspace held capture capacity reached",
            ));
        }
        let held = HeldMutationRequest {
            capture_id: capture_id.clone(),
            commitment_v1_hex,
            method: req.method.to_owned(),
            canonical_origin: req.canonical_origin.to_owned(),
            exact_canonical_path: normalized_path,
            raw_query: req.raw_query.to_owned(),
            sanitized_headers,
            selected_credential_id: req.selected_credential_id.map(str::to_owned),
            body: req.body.to_vec(),
            expires_at_unix,
            summary: summary.clone(),
        };
        guard.held_captures.insert(capture_id, held);
        Ok(summary)
    }

    /// Release an exact immutable held request once after `task-runtime` verifies and
    /// atomically consumes the single-use FIDO2 challenge bound to `(capture_id, commitment)`.
    ///
    /// # Errors
    /// Returns [`BrowserGateError::CaptureReleaseDenied`] if the capture does not exist,
    /// has already been released, is expired, or the commitment does not match.
    pub fn release_held_request(
        &self,
        capture_id: &str,
        expected_commitment_v1_hex: &str,
        now_unix: u64,
    ) -> Result<HeldMutationRequest, BrowserGateError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(held) = guard.held_captures.remove(capture_id) else {
            return Err(BrowserGateError::CaptureReleaseDenied(
                "capture_id not found or already released",
            ));
        };
        if now_unix >= held.expires_at_unix {
            return Err(BrowserGateError::CaptureReleaseDenied(
                "held capture expired",
            ));
        }
        if !constant_time_eq(
            held.commitment_v1_hex.as_bytes(),
            expected_commitment_v1_hex.as_bytes(),
        ) {
            return Err(BrowserGateError::CaptureReleaseDenied(
                "commitment mismatch",
            ));
        }
        Ok(held)
    }

    /// Return the proxy-derived approval summary for a currently held `capture_id`.
    #[must_use]
    pub fn get_approval_summary(
        &self,
        capture_id: &str,
        now_unix: u64,
    ) -> Option<ProxyDerivedApprovalSummary> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .held_captures
            .retain(|_, held| held.expires_at_unix > now_unix);
        guard
            .held_captures
            .get(capture_id)
            .map(|held| held.summary.clone())
    }

    /// Explicitly deny and drop a held capture (returns `true` if one was removed).
    #[must_use]
    pub fn deny_capture(&self, capture_id: &str) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.held_captures.remove(capture_id).is_some()
    }

    /// Cancel a registered mutation intent by `intent_id` (returns `true` if removed).
    #[must_use]
    pub fn cancel_intent(&self, intent_id: &str) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.active_intents.remove(intent_id).is_some()
    }

    /// Purge expired intents and held captures, returning the removed expired `capture_id`s.
    #[must_use]
    pub fn purge_expired(&self, now_unix: u64) -> Vec<String> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .active_intents
            .retain(|_, intent| intent.expires_at_unix > now_unix);
        let expired: Vec<String> = guard
            .held_captures
            .iter()
            .filter(|(_, held)| held.expires_at_unix <= now_unix)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            guard.held_captures.remove(id);
        }
        expired
    }
}

/// Closed exact set comparison between extracted keys and `expected_keys` (including empty set).
fn ensure_exact_key_set(
    actual_keys: &[String],
    expected_keys: &[String],
) -> Result<(), BrowserGateError> {
    let actual_set: BTreeSet<&str> = actual_keys.iter().map(String::as_str).collect();
    let expected_set: BTreeSet<&str> = expected_keys.iter().map(String::as_str).collect();
    if actual_set != expected_set {
        return Err(BrowserGateError::InvalidMutationRequest(
            "held body field keys did not exactly match registered intent",
        ));
    }
    Ok(())
}

fn parse_form_urlencoded_keys_strict(body: &[u8]) -> Result<Vec<String>, BrowserGateError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| BrowserGateError::InvalidMutationRequest("non-UTF-8 form body"))?;
    let mut keys = BTreeSet::new();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    for pair in text.split('&') {
        if keys.len() >= MAX_MUTATION_FIELDS {
            return Err(BrowserGateError::InvalidMutationRequest(
                "form body exceeds maximum field count",
            ));
        }
        let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
        if raw_key.is_empty() {
            return Err(BrowserGateError::InvalidMutationRequest(
                "empty key in form-urlencoded body",
            ));
        }
        let decoded = percent_decode_form_component(raw_key)?;
        let _ = percent_decode_form_component(raw_val)?;
        if !keys.insert(decoded) {
            return Err(BrowserGateError::InvalidMutationRequest(
                "duplicate form-urlencoded field key",
            ));
        }
    }
    Ok(keys.into_iter().collect())
}

fn percent_decode_form_component(raw: &str) -> Result<String, BrowserGateError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(BrowserGateError::InvalidMutationRequest(
                    "malformed percent-encoding in form key",
                ));
            }
            let hi = decode_hex(bytes[i + 1]).ok_or(BrowserGateError::InvalidMutationRequest(
                "invalid hex in form key",
            ))?;
            let lo = decode_hex(bytes[i + 2]).ok_or(BrowserGateError::InvalidMutationRequest(
                "invalid hex in form key",
            ))?;
            let b = (hi << 4) | lo;
            if b == 0 {
                return Err(BrowserGateError::InvalidMutationRequest(
                    "null byte in form key",
                ));
            }
            out.push(b);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| BrowserGateError::InvalidMutationRequest("non-UTF-8 decoded form key"))
}

fn decode_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Recursive JSON value validator that rejects duplicate object keys at EVERY nesting depth.
struct UniqueJsonValue;

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ValVisitor;
        impl<'de> Visitor<'de> for ValVisitor {
            type Value = UniqueJsonValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value with unique object keys at every depth")
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue)
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                while seq.next_element::<UniqueJsonValue>()?.is_some() {}
                Ok(UniqueJsonValue)
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key) {
                        return Err(de::Error::custom("duplicate nested JSON object key"));
                    }
                    let _: UniqueJsonValue = map.next_value()?;
                }
                Ok(UniqueJsonValue)
            }
        }
        deserializer.deserialize_any(ValVisitor)
    }
}

/// Deserialize a JSON object strictly rejecting duplicate member names at EVERY depth.
struct UniqueJsonObjectKeys(Vec<String>);

impl<'de> Deserialize<'de> for UniqueJsonObjectKeys {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ObjVisitor;
        impl<'de> Visitor<'de> for ObjVisitor {
            type Value = UniqueJsonObjectKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object with unique keys")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if seen.len() >= MAX_MUTATION_FIELDS {
                        return Err(de::Error::custom("too many JSON fields"));
                    }
                    if !seen.insert(key) {
                        return Err(de::Error::custom("duplicate JSON object key"));
                    }
                    let _: UniqueJsonValue = map.next_value()?;
                }
                Ok(UniqueJsonObjectKeys(seen.into_iter().collect()))
            }
        }
        deserializer.deserialize_map(ObjVisitor)
    }
}

fn parse_json_object_keys_unique(body: &[u8]) -> Result<Vec<String>, BrowserGateError> {
    let parsed: UniqueJsonObjectKeys = serde_json::from_slice(body).map_err(|_| {
        BrowserGateError::InvalidMutationRequest(
            "malformed JSON object or duplicate JSON member key",
        )
    })?;
    Ok(parsed.0)
}

fn extract_multipart_boundary(content_type: &str) -> Result<String, BrowserGateError> {
    let mut found: Option<String> = None;
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            return Err(BrowserGateError::InvalidMutationRequest(
                "empty parameter in multipart Content-Type",
            ));
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(BrowserGateError::InvalidMutationRequest(
                "malformed parameter in multipart Content-Type",
            ));
        };
        if !k.trim().eq_ignore_ascii_case("boundary") {
            return Err(BrowserGateError::InvalidMutationRequest(
                "unexpected parameter in multipart Content-Type",
            ));
        }
        if found.is_some() {
            return Err(BrowserGateError::InvalidMutationRequest(
                "duplicate boundary parameter in multipart Content-Type",
            ));
        }
        let cleaned = v.trim().trim_matches('"');
        if cleaned.is_empty()
            || cleaned.len() > 70
            || !cleaned
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(BrowserGateError::InvalidMutationRequest(
                "invalid multipart boundary token",
            ));
        }
        found = Some(cleaned.to_owned());
    }
    found.ok_or(BrowserGateError::InvalidMutationRequest(
        "missing multipart boundary",
    ))
}

/// Strict single-file MIME multipart parser:
/// - Body MUST start with `--<boundary>\r\n` (zero preamble smuggling).
/// - Body MUST end with `\r\n--<boundary>--` (optional trailing `\r\n`, zero epilogue smuggling).
/// - Body MUST contain EXACTLY one part, and that part MUST be a single file part (`<= 8 MiB`).
fn parse_strict_single_file_multipart(
    body: &[u8],
    boundary: &str,
) -> Result<(Vec<String>, String), BrowserGateError> {
    let open = format!("--{boundary}\r\n");
    let close = format!("\r\n--{boundary}--");
    let inner_delim = format!("\r\n--{boundary}\r\n");

    let rest =
        body.strip_prefix(open.as_bytes())
            .ok_or(BrowserGateError::InvalidMutationRequest(
                "multipart body must start with exact boundary",
            ))?;
    let trimmed = rest.strip_suffix(b"\r\n").unwrap_or(rest);
    let part =
        trimmed
            .strip_suffix(close.as_bytes())
            .ok_or(BrowserGateError::InvalidMutationRequest(
                "multipart body must end with exact closing boundary",
            ))?;
    if find_subslice(part, inner_delim.as_bytes()).is_some()
        || find_subslice(part, close.as_bytes()).is_some()
    {
        return Err(BrowserGateError::InvalidMutationRequest(
            "multiple parts or embedded boundary delimiters are not permitted",
        ));
    }

    let sep = find_subslice(part, b"\r\n\r\n").ok_or(BrowserGateError::InvalidMutationRequest(
        "multipart part missing header separator",
    ))?;
    let header_str = std::str::from_utf8(&part[..sep])
        .map_err(|_| BrowserGateError::InvalidMutationRequest("non-UTF-8 multipart headers"))?;
    let part_body = &part[sep + 4..];

    let mut part_name: Option<String> = None;
    let mut is_file = false;
    let mut disposition_count = 0usize;
    for line in header_str.split("\r\n") {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-disposition")
        {
            disposition_count += 1;
            if disposition_count > 1 {
                return Err(BrowserGateError::InvalidMutationRequest(
                    "duplicate Content-Disposition header in multipart part",
                ));
            }
            for attr in v.split(';') {
                let t = attr.trim();
                if let Some(n) = t.strip_prefix("name=") {
                    if part_name.is_some() {
                        return Err(BrowserGateError::InvalidMutationRequest(
                            "duplicate name attribute in Content-Disposition",
                        ));
                    }
                    part_name = Some(n.trim_matches('"').to_owned());
                }
                if let Some(fname) = t.strip_prefix("filename=") {
                    if is_file || fname.trim_matches('"').is_empty() {
                        return Err(BrowserGateError::InvalidMutationRequest(
                            "invalid or duplicate filename attribute in Content-Disposition",
                        ));
                    }
                    is_file = true;
                }
            }
        }
    }
    if !is_file {
        return Err(BrowserGateError::InvalidMutationRequest(
            "multipart upload must contain a file part",
        ));
    }
    if part_body.len() > MAX_UPLOAD_BYTES {
        return Err(BrowserGateError::InvalidMutationRequest(
            "uploaded file part exceeds 8 MiB",
        ));
    }
    let keys = part_name.into_iter().collect();
    Ok((keys, sha256_hex(part_body)))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Length-prefixed canonical header digest binding header count, each header name, value count,
/// and each value unambiguously.
fn hash_canonical_headers(headers: &BTreeMap<String, Vec<String>>) -> String {
    let mut hasher = Sha256::new();
    let header_count = u32::try_from(headers.len()).unwrap_or(u32::MAX);
    hasher.update(header_count.to_be_bytes());
    for (k, vals) in headers {
        let klen = u32::try_from(k.len()).unwrap_or(u32::MAX);
        hasher.update(klen.to_be_bytes());
        hasher.update(k.as_bytes());
        let vcount = u32::try_from(vals.len()).unwrap_or(u32::MAX);
        hasher.update(vcount.to_be_bytes());
        for v in vals {
            let vlen = u32::try_from(v.len()).unwrap_or(u32::MAX);
            hasher.update(vlen.to_be_bytes());
            hasher.update(v.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn generate_random_capture_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("cap_{}", hex::encode(bytes))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = usize::from(a.len() != b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ne_protocol::browser_tool::ValueConstraint;

    #[test]
    fn resolved_ip_validation_blocks_loopback_metadata_mapped_and_special_use() {
        let policy = ResolvedIpPolicy {
            allow_private_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
            allow_public_ips: true,
        };
        assert!(validate_resolved_ip(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)), &policy).is_ok());
        assert!(validate_resolved_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), &policy).is_ok());

        for bad in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            IpAddr::V6(Ipv4Addr::new(93, 184, 216, 34).to_ipv6_mapped()),
        ] {
            assert!(
                validate_resolved_ip(bad, &policy).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn mutation_gate_requires_intent_token_strips_it_and_releases_once() {
        let gate = BrowserMutationGate::new("ws-01", "enc-01");
        let now = 1_800_000_000;
        let secret = "intent_secret_0123456789abcdef";

        gate.register_intent(
            RegisteredMutationIntent {
                intent_id: "int-1".to_owned(),
                intent_secret: secret.to_owned(),
                exact_origin: "https://tickets.example.gov".to_owned(),
                exact_canonical_path: "/api/v1/tickets/close".to_owned(),
                method: "POST".to_owned(),
                expected_content_type: "application/json".to_owned(),
                expected_field_keys: vec!["ticket_id".to_owned()],
                expected_upload_sha256: None,
                route_csrf_headers: vec!["x-csrf-token".to_owned()],
                expires_at_unix: now + 15,
                takeover_lease_scoped: false,
            },
            now,
        )
        .expect("register intent");

        let bg_headers = vec![
            ("Host".to_owned(), "tickets.example.gov".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ];
        let bg_req = IncomingMutationRequest {
            method: "POST",
            canonical_origin: "https://tickets.example.gov",
            raw_path: "/api/v1/tickets/close",
            raw_query: "",
            headers: &bg_headers,
            body: br#"{"ticket_id":"T-42"}"#,
            selected_credential_id: Some("oidc-portal"),
            now_unix: now + 1,
        };
        assert!(matches!(
            gate.intercept_mutation(&bg_req),
            Err(BrowserGateError::MutationDeniedSilently(_))
        ));

        // Duplicate JSON member key fails closed.
        let dup_hdrs = vec![
            ("Host".to_owned(), "tickets.example.gov".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("X-NE-Intent-Token".to_owned(), secret.to_owned()),
        ];
        let dup_req = IncomingMutationRequest {
            headers: &dup_hdrs,
            body: br#"{"ticket_id":"T-1","ticket_id":"T-2"}"#,
            ..bg_req
        };
        assert!(matches!(
            gate.intercept_mutation(&dup_req),
            Err(BrowserGateError::InvalidMutationRequest(_))
        ));

        // Re-register single-use intent and submit with exact token + CSRF header.
        gate.register_intent(
            RegisteredMutationIntent {
                intent_id: "int-2".to_owned(),
                intent_secret: secret.to_owned(),
                exact_origin: "https://tickets.example.gov".to_owned(),
                exact_canonical_path: "/api/v1/tickets/close".to_owned(),
                method: "POST".to_owned(),
                expected_content_type: "application/json".to_owned(),
                expected_field_keys: vec!["ticket_id".to_owned()],
                expected_upload_sha256: None,
                route_csrf_headers: vec!["x-csrf-token".to_owned()],
                expires_at_unix: now + 15,
                takeover_lease_scoped: false,
            },
            now,
        )
        .expect("re-register intent");

        let ok_hdrs = vec![
            ("Host".to_owned(), "tickets.example.gov".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Content-Length".to_owned(), "999999".to_owned()),
            ("X-CSRF-Token".to_owned(), "csrf-abc".to_owned()),
            ("X-NE-Intent-Token".to_owned(), secret.to_owned()),
        ];
        let ok_req = IncomingMutationRequest {
            headers: &ok_hdrs,
            ..bg_req
        };
        let summary = gate.intercept_mutation(&ok_req).expect("held");
        assert_eq!(summary.field_keys, vec!["ticket_id".to_owned()]);

        let held = gate
            .release_held_request(&summary.capture_id, &summary.commitment_v1_hex, now + 2)
            .expect("released");
        assert_eq!(held.selected_credential_id(), Some("oidc-portal"));
        assert!(
            !held
                .sanitized_headers()
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(INTENT_TOKEN_HEADER))
        );
        // Content-Length is derived strictly from held body bytes, not caller-supplied 999999.
        assert!(
            held.sanitized_headers()
                .iter()
                .any(|(k, v)| k == "Content-Length" && v == "20")
        );
        // Second release fails closed.
        assert!(
            gate.release_held_request(&summary.capture_id, &summary.commitment_v1_hex, now + 3)
                .is_err()
        );
    }

    #[test]
    fn read_route_strips_intent_token_and_rejects_undeclared_headers() {
        let mut qp = BTreeMap::new();
        qp.insert(
            "status".to_owned(),
            ValueConstraint::ExactEnum {
                values: vec!["open".to_owned()],
            },
        );
        let routes = vec![ReadRouteSchema {
            canonical_origin: "https://tickets.example.gov".to_owned(),
            exact_canonical_path: "/api/v1/tickets".to_owned(),
            allowed_methods: vec![ReadRouteMethod::Get],
            allowed_query_params: qp,
            allowed_request_headers: BTreeMap::new(),
        }];

        let hdrs = vec![
            ("Host".to_owned(), "tickets.example.gov".to_owned()),
            (
                "X-NE-Intent-Token".to_owned(),
                "should-be-stripped".to_owned(),
            ),
        ];
        let sanitized = validate_unattended_read(
            "GET",
            "https://tickets.example.gov",
            "/api/v1/tickets",
            "status=open",
            &hdrs,
            0,
            &routes,
        )
        .expect("sanitized");
        assert!(
            !sanitized
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(INTENT_TOKEN_HEADER))
        );

        // Undeclared header rejected fail-closed.
        let bad_hdrs = vec![("X-Exfil".to_owned(), "secret".to_owned())];
        assert!(
            validate_unattended_read(
                "GET",
                "https://tickets.example.gov",
                "/api/v1/tickets",
                "status=open",
                &bad_hdrs,
                0,
                &routes,
            )
            .is_err()
        );

        // OPTIONS without Access-Control-Request-Method rejected fail-closed.
        assert!(
            validate_options_preflight(
                "https://tickets.example.gov",
                "/api/v1/tickets",
                &[],
                0,
                &routes,
            )
            .is_err()
        );
    }
}
