// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Canonical typed browser tool contracts, fail-closed canonical path normalization,
//! closed read-route value schemas, and versioned V1 held-request mutation commitments.
//!
//! All browser tool invocations traverse the dedicated guest vsock tool channel
//! ([`BROWSER_TOOL_VSOCK_PORT`]) using strictly typed JSON frames with
//! `#[serde(deny_unknown_fields)]`. Every tool has a fixed static classification
//! ([`BrowserToolClass::Read`] or [`BrowserToolClass::MutatingSideEffect`]).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::browser_workspace::is_valid_https_origin;

/// Dedicated guest vsock port for typed browser tool RPCs.
pub const BROWSER_TOOL_VSOCK_PORT: u32 = 54;

/// Maximum UTF-8 byte length of a structured accessibility snapshot returned by the guest.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024;

/// Maximum raw file size permitted for `browser_upload` (8 MiB).
pub const MAX_UPLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum wait duration permitted for `browser_wait` in milliseconds (15 seconds).
pub const MAX_BROWSER_WAIT_MS: u64 = 15_000;

/// Maximum byte length of a canonical URL path.
pub const MAX_CANONICAL_PATH_BYTES: usize = 2048;

/// Maximum number of query parameters accepted on a reviewed read route.
pub const MAX_READ_ROUTE_QUERY_PARAMS: usize = 64;

/// Maximum length of a single-use `intent_id` or `intent_secret`.
pub const MAX_INTENT_TOKEN_BYTES: usize = 128;

/// Minimum length of a single-use `intent_secret` (128-bit hex or base64url = >= 22 chars).
pub const MIN_INTENT_SECRET_BYTES: usize = 22;

/// HTTP header name injected by the guest CDP pipe and stripped unconditionally by the
/// host egress proxy before upstream forwarding.
pub const INTENT_TOKEN_HEADER: &str = "x-ne-intent-token";

/// Domain separator for versioned V1 held-request browser mutation commitments.
pub const MUTATION_COMMITMENT_DOMAIN_V1: &[u8] = b"ne:browser-mutation-commitment:v1\0";

/// Errors returned when validating browser tool requests, canonical paths, read-route schemas,
/// or mutation commitments.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BrowserToolError {
    /// A URL path failed fail-closed canonical normalization.
    #[error("invalid canonical path: {0}")]
    InvalidCanonicalPath(&'static str),
    /// A read-route schema definition or incoming request violated its closed schema.
    #[error("read-route schema violation: {0}")]
    ReadRouteViolation(&'static str),
    /// A browser tool request violated static bounds or required invariants.
    #[error("invalid browser tool request: {0}")]
    InvalidRequest(&'static str),
    /// A mutation commitment input failed validation.
    #[error("invalid mutation commitment input: {0}")]
    InvalidCommitmentInput(&'static str),
}

/// Fixed static side-effect classification of every canonical browser tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserToolClass {
    /// Read-only navigation, observation, or page-local interaction (cannot authorize mutations).
    Read,
    /// Network-mutating submission or upload requiring exact held-request human approval.
    MutatingSideEffect,
}

/// Permitted HTTP methods on a reviewed unattended read route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ReadRouteMethod {
    /// HTTP GET with zero request body.
    Get,
    /// HTTP HEAD with zero request body.
    Head,
}

/// Closed value constraint for a declared query parameter or request header on a reviewed
/// read route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum ValueConstraint {
    /// Value must match one of the exact allowlisted strings.
    ExactEnum {
        /// Allowed exact string values (non-empty).
        values: Vec<String>,
    },
    /// Value must parse as a base-10 signed 64-bit integer within `[min, max]`.
    BoundedInt {
        /// Inclusive lower bound.
        min: i64,
        /// Inclusive upper bound.
        max: i64,
    },
    /// Value must be a canonical lowercase hyphenated UUID (`8-4-4-4-12` hex).
    Uuid,
    /// Value must be a canonical ISO-8601 calendar date (`YYYY-MM-DD`).
    IsoDate,
    /// Explicitly policy-authorized bounded free-text value (UTF-8, no ASCII control bytes).
    FreeText {
        /// Maximum permitted byte length (`1..=256`).
        max_len: usize,
    },
}

impl ValueConstraint {
    /// Validate that this constraint definition itself is well-formed.
    ///
    /// # Errors
    /// Returns [`BrowserToolError::ReadRouteViolation`] if the constraint is malformed.
    pub fn validate_definition(&self) -> Result<(), BrowserToolError> {
        match self {
            Self::ExactEnum { values } => {
                if values.is_empty() || values.len() > 64 {
                    return Err(BrowserToolError::ReadRouteViolation(
                        "exact_enum must declare 1..=64 values",
                    ));
                }
                if values.iter().any(|v| v.len() > 128) {
                    return Err(BrowserToolError::ReadRouteViolation(
                        "exact_enum value exceeds 128 bytes",
                    ));
                }
            }
            Self::BoundedInt { min, max } => {
                if min > max {
                    return Err(BrowserToolError::ReadRouteViolation(
                        "bounded_int min exceeds max",
                    ));
                }
            }
            Self::Uuid | Self::IsoDate => {}
            Self::FreeText { max_len } => {
                if *max_len == 0 || *max_len > 256 {
                    return Err(BrowserToolError::ReadRouteViolation(
                        "free_text max_len must be in 1..=256",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Check whether `value` satisfies this constraint.
    #[must_use]
    pub fn matches(&self, value: &str) -> bool {
        match self {
            Self::ExactEnum { values } => values.iter().any(|allowed| allowed == value),
            Self::BoundedInt { min, max } => {
                if value.is_empty() || value.len() > 20 {
                    return false;
                }
                // Reject leading '+' or leading zeros (except "0" itself) for canonical form.
                if value.starts_with('+')
                    || (value.len() > 1 && value.starts_with('0'))
                    || value.starts_with("-0")
                {
                    return false;
                }
                value.parse::<i64>().is_ok_and(|n| n >= *min && n <= *max)
            }
            Self::Uuid => is_canonical_uuid(value),
            Self::IsoDate => is_canonical_iso_date(value),
            Self::FreeText { max_len } => {
                value.len() <= *max_len && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
            }
        }
    }
}

/// Reviewed unattended read-route schema declaring an exact canonical origin, exact canonical
/// path, allowed methods (`GET`/`HEAD`), closed query parameter constraints, and closed request
/// header constraints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRouteSchema {
    /// Canonical non-local `https://` origin.
    pub canonical_origin: String,
    /// Exact canonical URL path (normalized per [`normalize_canonical_path`]).
    pub exact_canonical_path: String,
    /// Permitted HTTP methods (subset of `{GET, HEAD}`).
    pub allowed_methods: Vec<ReadRouteMethod>,
    /// Closed map of permitted query parameter keys to value constraints.
    #[serde(default)]
    pub allowed_query_params: BTreeMap<String, ValueConstraint>,
    /// Closed map of permitted non-standard request headers (lowercase) to value constraints.
    #[serde(default)]
    pub allowed_request_headers: BTreeMap<String, ValueConstraint>,
}

impl ReadRouteSchema {
    /// Validate that this read-route schema definition is well-formed.
    ///
    /// # Errors
    /// Returns [`BrowserToolError`] if origin, path, methods, or constraints are invalid.
    pub fn validate(&self) -> Result<(), BrowserToolError> {
        if !is_valid_https_origin(&self.canonical_origin) {
            return Err(BrowserToolError::ReadRouteViolation(
                "canonical_origin must be a valid non-local https:// origin",
            ));
        }
        let normalized = normalize_canonical_path(&self.exact_canonical_path)?;
        if normalized != self.exact_canonical_path {
            return Err(BrowserToolError::ReadRouteViolation(
                "exact_canonical_path must already be in canonical form",
            ));
        }
        if self.allowed_methods.is_empty() {
            return Err(BrowserToolError::ReadRouteViolation(
                "allowed_methods must not be empty",
            ));
        }
        if self.allowed_query_params.len() > MAX_READ_ROUTE_QUERY_PARAMS {
            return Err(BrowserToolError::ReadRouteViolation(
                "allowed_query_params exceeds limit",
            ));
        }
        for (key, constraint) in &self.allowed_query_params {
            if key.is_empty() || key.len() > 64 {
                return Err(BrowserToolError::ReadRouteViolation(
                    "invalid query parameter key",
                ));
            }
            constraint.validate_definition()?;
        }
        for (header, constraint) in &self.allowed_request_headers {
            if header.is_empty()
                || header.len() > 64
                || !header
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(BrowserToolError::ReadRouteViolation(
                    "allowed_request_headers keys must be lowercase ASCII token names",
                ));
            }
            constraint.validate_definition()?;
        }
        Ok(())
    }

    /// Validate a raw URL query string (without leading `?`) against `allowed_query_params`.
    ///
    /// Rejects fail-closed any undeclared key, duplicate key, invalid percent-encoding, or
    /// permitted key whose decoded value fails its [`ValueConstraint`].
    ///
    /// # Errors
    /// Returns [`BrowserToolError::ReadRouteViolation`] on any schema mismatch.
    pub fn validate_query_string(&self, query: &str) -> Result<(), BrowserToolError> {
        if query.is_empty() {
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        let mut count = 0usize;
        for pair in query.split('&') {
            count += 1;
            if count > MAX_READ_ROUTE_QUERY_PARAMS || pair.is_empty() {
                return Err(BrowserToolError::ReadRouteViolation(
                    "empty or excessive query parameters",
                ));
            }
            let (raw_key, raw_val) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let key = percent_decode_strict(raw_key)?;
            let val = percent_decode_strict(raw_val)?;
            let Some(constraint) = self.allowed_query_params.get(&key) else {
                return Err(BrowserToolError::ReadRouteViolation(
                    "undeclared query parameter key",
                ));
            };
            if !seen.insert(key) {
                return Err(BrowserToolError::ReadRouteViolation(
                    "duplicate query parameter key",
                ));
            }
            if !constraint.matches(&val) {
                return Err(BrowserToolError::ReadRouteViolation(
                    "query parameter value violates route constraint",
                ));
            }
        }
        Ok(())
    }

    /// Validate a list of `(lowercase_header_name, value)` pairs against `allowed_request_headers`.
    ///
    /// Any header listed in `allowed_request_headers` must satisfy its [`ValueConstraint`].
    ///
    /// # Errors
    /// Returns [`BrowserToolError::ReadRouteViolation`] if any declared header fails its constraint.
    pub fn validate_declared_headers(
        &self,
        headers: &[(String, String)],
    ) -> Result<(), BrowserToolError> {
        for (name, value) in headers {
            let lower = name.to_ascii_lowercase();
            if let Some(constraint) = self.allowed_request_headers.get(&lower)
                && !constraint.matches(value)
            {
                return Err(BrowserToolError::ReadRouteViolation(
                    "request header value violates route constraint",
                ));
            }
        }
        Ok(())
    }
}

/// Fail-closed canonical URL path normalizer shared between the egress privacy router and
/// customer-local task runtime.
///
/// Rejects:
/// - empty paths or paths not starting with `/`
/// - paths longer than [`MAX_CANONICAL_PATH_BYTES`]
/// - query (`?`) or fragment (`#`) delimiters
/// - backslashes (`\`), semicolons (`;` path parameters), whitespace, or ASCII control chars
/// - duplicate slashes (`//`)
/// - dot segments (`.` or `..`)
/// - encoded slashes (`%2f`/`%2F`), encoded backslashes (`%5c`/`%5C`), null bytes (`%00`)
/// - malformed percent-encoding, lowercase hex digits in `%XX`, or percent-encoded unreserved
///   RFC 3986 characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`)
///
/// # Errors
/// Returns [`BrowserToolError::InvalidCanonicalPath`] on any ambiguous or non-canonical form.
pub fn normalize_canonical_path(raw: &str) -> Result<String, BrowserToolError> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(BrowserToolError::InvalidCanonicalPath(
            "path must be non-empty and start with '/'",
        ));
    }
    if raw.len() > MAX_CANONICAL_PATH_BYTES {
        return Err(BrowserToolError::InvalidCanonicalPath(
            "path exceeds maximum canonical length",
        ));
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !(0x21..0x7f).contains(&b) {
            return Err(BrowserToolError::InvalidCanonicalPath(
                "path contains whitespace, control, or non-ASCII bytes",
            ));
        }
        match b {
            b'?' | b'#' => {
                return Err(BrowserToolError::InvalidCanonicalPath(
                    "path must not contain query or fragment delimiters",
                ));
            }
            b'\\' => {
                return Err(BrowserToolError::InvalidCanonicalPath(
                    "path must not contain backslashes",
                ));
            }
            b';' => {
                return Err(BrowserToolError::InvalidCanonicalPath(
                    "path must not contain ';' path parameters",
                ));
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                return Err(BrowserToolError::InvalidCanonicalPath(
                    "path must not contain duplicate slashes",
                ));
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(BrowserToolError::InvalidCanonicalPath(
                        "truncated percent-encoding in path",
                    ));
                }
                let h1 = bytes[i + 1];
                let h2 = bytes[i + 2];
                // Require canonical uppercase hex digits.
                let v1 = decode_upper_hex(h1).ok_or(BrowserToolError::InvalidCanonicalPath(
                    "non-canonical or invalid percent-encoding hex digit",
                ))?;
                let v2 = decode_upper_hex(h2).ok_or(BrowserToolError::InvalidCanonicalPath(
                    "non-canonical or invalid percent-encoding hex digit",
                ))?;
                let decoded = (v1 << 4) | v2;
                // Reject encoded controls, null, DEL, double-encoding ('%'), and delimiters.
                if decoded < 0x20
                    || decoded == 0x7f
                    || decoded == b'%'
                    || decoded == b'/'
                    || decoded == b'\\'
                    || decoded == b';'
                {
                    return Err(BrowserToolError::InvalidCanonicalPath(
                        "forbidden percent-encoded delimiter, control, or nested escape",
                    ));
                }
                if is_rfc3986_unreserved(decoded) {
                    return Err(BrowserToolError::InvalidCanonicalPath(
                        "non-canonical percent-encoding of unreserved character",
                    ));
                }
                i += 3;
                continue;
            }
            // Permit only RFC 3986 pchar / '/' literals (excluding ';').
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b'='
            | b':'
            | b'@'
            | b'/' => {}
            _ => {
                return Err(BrowserToolError::InvalidCanonicalPath(
                    "character outside RFC 3986 path grammar",
                ));
            }
        }
        i += 1;
    }

    for segment in raw.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err(BrowserToolError::InvalidCanonicalPath(
                "path must not contain '.' or '..' segments",
            ));
        }
    }

    Ok(raw.to_owned())
}

/// Canonical typed browser tool request sent over `vsock` port `54`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum BrowserToolRequest {
    /// Navigate to a reviewed `https://` URL (`GET` only).
    BrowserNavigate {
        /// Target `https://` URL.
        url: String,
    },
    /// Capture a bounded structured accessibility tree snapshot (`<= 64 KiB`).
    BrowserSnapshot {
        /// Whether to include the count of stripped hidden/script/style nodes in metadata.
        #[serde(default)]
        include_hidden_count: bool,
    },
    /// Capture a viewport PNG screenshot stored strictly inside the customer VPC volume.
    BrowserScreenshot {
        /// Whether to capture full scrollable height (still size-bounded).
        #[serde(default)]
        full_page: bool,
    },
    /// Scroll the active viewport by `(delta_x, delta_y)` pixels.
    BrowserScroll {
        /// Horizontal scroll delta in pixels.
        delta_x: i32,
        /// Vertical scroll delta in pixels.
        delta_y: i32,
    },
    /// Wait up to `timeout_ms` (`<= 15_000`) for page stability or an optional selector.
    BrowserWait {
        /// Bounded wait timeout in milliseconds (`1..=15_000`).
        timeout_ms: u64,
        /// Optional bounded CSS selector (`<= 256` bytes).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
    },
    /// Click a page-local element referenced by `ref_id` from a prior snapshot.
    /// Page-local only; cannot authorize network mutations.
    BrowserClick {
        /// Snapshot element reference identifier.
        ref_id: String,
    },
    /// Fill plaintext non-secret text into an input referenced by `ref_id`.
    /// Fails closed on password/OTP inputs; credential references are forbidden.
    BrowserFill {
        /// Snapshot element reference identifier.
        ref_id: String,
        /// Plaintext non-secret field value.
        value: String,
    },
    /// Submit a form/action with a pre-registered typed mutation intent and single-use
    /// `intent_secret` injected over the private CDP pipe as `X-NE-Intent-Token`.
    BrowserSubmit {
        /// Pre-registered intent identifier.
        intent_id: String,
        /// Fresh 128-bit single-use secret injected into the triggered request via CDP pipe.
        intent_secret: String,
        /// Snapshot element reference identifier of the submit trigger.
        ref_id: String,
        /// Exact canonical target `https://` origin.
        expected_origin: String,
        /// Exact canonical target path.
        expected_path: String,
        /// Expected HTTP mutation method (`POST`, `PUT`, `PATCH`, or `DELETE`).
        expected_method: String,
        /// Expected deterministic content type (`application/x-www-form-urlencoded` or `application/json`).
        expected_content_type: String,
        /// Declared form/JSON field keys expected in the held submission.
        expected_field_keys: Vec<String>,
    },
    /// Upload a single file (`<= 8 MiB`) from the encrypted VPC volume with a pre-registered
    /// typed mutation intent and single-use `intent_secret`.
    BrowserUpload {
        /// Pre-registered intent identifier.
        intent_id: String,
        /// Fresh 128-bit single-use secret injected into the triggered request via CDP pipe.
        intent_secret: String,
        /// Snapshot element reference identifier of the file input / upload trigger.
        ref_id: String,
        /// Exact canonical target `https://` origin.
        expected_origin: String,
        /// Exact canonical target path.
        expected_path: String,
        /// Safe basename of the uploaded file.
        file_name: String,
        /// MIME content type of the uploaded file part.
        content_type: String,
        /// Lowercase 64-char hex SHA-256 of the raw file bytes.
        file_sha256: String,
        /// Base64-encoded raw file bytes (`<= 8 MiB` decoded).
        file_bytes_b64: String,
    },
}

impl BrowserToolRequest {
    /// Return the fixed static classification of this tool call.
    #[must_use]
    pub const fn static_class(&self) -> BrowserToolClass {
        match self {
            Self::BrowserNavigate { .. }
            | Self::BrowserSnapshot { .. }
            | Self::BrowserScreenshot { .. }
            | Self::BrowserScroll { .. }
            | Self::BrowserWait { .. }
            | Self::BrowserClick { .. }
            | Self::BrowserFill { .. } => BrowserToolClass::Read,
            Self::BrowserSubmit { .. } | Self::BrowserUpload { .. } => {
                BrowserToolClass::MutatingSideEffect
            }
        }
    }

    /// Validate static bounds and structural invariants on this request.
    ///
    /// # Errors
    /// Returns [`BrowserToolError`] if any bound or invariant is violated.
    pub fn validate(&self) -> Result<(), BrowserToolError> {
        match self {
            Self::BrowserNavigate { url } => {
                if url.is_empty() || url.len() > 2048 || !url.starts_with("https://") {
                    return Err(BrowserToolError::InvalidRequest(
                        "browser_navigate requires a bounded https:// URL",
                    ));
                }
            }
            Self::BrowserSnapshot { .. } | Self::BrowserScreenshot { .. } => {}
            Self::BrowserScroll { delta_x, delta_y } => {
                if delta_x.unsigned_abs() > 16_384 || delta_y.unsigned_abs() > 16_384 {
                    return Err(BrowserToolError::InvalidRequest(
                        "browser_scroll delta exceeds bound",
                    ));
                }
            }
            Self::BrowserWait {
                timeout_ms,
                selector,
            } => {
                if *timeout_ms == 0 || *timeout_ms > MAX_BROWSER_WAIT_MS {
                    return Err(BrowserToolError::InvalidRequest(
                        "browser_wait timeout_ms must be in 1..=15000",
                    ));
                }
                if let Some(sel) = selector
                    && (sel.is_empty() || sel.len() > 256)
                {
                    return Err(BrowserToolError::InvalidRequest(
                        "browser_wait selector must be 1..=256 bytes",
                    ));
                }
            }
            Self::BrowserClick { ref_id } => validate_ref_id(ref_id)?,
            Self::BrowserFill { ref_id, value } => {
                validate_ref_id(ref_id)?;
                if value.len() > 4096 {
                    return Err(BrowserToolError::InvalidRequest(
                        "browser_fill value exceeds 4096 bytes",
                    ));
                }
            }
            Self::BrowserSubmit {
                intent_id,
                intent_secret,
                ref_id,
                expected_origin,
                expected_path,
                expected_method,
                expected_content_type,
                expected_field_keys,
            } => {
                validate_intent_tokens(intent_id, intent_secret)?;
                validate_ref_id(ref_id)?;
                if !is_valid_https_origin(expected_origin) {
                    return Err(BrowserToolError::InvalidRequest(
                        "expected_origin must be a canonical https:// origin",
                    ));
                }
                let _ = normalize_canonical_path(expected_path)?;
                if !matches!(
                    expected_method.as_str(),
                    "POST" | "PUT" | "PATCH" | "DELETE"
                ) {
                    return Err(BrowserToolError::InvalidRequest(
                        "expected_method must be POST, PUT, PATCH, or DELETE",
                    ));
                }
                if !matches!(
                    expected_content_type.as_str(),
                    "application/x-www-form-urlencoded" | "application/json"
                ) {
                    return Err(BrowserToolError::InvalidRequest(
                        "unsupported expected_content_type for browser_submit",
                    ));
                }
                if expected_field_keys.len() > 128 {
                    return Err(BrowserToolError::InvalidRequest(
                        "expected_field_keys exceeds 128 entries",
                    ));
                }
            }
            Self::BrowserUpload {
                intent_id,
                intent_secret,
                ref_id,
                expected_origin,
                expected_path,
                file_name,
                content_type,
                file_sha256,
                file_bytes_b64,
            } => {
                validate_intent_tokens(intent_id, intent_secret)?;
                validate_ref_id(ref_id)?;
                if !is_valid_https_origin(expected_origin) {
                    return Err(BrowserToolError::InvalidRequest(
                        "expected_origin must be a canonical https:// origin",
                    ));
                }
                let _ = normalize_canonical_path(expected_path)?;
                if file_name.is_empty()
                    || file_name.len() > 128
                    || file_name.contains('/')
                    || file_name.contains('\\')
                    || file_name.contains('\0')
                {
                    return Err(BrowserToolError::InvalidRequest("invalid upload file_name"));
                }
                if content_type.is_empty() || content_type.len() > 128 {
                    return Err(BrowserToolError::InvalidRequest(
                        "invalid upload content_type",
                    ));
                }
                if !is_lowercase_sha256_hex(file_sha256) {
                    return Err(BrowserToolError::InvalidRequest(
                        "file_sha256 must be 64 lowercase hex characters",
                    ));
                }
                // Base64 of 8 MiB is at most ceil(8 MiB / 3) * 4 = 11_184_812 bytes.
                if file_bytes_b64.is_empty() || file_bytes_b64.len() > 11_184_816 {
                    return Err(BrowserToolError::InvalidRequest(
                        "file_bytes_b64 empty or exceeds 8 MiB limit",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Structured wrapper around untrusted webpage accessibility snapshots returned by
/// `browser_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UntrustedPageContent {
    /// Per-call random 128-bit lowercase hex nonce used when framing untrusted page data.
    pub nonce_hex: String,
    /// Size-capped (`<= 64 KiB`) JSON accessibility tree (`role`, `name`, `ref_id`).
    pub snapshot_json: String,
    /// Number of hidden, zero-opacity, off-screen, `<script>`, or `<style>` nodes stripped.
    pub stripped_hidden_nodes: u32,
    /// True if the snapshot was truncated at [`MAX_SNAPSHOT_BYTES`].
    pub truncated: bool,
}

/// Canonical typed browser tool response returned over `vsock` port `54`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserToolResponse {
    /// Whether the tool call succeeded.
    pub ok: bool,
    /// Stable machine-readable error code when `ok == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Bounded human-readable diagnostic (never carries raw page secrets or credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Structured untrusted accessibility snapshot for `browser_snapshot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted_page_content: Option<UntrustedPageContent>,
    /// Viewport PNG screenshot bytes (base64) for `browser_screenshot` (VPC-local only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_png_b64: Option<String>,
    /// Held capture identifier when a mutation was intercepted and held for approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_capture_id: Option<String>,
}

/// Canonical inputs to the versioned V1 held-request browser mutation commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationCommitmentInputV1 {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Enclave identifier.
    pub enclave_id: String,
    /// Fresh 128-bit random capture identifier generated by the egress proxy.
    pub capture_id: String,
    /// Unix timestamp (seconds) when the held capture expires.
    pub expires_at_unix: u64,
    /// HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: String,
    /// Canonical non-local `https://` origin.
    pub canonical_origin: String,
    /// Exact canonical URL path.
    pub exact_canonical_path: String,
    /// Lowercase 64-char hex SHA-256 of the canonical query string (or SHA-256 of `""`).
    pub canonical_query_sha256: String,
    /// Exact parsed MIME content type.
    pub content_type: String,
    /// Lowercase 64-char hex SHA-256 of canonicalized allowlisted request headers.
    pub allowlisted_headers_sha256: String,
    /// Optional host-injected credential rule identifier bound to this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_credential_id: Option<String>,
    /// Lowercase 64-char hex SHA-256 of the exact held request body bytes.
    pub body_sha256: String,
    /// Optional lowercase 64-char hex SHA-256 of the verified uploaded file part bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_upload_part_sha256: Option<String>,
}

/// Compute the deterministic, domain-tagged, length-prefixed V1 SHA-256 commitment over a
/// held browser mutation request.
///
/// Format:
/// `SHA256(MUTATION_COMMITMENT_DOMAIN_V1 || u32_be(len) || field_bytes ...)`
/// Optional fields are encoded with a `0x00` tag when `None`, or `0x01 || u32_be(len) || bytes`
/// when `Some`. `expires_at_unix` is encoded as big-endian `u64`.
///
/// # Errors
/// Returns [`BrowserToolError::InvalidCommitmentInput`] if any required digest or origin is
/// malformed.
pub fn compute_mutation_commitment_v1(
    input: &MutationCommitmentInputV1,
) -> Result<[u8; 32], BrowserToolError> {
    if input.workspace_id.is_empty()
        || input.enclave_id.is_empty()
        || input.capture_id.is_empty()
        || input.method.is_empty()
        || input.content_type.is_empty()
    {
        return Err(BrowserToolError::InvalidCommitmentInput(
            "required commitment field must not be empty",
        ));
    }
    if !is_valid_https_origin(&input.canonical_origin) {
        return Err(BrowserToolError::InvalidCommitmentInput(
            "canonical_origin must be a valid https:// origin",
        ));
    }
    let normalized = normalize_canonical_path(&input.exact_canonical_path)
        .map_err(|_| BrowserToolError::InvalidCommitmentInput("invalid exact_canonical_path"))?;
    if normalized != input.exact_canonical_path {
        return Err(BrowserToolError::InvalidCommitmentInput(
            "exact_canonical_path is not canonical",
        ));
    }
    if !is_lowercase_sha256_hex(&input.canonical_query_sha256)
        || !is_lowercase_sha256_hex(&input.allowlisted_headers_sha256)
        || !is_lowercase_sha256_hex(&input.body_sha256)
    {
        return Err(BrowserToolError::InvalidCommitmentInput(
            "digest field must be 64 lowercase hex characters",
        ));
    }
    if let Some(upload_sha) = &input.verified_upload_part_sha256
        && !is_lowercase_sha256_hex(upload_sha)
    {
        return Err(BrowserToolError::InvalidCommitmentInput(
            "verified_upload_part_sha256 must be 64 lowercase hex characters",
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(MUTATION_COMMITMENT_DOMAIN_V1);
    update_lp(&mut hasher, input.workspace_id.as_bytes())?;
    update_lp(&mut hasher, input.enclave_id.as_bytes())?;
    update_lp(&mut hasher, input.capture_id.as_bytes())?;
    hasher.update(input.expires_at_unix.to_be_bytes());
    update_lp(&mut hasher, input.method.as_bytes())?;
    update_lp(&mut hasher, input.canonical_origin.as_bytes())?;
    update_lp(&mut hasher, input.exact_canonical_path.as_bytes())?;
    update_lp(&mut hasher, input.canonical_query_sha256.as_bytes())?;
    update_lp(&mut hasher, input.content_type.as_bytes())?;
    update_lp(&mut hasher, input.allowlisted_headers_sha256.as_bytes())?;
    update_opt_lp(&mut hasher, input.selected_credential_id.as_deref())?;
    update_lp(&mut hasher, input.body_sha256.as_bytes())?;
    update_opt_lp(&mut hasher, input.verified_upload_part_sha256.as_deref())?;

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Compute the lowercase hex string of [`compute_mutation_commitment_v1`].
///
/// # Errors
/// Propagates [`BrowserToolError::InvalidCommitmentInput`].
pub fn compute_mutation_commitment_v1_hex(
    input: &MutationCommitmentInputV1,
) -> Result<String, BrowserToolError> {
    compute_mutation_commitment_v1(input).map(hex::encode)
}

fn update_lp(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), BrowserToolError> {
    let len = u32::try_from(bytes.len()).map_err(|_| {
        BrowserToolError::InvalidCommitmentInput("commitment field exceeds u32 length")
    })?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn update_opt_lp(hasher: &mut Sha256, opt: Option<&str>) -> Result<(), BrowserToolError> {
    match opt {
        None => {
            hasher.update([0u8]);
            Ok(())
        }
        Some(s) => {
            hasher.update([1u8]);
            update_lp(hasher, s.as_bytes())
        }
    }
}

fn validate_ref_id(ref_id: &str) -> Result<(), BrowserToolError> {
    if ref_id.is_empty()
        || ref_id.len() > 64
        || !ref_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
    {
        return Err(BrowserToolError::InvalidRequest(
            "ref_id must be 1..=64 ASCII identifier bytes",
        ));
    }
    Ok(())
}

fn validate_intent_tokens(intent_id: &str, intent_secret: &str) -> Result<(), BrowserToolError> {
    if intent_id.is_empty()
        || intent_id.len() > MAX_INTENT_TOKEN_BYTES
        || !intent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(BrowserToolError::InvalidRequest("invalid intent_id format"));
    }
    if intent_secret.len() < MIN_INTENT_SECRET_BYTES
        || intent_secret.len() > MAX_INTENT_TOKEN_BYTES
        || !intent_secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(BrowserToolError::InvalidRequest(
            "intent_secret must be 22..=128 URL-safe ASCII bytes",
        ));
    }
    Ok(())
}

fn is_lowercase_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_upper_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_any_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn percent_decode_strict(raw: &str) -> Result<String, BrowserToolError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(BrowserToolError::ReadRouteViolation(
                    "malformed percent-encoding in query parameter",
                ));
            }
            let hi = decode_any_hex(bytes[i + 1]).ok_or(BrowserToolError::ReadRouteViolation(
                "invalid hex in query parameter",
            ))?;
            let lo = decode_any_hex(bytes[i + 2]).ok_or(BrowserToolError::ReadRouteViolation(
                "invalid hex in query parameter",
            ))?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(BrowserToolError::ReadRouteViolation(
                    "null byte forbidden in query parameter",
                ));
            }
            out.push(decoded);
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
        .map_err(|_| BrowserToolError::ReadRouteViolation("non-UTF-8 query parameter"))
}

fn is_canonical_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn is_canonical_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    if !(1970..=2999).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_path_normalizer_rejects_ambiguous_forms() {
        assert_eq!(normalize_canonical_path("/").expect("root"), "/");
        assert_eq!(
            normalize_canonical_path("/tickets/view/42").expect("clean"),
            "/tickets/view/42"
        );
        assert_eq!(
            normalize_canonical_path("/items/a%20b").expect("encoded space"),
            "/items/a%20b"
        );

        for bad in [
            "",
            "relative/path",
            "/tickets/../admin",
            "/tickets/./list",
            "/tickets;jsessionid=1",
            "/tickets/%2fadmin",
            "/tickets/%2Fadmin",
            "/tickets/%00admin",
            "/tickets\\admin",
            "/tickets//admin",
            "/tickets?a=1",
            "/tickets#frag",
            "/items/a%2fb",
            "/items/a%61", // unreserved 'a' percent-encoded
            "/items/a%2a", // lowercase hex
            "/items/a%2",  // truncated
            "/items/a b",  // raw space
        ] {
            assert!(
                normalize_canonical_path(bad).is_err(),
                "expected rejection for path {bad:?}"
            );
        }
    }

    #[test]
    fn read_route_schema_enforces_closed_keys_and_value_constraints() {
        let mut query_params = BTreeMap::new();
        query_params.insert(
            "status".to_owned(),
            ValueConstraint::ExactEnum {
                values: vec!["open".to_owned(), "pending".to_owned()],
            },
        );
        query_params.insert(
            "page".to_owned(),
            ValueConstraint::BoundedInt { min: 1, max: 100 },
        );
        query_params.insert("ticket_id".to_owned(), ValueConstraint::Uuid);
        query_params.insert("since".to_owned(), ValueConstraint::IsoDate);

        let schema = ReadRouteSchema {
            canonical_origin: "https://tickets.example.gov".to_owned(),
            exact_canonical_path: "/api/v1/tickets".to_owned(),
            allowed_methods: vec![ReadRouteMethod::Get],
            allowed_query_params: query_params,
            allowed_request_headers: BTreeMap::new(),
        };
        schema.validate().expect("valid schema");

        assert!(
            schema
                .validate_query_string(
                    "status=open&page=2&ticket_id=550e8400-e29b-41d4-a716-446655440000&since=2026-12-10"
                )
                .is_ok()
        );

        // Undeclared key fails closed.
        assert!(
            schema
                .validate_query_string("status=open&exfil=secret")
                .is_err()
        );
        // Permitted key with forbidden value fails closed.
        assert!(schema.validate_query_string("status=secret-leak").is_err());
        assert!(schema.validate_query_string("page=101").is_err());
        assert!(schema.validate_query_string("page=01").is_err());
        assert!(
            schema
                .validate_query_string("ticket_id=not-a-uuid")
                .is_err()
        );
        assert!(schema.validate_query_string("since=2026-02-30").is_err());
        // Duplicate key fails closed.
        assert!(
            schema
                .validate_query_string("status=open&status=pending")
                .is_err()
        );
    }

    #[test]
    fn mutation_commitment_v1_is_deterministic_and_domain_separated() {
        let input = MutationCommitmentInputV1 {
            workspace_id: "ws-01".to_owned(),
            enclave_id: "enc-01".to_owned(),
            capture_id: "cap_0123456789abcdef0123456789abcdef".to_owned(),
            expires_at_unix: 1_800_000_060,
            method: "POST".to_owned(),
            canonical_origin: "https://tickets.example.gov".to_owned(),
            exact_canonical_path: "/api/v1/tickets/close".to_owned(),
            canonical_query_sha256:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
            content_type: "application/json".to_owned(),
            allowlisted_headers_sha256: "11".repeat(32),
            selected_credential_id: Some("portal-oidc".to_owned()),
            body_sha256: "22".repeat(32),
            verified_upload_part_sha256: None,
        };
        let c1 = compute_mutation_commitment_v1_hex(&input).expect("commitment 1");
        let c2 = compute_mutation_commitment_v1_hex(&input).expect("commitment 2");
        assert_eq!(c1, c2);
        assert_eq!(c1.len(), 64);

        // Changing capture_id changes the commitment even for byte-identical bodies.
        let mut input2 = input;
        input2.capture_id = "cap_fedcba9876543210fedcba9876543210".to_owned();
        let c3 = compute_mutation_commitment_v1_hex(&input2).expect("commitment 3");
        assert_ne!(c1, c3);
    }

    #[test]
    fn browser_tool_request_static_classification_and_deny_unknown_fields() {
        let nav = BrowserToolRequest::BrowserNavigate {
            url: "https://tickets.example.gov/list".to_owned(),
        };
        assert_eq!(nav.static_class(), BrowserToolClass::Read);
        nav.validate().expect("valid nav");

        let submit = BrowserToolRequest::BrowserSubmit {
            intent_id: "intent_001".to_owned(),
            intent_secret: "0123456789abcdef0123456789abcdef".to_owned(),
            ref_id: "btn-submit-1".to_owned(),
            expected_origin: "https://tickets.example.gov".to_owned(),
            expected_path: "/api/v1/tickets/close".to_owned(),
            expected_method: "POST".to_owned(),
            expected_content_type: "application/json".to_owned(),
            expected_field_keys: vec!["ticket_id".to_owned(), "resolution".to_owned()],
        };
        assert_eq!(submit.static_class(), BrowserToolClass::MutatingSideEffect);
        submit.validate().expect("valid submit");

        // Unknown fields (such as a disallowed cred_ref) must fail deserialization.
        let bad_fill =
            r#"{"tool":"browser_fill","ref_id":"in-1","value":"abc","cred_ref":"vault:pw"}"#;
        assert!(serde_json::from_str::<BrowserToolRequest>(bad_fill).is_err());
    }
}
