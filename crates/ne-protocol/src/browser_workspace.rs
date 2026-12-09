// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Ephemeral browser workspace profiles, bounded vsock viewport relay frames,
//! and short-lived takeover descriptor verification.
//!
//! All browser sessions run inside an isolated microVM with an ephemeral
//! profile and zero guest credentials. Outbound traffic is routed through the
//! host-side egress privacy router, and human takeover binds directly to a
//! customer-local relay over mTLS using a short-lived (`<= 60s`) Ed25519-signed
//! takeover descriptor.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::guest::{MAX_VSOCK_FRAME_BYTES, decode_bounded_chunk, encode_bounded_chunk};

/// Dedicated guest vsock port for bounded browser viewport and input relay frames.
pub const BROWSER_VIEWPORT_VSOCK_PORT: u32 = 53;

/// Maximum raw byte payload of one viewport frame (matches [`MAX_VSOCK_FRAME_BYTES`]).
pub const MAX_VIEWPORT_FRAME_BYTES: usize = MAX_VSOCK_FRAME_BYTES;

/// Maximum encoded JSON byte length of one signed takeover descriptor presented to the relay.
pub const MAX_TAKEOVER_DESCRIPTOR_JSON_BYTES: usize = 4096;

/// Maximum permitted viewport width in pixels.
pub const MAX_VIEWPORT_WIDTH: u16 = 3840;

/// Maximum permitted viewport height in pixels.
pub const MAX_VIEWPORT_HEIGHT: u16 = 2160;

/// Maximum permitted browser takeover descriptor lifetime in seconds.
pub const MAX_BROWSER_TAKEOVER_TTL_SECS: u64 = 60;

/// Maximum permitted future clock skew for `issued_at_unix` in seconds.
pub const MAX_TAKEOVER_CLOCK_SKEW_SECS: u64 = 30;

/// Maximum permitted safe JSON integer (`2^53 - 1`).
pub const MAX_SAFE_JSON_INT: u64 = (1u64 << 53) - 1;

/// Domain separator for signed browser takeover descriptors.
pub const TAKEOVER_DESCRIPTOR_DOMAIN: &[u8] = b"oags:takeover-descriptor:v1\0";

/// Schema version for signed browser takeover descriptors.
pub const TAKEOVER_DESCRIPTOR_SCHEMA_VERSION: &str = "oags.takeover-descriptor.v1";

/// Maximum entries retained in [`RelayJtiGuard`] before expired entries are pruned.
pub const MAX_JTI_CACHE_ENTRIES: usize = 16_384;

/// Validation or verification errors for browser workspaces and takeover relays.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BrowserWorkspaceError {
    /// A browser workspace profile violated a required isolation invariant.
    #[error("invalid browser workspace profile: {0}")]
    InvalidProfile(&'static str),
    /// A viewport relay frame exceeded size or encoding bounds.
    #[error("invalid viewport relay frame: {0}")]
    InvalidFrame(&'static str),
    /// A takeover descriptor failed schema, binding, expiry, or signature verification.
    #[error("invalid takeover descriptor: {0}")]
    InvalidTakeoverDescriptor(&'static str),
    /// The takeover descriptor `jti` was already consumed by this relay.
    #[error("takeover descriptor jti already consumed")]
    TakeoverReplayed,
    /// The relay host clock moved backward relative to the replay guard high-water mark.
    #[error("relay clock moved backward relative to replay guard high-water mark")]
    ClockRollback,
    /// The single-use `jti` replay cache is saturated with unexpired entries.
    #[error("takeover replay guard capacity exceeded")]
    ReplayGuardFull,
}

/// Declarative input configuration for an isolated ephemeral browser workspace.
///
/// Callers must convert this input into a [`ValidatedBrowserWorkspaceProfile`] via
/// [`BrowserWorkspaceProfile::validate_into`] before launching a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserWorkspaceProfile {
    /// Must be `true`; persistent browser profiles inside guests are forbidden.
    pub ephemeral_profile: bool,
    /// Must be `false`; raw credentials are never placed inside the microVM.
    pub guest_credentials_allowed: bool,
    /// Must be `true`; all outbound HTTP/HTTPS traffic must traverse the host egress proxy.
    pub egress_proxy_required: bool,
    /// Must equal [`BROWSER_VIEWPORT_VSOCK_PORT`].
    pub viewport_vsock_port: u32,
    /// Maximum viewport width in pixels (`320..=3840`).
    pub max_viewport_width: u16,
    /// Maximum viewport height in pixels (`240..=2160`).
    pub max_viewport_height: u16,
    /// Explicit strict canonical non-local `https://` origin allowlist reachable by this workspace.
    pub allowed_egress_origins: Vec<String>,
}

/// Immutable, validated browser workspace profile with private fields.
///
/// Constructible only via [`BrowserWorkspaceProfile::validate_into`] or
/// [`ValidatedBrowserWorkspaceProfile::hardened`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBrowserWorkspaceProfile {
    viewport_vsock_port: u32,
    max_viewport_width: u16,
    max_viewport_height: u16,
    allowed_egress_origins: Vec<String>,
}

impl ValidatedBrowserWorkspaceProfile {
    /// Construct a default hardened, validated browser workspace profile.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidProfile`] if `allowed_egress_origins` is empty
    /// or contains an invalid origin.
    pub fn hardened(allowed_egress_origins: Vec<String>) -> Result<Self, BrowserWorkspaceError> {
        BrowserWorkspaceProfile::hardened(allowed_egress_origins)?.validate_into()
    }

    /// Return the fixed guest vsock port for viewport streaming.
    #[must_use]
    pub fn viewport_vsock_port(&self) -> u32 {
        self.viewport_vsock_port
    }

    /// Return the maximum validated viewport width in pixels.
    #[must_use]
    pub fn max_viewport_width(&self) -> u16 {
        self.max_viewport_width
    }

    /// Return the maximum validated viewport height in pixels.
    #[must_use]
    pub fn max_viewport_height(&self) -> u16 {
        self.max_viewport_height
    }

    /// Return the validated canonical `https://` egress origin allowlist.
    #[must_use]
    pub fn allowed_egress_origins(&self) -> &[String] {
        &self.allowed_egress_origins
    }
}

impl BrowserWorkspaceProfile {
    /// Construct a default hardened browser workspace profile for the given `https://` origins.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidProfile`] if `allowed_egress_origins` is empty or
    /// contains an invalid origin.
    pub fn hardened(allowed_egress_origins: Vec<String>) -> Result<Self, BrowserWorkspaceError> {
        let profile = Self {
            ephemeral_profile: true,
            guest_credentials_allowed: false,
            egress_proxy_required: true,
            viewport_vsock_port: BROWSER_VIEWPORT_VSOCK_PORT,
            max_viewport_width: 1920,
            max_viewport_height: 1080,
            allowed_egress_origins,
        };
        profile.validate()?;
        Ok(profile)
    }

    /// Validate all isolation, viewport, and egress-origin invariants.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidProfile`] if any invariant fails.
    pub fn validate(&self) -> Result<(), BrowserWorkspaceError> {
        if !self.ephemeral_profile {
            return Err(BrowserWorkspaceError::InvalidProfile(
                "ephemeral_profile must be true",
            ));
        }
        if self.guest_credentials_allowed {
            return Err(BrowserWorkspaceError::InvalidProfile(
                "guest_credentials_allowed must be false",
            ));
        }
        if !self.egress_proxy_required {
            return Err(BrowserWorkspaceError::InvalidProfile(
                "egress_proxy_required must be true",
            ));
        }
        if self.viewport_vsock_port != BROWSER_VIEWPORT_VSOCK_PORT {
            return Err(BrowserWorkspaceError::InvalidProfile(
                "viewport_vsock_port must equal BROWSER_VIEWPORT_VSOCK_PORT (53)",
            ));
        }
        if !(320..=MAX_VIEWPORT_WIDTH).contains(&self.max_viewport_width)
            || !(240..=MAX_VIEWPORT_HEIGHT).contains(&self.max_viewport_height)
        {
            return Err(BrowserWorkspaceError::InvalidProfile(
                "viewport dimensions out of bounds",
            ));
        }
        if self.allowed_egress_origins.is_empty() || self.allowed_egress_origins.len() > 256 {
            return Err(BrowserWorkspaceError::InvalidProfile(
                "allowed_egress_origins must contain 1..=256 canonical https:// origins",
            ));
        }
        for origin in &self.allowed_egress_origins {
            if !is_valid_https_origin(origin) {
                return Err(BrowserWorkspaceError::InvalidProfile(
                    "allowed_egress_origins entry must be a canonical non-local https:// origin",
                ));
            }
        }
        Ok(())
    }

    /// Validate this input profile and consume it into an immutable
    /// [`ValidatedBrowserWorkspaceProfile`].
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidProfile`] if any invariant fails.
    pub fn validate_into(self) -> Result<ValidatedBrowserWorkspaceProfile, BrowserWorkspaceError> {
        self.validate()?;
        Ok(ValidatedBrowserWorkspaceProfile {
            viewport_vsock_port: self.viewport_vsock_port,
            max_viewport_width: self.max_viewport_width,
            max_viewport_height: self.max_viewport_height,
            allowed_egress_origins: self.allowed_egress_origins,
        })
    }
}

/// Bounded pointer or keyboard input forwarded during an authorized human takeover session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserInputEvent {
    /// Pointer click at `(x, y)` coordinates within the active viewport.
    PointerClick {
        /// Horizontal coordinate in viewport pixels.
        x: u16,
        /// Vertical coordinate in viewport pixels.
        y: u16,
        /// Mouse button index (`0` = primary, `1` = middle, `2` = secondary).
        button: u8,
    },
    /// Scroll wheel delta in pixels.
    Scroll {
        /// Horizontal scroll delta.
        delta_x: i16,
        /// Vertical scroll delta.
        delta_y: i16,
    },
    /// Key press event using a bounded W3C `KeyboardEvent.key` string (`1..=32` ASCII bytes).
    KeyPress {
        /// Key identifier (non-empty printable ASCII, max 32 bytes).
        key: String,
    },
}

impl BrowserInputEvent {
    /// Validate coordinates and key bounds against `max_width` and `max_height`.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidFrame`] if any field is out of bounds.
    pub fn validate(&self, max_width: u16, max_height: u16) -> Result<(), BrowserWorkspaceError> {
        match self {
            Self::PointerClick { x, y, button } => {
                if *x >= max_width || *y >= max_height || *button > 2 {
                    return Err(BrowserWorkspaceError::InvalidFrame(
                        "pointer click outside viewport bounds or invalid button",
                    ));
                }
            }
            Self::Scroll { delta_x, delta_y } => {
                if delta_x.unsigned_abs() > 4096 || delta_y.unsigned_abs() > 4096 {
                    return Err(BrowserWorkspaceError::InvalidFrame(
                        "scroll delta exceeds bound",
                    ));
                }
            }
            Self::KeyPress { key } => {
                if key.is_empty()
                    || key.len() > 32
                    || !key.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                {
                    return Err(BrowserWorkspaceError::InvalidFrame(
                        "key identifier must be 1..=32 printable ASCII bytes",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Bounded NDJSON frame carried over `OpenVsockChannel` on [`BROWSER_VIEWPORT_VSOCK_PORT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum ViewportRelayFrame {
    /// Guest-to-relay encoded viewport frame chunk (base64, max [`MAX_VIEWPORT_FRAME_BYTES`] raw).
    ViewportChunk {
        /// Monotonic frame sequence number.
        seq: u64,
        /// Viewport width in pixels.
        width: u16,
        /// Viewport height in pixels.
        height: u16,
        /// Standard base64-encoded image chunk.
        data_b64: String,
    },
    /// Relay-to-guest human input event during an active takeover session.
    Input {
        /// Monotonic input sequence number.
        seq: u64,
        /// Bounded input payload.
        event: BrowserInputEvent,
    },
    /// Control frame announcing that an authorized human takeover session has started.
    TakeoverStarted {
        /// Correlation identifier of the takeover request.
        takeover_request_id: String,
        /// Unix expiry timestamp (seconds) enforced by the relay.
        exp_unix: u64,
    },
    /// Control frame announcing that the takeover session has ended and automation may resume.
    TakeoverEnded {
        /// Correlation identifier of the takeover request.
        takeover_request_id: String,
    },
    /// Liveness heartbeat.
    Heartbeat {
        /// Monotonic heartbeat sequence number.
        seq: u64,
    },
}

impl ViewportRelayFrame {
    /// Construct a bounded [`Self::ViewportChunk`] from raw image bytes.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidFrame`] if dimensions or byte size exceed bounds.
    pub fn viewport_chunk(
        seq: u64,
        width: u16,
        height: u16,
        raw_bytes: &[u8],
    ) -> Result<Self, BrowserWorkspaceError> {
        if !(320..=MAX_VIEWPORT_WIDTH).contains(&width)
            || !(240..=MAX_VIEWPORT_HEIGHT).contains(&height)
        {
            return Err(BrowserWorkspaceError::InvalidFrame(
                "viewport chunk dimensions out of bounds",
            ));
        }
        let data_b64 = encode_bounded_chunk(raw_bytes, MAX_VIEWPORT_FRAME_BYTES)
            .map_err(|_| BrowserWorkspaceError::InvalidFrame("viewport chunk exceeds 64 KiB"))?;
        Ok(Self::ViewportChunk {
            seq,
            width,
            height,
            data_b64,
        })
    }

    /// Decode and validate the raw bytes of a [`Self::ViewportChunk`] against global ceilings.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidFrame`] if the frame is not a chunk or exceeds
    /// [`MAX_VIEWPORT_FRAME_BYTES`].
    pub fn decode_viewport_bytes(&self) -> Result<Vec<u8>, BrowserWorkspaceError> {
        self.decode_viewport_bytes_within(MAX_VIEWPORT_WIDTH, MAX_VIEWPORT_HEIGHT)
    }

    /// Decode and validate the raw bytes of a [`Self::ViewportChunk`] against an active
    /// workspace profile's configured `(max_width, max_height)` before decoding base64.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::InvalidFrame`] if dimensions exceed the active profile
    /// limits or base64 data exceeds [`MAX_VIEWPORT_FRAME_BYTES`].
    pub fn decode_viewport_bytes_within(
        &self,
        max_width: u16,
        max_height: u16,
    ) -> Result<Vec<u8>, BrowserWorkspaceError> {
        let clamped_w = max_width.min(MAX_VIEWPORT_WIDTH);
        let clamped_h = max_height.min(MAX_VIEWPORT_HEIGHT);
        match self {
            Self::ViewportChunk {
                width,
                height,
                data_b64,
                ..
            } => {
                if !(320..=clamped_w).contains(width) || !(240..=clamped_h).contains(height) {
                    return Err(BrowserWorkspaceError::InvalidFrame(
                        "viewport chunk dimensions exceed active profile bounds",
                    ));
                }
                decode_bounded_chunk(data_b64, MAX_VIEWPORT_FRAME_BYTES).map_err(|_| {
                    BrowserWorkspaceError::InvalidFrame(
                        "viewport chunk base64 invalid or too large",
                    )
                })
            }
            _ => Err(BrowserWorkspaceError::InvalidFrame(
                "frame is not a viewport chunk",
            )),
        }
    }
}

/// Unsigned payload of a short-lived browser takeover descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakeoverDescriptorPayload {
    /// Schema version; must equal [`TAKEOVER_DESCRIPTOR_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Unique takeover request correlation identifier.
    pub takeover_request_id: String,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Operator principal identifier.
    pub principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Target live enclave workspace identifier.
    pub enclave_id: String,
    /// Strict canonical `https://` relay audience origin.
    pub relay_aud: String,
    /// Lowercase 64-char hex SHA-256 thumbprint of the operator's mTLS client certificate.
    pub client_key_thumbprint: String,
    /// Single-use operator challenge (`16..=128` base64url/alphanumeric chars).
    pub challenge: String,
    /// Issuance Unix timestamp in seconds.
    pub issued_at_unix: u64,
    /// Expiry Unix timestamp in seconds (`exp_unix - issued_at_unix <= 60`).
    pub exp_unix: u64,
    /// Unique descriptor identifier consumed once by [`RelayJtiGuard`].
    pub jti: String,
}

/// Signed browser takeover descriptor presented to the customer-VPC takeover relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTakeoverDescriptor {
    /// Schema version; must equal [`TAKEOVER_DESCRIPTOR_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Unique takeover request correlation identifier.
    pub takeover_request_id: String,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Operator principal identifier.
    pub principal_id: String,
    /// Work unit identifier.
    pub unit_id: String,
    /// Target live enclave workspace identifier.
    pub enclave_id: String,
    /// Strict canonical `https://` relay audience origin.
    pub relay_aud: String,
    /// Lowercase 64-char hex SHA-256 thumbprint of the operator's mTLS client certificate.
    pub client_key_thumbprint: String,
    /// Single-use operator challenge.
    pub challenge: String,
    /// Issuance Unix timestamp in seconds.
    pub issued_at_unix: u64,
    /// Expiry Unix timestamp in seconds.
    pub exp_unix: u64,
    /// Unique descriptor identifier.
    pub jti: String,
    /// Standard base64-encoded 64-byte Ed25519 signature.
    pub signature_base64: String,
}

impl SignedTakeoverDescriptor {
    /// Extract the unsigned [`TakeoverDescriptorPayload`] for signature verification.
    #[must_use]
    pub fn payload(&self) -> TakeoverDescriptorPayload {
        TakeoverDescriptorPayload {
            schema_version: self.schema_version.clone(),
            takeover_request_id: self.takeover_request_id.clone(),
            tenant_id: self.tenant_id.clone(),
            principal_id: self.principal_id.clone(),
            unit_id: self.unit_id.clone(),
            enclave_id: self.enclave_id.clone(),
            relay_aud: self.relay_aud.clone(),
            client_key_thumbprint: self.client_key_thumbprint.clone(),
            challenge: self.challenge.clone(),
            issued_at_unix: self.issued_at_unix,
            exp_unix: self.exp_unix,
            jti: self.jti.clone(),
        }
    }
}

/// Live relay context that a [`SignedTakeoverDescriptor`] must match before a
/// browser takeover stream is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeoverRelayContext {
    /// Expected tenant identifier bound to this relay.
    pub tenant_id: String,
    /// Live work unit identifier currently running in `enclave_id`.
    pub unit_id: String,
    /// Live enclave workspace identifier.
    pub enclave_id: String,
    /// Canonical `https://` audience origin of this relay.
    pub relay_aud: String,
    /// Lowercase 64-char hex SHA-256 thumbprint of the peer's mTLS client certificate.
    pub peer_mtls_thumbprint: String,
    /// Expected single-use operator challenge bound to the pending takeover request.
    pub expected_challenge: String,
    /// Enrolled 32-byte Ed25519 verifying key of the local task runtime.
    pub runtime_verifying_key: [u8; 32],
    /// Current host Unix timestamp in seconds (must be nondecreasing across calls).
    pub now_unix: u64,
}

/// Atomic single-use `jti` replay cache with monotonic clock rollback protection
/// for a single-instance browser takeover relay.
///
/// Multi-replica deployments must back `jti` consumption with a shared atomic store
/// persisted across restarts (or rotate/invalidate outstanding descriptors on restart).
#[derive(Debug, Default)]
pub struct RelayJtiGuard {
    seen: HashMap<String, u64>,
    high_water_unix: u64,
}

impl RelayJtiGuard {
    /// Create an empty replay guard.
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
            high_water_unix: 0,
        }
    }

    /// Consume `jti` if not previously seen, enforcing nondecreasing `now_unix` and
    /// bounded `1..=60s` descriptor expiry.
    ///
    /// # Errors
    /// Returns [`BrowserWorkspaceError::ClockRollback`] if `now_unix` moved backward,
    /// [`BrowserWorkspaceError::InvalidTakeoverDescriptor`] if `jti` or `exp_unix` is out
    /// of bounds, [`BrowserWorkspaceError::TakeoverReplayed`] if `jti` was already consumed,
    /// or [`BrowserWorkspaceError::ReplayGuardFull`] if the cache is saturated.
    pub fn consume(
        &mut self,
        jti: &str,
        exp_unix: u64,
        now_unix: u64,
    ) -> Result<(), BrowserWorkspaceError> {
        if now_unix < self.high_water_unix {
            return Err(BrowserWorkspaceError::ClockRollback);
        }
        if !is_valid_id(jti) {
            return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
                "invalid jti",
            ));
        }
        let remaining = exp_unix.checked_sub(now_unix).ok_or(
            BrowserWorkspaceError::InvalidTakeoverDescriptor("takeover descriptor expired"),
        )?;
        if remaining == 0 || remaining > MAX_BROWSER_TAKEOVER_TTL_SECS {
            return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
                "remaining TTL must be 1..=60 seconds",
            ));
        }
        self.high_water_unix = now_unix;
        // Check duplicate before pruning to avoid O(n) scans on replay attempts.
        if self.seen.contains_key(jti) {
            return Err(BrowserWorkspaceError::TakeoverReplayed);
        }
        if self.seen.len() >= MAX_JTI_CACHE_ENTRIES {
            self.seen.retain(|_, exp| *exp > now_unix);
        }
        if self.seen.len() >= MAX_JTI_CACHE_ENTRIES {
            return Err(BrowserWorkspaceError::ReplayGuardFull);
        }
        self.seen.insert(jti.to_owned(), exp_unix);
        Ok(())
    }
}

/// Parse bounded raw JSON bytes (max [`MAX_TAKEOVER_DESCRIPTOR_JSON_BYTES`]) directly into
/// a [`SignedTakeoverDescriptor`] and verify it against `ctx` and `jti_guard`.
///
/// # Errors
/// Returns [`BrowserWorkspaceError`] if the raw JSON exceeds size bounds, fails strict
/// typed deserialization (including duplicate or unknown fields), or fails verification.
pub fn verify_takeover_relay_descriptor_json(
    raw_json: &[u8],
    ctx: &TakeoverRelayContext,
    jti_guard: &mut RelayJtiGuard,
) -> Result<TakeoverDescriptorPayload, BrowserWorkspaceError> {
    if raw_json.is_empty() || raw_json.len() > MAX_TAKEOVER_DESCRIPTOR_JSON_BYTES {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "descriptor JSON exceeds size bound",
        ));
    }
    let desc: SignedTakeoverDescriptor = serde_json::from_slice(raw_json).map_err(|_| {
        BrowserWorkspaceError::InvalidTakeoverDescriptor("malformed descriptor JSON")
    })?;
    verify_takeover_relay_descriptor(&desc, ctx, jti_guard)
}

/// Verify a [`SignedTakeoverDescriptor`] against the live relay context and atomically
/// consume its `jti` on success.
///
/// # Errors
/// Returns [`BrowserWorkspaceError`] if schema, identifiers, live `(unit_id, enclave_id)`,
/// challenge, mTLS thumbprint, `<= 60s` issued lifetime, `1..=60s` remaining TTL, strict
/// Ed25519 signature, clock monotonicity, or single-use `jti` replay check fails.
pub fn verify_takeover_relay_descriptor(
    desc: &SignedTakeoverDescriptor,
    ctx: &TakeoverRelayContext,
    jti_guard: &mut RelayJtiGuard,
) -> Result<TakeoverDescriptorPayload, BrowserWorkspaceError> {
    if desc.schema_version != TAKEOVER_DESCRIPTOR_SCHEMA_VERSION {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "unsupported schema_version",
        ));
    }
    if !is_valid_id(&desc.takeover_request_id)
        || !is_valid_id(&desc.tenant_id)
        || !is_valid_id(&desc.principal_id)
        || !is_valid_id(&desc.unit_id)
        || !is_valid_id(&desc.enclave_id)
        || !is_valid_id(&desc.jti)
    {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "invalid identifier field",
        ));
    }
    if !is_valid_https_origin(&desc.relay_aud) {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "invalid relay_aud origin",
        ));
    }
    if !is_valid_sha256_hex(&desc.client_key_thumbprint)
        || !is_valid_sha256_hex(&ctx.peer_mtls_thumbprint)
    {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "invalid client_key_thumbprint",
        ));
    }
    if !is_valid_challenge(&desc.challenge) || !is_valid_challenge(&ctx.expected_challenge) {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "invalid challenge",
        ));
    }
    if !constant_time_eq(desc.tenant_id.as_bytes(), ctx.tenant_id.as_bytes())
        || !constant_time_eq(desc.unit_id.as_bytes(), ctx.unit_id.as_bytes())
        || !constant_time_eq(desc.enclave_id.as_bytes(), ctx.enclave_id.as_bytes())
        || !constant_time_eq(desc.relay_aud.as_bytes(), ctx.relay_aud.as_bytes())
        || !constant_time_eq(desc.challenge.as_bytes(), ctx.expected_challenge.as_bytes())
        || !constant_time_eq(
            desc.client_key_thumbprint.as_bytes(),
            ctx.peer_mtls_thumbprint.as_bytes(),
        )
    {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "descriptor binding mismatch",
        ));
    }
    if desc.issued_at_unix > MAX_SAFE_JSON_INT || desc.exp_unix > MAX_SAFE_JSON_INT {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "timestamp exceeds safe integer bound",
        ));
    }
    if desc.issued_at_unix > ctx.now_unix.saturating_add(MAX_TAKEOVER_CLOCK_SKEW_SECS) {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "issued_at_unix too far in the future",
        ));
    }
    let issued_lifetime = desc.exp_unix.checked_sub(desc.issued_at_unix).ok_or(
        BrowserWorkspaceError::InvalidTakeoverDescriptor("exp_unix before issued_at_unix"),
    )?;
    if issued_lifetime == 0 || issued_lifetime > MAX_BROWSER_TAKEOVER_TTL_SECS {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "issued lifetime must be 1..=60 seconds",
        ));
    }
    let remaining_ttl = desc.exp_unix.checked_sub(ctx.now_unix).ok_or(
        BrowserWorkspaceError::InvalidTakeoverDescriptor("takeover descriptor expired"),
    )?;
    if remaining_ttl == 0 || remaining_ttl > MAX_BROWSER_TAKEOVER_TTL_SECS {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "remaining TTL must be 1..=60 seconds",
        ));
    }

    // Verify strict Ed25519 signature over `TAKEOVER_DESCRIPTOR_DOMAIN || serde_json::to_vec(payload)`.
    if desc.signature_base64.len() > 128 {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "signature_base64 too long",
        ));
    }
    let sig_bytes = BASE64
        .decode(&desc.signature_base64)
        .map_err(|_| BrowserWorkspaceError::InvalidTakeoverDescriptor("malformed signature"))?;
    let sig_arr = <[u8; 64]>::try_from(sig_bytes.as_slice()).map_err(|_| {
        BrowserWorkspaceError::InvalidTakeoverDescriptor("signature must be 64 bytes")
    })?;
    let signature = Signature::from_bytes(&sig_arr);
    let verifying_key = VerifyingKey::from_bytes(&ctx.runtime_verifying_key).map_err(|_| {
        BrowserWorkspaceError::InvalidTakeoverDescriptor("invalid runtime verifying key")
    })?;
    if verifying_key.is_weak() {
        return Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
            "weak runtime verifying key rejected",
        ));
    }

    let payload = desc.payload();
    let payload_json = serde_json::to_vec(&payload)
        .map_err(|_| BrowserWorkspaceError::InvalidTakeoverDescriptor("serialization failed"))?;
    let mut signing_input = Vec::with_capacity(
        TAKEOVER_DESCRIPTOR_DOMAIN
            .len()
            .saturating_add(payload_json.len()),
    );
    signing_input.extend_from_slice(TAKEOVER_DESCRIPTOR_DOMAIN);
    signing_input.extend_from_slice(&payload_json);

    verifying_key
        .verify_strict(&signing_input, &signature)
        .map_err(|_| {
            BrowserWorkspaceError::InvalidTakeoverDescriptor(
                "Ed25519 signature verification failed",
            )
        })?;

    // Consume `jti` only after all cryptographic and binding checks succeed.
    jti_guard.consume(&desc.jti, desc.exp_unix, ctx.now_unix)?;
    Ok(payload)
}

/// Validate a canonical identifier (`1..=128` bytes of `[A-Za-z0-9._-]`).
#[must_use]
pub fn is_valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate a 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a single-use challenge (`16..=128` base64url / alphanumeric characters).
#[must_use]
pub fn is_valid_challenge(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate a strict canonical non-local `https://` DNS origin.
///
/// Enforces:
/// - `https://` scheme, no path/query/fragment/userinfo, max 128 bytes.
/// - Canonical port spelling (rejects `:0` and redundant `:443`).
/// - At least two RFC 1035 lowercase DNS labels (blocks `localhost` and single-label names).
/// - Rejects all-numeric final label (blocks dotted-quad and numeric IPv4 literals).
/// - Rejects `.localhost`, `.local`, `.internal`, and `.arpa` suffixes.
#[must_use]
pub fn is_valid_https_origin(origin: &str) -> bool {
    if origin.len() > 128 {
        return false;
    }
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.starts_with('0')
        {
            return false;
        }
        if port_str.parse::<u16>().map_or(true, |p| p == 0 || p == 443) {
            return false;
        }
    }
    if host.is_empty() || host.len() > 118 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for &label in &labels {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return false;
        }
        let first_ok = lb
            .first()
            .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let last_ok = lb
            .last()
            .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !first_ok || !last_ok {
            return false;
        }
        if !lb
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    // Require a strictly alphabetic TLD (len >= 2) or punycode `xn--` TLD.
    // This rejects all decimal, octal, hexadecimal (`0x...`), and mixed-base IPv4 forms.
    let Some(&last) = labels.last() else {
        return false;
    };
    let valid_tld = (last.len() >= 2 && last.bytes().all(|b| b.is_ascii_lowercase()))
        || (last.len() > 4 && last.starts_with("xn--"));
    if !valid_tld {
        return false;
    }
    if matches!(last, "localhost" | "local" | "internal" | "arpa") {
        return false;
    }
    true
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn sign_descriptor(
        signing_key: &SigningKey,
        payload: &TakeoverDescriptorPayload,
    ) -> SignedTakeoverDescriptor {
        let payload_json = serde_json::to_vec(payload).expect("serialize payload");
        let mut msg = Vec::with_capacity(TAKEOVER_DESCRIPTOR_DOMAIN.len() + payload_json.len());
        msg.extend_from_slice(TAKEOVER_DESCRIPTOR_DOMAIN);
        msg.extend_from_slice(&payload_json);
        let sig = signing_key.sign(&msg);
        SignedTakeoverDescriptor {
            schema_version: payload.schema_version.clone(),
            takeover_request_id: payload.takeover_request_id.clone(),
            tenant_id: payload.tenant_id.clone(),
            principal_id: payload.principal_id.clone(),
            unit_id: payload.unit_id.clone(),
            enclave_id: payload.enclave_id.clone(),
            relay_aud: payload.relay_aud.clone(),
            client_key_thumbprint: payload.client_key_thumbprint.clone(),
            challenge: payload.challenge.clone(),
            issued_at_unix: payload.issued_at_unix,
            exp_unix: payload.exp_unix,
            jti: payload.jti.clone(),
            signature_base64: BASE64.encode(sig.to_bytes()),
        }
    }

    #[test]
    fn browser_profile_enforces_ephemeral_port53_and_non_local_origins() {
        let validated =
            ValidatedBrowserWorkspaceProfile::hardened(vec!["https://portal.example.gov".into()])
                .expect("hardened profile");
        assert_eq!(validated.viewport_vsock_port(), BROWSER_VIEWPORT_VSOCK_PORT);

        let mut bad = BrowserWorkspaceProfile::hardened(vec!["https://portal.example.gov".into()])
            .expect("profile");
        bad.viewport_vsock_port = 99;
        assert!(bad.clone().validate_into().is_err());

        bad.viewport_vsock_port = BROWSER_VIEWPORT_VSOCK_PORT;
        bad.guest_credentials_allowed = true;
        assert_eq!(
            bad.validate(),
            Err(BrowserWorkspaceError::InvalidProfile(
                "guest_credentials_allowed must be false"
            ))
        );

        bad.guest_credentials_allowed = false;
        for forbidden in [
            "https://localhost",
            "https://127.0.0.1",
            "https://127.0.0.0x1",
            "https://0x7f.0x0.0x0.0x1",
            "https://portal.example.gov:443",
            "http://portal.example.gov",
        ] {
            bad.allowed_egress_origins = vec![forbidden.to_owned()];
            assert!(
                bad.validate().is_err(),
                "expected rejection for {forbidden}"
            );
        }
    }

    #[test]
    fn viewport_chunk_respects_active_profile_dimensions() {
        let frame = ViewportRelayFrame::viewport_chunk(1, 1280, 720, b"png-bytes").expect("frame");
        assert_eq!(
            frame
                .decode_viewport_bytes_within(1280, 720)
                .expect("within"),
            b"png-bytes"
        );
        assert!(frame.decode_viewport_bytes_within(800, 600).is_err());
    }

    #[test]
    fn takeover_relay_enforces_signature_challenge_clock_rollback_and_jti() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let thumbprint = "a".repeat(64);
        let payload = TakeoverDescriptorPayload {
            schema_version: TAKEOVER_DESCRIPTOR_SCHEMA_VERSION.to_owned(),
            takeover_request_id: "tk_0123456789abcdef".to_owned(),
            tenant_id: "tenant_01".to_owned(),
            principal_id: "principal_01".to_owned(),
            unit_id: "unit_01".to_owned(),
            enclave_id: "enclave_01".to_owned(),
            relay_aud: "https://relay.vpc.example.com".to_owned(),
            client_key_thumbprint: thumbprint.clone(),
            challenge: "challenge_0123456789abcdef".to_owned(),
            issued_at_unix: 1_800_000_000,
            exp_unix: 1_800_000_060,
            jti: "jti_unique_001".to_owned(),
        };
        let signed = sign_descriptor(&signing_key, &payload);
        let raw_json = serde_json::to_vec(&signed).expect("json");
        let ctx = TakeoverRelayContext {
            tenant_id: "tenant_01".to_owned(),
            unit_id: "unit_01".to_owned(),
            enclave_id: "enclave_01".to_owned(),
            relay_aud: "https://relay.vpc.example.com".to_owned(),
            peer_mtls_thumbprint: thumbprint,
            expected_challenge: "challenge_0123456789abcdef".to_owned(),
            runtime_verifying_key: signing_key.verifying_key().to_bytes(),
            now_unix: 1_800_000_010,
        };
        let mut guard = RelayJtiGuard::new();

        // First verification succeeds via bounded JSON ingress and consumes `jti`.
        let verified =
            verify_takeover_relay_descriptor_json(&raw_json, &ctx, &mut guard).expect("valid");
        assert_eq!(verified, payload);

        // Replay fails closed.
        assert_eq!(
            verify_takeover_relay_descriptor_json(&raw_json, &ctx, &mut guard),
            Err(BrowserWorkspaceError::TakeoverReplayed)
        );

        // Mismatched challenge fails closed.
        let mut bad_challenge_ctx = ctx.clone();
        bad_challenge_ctx.expected_challenge = "wrong_challenge_0123456789".to_owned();
        assert_eq!(
            verify_takeover_relay_descriptor(&signed, &bad_challenge_ctx, &mut guard),
            Err(BrowserWorkspaceError::InvalidTakeoverDescriptor(
                "descriptor binding mismatch"
            ))
        );

        // Clock rollback fails closed even with a fresh jti.
        let mut next_payload = payload;
        next_payload.jti = "jti_unique_002".to_owned();
        let signed2 = sign_descriptor(&signing_key, &next_payload);
        let mut rolled_back_ctx = ctx;
        rolled_back_ctx.now_unix = 1_800_000_005;
        assert_eq!(
            verify_takeover_relay_descriptor(&signed2, &rolled_back_ctx, &mut guard),
            Err(BrowserWorkspaceError::ClockRollback)
        );
    }
}
