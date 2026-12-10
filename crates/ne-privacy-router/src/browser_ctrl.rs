// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Live runtime coordinator and Unix-domain control socket (`/run/ne-router/<ws>/ctrl.sock`)
//! for the Wave E1 browser egress gate inside `ne-privacy-router`.
//!
//! `task-runtime` (running as `uid: ne-runtime`) connects over the `0o700`-directory,
//! `SO_PEERCRED`-authenticated UDS to register typed mutation intents, inspect proxy-derived
//! approval summaries, and release or deny exact immutable held requests.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ne_protocol::browser_tool::ReadRouteSchema;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, oneshot};
use tracing::{debug, info, warn};

use crate::browser_gate::{
    BrowserGateError, BrowserMutationGate, HeldMutationRequest, IncomingMutationRequest,
    MAX_HELD_CAPTURE_TTL_SECS, ProxyDerivedApprovalSummary, RegisteredMutationIntent,
};

/// Hard cap on a single NDJSON control-socket request frame (64 KiB).
pub const MAX_CTRL_FRAME_BYTES: usize = 64 * 1024;

/// Maximum concurrent control-socket connections accepted at once.
pub const MAX_CTRL_CONNECTIONS: usize = 16;

/// Per-frame read/write deadline on control-socket connections.
const CTRL_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Decision sent from the control socket handler to the awaiting HTTP proxy task.
#[derive(Debug)]
pub enum CaptureDecision {
    /// Approved once by `task-runtime` after single-use FIDO2 verification; carries
    /// the exact immutable held request buffer.
    Approved(Box<HeldMutationRequest>),
    /// Explicitly denied, cancelled, or expired.
    Denied,
}

/// NDJSON control requests accepted on `/run/ne-router/<ws>/ctrl.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserControlRequest {
    /// Register a typed mutation intent before `browser_submit`, `browser_upload`,
    /// or active takeover auth-route submission.
    RegisterIntent {
        /// Typed intent metadata and 128-bit `intent_secret`.
        intent: RegisteredMutationIntent,
    },
    /// Fetch the proxy-derived Class X approval summary for a held `capture_id`.
    GetApprovalSummary {
        /// Fresh 128-bit capture identifier.
        capture_id: String,
    },
    /// List currently held capture summaries awaiting single-use FIDO2 approval.
    ListPendingCaptures,
    /// Release a held request once after verifying `(capture_id, expected_commitment_v1_hex)`.
    ApproveCapture {
        /// Capture identifier to release.
        capture_id: String,
        /// Expected versioned V1 canonical commitment SHA-256 hex.
        expected_commitment_v1_hex: String,
    },
    /// Explicitly deny and drop a held capture.
    DenyCapture {
        /// Capture identifier to deny.
        capture_id: String,
    },
    /// Cancel a registered mutation intent before it is consumed.
    CancelIntent {
        /// Intent identifier to cancel.
        intent_id: String,
    },
    /// Clear all active intents and drop all held captures (e.g., on takeover teardown).
    ClearAll,
    /// Purge expired intents and held captures.
    PurgeExpired,
}

/// NDJSON control responses returned on `/run/ne-router/<ws>/ctrl.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserControlResponse {
    /// Operation succeeded with no payload.
    Ok,
    /// Operation returned a single proxy-derived approval summary.
    Summary {
        /// Proxy-derived summary.
        summary: ProxyDerivedApprovalSummary,
    },
    /// Operation returned all currently pending proxy-derived summaries.
    PendingCaptures {
        /// Pending summaries.
        captures: Vec<ProxyDerivedApprovalSummary>,
    },
    /// Operation failed closed.
    Error {
        /// Bounded static/safe error description.
        message: String,
    },
}

/// Atomically paired waiter + proxy-derived summary for a live held capture.
#[derive(Debug)]
struct PendingCaptureEntry {
    waiter: oneshot::Sender<CaptureDecision>,
    summary: ProxyDerivedApprovalSummary,
}

/// Shared runtime state connecting `ProxyState` (data plane) and `ctrl.sock` (control plane).
#[derive(Debug)]
pub struct BrowserProxyRuntime {
    read_routes: Vec<ReadRouteSchema>,
    gate: BrowserMutationGate,
    /// Single lock serializing gate capture/clear transitions with waiter & summary publication.
    pending: Mutex<HashMap<String, PendingCaptureEntry>>,
    hold_timeout: Duration,
}

/// Cancellation-safe guard ensuring that if an awaiting HTTP request is aborted mid-`.await`,
/// its held capture and pending waiter/summary entry are atomically removed.
struct CaptureCleanupGuard<'a> {
    runtime: &'a BrowserProxyRuntime,
    capture_id: String,
    disarmed: bool,
}

impl Drop for CaptureCleanupGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let mut pending = self
                .runtime
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            pending.remove(&self.capture_id);
            let _ = self.runtime.gate.deny_capture(&self.capture_id);
        }
    }
}

impl BrowserProxyRuntime {
    /// Construct a new per-workspace browser proxy runtime bound to `(workspace_id, enclave_id)`.
    #[must_use]
    pub fn new(
        workspace_id: impl Into<String>,
        enclave_id: impl Into<String>,
        read_routes: Vec<ReadRouteSchema>,
    ) -> Self {
        Self {
            read_routes,
            gate: BrowserMutationGate::new(workspace_id, enclave_id),
            pending: Mutex::new(HashMap::new()),
            hold_timeout: Duration::from_secs(MAX_HELD_CAPTURE_TTL_SECS),
        }
    }

    /// Override the hold timeout (strictly clamped to `<= MAX_HELD_CAPTURE_TTL_SECS`).
    #[must_use]
    pub fn with_hold_timeout(mut self, timeout: Duration) -> Self {
        let cap = Duration::from_secs(MAX_HELD_CAPTURE_TTL_SECS);
        self.hold_timeout = timeout.min(cap).max(Duration::from_millis(50));
        self
    }

    /// Borrow the workspace's closed read-route policy schemas.
    #[must_use]
    pub fn read_routes(&self) -> &[ReadRouteSchema] {
        &self.read_routes
    }

    /// Borrow the underlying [`BrowserMutationGate`].
    #[must_use]
    pub fn gate(&self) -> &BrowserMutationGate {
        &self.gate
    }

    /// Intercept an outbound mutating request, register a live waiter atomically, and block
    /// until `task-runtime` approves, denies, or the hold TTL (`<= 60s`) expires.
    ///
    /// Cancellation-safe: if the task is dropped while awaiting approval, [`CaptureCleanupGuard`]
    /// removes the held capture and waiter atomically.
    ///
    /// # Errors
    /// Returns [`BrowserGateError`] on silent rejection, invalid request, denial, or timeout.
    pub async fn capture_and_await_release(
        &self,
        req: &IncomingMutationRequest<'_>,
    ) -> Result<HeldMutationRequest, BrowserGateError> {
        // Hold `pending` lock across `intercept_mutation` + waiter insertion so `ClearAll`
        // cannot interleave between capture creation and waiter publication.
        let (capture_id, rx) = {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let summary = self.gate.intercept_mutation(req)?;
            let capture_id = summary.capture_id.clone();
            let (tx, rx) = oneshot::channel();
            pending.insert(
                capture_id.clone(),
                PendingCaptureEntry {
                    waiter: tx,
                    summary,
                },
            );
            (capture_id, rx)
        };

        let mut cleanup = CaptureCleanupGuard {
            runtime: self,
            capture_id: capture_id.clone(),
            disarmed: false,
        };

        let decision = tokio::time::timeout(self.hold_timeout, rx).await;

        match decision {
            Ok(Ok(CaptureDecision::Approved(held))) => {
                // Approved entry was already removed atomically by ApproveCapture.
                cleanup.disarmed = true;
                Ok(*held)
            }
            Ok(Ok(CaptureDecision::Denied) | Err(_)) => Err(
                BrowserGateError::CaptureReleaseDenied("held mutation denied or cancelled"),
            ),
            Err(_) => Err(BrowserGateError::CaptureReleaseDenied(
                "held mutation timed out awaiting approval",
            )),
        }
    }

    /// Execute one control-socket request against this runtime.
    #[must_use]
    pub fn handle_control_request(&self, req: BrowserControlRequest) -> BrowserControlResponse {
        let now = unix_now_secs();
        match req {
            BrowserControlRequest::RegisterIntent { intent } => {
                match self.gate.register_intent(intent, now) {
                    Ok(()) => BrowserControlResponse::Ok,
                    Err(e) => BrowserControlResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            BrowserControlRequest::GetApprovalSummary { capture_id } => self
                .gate
                .get_approval_summary(&capture_id, now)
                .map_or_else(
                    || BrowserControlResponse::Error {
                        message: "capture_id not found or expired".to_owned(),
                    },
                    |summary| BrowserControlResponse::Summary { summary },
                ),
            BrowserControlRequest::ListPendingCaptures => {
                let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                Self::purge_expired_locked(&self.gate, &mut pending, now);
                let captures = pending.values().map(|e| e.summary.clone()).collect();
                BrowserControlResponse::PendingCaptures { captures }
            }
            BrowserControlRequest::ApproveCapture {
                capture_id,
                expected_commitment_v1_hex,
            } => {
                let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                let held = match self.gate.release_held_request(
                    &capture_id,
                    &expected_commitment_v1_hex,
                    now,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        return BrowserControlResponse::Error {
                            message: e.to_string(),
                        };
                    }
                };
                match pending.remove(&capture_id) {
                    Some(entry) => {
                        if entry
                            .waiter
                            .send(CaptureDecision::Approved(Box::new(held)))
                            .is_ok()
                        {
                            BrowserControlResponse::Ok
                        } else {
                            BrowserControlResponse::Error {
                                message: "awaiting proxy request disconnected before release"
                                    .to_owned(),
                            }
                        }
                    }
                    None => BrowserControlResponse::Error {
                        message: "no live proxy request awaiting capture".to_owned(),
                    },
                }
            }
            BrowserControlRequest::DenyCapture { capture_id } => {
                let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                let removed_gate = self.gate.deny_capture(&capture_id);
                let removed_entry = pending.remove(&capture_id);
                if let Some(entry) = removed_entry {
                    let _ = entry.waiter.send(CaptureDecision::Denied);
                    BrowserControlResponse::Ok
                } else if removed_gate {
                    BrowserControlResponse::Ok
                } else {
                    BrowserControlResponse::Error {
                        message: "capture_id not found".to_owned(),
                    }
                }
            }
            BrowserControlRequest::CancelIntent { intent_id } => {
                if self.gate.cancel_intent(&intent_id) {
                    BrowserControlResponse::Ok
                } else {
                    BrowserControlResponse::Error {
                        message: "intent_id not found".to_owned(),
                    }
                }
            }
            BrowserControlRequest::ClearAll => {
                let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                self.gate.clear_all();
                for (_, entry) in pending.drain() {
                    let _ = entry.waiter.send(CaptureDecision::Denied);
                }
                BrowserControlResponse::Ok
            }
            BrowserControlRequest::PurgeExpired => {
                let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                Self::purge_expired_locked(&self.gate, &mut pending, now);
                BrowserControlResponse::Ok
            }
        }
    }

    fn purge_expired_locked(
        gate: &BrowserMutationGate,
        pending: &mut HashMap<String, PendingCaptureEntry>,
        now_unix: u64,
    ) {
        let expired = gate.purge_expired(now_unix);
        for id in expired {
            if let Some(entry) = pending.remove(&id) {
                let _ = entry.waiter.send(CaptureDecision::Denied);
            }
        }
    }
}

/// Bound Unix-domain control socket server for `/run/ne-router/<ws>/ctrl.sock`.
#[derive(Debug)]
pub struct BrowserControlServer {
    listener: UnixListener,
    path: PathBuf,
    expected_uid: u32,
}

impl BrowserControlServer {
    /// Bind the browser control socket at `path`, strictly enforcing `expected_uid` via
    /// `SO_PEERCRED` in all modes (never world-writable).
    ///
    /// Verifies that the parent directory is not a symlink and has private (`0o700`,
    /// zero group/world permissions) ownership before binding.
    ///
    /// # Errors
    /// Returns an `io::Error` if the parent directory is unsafe or binding fails.
    pub async fn bind(path: impl AsRef<Path>, expected_uid: u32) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "browser control socket requires an explicit private parent directory",
            ));
        };

        if parent.exists() {
            let meta = tokio::fs::symlink_metadata(parent).await?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "browser control socket parent must be a real directory, not a symlink",
                ));
            }
            if meta.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "browser control socket parent directory must not grant group/world permissions (expected 0o700)",
                ));
            }
        } else {
            tokio::fs::create_dir_all(parent).await?;
            tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await?;
        }

        // Reject symlink at the socket path itself.
        if let Ok(meta) = tokio::fs::symlink_metadata(&path).await {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "refusing to remove symlink at browser control socket path",
                ));
            }
            tokio::fs::remove_file(&path).await?;
        }

        let listener = UnixListener::bind(&path)?;
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await?;
        info!(
            socket = %path.display(),
            expected_uid,
            "browser egress control socket bound (0o600)"
        );
        Ok(Self {
            listener,
            path,
            expected_uid,
        })
    }

    /// Return the bound socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serve NDJSON control requests with bounded concurrency ([`MAX_CTRL_CONNECTIONS`])
    /// and per-frame I/O deadlines.
    ///
    /// # Errors
    /// Returns a fatal `accept(2)` error if the listener breaks.
    pub async fn serve(self, runtime: Arc<BrowserProxyRuntime>) -> io::Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_CTRL_CONNECTIONS));
        loop {
            let (stream, _) = self.listener.accept().await?;
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                warn!("browser control socket connection limit reached; dropping peer");
                drop(stream);
                continue;
            };
            let runtime = Arc::clone(&runtime);
            let expected_uid = self.expected_uid;
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = handle_ctrl_connection(stream, expected_uid, runtime).await
                    && !matches!(
                        e.kind(),
                        ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe | ErrorKind::TimedOut
                    )
                {
                    warn!(error = %e, "browser control connection ended with error");
                }
            });
        }
    }
}

async fn handle_ctrl_connection(
    stream: UnixStream,
    expected_uid: u32,
    runtime: Arc<BrowserProxyRuntime>,
) -> io::Result<()> {
    let peer = stream.peer_cred()?;
    if peer.uid() != expected_uid {
        warn!(
            peer_uid = peer.uid(),
            expected_uid, "rejecting unauthorized peer on browser control socket"
        );
        let mut stream = stream;
        let _ = tokio::time::timeout(
            CTRL_IO_TIMEOUT,
            write_response(
                &mut stream,
                &BrowserControlResponse::Error {
                    message: "unauthorized peer uid".to_owned(),
                },
            ),
        )
        .await;
        return Ok(());
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    loop {
        let mut line = String::new();
        let mut limited = (&mut reader).take((MAX_CTRL_FRAME_BYTES as u64) + 1);
        let n = match tokio::time::timeout(CTRL_IO_TIMEOUT, limited.read_line(&mut line)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "control socket read timed out",
                ));
            }
        };
        if n == 0 {
            debug!("browser control peer closed connection");
            return Ok(());
        }
        if n > MAX_CTRL_FRAME_BYTES || !line.ends_with('\n') {
            let _ = tokio::time::timeout(
                CTRL_IO_TIMEOUT,
                write_response(
                    &mut write_half,
                    &BrowserControlResponse::Error {
                        message: "control frame exceeded 64 KiB cap or lacked newline".to_owned(),
                    },
                ),
            )
            .await;
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<BrowserControlRequest>(trimmed) {
            Ok(req) => runtime.handle_control_request(req),
            Err(e) => BrowserControlResponse::Error {
                message: format!("invalid control request: {e}"),
            },
        };
        match tokio::time::timeout(CTRL_IO_TIMEOUT, write_response(&mut write_half, &resp)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "control socket write timed out",
                ));
            }
        }
    }
}

async fn write_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &BrowserControlResponse,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(resp)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
