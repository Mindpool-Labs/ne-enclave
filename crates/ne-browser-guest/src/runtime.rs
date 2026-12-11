// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Live stream runtime for `ne-browser-guest`:
//! - Null-byte (`\0`) framed `--remote-debugging-pipe` CDP transport (zero TCP `DevTools` port).
//! - NDJSON port `54` (`BROWSER_TOOL_VSOCK_PORT`) canonical [`BrowserToolRequest`] server
//!   serialized with takeover lease transitions and closing on frame overflow.
//! - NDJSON port `53` (`BROWSER_VIEWPORT_VSOCK_PORT`) [`ViewportRelayFrameV2`] server with
//!   generation-scoped, cancellation-safe `Drop` cleanup.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use ne_protocol::browser_tool::{BrowserToolRequest, BrowserToolResponse};
use ne_protocol::browser_workspace::{
    MAX_VIEWPORT_FRAME_BYTES, MAX_VIEWPORT_HEIGHT, MAX_VIEWPORT_WIDTH, ViewportRelayFrameV2,
};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};

use crate::{GuestBrowserSession, ResolvedFillElement};

/// Hard cap on a single NDJSON tool-RPC request line on port `54` (16 MiB, allowing `<= 8 MiB` base64 uploads).
pub const MAX_TOOL_RPC_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Hard cap on a single null-byte delimited CDP JSON-RPC frame over `--remote-debugging-pipe` (4 MiB).
pub const MAX_CDP_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

static NEXT_VIEWPORT_STREAM_GEN: AtomicU64 = AtomicU64::new(1);

/// Shared guest browser state pairing [`GuestBrowserSession`] with the active viewport stream
/// generation so closing an older stream never clears a newer stream's takeover lease.
#[derive(Debug)]
pub struct SharedGuestState {
    session: GuestBrowserSession,
    active_viewport_gen: Option<u64>,
}

impl SharedGuestState {
    /// Wrap a [`GuestBrowserSession`] in a shared generation-tracked container.
    #[must_use]
    pub const fn new(session: GuestBrowserSession) -> Self {
        Self {
            session,
            active_viewport_gen: None,
        }
    }

    /// Borrow the inner [`GuestBrowserSession`].
    #[must_use]
    pub const fn session(&self) -> &GuestBrowserSession {
        &self.session
    }
}

/// Cancellation-safe guard that revokes takeover state on `Drop` ONLY if this stream still owns
/// `active_viewport_gen`.
struct ViewportDisconnectGuard {
    state: Arc<Mutex<SharedGuestState>>,
    stream_gen: u64,
}

impl Drop for ViewportDisconnectGuard {
    fn drop(&mut self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.active_viewport_gen == Some(self.stream_gen) {
            guard.active_viewport_gen = None;
            guard.session.on_viewport_disconnect();
        }
    }
}

/// Null-byte (`\0`) delimited CDP transport over Chromium's inherited `--remote-debugging-pipe`.
///
/// Chromium reads JSON-RPC messages terminated by `\0` from fd 3 and writes responses/events
/// terminated by `\0` to fd 4 — zero TCP port is opened anywhere inside the guest microVM.
#[derive(Debug)]
pub struct CdpPipeTransport<R, W> {
    reader: BufReader<R>,
    writer: W,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> CdpPipeTransport<R, W> {
    /// Wrap a pipe reader (fd 4) and writer (fd 3).
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: BufReader::new(reader),
            writer,
        }
    }

    /// Send one JSON-RPC message terminated by `\0`.
    ///
    /// # Errors
    /// Returns an `io::Error` if serialization exceeds the cap or writing fails.
    pub async fn send_json(&mut self, msg: &serde_json::Value) -> io::Result<()> {
        let bytes = serde_json::to_vec(msg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if bytes.len() > MAX_CDP_MESSAGE_BYTES || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CDP message exceeds cap or contains NUL byte",
            ));
        }
        self.writer.write_all(&bytes).await?;
        self.writer.write_all(&[0u8]).await?;
        self.writer.flush().await
    }

    /// Read the next `\0`-terminated JSON-RPC message from Chromium.
    /// Returns `Ok(None)` on clean EOF.
    ///
    /// # Errors
    /// Returns an `io::Error` if the message exceeds `MAX_CDP_MESSAGE_BYTES` or is invalid JSON.
    pub async fn recv_json(&mut self) -> io::Result<Option<serde_json::Value>> {
        let mut buf = Vec::new();
        let mut limited = (&mut self.reader).take((MAX_CDP_MESSAGE_BYTES as u64) + 1);
        let n = limited.read_until(0u8, &mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        if n > MAX_CDP_MESSAGE_BYTES || buf.last() != Some(&0u8) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CDP message exceeded 4 MiB cap or lacked NUL terminator",
            ));
        }
        buf.pop();
        let val = serde_json::from_slice(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(Some(val))
    }
}

/// Backend executor for validated [`BrowserToolRequest`]s (e.g., Chromium over `CdpPipeTransport`
/// in production, or a deterministic test executor in cross-platform unit tests).
pub trait BrowserToolExecutor: Send + Sync {
    /// Resolve DOM element metadata immediately before `BrowserFill` policy verification.
    fn resolve_fill_element(&self, ref_id: &str) -> Option<ResolvedFillElement>;

    /// Execute an already policy-validated [`BrowserToolRequest`] while the session lock is held
    /// (serialized with takeover lease transitions), receiving the exact validated fill element
    /// when `req` is `BrowserFill`.
    fn execute(
        &self,
        req: &BrowserToolRequest,
        verified_fill_element: Option<&ResolvedFillElement>,
    ) -> BrowserToolResponse;
}

/// Serve canonical NDJSON [`BrowserToolRequest`] / [`BrowserToolResponse`] frames on `vsock` port `54`.
///
/// - Requires a trailing `\n` on every frame and closes the stream immediately on overflow so
///   remainder bytes of an oversized line can never be parsed as a second tool request.
/// - Holds the session lock across policy validation AND execution so a takeover lease cannot
///   interleave between validation and action.
///
/// # Errors
/// Returns an `io::Error` if reading or writing fails or a frame overflows.
pub async fn serve_tool_stream<S, E>(
    stream: S,
    state: Arc<Mutex<SharedGuestState>>,
    executor: Arc<E>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    E: BrowserToolExecutor + ?Sized,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    loop {
        let mut line = String::new();
        let mut limited = (&mut reader).take((MAX_TOOL_RPC_LINE_BYTES as u64) + 1);
        let n = limited.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if n > MAX_TOOL_RPC_LINE_BYTES || !line.ends_with('\n') {
            let err_resp = error_response(
                "FRAME_TOO_LARGE",
                "tool RPC frame exceeded 16 MiB cap or lacked newline delimiter",
            );
            let mut out = serde_json::to_vec(&err_resp)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            out.push(b'\n');
            let _ = write_half.write_all(&out).await;
            let _ = write_half.flush().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "closing tool stream after oversized or unterminated frame",
            ));
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<BrowserToolRequest>(trimmed) {
            Ok(req) => {
                // Serialize fill resolution, lease/policy validation, and execution under the
                // session lock so takeover transitions cannot race with tool execution.
                let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                let resolved_fill = match &req {
                    BrowserToolRequest::BrowserFill { ref_id, .. } => {
                        executor.resolve_fill_element(ref_id)
                    }
                    _ => None,
                };
                match guard.session.validate_and_prepare_tool_request(
                    &req,
                    resolved_fill.as_ref(),
                    unix_now_secs(),
                ) {
                    Ok(()) => executor.execute(&req, resolved_fill.as_ref()),
                    Err(err_resp) => *err_resp,
                }
            }
            Err(e) => error_response(
                "INVALID_REQUEST",
                &format!("invalid browser tool request: {e}"),
            ),
        };
        let mut out = serde_json::to_vec(&resp)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        out.push(b'\n');
        write_half.write_all(&out).await?;
        write_half.flush().await?;
    }
}

/// Serve versioned NDJSON [`ViewportRelayFrameV2`] frames on `vsock` port `53`.
///
/// Assigns this stream a unique monotonic generation and installs a synchronous,
/// cancellation-safe [`ViewportDisconnectGuard`] so:
/// - Aborting or cancelling the task still revokes the active lease.
/// - Closing an older stream never revokes a replacement stream's newer takeover lease.
///
/// # Errors
/// Returns an `io::Error` if reading or validation fails.
pub async fn serve_viewport_stream<S>(
    stream: S,
    state: Arc<Mutex<SharedGuestState>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream_gen = NEXT_VIEWPORT_STREAM_GEN.fetch_add(1, Ordering::Relaxed);
    let _disconnect_guard = ViewportDisconnectGuard {
        state: Arc::clone(&state),
        stream_gen,
    };

    let (read_half, _write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    loop {
        let mut line = String::new();
        let mut limited = (&mut reader).take((MAX_VIEWPORT_FRAME_BYTES as u64) + 1);
        let n = limited.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if n > MAX_VIEWPORT_FRAME_BYTES || !line.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "viewport frame exceeded maximum JSON cap or lacked newline",
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let frame: ViewportRelayFrameV2 = serde_json::from_str(trimmed).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid V2 viewport frame: {e}"),
            )
        })?;
        frame
            .validate(MAX_VIEWPORT_WIDTH, MAX_VIEWPORT_HEIGHT)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("V2 viewport frame validation failed: {e}"),
                )
            })?;
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(frame, ViewportRelayFrameV2::TakeoverStarted { .. }) {
            guard.active_viewport_gen = Some(stream_gen);
        }
        guard
            .session
            .handle_viewport_frame(&frame, unix_now_secs())
            .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;
    }
}

fn error_response(code: &str, message: &str) -> BrowserToolResponse {
    BrowserToolResponse {
        ok: false,
        error_code: Some(code.to_owned()),
        message: Some(message.to_owned()),
        untrusted_page_content: None,
        screenshot_png_b64: None,
        held_capture_id: None,
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ne_protocol::browser_workspace::{
        BrowserInputEventV2, VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
    };

    struct MockExecutor;

    impl BrowserToolExecutor for MockExecutor {
        fn resolve_fill_element(&self, ref_id: &str) -> Option<ResolvedFillElement> {
            if ref_id == "pwd" {
                Some(ResolvedFillElement {
                    input_type: Some("password".to_owned()),
                    autocomplete: Some("current-password".to_owned()),
                })
            } else {
                Some(ResolvedFillElement {
                    input_type: Some("text".to_owned()),
                    autocomplete: None,
                })
            }
        }

        fn execute(
            &self,
            _req: &BrowserToolRequest,
            _verified_fill_element: Option<&ResolvedFillElement>,
        ) -> BrowserToolResponse {
            BrowserToolResponse {
                ok: true,
                error_code: None,
                message: Some("ok".to_owned()),
                untrusted_page_content: None,
                screenshot_png_b64: None,
                held_capture_id: None,
            }
        }
    }

    #[tokio::test]
    async fn cdp_pipe_transport_round_trips_nul_delimited_json() {
        let (client_read, server_write) = tokio::io::duplex(4096);
        let (server_read, client_write) = tokio::io::duplex(4096);

        let mut guest = CdpPipeTransport::new(client_read, client_write);
        let mut chromium = CdpPipeTransport::new(server_read, server_write);

        let req = serde_json::json!({ "id": 1, "method": "Fetch.enable", "params": {} });
        guest.send_json(&req).await.expect("send");
        let received = chromium.recv_json().await.expect("recv").expect("some");
        assert_eq!(received, req);

        let resp = serde_json::json!({ "id": 1, "result": {} });
        chromium.send_json(&resp).await.expect("send resp");
        let got = guest.recv_json().await.expect("recv resp").expect("some");
        assert_eq!(got, resp);
    }

    #[tokio::test]
    async fn tool_stream_enforces_policy_and_password_fill_guard() {
        let state = Arc::new(Mutex::new(SharedGuestState::new(GuestBrowserSession::new(
            vec!["https://itsm.example.gov".to_owned()],
        ))));
        let executor = Arc::new(MockExecutor);
        let (client, server) = tokio::io::duplex(8192);

        let srv = tokio::spawn(serve_tool_stream(server, Arc::clone(&state), executor));

        let (r, mut w) = tokio::io::split(client);
        let mut reader = BufReader::new(r);

        let nav = BrowserToolRequest::BrowserNavigate {
            url: "https://itsm.example.gov/tickets".to_owned(),
        };
        let mut line = serde_json::to_vec(&nav).expect("ser");
        line.push(b'\n');
        w.write_all(&line).await.expect("write");
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await.expect("read");
        let resp: BrowserToolResponse = serde_json::from_str(resp_line.trim()).expect("parse");
        assert!(resp.ok);

        let fill = BrowserToolRequest::BrowserFill {
            ref_id: "pwd".to_owned(),
            value: "secret".to_owned(),
        };
        let mut line2 = serde_json::to_vec(&fill).expect("ser");
        line2.push(b'\n');
        w.write_all(&line2).await.expect("write");
        resp_line.clear();
        reader.read_line(&mut resp_line).await.expect("read");
        let resp2: BrowserToolResponse = serde_json::from_str(resp_line.trim()).expect("parse");
        assert!(!resp2.ok);

        w.shutdown().await.expect("shutdown");
        drop(w);
        drop(reader);
        srv.await.expect("join").expect("clean eof");
    }

    #[tokio::test]
    async fn viewport_stream_generation_guard_protects_replacement_and_cleans_up_on_abort() {
        let state = Arc::new(Mutex::new(SharedGuestState::new(GuestBrowserSession::new(
            vec!["https://itsm.example.gov".to_owned()],
        ))));
        let (client1, server1) = tokio::io::duplex(8192);
        let srv1 = tokio::spawn(serve_viewport_stream(server1, Arc::clone(&state)));

        let (reader1, mut w1) = tokio::io::split(client1);
        let start1 = ViewportRelayFrameV2::TakeoverStarted {
            protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
            takeover_request_id: "req-1".to_owned(),
            exp_unix: unix_now_secs() + 60,
            human_intent_secret: "human-secret-1234567890abcdef".to_owned(),
        };
        let mut line = serde_json::to_vec(&start1).expect("ser");
        line.push(b'\n');
        w1.write_all(&line).await.expect("write");

        let input = ViewportRelayFrameV2::Input {
            protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
            seq: 1,
            event: BrowserInputEventV2::PointerClick {
                x: 100,
                y: 200,
                button: 0,
            },
        };
        let mut line2 = serde_json::to_vec(&input).expect("ser");
        line2.push(b'\n');
        w1.write_all(&line2).await.expect("write");

        // Start a replacement stream (gen 2) before stream 1 closes.
        let (client2, server2) = tokio::io::duplex(8192);
        let srv2 = tokio::spawn(serve_viewport_stream(server2, Arc::clone(&state)));
        let (_r2, mut w2) = tokio::io::split(client2);
        let start2 = ViewportRelayFrameV2::TakeoverStarted {
            protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
            takeover_request_id: "req-2".to_owned(),
            exp_unix: unix_now_secs() + 60,
            human_intent_secret: "human-secret-fedcba0987654321".to_owned(),
        };
        let mut line3 = serde_json::to_vec(&start2).expect("ser");
        line3.push(b'\n');
        w2.write_all(&line3).await.expect("write");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Closing older stream 1 MUST NOT clear stream 2's active takeover lease!
        w1.shutdown().await.expect("shutdown 1");
        drop(w1);
        drop(reader1);
        srv1.await.expect("join 1").expect("clean eof 1");
        assert!(
            state
                .lock()
                .unwrap()
                .session()
                .is_takeover_active_at(unix_now_secs())
        );

        // Aborting active stream 2 MUST synchronously revoke takeover via Drop guard!
        srv2.abort();
        let _ = srv2.await;
        assert!(
            !state
                .lock()
                .unwrap()
                .session()
                .is_takeover_active_at(unix_now_secs())
        );
    }
}
