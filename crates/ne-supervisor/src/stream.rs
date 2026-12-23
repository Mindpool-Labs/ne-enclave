// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Streaming supervisor operations over the host-side vsock UDS.
//!
//! Three pieces live here:
//!
//! * [`vsock_connect`] performs Firecracker's host-initiated handshake:
//!   send `CONNECT <guest_port>\n`, then accept only `OK <host_port>\n`
//!   within a bounded time.
//! * [`run_command_stream`] relays a guest
//!   [`GuestRequest::RunCommandStream`] as NDJSON [`SupervisorStreamEvent`]
//!   lines to the IPC client.
//! * [`relay_vsock_channel`] relays raw bytes between the IPC client
//!   ([`VsockChannelFrame`] lines) and a guest vsock port.
//!
//! Every wait in both relays is bounded by [`StreamLimits`]: a stalled
//! client or guest cannot hold a stream, its sockets, or its admission
//! permit past the configured deadlines.
//!
//! The code only needs a Unix socket that speaks the Firecracker handshake,
//! so it builds on every platform and its tests run against a mock vsock
//! peer on macOS and Linux.

use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ne_protocol::browser_workspace::{
    MAX_VIEWPORT_HEIGHT, MAX_VIEWPORT_WIDTH, VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
    ViewportRelayFrameV2,
};
use ne_protocol::guest::{
    GuestErrorKind, GuestRequest, GuestStreamEvent, MAX_STREAM_CHUNK_BYTES,
    MAX_STREAM_CHUNK_EVENTS, MAX_STREAM_LINE_BYTES, MAX_STREAM_OUTPUT_BYTES, MAX_VSOCK_FRAME_BYTES,
    decode_bounded_chunk,
};
use ne_protocol::supervisor::{
    RunCommandRequest, SupervisorErrorKind, SupervisorStreamEvent, VsockChannelFrame,
};
use serde::Serialize;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::command::ActiveTakeoverLease;
use crate::util::read_capped_line;

/// Bound on the Firecracker `OK <host_port>` handshake reply.
pub const VSOCK_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest handshake reply line accepted. `OK 4294967295\n` is 14 bytes.
const MAX_HANDSHAKE_LINE_BYTES: u64 = 64;

/// Host-side grace past the guest timeout, so the guest's typed `Timeout`
/// event normally arrives before the host deadline fires.
const HOST_TIMEOUT_GRACE_MS: u64 = 2_000;

/// [`MAX_STREAM_LINE_BYTES`] as the `u64` that [`read_capped_line`] takes.
const MAX_LINE: u64 = MAX_STREAM_LINE_BYTES as u64;

/// Admission and time bounds for streaming operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// Most streaming operations open at once on this host.
    pub max_open: usize,
    /// Most streaming operations open at once on one workspace.
    pub max_open_per_workspace: usize,
    /// Longest time one channel frame may take to arrive after its first
    /// byte, and longest time one write to the client or the guest may take.
    pub frame_timeout: Duration,
    /// A channel with no complete frame in either direction for this long
    /// closes with a `Timeout` error.
    pub channel_idle_timeout: Duration,
    /// Absolute channel lifetime. The channel closes with a `Timeout` error
    /// when it expires.
    pub channel_lifetime: Duration,
    /// Bound on the last notification sent to the client after a stream or
    /// channel has ended.
    pub notify_timeout: Duration,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_open: 128,
            max_open_per_workspace: 16,
            frame_timeout: Duration::from_secs(30),
            channel_idle_timeout: Duration::from_secs(300),
            channel_lifetime: Duration::from_secs(3_600),
            notify_timeout: Duration::from_secs(5),
        }
    }
}

/// Failure to open a host-to-guest vsock connection.
#[derive(Debug, thiserror::Error)]
pub enum VsockConnectError {
    /// IO failure on the vsock UDS.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// The handshake reply was not `OK <host_port>`.
    #[error("vsock CONNECT rejected: {0}")]
    Rejected(String),
    /// No handshake reply arrived within the bound.
    #[error("vsock handshake exceeded {0}ms")]
    Timeout(u64),
}

impl VsockConnectError {
    /// The supervisor error kind this failure maps to.
    #[must_use]
    pub fn kind(&self) -> SupervisorErrorKind {
        match self {
            Self::Timeout(_) => SupervisorErrorKind::Timeout,
            Self::Io(_) | Self::Rejected(_) => SupervisorErrorKind::GuestUnreachable,
        }
    }
}

/// An open host-to-guest vsock connection after a successful handshake.
///
/// `reader` keeps any guest bytes that arrived right after the handshake
/// line, so none are lost.
#[derive(Debug)]
pub struct VsockConnection {
    /// Buffered read half.
    pub reader: BufReader<OwnedReadHalf>,
    /// Write half.
    pub writer: OwnedWriteHalf,
    /// Host-side port from the `OK <host_port>` reply.
    pub host_port: u32,
}

/// Parse a Firecracker handshake reply. Accepts exactly `OK <u32>\n`.
fn parse_ok_line(line: &str) -> Option<u32> {
    let port = line.strip_suffix('\n')?.strip_prefix("OK ")?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse().ok()
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Connect to `uds` and perform the `CONNECT <guest_port>` handshake.
///
/// # Errors
/// [`VsockConnectError`] on IO failure, a reply other than
/// `OK <host_port>\n`, or no reply within `handshake_timeout`.
pub async fn vsock_connect(
    uds: &Path,
    guest_port: u32,
    handshake_timeout: Duration,
) -> Result<VsockConnection, VsockConnectError> {
    let work = async {
        let stream = UnixStream::connect(uds).await?;
        let (rd, mut writer) = stream.into_split();
        let mut reader = BufReader::new(rd);
        writer
            .write_all(format!("CONNECT {guest_port}\n").as_bytes())
            .await?;
        writer.flush().await?;

        let mut line = String::new();
        match read_capped_line(&mut reader, &mut line, MAX_HANDSHAKE_LINE_BYTES).await {
            Ok(0) => {
                return Err(VsockConnectError::Rejected(
                    "connection closed during handshake".to_string(),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(VsockConnectError::Rejected(
                    "malformed or oversized handshake reply".to_string(),
                ));
            }
            Err(e) => return Err(VsockConnectError::Io(e)),
        }
        let host_port = parse_ok_line(&line)
            .ok_or_else(|| VsockConnectError::Rejected(line.trim_end().to_string()))?;
        Ok(VsockConnection {
            reader,
            writer,
            host_port,
        })
    };
    tokio::time::timeout(handshake_timeout, work)
        .await
        .unwrap_or_else(|_| Err(VsockConnectError::Timeout(millis(handshake_timeout))))
}

/// Encode one NDJSON line.
fn encode_line<T: Serialize>(value: &T) -> std::io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Write one NDJSON line and flush it.
pub(crate) async fn write_line<W, T>(wr: &mut W, value: &T) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + Send,
    T: Serialize + Sync,
{
    let bytes = encode_line(value)?;
    wr.write_all(&bytes).await?;
    wr.flush().await
}

/// Write one NDJSON line within `limit`.
///
/// # Errors
/// The write error, or [`std::io::ErrorKind::TimedOut`] when `limit` passes
/// first.
pub(crate) async fn write_line_within<W, T>(
    wr: &mut W,
    value: &T,
    limit: Duration,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + Send,
    T: Serialize + Sync,
{
    tokio::time::timeout(limit, write_line(wr, value))
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("client write exceeded {}ms", millis(limit)),
            ))
        })
}

/// How a streamed command ended, for the audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecStreamEnd {
    /// The command exited and `Completed` reached the client.
    Completed {
        /// Process exit code.
        exit_code: i32,
        /// Guest-reported duration.
        elapsed_ms: u64,
        /// Whether the guest dropped output past its cap.
        truncated: bool,
    },
    /// The stream failed. An `Error` event was sent to the client unless
    /// the client stopped reading.
    Failed {
        /// Error classifier.
        kind: SupervisorErrorKind,
        /// Error message.
        message: String,
        /// `"host"` when the supervisor deadline fired, `"guest"` when the
        /// guest reported a timeout, `None` otherwise.
        timeout_origin: Option<&'static str>,
    },
    /// The IPC client went away before the end. The guest connection was
    /// dropped, which makes the guest kill the command.
    ClientCancelled,
}

/// Summary of one streamed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStreamOutcome {
    /// How the stream ended.
    pub end: ExecStreamEnd,
    /// Raw stdout bytes relayed to the client.
    pub stdout_bytes: u64,
    /// Raw stderr bytes relayed to the client.
    pub stderr_bytes: u64,
}

/// Map a guest error classifier to the supervisor classifier, as the unary
/// `RunCommand` path does.
fn map_guest_kind(kind: GuestErrorKind) -> SupervisorErrorKind {
    match kind {
        GuestErrorKind::Timeout => SupervisorErrorKind::Timeout,
        GuestErrorKind::InvalidRequest => SupervisorErrorKind::InvalidRequest,
        GuestErrorKind::CommandFailed => SupervisorErrorKind::LaunchFailed,
        _ => SupervisorErrorKind::Internal,
    }
}

/// A stream failure, before it is reported.
#[derive(Debug)]
struct Failure {
    kind: SupervisorErrorKind,
    message: String,
    timeout_origin: Option<&'static str>,
}

impl Failure {
    fn protocol(message: String) -> Self {
        Self {
            kind: SupervisorErrorKind::GuestProtocolError,
            message,
            timeout_origin: None,
        }
    }

    fn into_end(self) -> ExecStreamEnd {
        ExecStreamEnd::Failed {
            kind: self.kind,
            message: self.message,
            timeout_origin: self.timeout_origin,
        }
    }
}

/// How the exec relay stopped.
#[derive(Debug)]
enum Ending {
    /// Final. Nothing more goes to the client.
    Done(ExecStreamEnd),
    /// Report this failure to the client after the guest connection closes.
    Notify(Failure),
    /// Record this failure only. A write to the client is stuck or partly
    /// done, so another line cannot follow it.
    Silent(Failure),
}

/// Result of one bounded, cancellable step of the exec relay.
enum Guarded<T> {
    /// The step finished.
    Done(T),
    /// The client closed its connection or sent a byte.
    Cancelled,
    /// The host deadline passed.
    Expired,
}

/// Run `work` until it finishes, the client cancels, or `deadline` passes.
///
/// The deadline is polled first, so a busy peer cannot starve it.
async fn guarded<C, F>(client_rd: &mut C, deadline: Instant, work: F) -> Guarded<F::Output>
where
    C: AsyncRead + Unpin,
    F: Future,
{
    let mut probe = [0u8; 1];
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => Guarded::Expired,
        _ = client_rd.read(&mut probe) => Guarded::Cancelled,
        out = work => Guarded::Done(out),
    }
}

/// Relay one streamed command from the open guest connection `conn` to the
/// IPC client.
///
/// `client_rd` is the IPC read half. The client sends nothing after the
/// request, so end-of-file or any byte on it cancels the stream.
///
/// The guest timeout is `req.timeout_ms` clamped to the supervisor ceiling
/// (`0` becomes the ceiling). The host deadline adds a short grace on top
/// and covers every step: the request write, each guest read, and each
/// client write. When the stream ends, the guest connection closes first,
/// which makes the guest kill the command; only then is a terminal `Error`
/// sent, within [`StreamLimits::notify_timeout`].
///
/// Every guest line is bounded by [`MAX_STREAM_LINE_BYTES`] and every chunk
/// by [`MAX_STREAM_CHUNK_BYTES`]. A chunk must not be empty, each pipe may
/// carry at most [`MAX_STREAM_OUTPUT_BYTES`], a stream may carry at most
/// [`MAX_STREAM_CHUNK_EVENTS`] chunks, and `seq` must start at 1 and
/// increase by one. Any violation ends the stream with `GuestProtocolError`.
pub async fn run_command_stream<C, W>(
    conn: VsockConnection,
    req: &RunCommandRequest,
    client_rd: &mut C,
    client_wr: &mut W,
    limits: &StreamLimits,
) -> ExecStreamOutcome
where
    C: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut outcome = ExecStreamOutcome {
        end: ExecStreamEnd::ClientCancelled,
        stdout_bytes: 0,
        stderr_bytes: 0,
    };
    // `relay_exec` owns `conn`, so the guest connection is closed when it
    // returns.
    let ending = relay_exec(conn, req, client_rd, client_wr, &mut outcome).await;
    outcome.end = match ending {
        Ending::Done(end) => end,
        Ending::Notify(failure) => {
            let event = SupervisorStreamEvent::Error {
                kind: failure.kind,
                message: failure.message.clone(),
            };
            let _ = write_line_within(client_wr, &event, limits.notify_timeout).await;
            failure.into_end()
        }
        Ending::Silent(failure) => failure.into_end(),
    };
    outcome
}

async fn relay_exec<C, W>(
    mut conn: VsockConnection,
    req: &RunCommandRequest,
    client_rd: &mut C,
    client_wr: &mut W,
    outcome: &mut ExecStreamOutcome,
) -> Ending
where
    C: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let timeout_ms =
        crate::util::clamp_timeout_ms(req.timeout_ms, *crate::util::MAX_EXEC_TIMEOUT_MS);
    let deadline =
        Instant::now() + Duration::from_millis(u64::from(timeout_ms) + HOST_TIMEOUT_GRACE_MS);
    let expired = || Failure {
        kind: SupervisorErrorKind::Timeout,
        message: format!("command stream exceeded {timeout_ms}ms"),
        timeout_origin: Some("host"),
    };

    let guest_req = GuestRequest::RunCommandStream(ne_protocol::guest::RunCommandRequest {
        command: req.command.clone(),
        args: req.args.clone(),
        timeout_ms,
    });
    match guarded(
        client_rd,
        deadline,
        write_line(&mut conn.writer, &guest_req),
    )
    .await
    {
        Guarded::Done(Ok(())) => {}
        Guarded::Done(Err(e)) => {
            return Ending::Notify(Failure {
                kind: SupervisorErrorKind::GuestUnreachable,
                message: format!("send to guest failed: {e}"),
                timeout_origin: None,
            });
        }
        Guarded::Cancelled => return Ending::Done(ExecStreamEnd::ClientCancelled),
        Guarded::Expired => return Ending::Notify(expired()),
    }

    let mut budget = OutputBudget::default();
    let mut line = String::new();
    loop {
        line.clear();
        let read = match guarded(
            client_rd,
            deadline,
            read_capped_line(&mut conn.reader, &mut line, MAX_LINE),
        )
        .await
        {
            Guarded::Done(read) => read,
            Guarded::Cancelled => return Ending::Done(ExecStreamEnd::ClientCancelled),
            Guarded::Expired => return Ending::Notify(expired()),
        };
        let event = match read {
            Ok(0) => Err("guest closed the stream before a terminal event".to_string()),
            Ok(_) => serde_json::from_str::<GuestStreamEvent>(line.trim_end())
                .map_err(|e| format!("malformed guest stream event: {e}")),
            Err(e) => Err(format!("guest stream read failed: {e}")),
        };
        let checked = event.and_then(|event| {
            budget.admit(&event)?;
            to_relay(event, &req.workspace_id)
        });
        let (relay, terminal_end) = match checked {
            Ok(relay) => relay,
            Err(message) => return Ending::Notify(Failure::protocol(message)),
        };
        outcome.stdout_bytes = budget.stdout_bytes;
        outcome.stderr_bytes = budget.stderr_bytes;

        match guarded(client_rd, deadline, write_line(client_wr, &relay)).await {
            Guarded::Done(Ok(())) => {}
            Guarded::Done(Err(_)) | Guarded::Cancelled => {
                return Ending::Done(ExecStreamEnd::ClientCancelled);
            }
            Guarded::Expired => return Ending::Silent(expired()),
        }
        if let Some(end) = terminal_end {
            return Ending::Done(end);
        }
    }
}

/// Host-side accounting of what the guest streamed. The supervisor does not
/// trust the guest to keep its own output budget.
#[derive(Debug, Default)]
struct OutputBudget {
    expected_seq: u64,
    chunk_events: u64,
    stdout_bytes: u64,
    stderr_bytes: u64,
}

impl OutputBudget {
    /// Check one guest event against the stream contract and count it.
    fn admit(&mut self, event: &GuestStreamEvent) -> Result<(), String> {
        if let Some(seq) = event.seq() {
            let expected = self.expected_seq + 1;
            if seq != expected {
                return Err(format!(
                    "guest stream seq {seq} out of order; expected {expected}"
                ));
            }
            self.expected_seq = expected;
        }
        let (data_b64, sent, pipe) = match event {
            GuestStreamEvent::Stdout { data_b64, .. } => {
                (data_b64, &mut self.stdout_bytes, "stdout")
            }
            GuestStreamEvent::Stderr { data_b64, .. } => {
                (data_b64, &mut self.stderr_bytes, "stderr")
            }
            _ => return Ok(()),
        };
        let len = decode_bounded_chunk(data_b64, MAX_STREAM_CHUNK_BYTES)
            .map_err(|e| format!("guest stream chunk rejected: {e}"))?
            .len() as u64;
        if len == 0 {
            return Err(format!("guest sent an empty {pipe} chunk"));
        }
        if *sent + len > MAX_STREAM_OUTPUT_BYTES {
            return Err(format!(
                "guest exceeded the {MAX_STREAM_OUTPUT_BYTES}-byte {pipe} budget"
            ));
        }
        self.chunk_events += 1;
        if self.chunk_events > MAX_STREAM_CHUNK_EVENTS {
            return Err(format!(
                "guest exceeded the {MAX_STREAM_CHUNK_EVENTS}-chunk stream budget"
            ));
        }
        *sent += len;
        Ok(())
    }
}

/// Map an admitted guest event to the client event and, for a terminal
/// event, the matching end.
fn to_relay(
    event: GuestStreamEvent,
    workspace_id: &str,
) -> Result<(SupervisorStreamEvent, Option<ExecStreamEnd>), String> {
    Ok(match event {
        GuestStreamEvent::Stdout { seq, data_b64 } => {
            (SupervisorStreamEvent::Stdout { seq, data_b64 }, None)
        }
        GuestStreamEvent::Stderr { seq, data_b64 } => {
            (SupervisorStreamEvent::Stderr { seq, data_b64 }, None)
        }
        GuestStreamEvent::Completed {
            seq,
            exit_code,
            elapsed_ms,
            truncated,
        } => (
            SupervisorStreamEvent::Completed {
                seq,
                workspace_id: workspace_id.to_string(),
                exit_code,
                elapsed_ms,
                truncated,
            },
            Some(ExecStreamEnd::Completed {
                exit_code,
                elapsed_ms,
                truncated,
            }),
        ),
        GuestStreamEvent::Error { kind, message } => {
            let mapped = map_guest_kind(kind);
            let origin = matches!(kind, GuestErrorKind::Timeout).then_some("guest");
            (
                SupervisorStreamEvent::Error {
                    kind: mapped,
                    message: message.clone(),
                },
                Some(ExecStreamEnd::Failed {
                    kind: mapped,
                    message,
                    timeout_origin: origin,
                }),
            )
        }
        other => return Err(format!("unexpected guest stream event: {other:?}")),
    })
}

/// Summary of one raw vsock channel, for the audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelOutcome {
    /// Why the channel closed.
    pub reason: String,
    /// Set when the supervisor tore the channel down fail-closed.
    pub error: Option<SupervisorErrorKind>,
    /// Raw bytes written to the guest.
    pub bytes_to_guest: u64,
    /// Raw bytes read from the guest.
    pub bytes_from_guest: u64,
}

/// How the client-to-guest direction ended.
enum ClientEnd {
    LeaseLost,
    /// The client closed its connection.
    Eof,
    /// The client sent `Closed`.
    Closed,
    /// The client broke the frame contract.
    Violation(String),
    /// A started client frame did not complete within the frame timeout.
    FrameTimeout,
    /// Reading from the client failed.
    ReadFailed(std::io::Error),
    /// Writing to the guest failed or did not finish within the frame
    /// timeout.
    GuestWriteFailed(std::io::Error),
}

/// How the guest-to-client direction ended.
enum GuestEnd {
    /// The guest closed its side.
    Closed,
    /// Reading from the guest failed.
    ReadFailed(std::io::Error),
    /// Writing to the client failed.
    ClientGone,
    /// The client did not accept a frame within the frame timeout.
    ClientStalled,
}

/// Why the channel stopped.
enum ChannelEnd {
    Client(ClientEnd),
    Guest(GuestEnd),
    Idle,
    Lifetime,
}

/// Milliseconds since `start`, for the shared idle clock.
fn elapsed_ms(start: Instant) -> u64 {
    millis(start.elapsed())
}

fn lease_remaining(exp_unix: u64, now: std::time::SystemTime) -> Option<Duration> {
    let elapsed = now.duration_since(std::time::UNIX_EPOCH).ok()?;
    Duration::from_secs(exp_unix)
        .checked_sub(elapsed)
        .filter(|d| !d.is_zero())
}

struct ViewportLease<'a> {
    bound: &'a ActiveTakeoverLease,
    receiver: watch::Receiver<Option<ActiveTakeoverLease>>,
    deadline: Instant,
    partial_line: AtomicBool,
}

impl ViewportLease<'_> {
    fn valid(&self, current: &Option<ActiveTakeoverLease>) -> bool {
        // Never acknowledge changes here. Even a revoke followed by an identical
        // replacement ends this session. A closed registry cannot authorize input.
        current.as_ref() == Some(self.bound)
            && matches!(self.receiver.has_changed(), Ok(false))
            && lease_remaining(self.bound.exp_unix, std::time::SystemTime::now()).is_some()
            && Instant::now() < self.deadline
    }

    fn has_partial_line(&self) -> bool {
        self.partial_line.load(Ordering::Relaxed)
    }

    async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        bytes: &[u8],
    ) -> Result<(), ClientEnd> {
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let written = std::future::poll_fn(|cx| {
                // Serialize each nonblocking dispatch with registry updates. Drop
                // the read guard on Pending and check again on every retry.
                let current = self.receiver.borrow();
                if !self.valid(&current) {
                    return std::task::Poll::Ready(Err(ClientEnd::LeaseLost));
                }
                std::pin::Pin::new(&mut *writer)
                    .poll_write(cx, remaining)
                    .map_err(ClientEnd::GuestWriteFailed)
            })
            .await?;
            if written == 0 {
                return Err(ClientEnd::GuestWriteFailed(
                    std::io::ErrorKind::WriteZero.into(),
                ));
            }
            let Some(next) = remaining.get(written..) else {
                return Err(ClientEnd::GuestWriteFailed(
                    std::io::ErrorKind::InvalidData.into(),
                ));
            };
            remaining = next;
            self.partial_line
                .store(!remaining.is_empty(), Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Host-enforced V2 viewport relay on port `53`, strictly pinned to one verified
/// [`ActiveTakeoverLease`] `(unit_id, jti, exp_unix)`.
///
/// - Injects `TakeoverStarted` (carrying `bound_lease.human_intent_secret`) once on open.
/// - Parses and validates V2 frames in BOTH directions:
///   - Relay -> Guest permits ONLY `Input` and `Heartbeat` (rejecting V1 frames, `ViewportChunk`,
///     and dropping relay-forged `TakeoverStarted`/`TakeoverEnded`).
///   - Guest -> Relay parses bounded NDJSON lines and permits ONLY `ViewportChunk` and `Heartbeat`.
/// - On lease expiry (`bound_lease.exp_unix`), revocation, or replacement by a different `jti`,
///   injects `TakeoverEnded` into the guest and immediately closes BOTH directions.
pub async fn relay_viewport_v2_channel<C, W>(
    conn: VsockConnection,
    client_rd: &mut C,
    client_wr: &mut W,
    limits: &StreamLimits,
    bound_lease: ActiveTakeoverLease,
    mut lease_rx: watch::Receiver<Option<ActiveTakeoverLease>>,
) -> ChannelOutcome
where
    C: AsyncBufRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let VsockConnection {
        reader: mut guest_rd,
        writer: mut guest_wr,
        ..
    } = conn;
    let start = Instant::now();
    let frame_timeout = limits.frame_timeout;
    let last_activity_ms = AtomicU64::new(0);
    let bytes_to_guest = AtomicU64::new(0);
    let bytes_from_guest = AtomicU64::new(0);

    let deadline = lease_remaining(bound_lease.exp_unix, std::time::SystemTime::now())
        .and_then(|remaining| start.checked_add(remaining));
    let Some(deadline) = deadline else {
        return ChannelOutcome {
            reason: "expired or invalid takeover deadline".to_owned(),
            error: Some(SupervisorErrorKind::Unauthorized),
            bytes_to_guest: 0,
            bytes_from_guest: 0,
        };
    };
    let lease = ViewportLease {
        bound: &bound_lease,
        receiver: lease_rx.clone(),
        deadline,
        partial_line: AtomicBool::new(false),
    };

    let start_frame = ViewportRelayFrameV2::TakeoverStarted {
        protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
        takeover_request_id: bound_lease.takeover_request_id.clone(),
        exp_unix: bound_lease.exp_unix,
        human_intent_secret: bound_lease.human_intent_secret.clone(),
    };
    let opened = async {
        let encoded = encode_line(&start_frame).map_err(ClientEnd::GuestWriteFailed)?;
        lease.write(&mut guest_wr, &encoded).await?;
        bytes_to_guest.fetch_add(encoded.len() as u64, Ordering::Relaxed);
        Ok::<_, ClientEnd>(())
    };
    let open_result = tokio::select! {
        _ = lease_rx.changed() => Err(ClientEnd::LeaseLost),
        () = tokio::time::sleep_until(deadline) => Err(ClientEnd::LeaseLost),
        result = tokio::time::timeout(frame_timeout, opened) => result.unwrap_or(Err(ClientEnd::FrameTimeout)),
    };
    if let Err(error) = open_result {
        let (kind, reason) = if matches!(error, ClientEnd::LeaseLost) {
            (SupervisorErrorKind::Unauthorized, "inactive takeover lease")
        } else {
            (
                SupervisorErrorKind::GuestUnreachable,
                "failed to inject TakeoverStarted into guest",
            )
        };
        return ChannelOutcome {
            reason: reason.to_owned(),
            error: Some(kind),
            bytes_to_guest: 0,
            bytes_from_guest: 0,
        };
    }

    let end = {
        let to_guest = async {
            let mut line = String::new();
            loop {
                match client_rd.fill_buf().await {
                    Ok([]) => return ClientEnd::Eof,
                    Ok(_) => {}
                    Err(e) => return ClientEnd::ReadFailed(e),
                }
                line.clear();
                let read = tokio::time::timeout(
                    frame_timeout,
                    read_capped_line(client_rd, &mut line, MAX_LINE),
                )
                .await;
                match read {
                    Err(_) => return ClientEnd::FrameTimeout,
                    Ok(Ok(0)) => return ClientEnd::Eof,
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
                        return ClientEnd::Violation(format!(
                            "client frame exceeds the {MAX_STREAM_LINE_BYTES}-byte line bound"
                        ));
                    }
                    Ok(Err(e)) => return ClientEnd::ReadFailed(e),
                }
                let frame = match serde_json::from_str::<VsockChannelFrame>(line.trim_end()) {
                    Ok(frame) => frame,
                    Err(e) => return ClientEnd::Violation(format!("malformed client frame: {e}")),
                };
                match frame {
                    VsockChannelFrame::Data { .. } => {
                        let data = match frame.decode_data() {
                            Ok(Some(data)) if !data.is_empty() => data,
                            Ok(_) => return ClientEnd::Violation("empty data frame".to_owned()),
                            Err(e) => {
                                return ClientEnd::Violation(format!(
                                    "client data frame rejected: {e}"
                                ));
                            }
                        };
                        let v2 = match ViewportRelayFrameV2::parse_and_validate(
                            data.trim_ascii(),
                            MAX_VIEWPORT_WIDTH,
                            MAX_VIEWPORT_HEIGHT,
                        ) {
                            Ok(v2) => v2,
                            Err(e) => {
                                return ClientEnd::Violation(format!(
                                    "port 53 rejected non-V2 or invalid viewport frame: {e}"
                                ));
                            }
                        };
                        // Enforce sender-role restrictions on Relay -> Guest:
                        // drop forged TakeoverStarted/Ended; reject ViewportChunk from relay.
                        match v2 {
                            ViewportRelayFrameV2::TakeoverStarted { .. }
                            | ViewportRelayFrameV2::TakeoverEnded { .. } => {
                                continue;
                            }
                            ViewportRelayFrameV2::ViewportChunk { .. } => {
                                return ClientEnd::Violation(
                                    "relay may not send guest-only ViewportChunk frames".to_owned(),
                                );
                            }
                            ViewportRelayFrameV2::Input { .. }
                            | ViewportRelayFrameV2::Heartbeat { .. } => {}
                        }
                        let Ok(mut encoded) = serde_json::to_vec(&v2) else {
                            return ClientEnd::Violation("failed to serialize V2 frame".to_owned());
                        };
                        encoded.push(b'\n');
                        match tokio::time::timeout(
                            frame_timeout,
                            lease.write(&mut guest_wr, &encoded),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return e,
                            Err(_) => {
                                return ClientEnd::GuestWriteFailed(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "guest viewport write timed out",
                                ));
                            }
                        }
                        bytes_to_guest.fetch_add(encoded.len() as u64, Ordering::Relaxed);
                        last_activity_ms.store(elapsed_ms(start), Ordering::Relaxed);
                    }
                    VsockChannelFrame::Closed { .. } => return ClientEnd::Closed,
                    VsockChannelFrame::Opened { .. } | VsockChannelFrame::Error { .. } => {
                        return ClientEnd::Violation(
                            "unexpected supervisor-only frame from client".to_owned(),
                        );
                    }
                    _ => return ClientEnd::Violation("unknown frame from client".to_owned()),
                }
            }
        };

        // Guest -> Relay: parse bounded NDJSON V2 lines and allow ONLY ViewportChunk / Heartbeat.
        let to_client = async {
            let mut guest_line = String::new();
            loop {
                guest_line.clear();
                match read_capped_line(&mut guest_rd, &mut guest_line, MAX_LINE).await {
                    Ok(0) => return GuestEnd::Closed,
                    Ok(n) => {
                        let v2 = match ViewportRelayFrameV2::parse_and_validate(
                            guest_line.trim_end().as_bytes(),
                            MAX_VIEWPORT_WIDTH,
                            MAX_VIEWPORT_HEIGHT,
                        ) {
                            Ok(v2) => v2,
                            Err(e) => {
                                return GuestEnd::ReadFailed(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    format!("guest emitted invalid V2 viewport frame: {e}"),
                                ));
                            }
                        };
                        if !matches!(
                            v2,
                            ViewportRelayFrameV2::ViewportChunk { .. }
                                | ViewportRelayFrameV2::Heartbeat { .. }
                        ) {
                            return GuestEnd::ReadFailed(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "guest emitted disallowed viewport frame type",
                            ));
                        }
                        let Ok(frame) = VsockChannelFrame::data(guest_line.as_bytes()) else {
                            return GuestEnd::ReadFailed(std::io::Error::other(
                                "guest viewport chunk exceeded bound",
                            ));
                        };
                        // Re-verify lease identity and expiry immediately before writing to client.
                        if !lease.valid(&lease.receiver.borrow()) {
                            return GuestEnd::Closed;
                        }
                        match write_line_within(client_wr, &frame, frame_timeout).await {
                            Ok(()) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                                return GuestEnd::ClientStalled;
                            }
                            Err(_) => return GuestEnd::ClientGone,
                        }
                        bytes_from_guest.fetch_add(n as u64, Ordering::Relaxed);
                        last_activity_ms.store(elapsed_ms(start), Ordering::Relaxed);
                    }
                    Err(e) => return GuestEnd::ReadFailed(e),
                }
            }
        };

        let idle = async {
            let idle_ms = millis(limits.channel_idle_timeout);
            loop {
                tokio::time::sleep(Duration::from_millis(idle_ms.clamp(10, 500))).await;
                let now_ms = elapsed_ms(start);
                let last = last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last) >= idle_ms {
                    return;
                }
            }
        };

        let lifetime = tokio::time::sleep(limits.channel_lifetime);

        tokio::select! {
            c = to_guest => ChannelEnd::Client(c),
            g = to_client => ChannelEnd::Guest(g),
            _ = lease_rx.changed() => ChannelEnd::Client(ClientEnd::LeaseLost),
            () = tokio::time::sleep_until(deadline) => ChannelEnd::Client(ClientEnd::LeaseLost),
            () = idle => ChannelEnd::Idle,
            () = lifetime => ChannelEnd::Lifetime,
        }
    };

    // Either direction can observe the loss before the watch task runs.
    let end = if lease.valid(&lease.receiver.borrow()) {
        end
    } else {
        ChannelEnd::Client(ClientEnd::LeaseLost)
    };

    let needs_newline = lease.has_partial_line();
    // Unconditionally inject TakeoverEnded into the guest before tearing down both halves.
    // If a prior input write was cut off mid-line, terminate that partial line first so
    // TakeoverEnded is always parsed on its own NDJSON line.
    let end_frame = ViewportRelayFrameV2::TakeoverEnded {
        protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
        takeover_request_id: bound_lease.takeover_request_id,
    };
    if let Ok(encoded) = encode_line(&end_frame) {
        let _ = tokio::time::timeout(limits.notify_timeout, async {
            if needs_newline {
                let _ = guest_wr.write_all(b"\n").await;
            }
            let _ = guest_wr.write_all(&encoded).await;
            let _ = guest_wr.flush().await;
        })
        .await;
    }

    drop(guest_rd);
    drop(guest_wr);

    let (reason, error, notify) = match end {
        ChannelEnd::Client(ClientEnd::LeaseLost) => {
            let message = "takeover lease expired or inactive".to_owned();
            (
                message.clone(),
                Some(SupervisorErrorKind::Unauthorized),
                Some(VsockChannelFrame::Error {
                    kind: SupervisorErrorKind::Unauthorized,
                    message,
                }),
            )
        }
        ChannelEnd::Client(ClientEnd::Closed) => (
            "client closed viewport channel".to_owned(),
            None,
            Some(VsockChannelFrame::Closed {
                reason: "client closed".to_owned(),
            }),
        ),
        ChannelEnd::Client(ClientEnd::Eof) => ("client disconnected".to_owned(), None, None),
        ChannelEnd::Client(ClientEnd::Violation(msg)) => (
            msg.clone(),
            Some(SupervisorErrorKind::InvalidRequest),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::InvalidRequest,
                message: msg,
            }),
        ),
        ChannelEnd::Client(ClientEnd::FrameTimeout) => (
            "client frame timed out".to_owned(),
            Some(SupervisorErrorKind::Timeout),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::Timeout,
                message: "client frame timed out".to_owned(),
            }),
        ),
        ChannelEnd::Client(ClientEnd::ReadFailed(e)) => (
            format!("client read failed: {e}"),
            Some(SupervisorErrorKind::Internal),
            None,
        ),
        ChannelEnd::Client(ClientEnd::GuestWriteFailed(e)) => (
            format!("guest write failed: {e}"),
            Some(SupervisorErrorKind::GuestUnreachable),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::GuestUnreachable,
                message: format!("guest write failed: {e}"),
            }),
        ),
        ChannelEnd::Guest(GuestEnd::Closed) => (
            "guest closed viewport channel".to_owned(),
            None,
            Some(VsockChannelFrame::Closed {
                reason: "guest closed".to_owned(),
            }),
        ),
        ChannelEnd::Guest(GuestEnd::ReadFailed(e)) => (
            format!("guest read failed: {e}"),
            Some(SupervisorErrorKind::GuestUnreachable),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::GuestUnreachable,
                message: format!("guest read failed: {e}"),
            }),
        ),
        ChannelEnd::Guest(GuestEnd::ClientGone | GuestEnd::ClientStalled) => {
            ("client stalled or disconnected".to_owned(), None, None)
        }
        ChannelEnd::Idle => (
            "viewport channel idle timeout".to_owned(),
            Some(SupervisorErrorKind::Timeout),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::Timeout,
                message: "viewport channel idle timeout".to_owned(),
            }),
        ),
        ChannelEnd::Lifetime => (
            "viewport channel lifetime exceeded".to_owned(),
            Some(SupervisorErrorKind::Timeout),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::Timeout,
                message: "viewport channel lifetime exceeded".to_owned(),
            }),
        ),
    };

    if let Some(frame) = notify {
        let _ = write_line_within(client_wr, &frame, limits.notify_timeout).await;
    }

    ChannelOutcome {
        reason,
        error,
        bytes_to_guest: bytes_to_guest.load(Ordering::Relaxed),
        bytes_from_guest: bytes_from_guest.load(Ordering::Relaxed),
    }
}

/// Relay raw bytes between the IPC client and an open guest connection.
///
/// The caller has already sent [`VsockChannelFrame::Opened`]. Client lines
/// are bounded by [`MAX_STREAM_LINE_BYTES`] and client `Data` frames by
/// [`MAX_VSOCK_FRAME_BYTES`]; guest reads are cut into frames of at most
/// [`MAX_VSOCK_FRAME_BYTES`]. An oversized, malformed, or unexpected client
/// frame ends the channel with an `Error` frame (fail-closed).
///
/// The two directions run concurrently, so a stalled write in one does not
/// stop the other. [`StreamLimits`] bounds every wait: a started client
/// frame and every write must finish within `frame_timeout`, the channel
/// closes after `channel_idle_timeout` without a complete frame in either
/// direction, and it never outlives `channel_lifetime`. On teardown the
/// guest connection closes first; the final frame then gets at most
/// `notify_timeout`. `Closed` is sent only for an orderly close.
pub async fn relay_vsock_channel<C, W>(
    conn: VsockConnection,
    client_rd: &mut C,
    client_wr: &mut W,
    limits: &StreamLimits,
) -> ChannelOutcome
where
    C: AsyncBufRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let VsockConnection {
        reader: mut guest_rd,
        writer: mut guest_wr,
        ..
    } = conn;
    let start = Instant::now();
    let frame_timeout = limits.frame_timeout;
    let last_activity_ms = AtomicU64::new(0);
    let bytes_to_guest = AtomicU64::new(0);
    let bytes_from_guest = AtomicU64::new(0);
    let client_line_open = AtomicBool::new(false);
    let mut buf = vec![0u8; MAX_VSOCK_FRAME_BYTES];

    let end = {
        // Client → guest.
        let to_guest = async {
            let mut line = String::new();
            loop {
                // Wait without a frame deadline for the first byte of the
                // next frame; the idle and lifetime timers bound this wait.
                match client_rd.fill_buf().await {
                    Ok([]) => return ClientEnd::Eof,
                    Ok(_) => {}
                    Err(e) => return ClientEnd::ReadFailed(e),
                }
                line.clear();
                let read = tokio::time::timeout(
                    frame_timeout,
                    read_capped_line(client_rd, &mut line, MAX_LINE),
                )
                .await;
                match read {
                    Err(_) => return ClientEnd::FrameTimeout,
                    Ok(Ok(0)) => return ClientEnd::Eof,
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
                        return ClientEnd::Violation(format!(
                            "client frame exceeds the {MAX_STREAM_LINE_BYTES}-byte line bound"
                        ));
                    }
                    Ok(Err(e)) => return ClientEnd::ReadFailed(e),
                }
                let frame = match serde_json::from_str::<VsockChannelFrame>(line.trim_end()) {
                    Ok(frame) => frame,
                    Err(e) => return ClientEnd::Violation(format!("malformed client frame: {e}")),
                };
                match frame {
                    VsockChannelFrame::Data { .. } => {
                        let data = match frame.decode_data() {
                            Ok(Some(data)) if !data.is_empty() => data,
                            Ok(_) => return ClientEnd::Violation("empty data frame".to_string()),
                            Err(e) => {
                                return ClientEnd::Violation(format!(
                                    "client data frame rejected (max {MAX_VSOCK_FRAME_BYTES} bytes): {e}"
                                ));
                            }
                        };
                        let write = tokio::time::timeout(frame_timeout, async {
                            guest_wr.write_all(&data).await?;
                            guest_wr.flush().await
                        })
                        .await;
                        match write {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return ClientEnd::GuestWriteFailed(e),
                            Err(_) => {
                                return ClientEnd::GuestWriteFailed(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    format!(
                                        "guest did not accept a frame within {}ms",
                                        millis(frame_timeout)
                                    ),
                                ));
                            }
                        }
                        bytes_to_guest.fetch_add(data.len() as u64, Ordering::Relaxed);
                        last_activity_ms.store(elapsed_ms(start), Ordering::Relaxed);
                    }
                    VsockChannelFrame::Closed { .. } => return ClientEnd::Closed,
                    _ => {
                        return ClientEnd::Violation(
                            "client may send only data and closed frames".to_string(),
                        );
                    }
                }
            }
        };

        // Guest → client. The only writer to the client while the channel
        // is open.
        let to_client = async {
            loop {
                let n = match guest_rd.read(&mut buf).await {
                    Ok(0) => return GuestEnd::Closed,
                    Ok(n) => n,
                    Err(e) => return GuestEnd::ReadFailed(e),
                };
                let line = match VsockChannelFrame::data(&buf[..n])
                    .map_err(std::io::Error::other)
                    .and_then(|frame| encode_line(&frame))
                {
                    Ok(line) => line,
                    Err(e) => return GuestEnd::ReadFailed(e),
                };
                client_line_open.store(true, Ordering::Relaxed);
                let write = tokio::time::timeout(frame_timeout, async {
                    client_wr.write_all(&line).await?;
                    client_wr.flush().await
                })
                .await;
                match write {
                    Ok(Ok(())) => client_line_open.store(false, Ordering::Relaxed),
                    Ok(Err(_)) => return GuestEnd::ClientGone,
                    Err(_) => return GuestEnd::ClientStalled,
                }
                bytes_from_guest.fetch_add(n as u64, Ordering::Relaxed);
                last_activity_ms.store(elapsed_ms(start), Ordering::Relaxed);
            }
        };

        let idle = async {
            loop {
                let last = Duration::from_millis(last_activity_ms.load(Ordering::Relaxed));
                let at = start + last + limits.channel_idle_timeout;
                if Instant::now() >= at {
                    return;
                }
                tokio::time::sleep_until(at).await;
            }
        };

        tokio::pin!(to_guest, to_client, idle);
        tokio::select! {
            end = &mut to_guest => ChannelEnd::Client(end),
            end = &mut to_client => ChannelEnd::Guest(end),
            () = &mut idle => ChannelEnd::Idle,
            () = tokio::time::sleep_until(start + limits.channel_lifetime) => ChannelEnd::Lifetime,
        }
    };
    // Close the guest side before anything else goes to the client.
    drop(guest_wr);
    drop(guest_rd);

    let timeout_error = |message: String| {
        (
            Some(SupervisorErrorKind::Timeout),
            message.clone(),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::Timeout,
                message,
            }),
        )
    };
    let (error, reason, final_frame) = match end {
        ChannelEnd::Client(ClientEnd::Eof) => {
            (None, "client closed the connection".to_string(), None)
        }
        ChannelEnd::Client(ClientEnd::LeaseLost) => (
            Some(SupervisorErrorKind::Unauthorized),
            "inactive takeover lease".to_owned(),
            None,
        ),
        ChannelEnd::Client(ClientEnd::Closed) => {
            let reason = "client closed the channel".to_string();
            (
                None,
                reason.clone(),
                Some(VsockChannelFrame::Closed { reason }),
            )
        }
        ChannelEnd::Client(ClientEnd::Violation(message)) => (
            Some(SupervisorErrorKind::InvalidRequest),
            message.clone(),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::InvalidRequest,
                message,
            }),
        ),
        ChannelEnd::Client(ClientEnd::FrameTimeout) => timeout_error(format!(
            "client frame did not complete within {}ms",
            millis(frame_timeout)
        )),
        ChannelEnd::Client(ClientEnd::ReadFailed(e)) => {
            (None, format!("client read failed: {e}"), None)
        }
        ChannelEnd::Client(ClientEnd::GuestWriteFailed(e)) => {
            let message = format!("guest write failed: {e}");
            (
                Some(SupervisorErrorKind::GuestUnreachable),
                message.clone(),
                Some(VsockChannelFrame::Error {
                    kind: SupervisorErrorKind::GuestUnreachable,
                    message,
                }),
            )
        }
        ChannelEnd::Guest(GuestEnd::Closed) => {
            let reason = "guest closed the channel".to_string();
            (
                None,
                reason.clone(),
                Some(VsockChannelFrame::Closed { reason }),
            )
        }
        ChannelEnd::Guest(GuestEnd::ReadFailed(e)) => {
            let message = format!("guest read failed: {e}");
            (
                Some(SupervisorErrorKind::GuestUnreachable),
                message.clone(),
                Some(VsockChannelFrame::Error {
                    kind: SupervisorErrorKind::GuestUnreachable,
                    message,
                }),
            )
        }
        ChannelEnd::Guest(GuestEnd::ClientGone) => (None, "client went away".to_string(), None),
        ChannelEnd::Guest(GuestEnd::ClientStalled) => (
            Some(SupervisorErrorKind::Timeout),
            format!(
                "client did not accept a frame within {}ms",
                millis(frame_timeout)
            ),
            None,
        ),
        ChannelEnd::Idle => timeout_error(format!(
            "channel idle for {}ms",
            millis(limits.channel_idle_timeout)
        )),
        ChannelEnd::Lifetime => timeout_error(format!(
            "channel exceeded its {}ms lifetime",
            millis(limits.channel_lifetime)
        )),
    };

    // A cancelled client write can leave a partial line; nothing may
    // follow it.
    if let Some(frame) = final_frame
        && !client_line_open.load(Ordering::Relaxed)
    {
        let _ = write_line_within(client_wr, &frame, limits.notify_timeout).await;
    }
    let _ = tokio::time::timeout(limits.notify_timeout, client_wr.shutdown()).await;
    ChannelOutcome {
        reason,
        error,
        bytes_to_guest: bytes_to_guest.load(Ordering::Relaxed),
        bytes_from_guest: bytes_from_guest.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ne_protocol::guest::encode_bounded_chunk;
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

    #[test]
    fn lease_deadline_is_exclusive_and_clock_errors_deny_input() {
        use std::time::UNIX_EPOCH;
        let deadline = UNIX_EPOCH + Duration::from_secs(10);
        let tick = Duration::from_nanos(1);
        assert_eq!(lease_remaining(10, deadline - tick), Some(tick));
        assert_eq!(lease_remaining(10, deadline), None);
        assert_eq!(lease_remaining(10, deadline + tick), None);
        assert_eq!(lease_remaining(10, UNIX_EPOCH - tick), None);
        assert_eq!(
            lease_remaining(u64::MAX, UNIX_EPOCH),
            Some(Duration::from_secs(u64::MAX))
        );
    }

    fn test_lease() -> ActiveTakeoverLease {
        ActiveTakeoverLease {
            unit_id: "unit".into(),
            takeover_request_id: "request".into(),
            jti: "token".into(),
            exp_unix: u64::MAX,
            human_intent_secret: "ab".repeat(16),
        }
    }

    #[tokio::test]
    async fn missing_mismatched_and_elapsed_leases_cannot_write() {
        let bound = test_lease();
        let mut other = bound.clone();
        other.takeover_request_id = "other".into();
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        for (active, deadline) in [
            (None, later),
            (Some(other), later),
            (Some(bound.clone()), now),
        ] {
            let (_sender, receiver) = watch::channel(active);
            let lease = ViewportLease {
                bound: &bound,
                receiver,
                deadline,
                partial_line: AtomicBool::new(false),
            };
            let mut bytes = Vec::new();
            assert!(matches!(
                lease.write(&mut bytes, b"input\n").await,
                Err(ClientEnd::LeaseLost)
            ));
            assert!(bytes.is_empty());
        }
    }

    #[tokio::test]
    async fn partial_input_write_rechecks_revocation_before_retry() -> std::io::Result<()> {
        let bound = test_lease();
        let (sender, receiver) = watch::channel(Some(bound.clone()));
        let lease = ViewportLease {
            bound: &bound,
            receiver,
            deadline: Instant::now() + Duration::from_secs(60),
            partial_line: AtomicBool::new(false),
        };
        let (mut writer, mut reader) = tokio::io::duplex(1);
        let mut write = std::pin::pin!(lease.write(&mut writer, b"x\n"));
        tokio::select! {
            biased;
            _ = &mut write => return Err(std::io::Error::other("write did not stall")),
            () = std::future::ready(()) => {}
        }
        sender.send_replace(None);
        assert_eq!(reader.read_u8().await?, b'x');
        assert!(matches!(write.await, Err(ClientEnd::LeaseLost)));
        assert!(lease.has_partial_line());
        Ok(())
    }

    /// A guest connection over a socket pair (no bind needed) and the mock
    /// guest's end.
    fn guest_pair() -> (VsockConnection, UnixStream) {
        let (host, guest) = UnixStream::pair().expect("socket pair");
        let (rd, writer) = host.into_split();
        (
            VsockConnection {
                reader: BufReader::new(rd),
                writer,
                host_port: 7,
            },
            guest,
        )
    }

    /// The supervisor's client halves and the test's client end, over a
    /// pipe of `capacity` bytes.
    fn client_pair(
        capacity: usize,
    ) -> (
        BufReader<ReadHalf<DuplexStream>>,
        WriteHalf<DuplexStream>,
        DuplexStream,
    ) {
        let (ours, theirs) = tokio::io::duplex(capacity);
        let (rd, wr) = tokio::io::split(ours);
        (BufReader::new(rd), wr, theirs)
    }

    fn fast() -> StreamLimits {
        StreamLimits {
            frame_timeout: Duration::from_millis(200),
            notify_timeout: Duration::from_millis(200),
            ..StreamLimits::default()
        }
    }

    async fn read_frames(client: DuplexStream) -> Vec<VsockChannelFrame> {
        let mut lines = BufReader::new(client);
        let mut frames = Vec::new();
        loop {
            let mut line = String::new();
            if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                return frames;
            }
            frames.push(serde_json::from_str(line.trim_end()).expect("frame"));
        }
    }

    #[tokio::test]
    async fn channel_idle_timeout_ends_a_silent_channel() {
        let (conn, _guest) = guest_pair();
        let (mut rd, mut wr, client) = client_pair(1 << 20);
        let limits = StreamLimits {
            channel_idle_timeout: Duration::from_millis(200),
            ..fast()
        };
        let started = std::time::Instant::now();
        let relay = tokio::spawn(async move {
            let _keep = &client;
            let outcome = relay_vsock_channel(conn, &mut rd, &mut wr, &limits).await;
            (outcome, client)
        });
        let (outcome, client) = relay.await.expect("join");
        assert_eq!(outcome.error, Some(SupervisorErrorKind::Timeout));
        assert!(outcome.reason.contains("idle"), "got {}", outcome.reason);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(matches!(
            read_frames(client).await.as_slice(),
            [VsockChannelFrame::Error {
                kind: SupervisorErrorKind::Timeout,
                ..
            }]
        ));
    }

    #[tokio::test]
    async fn channel_lifetime_ends_a_busy_channel() {
        let (conn, mut guest) = guest_pair();
        let (mut rd, mut wr, client) = client_pair(1 << 20);
        let limits = StreamLimits {
            channel_lifetime: Duration::from_millis(500),
            channel_idle_timeout: Duration::from_millis(200),
            ..fast()
        };
        // The guest stays busy, so the idle timer never fires.
        let chatter = tokio::spawn(async move {
            while guest.write_all(b"tick").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let reader = tokio::spawn(read_frames(client));
        let started = std::time::Instant::now();
        let outcome = relay_vsock_channel(conn, &mut rd, &mut wr, &limits).await;
        drop(wr);
        assert_eq!(outcome.error, Some(SupervisorErrorKind::Timeout));
        assert!(
            outcome.reason.contains("lifetime"),
            "got {}",
            outcome.reason
        );
        assert!(started.elapsed() >= Duration::from_millis(450));
        assert!(outcome.bytes_from_guest > 0);
        let frames = reader.await.expect("join");
        assert!(matches!(
            frames.last(),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::Timeout,
                ..
            })
        ));
        chatter.abort();
    }

    #[tokio::test]
    async fn channel_partial_client_frame_times_out() {
        let (conn, _guest) = guest_pair();
        let (mut rd, mut wr, mut client) = client_pair(1 << 20);
        client
            .write_all(br#"{"frame":"data","data_b64":"cGl"#)
            .await
            .expect("partial frame");
        let outcome = relay_vsock_channel(conn, &mut rd, &mut wr, &fast()).await;
        assert_eq!(outcome.error, Some(SupervisorErrorKind::Timeout));
        assert!(
            outcome.reason.contains("did not complete"),
            "got {}",
            outcome.reason
        );
        assert_eq!(outcome.bytes_to_guest, 0);
    }

    #[tokio::test]
    async fn channel_stalled_client_ends_within_the_frame_timeout() {
        let (conn, mut guest) = guest_pair();
        // A small pipe that the client never reads.
        let (mut rd, mut wr, _client) = client_pair(1024);
        let flood = tokio::spawn(async move {
            let chunk = vec![b'f'; MAX_VSOCK_FRAME_BYTES];
            while guest.write_all(&chunk).await.is_ok() {}
        });
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            relay_vsock_channel(conn, &mut rd, &mut wr, &fast()),
        )
        .await
        .expect("a stalled client cannot hold the channel");
        assert_eq!(outcome.error, Some(SupervisorErrorKind::Timeout));
        assert!(
            outcome.reason.contains("did not accept"),
            "got {}",
            outcome.reason
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        // The guest connection is closed, so the flood stops.
        tokio::time::timeout(Duration::from_secs(5), flood)
            .await
            .expect("guest sees the close")
            .expect("join");
    }

    #[tokio::test]
    async fn channel_guest_write_stall_is_an_error_not_a_close() {
        let (conn, _guest) = guest_pair();
        let (mut rd, mut wr, client) = client_pair(1 << 20);
        let (client_rd, mut client_wr) = tokio::io::split(client);
        let sender = tokio::spawn(async move {
            let mut line = serde_json::to_vec(
                &VsockChannelFrame::data(&vec![1u8; MAX_VSOCK_FRAME_BYTES]).unwrap(),
            )
            .unwrap();
            line.push(b'\n');
            while client_wr.write_all(&line).await.is_ok() {}
        });
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            relay_vsock_channel(conn, &mut rd, &mut wr, &fast()),
        )
        .await
        .expect("a stalled guest cannot hold the channel");
        drop(wr);
        assert_eq!(outcome.error, Some(SupervisorErrorKind::GuestUnreachable));
        let mut lines = BufReader::new(client_rd);
        let mut line = String::new();
        lines.read_line(&mut line).await.expect("final frame");
        assert!(matches!(
            serde_json::from_str::<VsockChannelFrame>(line.trim_end()).expect("frame"),
            VsockChannelFrame::Error {
                kind: SupervisorErrorKind::GuestUnreachable,
                ..
            }
        ));
        sender.abort();
    }

    fn exec_req(args: Vec<String>, timeout_ms: u32) -> RunCommandRequest {
        RunCommandRequest {
            workspace_id: "w".into(),
            guest_port: 52,
            command: "/bin/build".into(),
            args,
            timeout_ms,
        }
    }

    #[tokio::test]
    async fn exec_deadline_covers_a_stalled_client_write() {
        let (conn, guest) = guest_pair();
        let (mut rd, mut wr, _client) = client_pair(1024);
        let (guest_rd, mut guest_wr) = guest.into_split();
        let flood = tokio::spawn(async move {
            let mut guest_rd = BufReader::new(guest_rd);
            let mut request = String::new();
            let _ = guest_rd.read_line(&mut request).await;
            let chunk = vec![b'o'; MAX_STREAM_CHUNK_BYTES];
            for seq in 1.. {
                let line = encode_line(&GuestStreamEvent::stdout(seq, &chunk).unwrap()).unwrap();
                if guest_wr.write_all(&line).await.is_err() {
                    return;
                }
            }
        });
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(8),
            run_command_stream(conn, &exec_req(vec![], 100), &mut rd, &mut wr, &fast()),
        )
        .await
        .expect("the host deadline covers the blocked client write");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(matches!(
            outcome.end,
            ExecStreamEnd::Failed {
                kind: SupervisorErrorKind::Timeout,
                timeout_origin: Some("host"),
                ..
            }
        ));
        tokio::time::timeout(Duration::from_secs(5), flood)
            .await
            .expect("the guest connection is closed")
            .expect("join");
    }

    #[tokio::test]
    async fn exec_deadline_covers_a_blocked_request_write() {
        let (conn, _guest) = guest_pair();
        let (mut rd, mut wr, client) = client_pair(1 << 20);
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(8),
            run_command_stream(
                conn,
                &exec_req(vec!["x".repeat(900_000)], 100),
                &mut rd,
                &mut wr,
                &fast(),
            ),
        )
        .await
        .expect("the host deadline covers the request write");
        drop(wr);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(matches!(
            outcome.end,
            ExecStreamEnd::Failed {
                kind: SupervisorErrorKind::Timeout,
                ..
            }
        ));
        let (client_rd, _client_wr) = tokio::io::split(client);
        let mut lines = BufReader::new(client_rd);
        let mut line = String::new();
        lines.read_line(&mut line).await.expect("error event");
        assert!(matches!(
            serde_json::from_str::<SupervisorStreamEvent>(line.trim_end()).expect("event"),
            SupervisorStreamEvent::Error {
                kind: SupervisorErrorKind::Timeout,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn exec_client_cancel_interrupts_a_blocked_request_write() {
        let (conn, _guest) = guest_pair();
        let (mut rd, mut wr, client) = client_pair(1 << 20);
        drop(client);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            run_command_stream(
                conn,
                &exec_req(vec!["x".repeat(900_000)], 0),
                &mut rd,
                &mut wr,
                &fast(),
            ),
        )
        .await
        .expect("cancellation covers the request write");
        assert_eq!(outcome.end, ExecStreamEnd::ClientCancelled);
    }

    #[test]
    fn handshake_reply_must_be_exactly_ok_and_a_port() {
        assert_eq!(parse_ok_line("OK 1073741824\n"), Some(1_073_741_824));
        assert_eq!(parse_ok_line("OK 0\n"), Some(0));
        for bad in [
            "OK 12",
            "OK \n",
            "OK -1\n",
            "OK 12 extra\n",
            "ok 12\n",
            "ERR 12\n",
            "OK 99999999999\n",
            "OK 12\r\n",
            "",
        ] {
            assert_eq!(parse_ok_line(bad), None, "accepted {bad:?}");
        }
    }

    #[test]
    fn guest_error_kinds_map_like_unary_exec() {
        assert_eq!(
            map_guest_kind(GuestErrorKind::Timeout),
            SupervisorErrorKind::Timeout
        );
        assert_eq!(
            map_guest_kind(GuestErrorKind::CommandFailed),
            SupervisorErrorKind::LaunchFailed
        );
        assert_eq!(
            map_guest_kind(GuestErrorKind::InvalidRequest),
            SupervisorErrorKind::InvalidRequest
        );
        assert_eq!(
            map_guest_kind(GuestErrorKind::IoError),
            SupervisorErrorKind::Internal
        );
    }

    fn chunk(seq: u64, len: usize) -> GuestStreamEvent {
        GuestStreamEvent::Stdout {
            seq,
            data_b64: encode_bounded_chunk(&vec![7u8; len], MAX_STREAM_CHUNK_BYTES).unwrap(),
        }
    }

    #[test]
    fn budget_counts_chunks_and_accepts_a_stream_at_the_limit() {
        let mut budget = OutputBudget {
            stdout_bytes: MAX_STREAM_OUTPUT_BYTES - 3,
            ..OutputBudget::default()
        };
        budget.admit(&chunk(1, 3)).expect("exactly at the budget");
        assert_eq!(budget.stdout_bytes, MAX_STREAM_OUTPUT_BYTES);
        assert_eq!(budget.chunk_events, 1);
    }

    #[test]
    fn budget_rejects_output_past_the_per_pipe_limit() {
        let mut budget = OutputBudget {
            stdout_bytes: MAX_STREAM_OUTPUT_BYTES - 2,
            ..OutputBudget::default()
        };
        let err = budget.admit(&chunk(1, 3)).expect_err("over budget");
        assert!(err.contains("stdout budget"), "got {err}");
        assert_eq!(budget.stdout_bytes, MAX_STREAM_OUTPUT_BYTES - 2);

        let mut budget = OutputBudget {
            stderr_bytes: MAX_STREAM_OUTPUT_BYTES,
            ..OutputBudget::default()
        };
        let stderr = GuestStreamEvent::Stderr {
            seq: 1,
            data_b64: encode_bounded_chunk(b"x", 8).unwrap(),
        };
        let err = budget.admit(&stderr).expect_err("over budget");
        assert!(err.contains("stderr budget"), "got {err}");
    }

    #[test]
    fn budget_rejects_an_empty_chunk() {
        let mut budget = OutputBudget::default();
        let err = budget.admit(&chunk(1, 0)).expect_err("empty chunk");
        assert!(err.contains("empty stdout chunk"), "got {err}");
        assert_eq!(budget.chunk_events, 0);
    }

    #[test]
    fn budget_rejects_chunks_past_the_event_limit() {
        let mut budget = OutputBudget {
            chunk_events: MAX_STREAM_CHUNK_EVENTS - 1,
            expected_seq: 10,
            ..OutputBudget::default()
        };
        budget.admit(&chunk(11, 1)).expect("last allowed chunk");
        let err = budget.admit(&chunk(12, 1)).expect_err("one chunk too many");
        assert!(err.contains("chunk stream budget"), "got {err}");
    }

    #[test]
    fn budget_requires_contiguous_seq_and_leaves_errors_unnumbered() {
        let mut budget = OutputBudget::default();
        budget.admit(&chunk(1, 1)).unwrap();
        assert!(budget.admit(&chunk(3, 1)).is_err());
        let mut budget = OutputBudget::default();
        budget
            .admit(&GuestStreamEvent::Error {
                kind: GuestErrorKind::Timeout,
                message: String::new(),
            })
            .expect("error carries no seq");
    }
}
