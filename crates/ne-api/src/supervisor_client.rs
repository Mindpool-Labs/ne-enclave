// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Thin client for the privileged supervisor's NDJSON IPC.
//!
//! The current implementation uses one connection per request. A connection
//! pool + reconnect-with-backoff lands once we have more than a
//! handful of ops in flight per second.

use std::path::PathBuf;
use std::time::Duration;

use ne_protocol::guest::MAX_STREAM_LINE_BYTES;
use ne_protocol::supervisor::{
    MAX_IPC_REQUEST_BYTES, OpenVsockChannelRequest, RunCommandRequest, SupervisorErrorKind,
    SupervisorRequest, SupervisorResponse, SupervisorStreamEvent, VsockChannelFrame,
};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{mpsc, oneshot};

/// Capacity of the bounded channels that carry streamed events and vsock
/// frames between the supervisor connection and a front door. A slow
/// consumer stops the reader, which stops reading the supervisor socket,
/// which pushes back to the guest.
pub const STREAM_CHANNEL_CAPACITY: usize = 64;

/// Longest wait for one queue send or one supervisor socket write on a
/// streaming path. A consumer or peer that stalls longer ends the stream.
pub const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Items yielded by [`SupervisorClient::run_command_stream`].
pub type StreamEventReceiver = mpsc::Receiver<Result<SupervisorStreamEvent, SupervisorClientError>>;

/// Items yielded on [`VsockChannelHandle::from_guest`]. Data frames carry
/// at most [`ne_protocol::guest::MAX_VSOCK_FRAME_BYTES`]; `Closed` or `Error` ends the channel.
pub type VsockFrameReceiver = mpsc::Receiver<Result<VsockChannelFrame, SupervisorClientError>>;

/// Host-side details of an opened vsock channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockChannelOpened {
    /// Echoes the request's workspace id.
    pub workspace_id: String,
    /// Echoes the request's guest port.
    pub guest_port: u32,
    /// Host-side port from the Firecracker handshake.
    pub host_port: u32,
}

/// Tears a vsock channel down without an orderly close.
#[derive(Debug)]
pub struct ChannelAbort(oneshot::Sender<()>);

impl ChannelAbort {
    /// Drop the supervisor connection without sending `Closed`. Dropping
    /// the handle without calling this has no effect.
    pub fn abort(self) {
        let _ = self.0.send(());
    }
}

/// Bounded, bidirectional handle on an open vsock channel.
///
/// Send raw byte frames on `to_guest` (each at most
/// [`ne_protocol::guest::MAX_VSOCK_FRAME_BYTES`]; a larger frame tears the
/// channel down). Drop `to_guest` to close the channel in an orderly way.
/// Call `abort` to tear it down after a failure. Drop `from_guest` to tear
/// it down.
#[derive(Debug)]
pub struct VsockChannelHandle {
    /// Details the supervisor reported when the channel opened.
    pub opened: VsockChannelOpened,
    /// Raw bytes to write to the guest port.
    pub to_guest: mpsc::Sender<Vec<u8>>,
    /// Frames relayed from the guest port.
    pub from_guest: VsockFrameReceiver,
    /// Non-orderly teardown.
    pub abort: ChannelAbort,
}

/// Send `item` on `tx` within [`STREAM_SEND_TIMEOUT`]. Returns `false` when
/// the receiver is gone or stalled.
pub(crate) async fn send_within<T>(tx: &mpsc::Sender<T>, item: T) -> bool {
    matches!(
        tokio::time::timeout(STREAM_SEND_TIMEOUT, tx.send(item)).await,
        Ok(Ok(()))
    )
}

/// Read one NDJSON line of at most [`MAX_STREAM_LINE_BYTES`].
async fn read_stream_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut String,
) -> std::io::Result<usize> {
    let max = MAX_STREAM_LINE_BYTES as u64;
    let n = (&mut *reader).take(max + 1).read_line(line).await?;
    if n as u64 > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "supervisor stream line exceeds maximum size",
        ));
    }
    Ok(n)
}

/// Encode a streaming request line, rejecting one the supervisor would
/// refuse as too large.
fn encode_request(req: &SupervisorRequest) -> Result<Vec<u8>, SupervisorClientError> {
    let mut body = serde_json::to_vec(req)?;
    body.push(b'\n');
    if body.len() > MAX_IPC_REQUEST_BYTES {
        return Err(SupervisorClientError::RequestTooLarge {
            len: body.len(),
            max: MAX_IPC_REQUEST_BYTES,
        });
    }
    Ok(body)
}

async fn write_bytes_within(
    wr: &mut OwnedWriteHalf,
    body: &[u8],
) -> Result<(), SupervisorClientError> {
    let write = async {
        wr.write_all(body).await?;
        wr.flush().await
    };
    tokio::time::timeout(STREAM_SEND_TIMEOUT, write)
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "supervisor did not accept the write in time",
            )
        })??;
    Ok(())
}

async fn write_json_line<T: serde::Serialize + Sync>(
    wr: &mut OwnedWriteHalf,
    value: &T,
) -> Result<(), SupervisorClientError> {
    let mut body = serde_json::to_vec(value)?;
    body.push(b'\n');
    write_bytes_within(wr, &body).await
}

/// A unary `SupervisorResponse::Error` line. The supervisor answers this
/// way before it parses a request, for example when it rejects the peer.
fn unary_rejection(line: &str) -> Option<(SupervisorErrorKind, String)> {
    match serde_json::from_str::<SupervisorResponse>(line) {
        Ok(SupervisorResponse::Error { kind, message }) => Some((kind, message)),
        _ => None,
    }
}

/// Errors a supervisor call can produce on the API side.
#[derive(Debug, Error)]
pub enum SupervisorClientError {
    /// IO failure on the unix socket (connect / read / write).
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// JSON encode/decode failure on the request or response.
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    /// Supervisor returned a typed error response (not an IO failure).
    #[error("supervisor error: {message}")]
    Supervisor {
        /// Stable error classifier echoed from the supervisor.
        kind: SupervisorErrorKind,
        /// Human-readable message; for control-flow use `kind`.
        message: String,
    },
    /// Supervisor returned an unexpected variant for this request.
    #[error("unexpected supervisor response: {0}")]
    Unexpected(String),
    /// The encoded streaming request is larger than the supervisor accepts.
    #[error("encoded request of {len} bytes exceeds the {max}-byte limit")]
    RequestTooLarge {
        /// Encoded length, including the trailing newline.
        len: usize,
        /// The limit.
        max: usize,
    },
}

/// Handle to a supervisor IPC endpoint. Cheap to clone.
#[derive(Debug, Clone)]
pub struct SupervisorClient {
    socket_path: PathBuf,
}

impl SupervisorClient {
    /// Construct a client pointing at the supervisor's unix socket.
    /// The socket isn't opened until the first call.
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Send one request, read one response.
    pub async fn call(
        &self,
        req: &SupervisorRequest,
    ) -> Result<SupervisorResponse, SupervisorClientError> {
        let stream = UnixStream::connect(&self.socket_path).await?;
        let (rd, mut wr) = stream.into_split();
        let mut reader = BufReader::new(rd);

        let mut body = serde_json::to_vec(req)?;
        body.push(b'\n');
        wr.write_all(&body).await?;
        wr.flush().await?;

        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let resp: SupervisorResponse = serde_json::from_str(line.trim_end())?;
        Ok(resp)
    }

    /// Start a streamed command and return a bounded receiver of its events.
    ///
    /// The receiver yields events until a terminal event (`Completed` or
    /// `Error`), then ends. Dropping the receiver closes the supervisor
    /// connection, which makes the supervisor cancel the guest command. A
    /// receiver that stops taking events for [`STREAM_SEND_TIMEOUT`] has the
    /// same effect. A unary rejection from the supervisor (for example an
    /// unauthorized peer) arrives as an `Error` event of the same kind.
    ///
    /// # Errors
    /// [`SupervisorClientError::RequestTooLarge`] if the encoded request
    /// exceeds [`MAX_IPC_REQUEST_BYTES`]; [`SupervisorClientError::Io`] if
    /// it cannot be sent. Later failures arrive on the receiver.
    pub async fn run_command_stream(
        &self,
        req: RunCommandRequest,
    ) -> Result<StreamEventReceiver, SupervisorClientError> {
        let body = encode_request(&SupervisorRequest::RunCommandStream(req))?;
        let stream = UnixStream::connect(&self.socket_path).await?;
        let (rd, mut wr) = stream.into_split();
        write_bytes_within(&mut wr, &body).await?;

        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            // Hold the write half so the supervisor does not read EOF and
            // treat it as a cancellation.
            let _keep_open = wr;
            let mut reader = BufReader::new(rd);
            let mut line = String::new();
            let mut first = true;
            loop {
                line.clear();
                let read = tokio::select! {
                    read = read_stream_line(&mut reader, &mut line) => read,
                    () = tx.closed() => return,
                };
                let item = match read {
                    Ok(0) => Err(SupervisorClientError::Unexpected(
                        "supervisor closed the stream before a terminal event".to_string(),
                    )),
                    Ok(_) => {
                        let line = line.trim_end();
                        match serde_json::from_str::<SupervisorStreamEvent>(line) {
                            Ok(event) => Ok(event),
                            Err(e) => match unary_rejection(line).filter(|_| first) {
                                Some((kind, message)) => {
                                    Ok(SupervisorStreamEvent::Error { kind, message })
                                }
                                None => Err(SupervisorClientError::from(e)),
                            },
                        }
                    }
                    Err(e) => Err(SupervisorClientError::Io(e)),
                };
                first = false;
                let done = item
                    .as_ref()
                    .map_or(true, SupervisorStreamEvent::is_terminal);
                if !send_within(&tx, item).await || done {
                    return;
                }
            }
        });
        Ok(rx)
    }

    /// Open a bounded, bidirectional vsock channel to a guest port.
    ///
    /// Waits for the supervisor's `Opened` frame, then relays frames in
    /// both directions on background tasks. Each queue send and socket
    /// write is bounded by [`STREAM_SEND_TIMEOUT`]; a stall tears the
    /// channel down.
    ///
    /// # Errors
    /// [`SupervisorClientError::Supervisor`] when the supervisor rejects the
    /// channel, including a unary rejection such as an unauthorized peer;
    /// IO or decode errors when the exchange fails.
    pub async fn open_vsock_channel(
        &self,
        req: OpenVsockChannelRequest,
    ) -> Result<VsockChannelHandle, SupervisorClientError> {
        let body = encode_request(&SupervisorRequest::OpenVsockChannel(req))?;
        let stream = UnixStream::connect(&self.socket_path).await?;
        let (rd, mut wr) = stream.into_split();
        write_bytes_within(&mut wr, &body).await?;

        let mut reader = BufReader::new(rd);
        let mut line = String::new();
        if read_stream_line(&mut reader, &mut line).await? == 0 {
            return Err(SupervisorClientError::Unexpected(
                "supervisor closed the channel before opening it".to_string(),
            ));
        }
        let first = match serde_json::from_str::<VsockChannelFrame>(line.trim_end()) {
            Ok(frame) => frame,
            Err(e) => {
                return Err(match unary_rejection(line.trim_end()) {
                    Some((kind, message)) => SupervisorClientError::Supervisor { kind, message },
                    None => SupervisorClientError::from(e),
                });
            }
        };
        let opened = match first {
            VsockChannelFrame::Opened {
                workspace_id,
                guest_port,
                host_port,
            } => VsockChannelOpened {
                workspace_id,
                guest_port,
                host_port,
            },
            VsockChannelFrame::Error { kind, message } => {
                return Err(SupervisorClientError::Supervisor { kind, message });
            }
            other => {
                return Err(SupervisorClientError::Unexpected(format!(
                    "expected an opened frame, got {other:?}"
                )));
            }
        };

        let (to_guest_tx, mut to_guest_rx) = mpsc::channel::<Vec<u8>>(STREAM_CHANNEL_CAPACITY);
        let (from_guest_tx, from_guest_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let (reader_done_tx, mut reader_done_rx) = oneshot::channel::<()>();
        let (abort_tx, mut abort_rx) = oneshot::channel::<()>();

        // Supervisor → caller.
        tokio::spawn(async move {
            let _done = reader_done_tx;
            loop {
                line.clear();
                let read = tokio::select! {
                    read = read_stream_line(&mut reader, &mut line) => read,
                    () = from_guest_tx.closed() => return,
                };
                let item = match read {
                    Ok(0) => Err(SupervisorClientError::Unexpected(
                        "supervisor closed the channel without a closing frame".to_string(),
                    )),
                    Ok(_) => serde_json::from_str::<VsockChannelFrame>(line.trim_end())
                        .map_err(SupervisorClientError::from),
                    Err(e) => Err(SupervisorClientError::Io(e)),
                };
                let done = item.as_ref().map_or(true, VsockChannelFrame::is_terminal);
                if !send_within(&from_guest_tx, item).await || done {
                    return;
                }
            }
        });

        // Caller → supervisor. Ends when the caller drops `to_guest`
        // (orderly close), on abort or an oversized frame (the connection
        // drops without `Closed`), or when the reader task ends.
        tokio::spawn(async move {
            let mut abort_armed = true;
            loop {
                let data = tokio::select! {
                    biased;
                    aborted = &mut abort_rx, if abort_armed => {
                        if aborted.is_ok() {
                            return;
                        }
                        abort_armed = false;
                        continue;
                    }
                    _ = &mut reader_done_rx => return,
                    data = to_guest_rx.recv() => data,
                };
                let Some(data) = data else {
                    let _ = write_json_line(
                        &mut wr,
                        &VsockChannelFrame::Closed {
                            reason: "client closed the channel".to_string(),
                        },
                    )
                    .await;
                    return;
                };
                let Ok(frame) = VsockChannelFrame::data(&data) else {
                    return;
                };
                if write_json_line(&mut wr, &frame).await.is_err() {
                    return;
                }
            }
        });

        Ok(VsockChannelHandle {
            opened,
            to_guest: to_guest_tx,
            from_guest: from_guest_rx,
            abort: ChannelAbort(abort_tx),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ne_protocol::supervisor::SupervisorErrorKind;
    use tokio::net::UnixListener;

    /// Spawns a tiny in-process NDJSON echo-server that replies with
    /// a fixed `Pong`. Returns the socket path; the server lives for
    /// the lifetime of the returned `tokio::task::JoinHandle`.
    fn fake_supervisor() -> (tempfile::TempDir, PathBuf, tokio::task::JoinHandle<()>) {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let path = tmp.path().join("super.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (rd, mut wr) = stream.into_split();
                    let mut reader = BufReader::new(rd);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                    let resp = SupervisorResponse::Pong {
                        version: "0.0.0-fake".into(),
                        uptime_ms: 42,
                    };
                    let mut body = serde_json::to_vec(&resp).expect("ser");
                    body.push(b'\n');
                    let _ = wr.write_all(&body).await;
                });
            }
        });
        (tmp, path, handle)
    }

    #[tokio::test]
    async fn ping_round_trip_against_fake_supervisor() {
        let (_tmp, path, server) = fake_supervisor();
        let client = SupervisorClient::new(path);
        let resp = client.call(&SupervisorRequest::Ping).await.expect("call");
        match resp {
            SupervisorResponse::Pong { version, uptime_ms } => {
                assert_eq!(version, "0.0.0-fake");
                assert_eq!(uptime_ms, 42);
            }
            other => panic!("expected Pong, got {other:?}"),
        }
        server.abort();
    }

    #[test]
    fn error_kind_preserves_classification() {
        let err = SupervisorClientError::Supervisor {
            kind: SupervisorErrorKind::Unauthorized,
            message: "no".into(),
        };
        match err {
            SupervisorClientError::Supervisor { kind, .. } => {
                assert_eq!(kind, SupervisorErrorKind::Unauthorized);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn a_unary_error_line_is_recognized_as_a_rejection() {
        let line = serde_json::to_string(&SupervisorResponse::Error {
            kind: SupervisorErrorKind::Unauthorized,
            message: "unauthorized peer uid 7".into(),
        })
        .expect("ser");
        assert_eq!(
            unary_rejection(&line),
            Some((
                SupervisorErrorKind::Unauthorized,
                "unauthorized peer uid 7".to_string()
            ))
        );
        let event = serde_json::to_string(&SupervisorStreamEvent::Error {
            kind: SupervisorErrorKind::Timeout,
            message: "late".into(),
        })
        .expect("ser");
        assert_eq!(unary_rejection(&event), None);
    }

    #[test]
    fn streaming_requests_are_bounded_by_the_ipc_limit() {
        let req = |arg: String| {
            SupervisorRequest::RunCommandStream(RunCommandRequest {
                workspace_id: "w".into(),
                guest_port: 52,
                command: "/bin/echo".into(),
                args: vec![arg],
                timeout_ms: 0,
            })
        };
        let small = encode_request(&req("hi".into())).expect("fits");
        assert_eq!(small.last(), Some(&b'\n'));
        let overhead = small.len() - 2;
        let at_limit = "a".repeat(MAX_IPC_REQUEST_BYTES - overhead);
        assert_eq!(
            encode_request(&req(at_limit))
                .expect("exactly at the limit")
                .len(),
            MAX_IPC_REQUEST_BYTES
        );
        let over = "a".repeat(MAX_IPC_REQUEST_BYTES - overhead + 1);
        assert!(matches!(
            encode_request(&req(over)),
            Err(SupervisorClientError::RequestTooLarge { .. })
        ));
    }
}
