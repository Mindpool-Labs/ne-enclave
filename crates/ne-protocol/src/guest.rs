// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed IPC schema between the host supervisor and the
//! `ne-guest-agent` running inside a Firecracker microVM.
//!
//! Wire format on the vsock channel is the same NDJSON we use for the
//! supervisor's host-side IPC (see [`crate::supervisor`]): one
//! request per line, one response per line, in lockstep on a single
//! connection. The shared format makes it trivial for the supervisor
//! to relay between an SDK caller and the guest.
//!
//! # Example
//!
//! ```
//! use ne_protocol::guest::GuestRequest;
//!
//! let req = GuestRequest::Ping;
//! let encoded = serde_json::to_string(&req).unwrap();
//! assert_eq!(encoded, r#"{"op":"ping"}"#);
//! ```

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

/// Wire protocol version for the guest channel. Bumped on
/// incompatible request/response schema changes.
pub const GUEST_PROTOCOL_VERSION: u32 = 1;

/// Guest vsock port the `ne-guest-agent` listens on by convention.
pub const DEFAULT_GUEST_AGENT_VSOCK_PORT: u32 = 52;

/// Maximum raw bytes carried by one streamed stdout or stderr chunk
/// (64 KiB).
pub const MAX_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum raw bytes carried by one host-to-guest vsock channel frame
/// (64 KiB), in either direction.
pub const MAX_VSOCK_FRAME_BYTES: usize = 64 * 1024;

/// Maximum encoded length of one NDJSON streaming line. A 64 KiB chunk
/// encodes to 87,384 base64 characters; the rest is envelope headroom.
pub const MAX_STREAM_LINE_BYTES: usize = 128 * 1024;

/// Maximum raw bytes one streamed command may emit on each of stdout and
/// stderr (16 MiB per pipe). The guest drops output past this budget and
/// reports `truncated`; the host rejects a stream that exceeds it.
pub const MAX_STREAM_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum stdout and stderr chunk events in one command stream. The guest
/// drops output past this count and reports `truncated`; the host rejects a
/// stream that exceeds it.
pub const MAX_STREAM_CHUNK_EVENTS: u64 = 1 << 20;

/// A chunk failed its size or encoding bound.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    /// The raw chunk is larger than the bound.
    #[error("chunk of {len} bytes exceeds the {max}-byte bound")]
    TooLarge {
        /// Raw (or decoded-upper-bound) length of the chunk.
        len: usize,
        /// The bound that applied.
        max: usize,
    },
    /// The chunk is not valid standard base64.
    #[error("chunk is not valid base64: {0}")]
    InvalidEncoding(String),
}

/// Encode `data` as standard base64 after checking it against `max`.
///
/// # Errors
/// [`ChunkError::TooLarge`] when `data.len() > max`.
pub fn encode_bounded_chunk(data: &[u8], max: usize) -> Result<String, ChunkError> {
    if data.len() > max {
        return Err(ChunkError::TooLarge {
            len: data.len(),
            max,
        });
    }
    Ok(BASE64.encode(data))
}

/// Decode a standard base64 chunk and check it against `max`.
///
/// The encoded length is checked before decoding, so an oversized chunk
/// never allocates its decoded form.
///
/// # Errors
/// [`ChunkError::TooLarge`] when the chunk can hold more than `max` bytes;
/// [`ChunkError::InvalidEncoding`] when it is not valid base64.
pub fn decode_bounded_chunk(data_b64: &str, max: usize) -> Result<Vec<u8>, ChunkError> {
    let encoded_max = max.div_ceil(3).saturating_mul(4);
    if data_b64.len() > encoded_max {
        return Err(ChunkError::TooLarge {
            len: data_b64.len() / 4 * 3,
            max,
        });
    }
    let data = BASE64
        .decode(data_b64)
        .map_err(|e| ChunkError::InvalidEncoding(e.to_string()))?;
    if data.len() > max {
        return Err(ChunkError::TooLarge {
            len: data.len(),
            max,
        });
    }
    Ok(data)
}

/// Operations the guest agent accepts.
///
/// `#[non_exhaustive]` so adding a new operation in the protocol crate
/// does not break older guest builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[non_exhaustive]
pub enum GuestRequest {
    /// Liveness probe. Replies with [`GuestResponse::Pong`].
    Ping,
    /// Execute one command inside the guest and return its output.
    RunCommand(RunCommandRequest),
    /// Execute one command inside the guest and stream its output as
    /// NDJSON [`GuestStreamEvent`] lines. The stream ends with
    /// [`GuestStreamEvent::Completed`] or [`GuestStreamEvent::Error`], and
    /// the guest then closes the connection. If the host closes the
    /// connection first, the guest kills the command.
    RunCommandStream(RunCommandRequest),
    /// Atomically write a file under the guest's `/workspace` jail.
    WriteFile(WriteFileRequest),
    /// Read a file from under the guest's `/workspace` jail.
    ReadFile(ReadFileRequest),
    /// Reset the guest's identity after a fork: set a fresh hostname,
    /// rewrite `/etc/machine-id`, and mix fresh host-supplied entropy
    /// into the kernel RNG so a forked clone diverges from its source.
    ResetIdentity(ResetIdentityRequest),
}

/// One-shot command execution. The guest waits up to `timeout_ms`,
/// then sends the process `SIGKILL` and replies with
/// [`GuestResponse::Error`] of kind [`GuestErrorKind::Timeout`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunCommandRequest {
    /// Path to the command binary (resolved via guest `$PATH`).
    pub command: String,
    /// Arguments passed verbatim to the command. No shell interpretation.
    pub args: Vec<String>,
    /// Per-call timeout in milliseconds. 0 disables the timeout.
    pub timeout_ms: u32,
}

/// Responses the guest agent emits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
pub enum GuestResponse {
    /// Reply to [`GuestRequest::Ping`].
    Pong {
        /// Crate version string of the running guest agent.
        agent_version: String,
        /// Milliseconds since the guest agent began accepting connections.
        uptime_ms: u64,
    },
    /// Successful completion of [`GuestRequest::RunCommand`].
    CommandCompleted(CommandCompleted),
    /// Reply to a successful [`GuestRequest::WriteFile`].
    FileWritten(FileWritten),
    /// Reply to a successful [`GuestRequest::ReadFile`].
    FileRead(FileRead),
    /// Reply to a successful [`GuestRequest::ResetIdentity`]. Echoes the
    /// applied hostname + machine-id for the host's audit record.
    IdentityReset {
        /// Hostname now set in the guest.
        hostname: String,
        /// machine-id now written in the guest (32 lowercase hex).
        machine_id: String,
    },
    /// Any failure path. Callers branch on `kind`, not on `message`.
    Error {
        /// Stable, machine-readable error classifier.
        kind: GuestErrorKind,
        /// Human-readable message; never load-bearing for control flow.
        message: String,
    },
}

/// Result of one successful command run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandCompleted {
    /// Captured stdout as UTF-8, lossily converted (invalid bytes
    /// become `U+FFFD`). This response returns the full buffer in one shot;
    /// a later API version can add streaming.
    pub stdout: String,
    /// Captured stderr; same conversion as `stdout`.
    pub stderr: String,
    /// Process exit code. `-1` if the process was terminated by a
    /// signal and produced no code (the protocol surfaces the signal
    /// separately).
    pub exit_code: i32,
    /// Wall-clock duration the command ran for.
    pub elapsed_ms: u64,
    /// True if stdout or stderr was truncated at the guest agent's per-stream
    /// output cap. The captured bytes are still valid; only the
    /// tail was dropped. `#[serde(default)]` so a host running this build can
    /// still parse a response from a guest agent that predates the field
    /// (additive wire-compat; the guest image is upgraded independently).
    #[serde(default)]
    pub truncated: bool,
}

/// One NDJSON line of a [`GuestRequest::RunCommandStream`] reply.
///
/// `seq` starts at 1 and increases by one for every event except
/// [`Self::Error`]. Chunk data is standard base64 of at most
/// [`MAX_STREAM_CHUNK_BYTES`] raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum GuestStreamEvent {
    /// A chunk of command stdout.
    Stdout {
        /// Per-stream event sequence.
        seq: u64,
        /// Base64 chunk bytes.
        data_b64: String,
    },
    /// A chunk of command stderr.
    Stderr {
        /// Per-stream event sequence.
        seq: u64,
        /// Base64 chunk bytes.
        data_b64: String,
    },
    /// The command exited. Always the last event of a successful stream.
    Completed {
        /// Per-stream event sequence.
        seq: u64,
        /// Process exit code (`-1` if terminated by a signal).
        exit_code: i32,
        /// Wall-clock duration the command ran for.
        elapsed_ms: u64,
        /// True if output past the per-stream cap was dropped.
        truncated: bool,
    },
    /// The stream failed. Always the last event of a failed stream.
    Error {
        /// Stable, machine-readable error classifier.
        kind: GuestErrorKind,
        /// Human-readable message; never load-bearing for control flow.
        message: String,
    },
}

impl GuestStreamEvent {
    /// Build a stdout event, rejecting a chunk over [`MAX_STREAM_CHUNK_BYTES`].
    ///
    /// # Errors
    /// [`ChunkError::TooLarge`] for an oversized chunk.
    pub fn stdout(seq: u64, data: &[u8]) -> Result<Self, ChunkError> {
        Ok(Self::Stdout {
            seq,
            data_b64: encode_bounded_chunk(data, MAX_STREAM_CHUNK_BYTES)?,
        })
    }

    /// Build a stderr event, rejecting a chunk over [`MAX_STREAM_CHUNK_BYTES`].
    ///
    /// # Errors
    /// [`ChunkError::TooLarge`] for an oversized chunk.
    pub fn stderr(seq: u64, data: &[u8]) -> Result<Self, ChunkError> {
        Ok(Self::Stderr {
            seq,
            data_b64: encode_bounded_chunk(data, MAX_STREAM_CHUNK_BYTES)?,
        })
    }

    /// The event sequence, or `None` for [`Self::Error`].
    #[must_use]
    pub fn seq(&self) -> Option<u64> {
        match self {
            Self::Stdout { seq, .. } | Self::Stderr { seq, .. } | Self::Completed { seq, .. } => {
                Some(*seq)
            }
            Self::Error { .. } => None,
        }
    }

    /// True for the events that end a stream.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed { .. } | Self::Error { .. })
    }
}

/// Atomic file write inside the guest's jail root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileRequest {
    /// Relative path inside `/workspace`.
    pub path: String,
    /// Content to write.
    pub content: Vec<u8>,
}

/// Fork identity reset (`GuestRequest::ResetIdentity`).
///
/// All values are generated by the host (a forked guest is a byte-clone
/// with identical RNG state, so it cannot self-generate distinct values).
/// The guest only *applies* them. See the fork design spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetIdentityRequest {
    /// New hostname (applied via `sethostname(2)`; valid host label).
    pub hostname: String,
    /// New machine-id: exactly 32 lowercase hex chars. Written to
    /// `/etc/machine-id` (a symlink to writable `/run/machine-id`).
    pub machine_id: String,
    /// Fresh entropy bytes mixed into `/dev/urandom`. 32 bytes by
    /// convention; the guest writes them verbatim into the RNG pool.
    pub entropy_seed: Vec<u8>,
}

/// File read from inside the guest's jail root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileRequest {
    /// Relative path inside `/workspace`.
    pub path: String,
    /// Maximum bytes to return. `0` means use the guest's default cap.
    pub max_bytes: u64,
}

/// Result of a successful [`GuestRequest::WriteFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWritten {
    /// Bytes written to disk.
    pub bytes_written: u64,
    /// Absolute path inside the guest (`/workspace/<relative>`).
    pub absolute_path: String,
}

/// Result of a successful [`GuestRequest::ReadFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRead {
    /// File contents; may be shorter than `size_bytes` when truncated.
    pub content: Vec<u8>,
    /// Size of the file on disk.
    pub size_bytes: u64,
    /// True if the read was truncated.
    pub truncated: bool,
}

/// Stable error classifier for [`GuestResponse::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum GuestErrorKind {
    /// Request could not be parsed or was malformed.
    InvalidRequest,
    /// Command could not be spawned (binary not found, exec failed).
    CommandFailed,
    /// Command ran longer than the request's `timeout_ms`.
    Timeout,
    /// Catch-all for unexpected guest-agent-side failures.
    Internal,
    /// Path violated the jail policy (absolute, `..`, null byte, or
    /// resolved outside `/workspace`).
    PathRejected,
    /// File read targeted a path that does not exist.
    FileNotFound,
    /// Request payload exceeded the guest's body cap.
    FileTooLarge,
    /// Guest-side filesystem I/O failed (disk full, permission, fsync,
    /// rename, etc.). Distinct from `Internal` so the supervisor can
    /// map it cleanly to `SupervisorErrorKind::IoError`.
    IoError,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_roundtrips() {
        let req = GuestRequest::Ping;
        let json = serde_json::to_string(&req).expect("serialize Ping");
        assert_eq!(json, r#"{"op":"ping"}"#);
        let back: GuestRequest = serde_json::from_str(&json).expect("deserialize Ping");
        assert_eq!(back, req);
    }

    #[test]
    fn run_command_request_roundtrips() {
        let req = GuestRequest::RunCommand(RunCommandRequest {
            command: "/bin/echo".into(),
            args: vec!["hello".into(), "world".into()],
            timeout_ms: 5_000,
        });
        let json = serde_json::to_string(&req).expect("serialize");
        let back: GuestRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, req);
    }

    #[test]
    fn run_command_stream_request_roundtrips() {
        let req = GuestRequest::RunCommandStream(RunCommandRequest {
            command: "/bin/cat".into(),
            args: vec!["-".into()],
            timeout_ms: 0,
        });
        let json = serde_json::to_string(&req).expect("serialize");
        assert!(json.contains(r#""op":"run_command_stream""#), "got {json}");
        let back: GuestRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, req);
    }

    #[test]
    fn stream_events_roundtrip_with_snake_case_tags() {
        let events = [
            (
                GuestStreamEvent::stdout(1, b"hello").expect("stdout"),
                "stdout",
            ),
            (
                GuestStreamEvent::stderr(2, b"oops").expect("stderr"),
                "stderr",
            ),
            (
                GuestStreamEvent::Completed {
                    seq: 3,
                    exit_code: 7,
                    elapsed_ms: 12,
                    truncated: true,
                },
                "completed",
            ),
            (
                GuestStreamEvent::Error {
                    kind: GuestErrorKind::Timeout,
                    message: "late".into(),
                },
                "error",
            ),
        ];
        for (event, tag) in events {
            let json = serde_json::to_string(&event).expect("serialize");
            assert!(json.contains(&format!(r#""event":"{tag}""#)), "got {json}");
            let back: GuestStreamEvent = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, event);
        }
    }

    #[test]
    fn stream_event_seq_and_terminal_flags() {
        let out = GuestStreamEvent::stdout(4, b"x").expect("stdout");
        assert_eq!(out.seq(), Some(4));
        assert!(!out.is_terminal());
        let err = GuestStreamEvent::Error {
            kind: GuestErrorKind::Internal,
            message: String::new(),
        };
        assert_eq!(err.seq(), None);
        assert!(err.is_terminal());
    }

    #[test]
    fn chunk_bounds_accept_the_maximum_and_reject_one_more() {
        let max = vec![0xAB; MAX_STREAM_CHUNK_BYTES];
        let event = GuestStreamEvent::stdout(1, &max).expect("max chunk fits");
        let line = serde_json::to_string(&event).expect("serialize");
        assert!(
            line.len() < MAX_STREAM_LINE_BYTES,
            "a maximal chunk must fit the line bound, got {}",
            line.len()
        );
        let GuestStreamEvent::Stdout { data_b64, .. } = event else {
            panic!("expected stdout");
        };
        assert_eq!(
            decode_bounded_chunk(&data_b64, MAX_STREAM_CHUNK_BYTES).expect("decode"),
            max
        );

        let over = vec![0u8; MAX_STREAM_CHUNK_BYTES + 1];
        assert!(matches!(
            GuestStreamEvent::stderr(1, &over),
            Err(ChunkError::TooLarge { .. })
        ));
        let over_b64 = BASE64.encode(&over);
        assert!(matches!(
            decode_bounded_chunk(&over_b64, MAX_STREAM_CHUNK_BYTES),
            Err(ChunkError::TooLarge { .. })
        ));
    }

    #[test]
    fn decode_rejects_invalid_base64() {
        assert!(matches!(
            decode_bounded_chunk("not base64!", MAX_VSOCK_FRAME_BYTES),
            Err(ChunkError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn frame_bounds_are_64_kib() {
        assert_eq!(MAX_STREAM_CHUNK_BYTES, 65_536);
        assert_eq!(MAX_VSOCK_FRAME_BYTES, 65_536);
    }

    #[test]
    fn command_completed_response_roundtrips() {
        let resp = GuestResponse::CommandCompleted(CommandCompleted {
            stdout: "hello world\n".into(),
            stderr: String::new(),
            exit_code: 0,
            elapsed_ms: 12,
            truncated: false,
        });
        let json = serde_json::to_string(&resp).expect("serialize");
        let back: GuestResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, resp);
    }

    #[test]
    fn pong_and_error_roundtrip() {
        let pong = GuestResponse::Pong {
            agent_version: "0.0.0".into(),
            uptime_ms: 42,
        };
        assert_eq!(
            serde_json::from_str::<GuestResponse>(
                &serde_json::to_string(&pong).expect("serialize")
            )
            .expect("deserialize"),
            pong
        );

        for kind in [
            GuestErrorKind::InvalidRequest,
            GuestErrorKind::CommandFailed,
            GuestErrorKind::Timeout,
            GuestErrorKind::Internal,
        ] {
            let err = GuestResponse::Error {
                kind,
                message: "boom".into(),
            };
            assert_eq!(
                serde_json::from_str::<GuestResponse>(
                    &serde_json::to_string(&err).expect("serialize")
                )
                .expect("deserialize"),
                err
            );
        }
    }

    #[test]
    fn guest_write_file_roundtrips() {
        let req = GuestRequest::WriteFile(WriteFileRequest {
            path: "a/b.txt".into(),
            content: b"hi".to_vec(),
        });
        let json = serde_json::to_string(&req).expect("serialize");
        let back: GuestRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, req);
    }

    #[test]
    fn guest_read_file_roundtrips() {
        let req = GuestRequest::ReadFile(ReadFileRequest {
            path: "a/b.txt".into(),
            max_bytes: 1024,
        });
        let json = serde_json::to_string(&req).expect("serialize");
        let back: GuestRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, req);
    }

    #[test]
    fn guest_file_written_response_roundtrips() {
        let resp = GuestResponse::FileWritten(FileWritten {
            bytes_written: 2,
            absolute_path: "/workspace/a/b.txt".into(),
        });
        let json = serde_json::to_string(&resp).expect("serialize");
        let back: GuestResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, resp);
    }

    #[test]
    fn guest_file_read_response_roundtrips() {
        let resp = GuestResponse::FileRead(FileRead {
            content: b"hi".to_vec(),
            size_bytes: 2,
            truncated: false,
        });
        let json = serde_json::to_string(&resp).expect("serialize");
        let back: GuestResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, resp);
    }

    #[test]
    fn reset_identity_request_roundtrips() {
        let req = GuestRequest::ResetIdentity(ResetIdentityRequest {
            hostname: "fork-a".into(),
            machine_id: "0123456789abcdef0123456789abcdef".into(),
            entropy_seed: vec![1, 2, 3, 4],
        });
        let json = serde_json::to_string(&req).expect("serialize");
        assert!(json.contains("\"op\":\"reset_identity\""), "got {json}");
        let back: GuestRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, req);
    }

    #[test]
    fn identity_reset_response_roundtrips() {
        let resp = GuestResponse::IdentityReset {
            hostname: "fork-a".into(),
            machine_id: "0123456789abcdef0123456789abcdef".into(),
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        assert!(json.contains("\"status\":\"identity_reset\""), "got {json}");
        let back: GuestResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, resp);
    }

    #[test]
    fn new_guest_error_kinds_roundtrip() {
        for (variant, expected) in [
            (GuestErrorKind::PathRejected, "path_rejected"),
            (GuestErrorKind::FileNotFound, "file_not_found"),
            (GuestErrorKind::FileTooLarge, "file_too_large"),
            (GuestErrorKind::IoError, "io_error"),
        ] {
            let s = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(s, format!("\"{expected}\""));
            let back: GuestErrorKind = serde_json::from_str(&s).expect("deserialize");
            assert_eq!(back, variant);
        }
    }
}
