// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Streaming command execution for
//! [`ne_protocol::guest::GuestRequest::RunCommandStream`].
//!
//! The handler is generic over the host connection halves, so it builds and
//! runs its tests on every platform. Only the vsock listener in
//! `linux_main` is Linux-specific.

#![allow(clippy::redundant_pub_crate)]

use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use ne_protocol::guest::{
    GuestErrorKind, GuestStreamEvent, MAX_STREAM_CHUNK_BYTES, MAX_STREAM_CHUNK_EVENTS,
    RunCommandRequest,
};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command};

/// After the command exits, how long its pipes may still deliver buffered
/// output.
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Bound on a terminal event write that follows the end of the command.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound on reaping a killed command.
const REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// Which pipe a chunk came from.
#[derive(Debug, Clone, Copy)]
enum Pipe {
    Stdout,
    Stderr,
}

/// Running per-stream state shared by the stdout and stderr branches.
#[derive(Debug)]
struct StreamState {
    seq: u64,
    stdout_sent: u64,
    stderr_sent: u64,
    chunk_events: u64,
    truncated: bool,
    output_cap: u64,
}

impl StreamState {
    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }
}

/// The command and its process group. The command leads a new process
/// group, so killing the group also kills its descendants. Dropping the
/// scope kills the group; `kill_on_drop` kills the command itself.
struct Scope {
    child: Child,
    pgid: Option<Pid>,
}

impl Scope {
    /// Kill every process in the group, at most once.
    fn kill_group(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            let _ = killpg(pgid, Signal::SIGKILL);
        }
    }

    /// Kill the group and the command, then reap the command.
    async fn terminate(&mut self) {
        self.kill_group();
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(REAP_TIMEOUT, self.child.wait()).await;
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        self.kill_group();
    }
}

/// Outcome of a write that races the deadline and the host.
enum Written {
    Ok,
    Expired,
    HostGone,
    Failed(std::io::Error),
}

/// Run `req` and stream its output to `wr` as NDJSON
/// [`GuestStreamEvent`] lines.
///
/// `host_rd` is the read half of the host connection. The host sends
/// nothing after the request, so end-of-file (or any unexpected byte) means
/// the host abandoned the stream.
///
/// The command runs in its own process group. The deadline and the host
/// connection are watched during every wait, including each output write.
/// On timeout, host loss, or a stuck write, the whole group is killed and
/// the command is reaped before anything else is sent. When the command
/// exits, its group is killed so no descendant outlives it, and the pipes
/// get [`PIPE_DRAIN_TIMEOUT`] to deliver buffered output.
///
/// `output_cap` bounds the raw bytes sent per pipe. Output past it is
/// drained and dropped so the child does not block, and `Completed`
/// reports `truncated = true`.
///
/// Returns `Ok(())` after a terminal event (`Completed` or `Error`) was
/// written. Returns `Err` when the host went away, a write failed, or a
/// write did not finish before the deadline.
pub(crate) async fn run_command_stream<R, W>(
    req: RunCommandRequest,
    host_rd: &mut R,
    wr: &mut W,
    output_cap: u64,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let started = Instant::now();

    // Same spawn rules as the unary `RunCommand`: no shell, null stdin,
    // piped stdout/stderr, and the child dies with this future.
    let mut cmd = Command::new(&req.command);
    cmd.args(&req.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            return notify(
                wr,
                &GuestStreamEvent::Error {
                    kind: GuestErrorKind::CommandFailed,
                    message: e.to_string(),
                },
            )
            .await;
        }
    };
    let pgid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .filter(|id| *id > 1)
        .map(Pid::from_raw);
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let mut scope = Scope { child, pgid };
    let (Some(mut stdout), Some(mut stderr)) = (stdout, stderr) else {
        scope.terminate().await;
        return notify(
            wr,
            &GuestStreamEvent::Error {
                kind: GuestErrorKind::Internal,
                message: "failed to capture command stdio pipes".to_string(),
            },
        )
        .await;
    };

    let deadline = (req.timeout_ms != 0)
        .then(|| tokio::time::Instant::now() + Duration::from_millis(u64::from(req.timeout_ms)));

    // Heap buffers keep this future small.
    let mut out_buf = vec![0u8; MAX_STREAM_CHUNK_BYTES];
    let mut err_buf = vec![0u8; MAX_STREAM_CHUNK_BYTES];
    let mut host_probe = [0u8; 1];
    let mut out_open = true;
    let mut err_open = true;
    let mut status: Option<ExitStatus> = None;
    let mut drain_deadline = None;
    let mut state = StreamState {
        seq: 0,
        stdout_sent: 0,
        stderr_sent: 0,
        chunk_events: 0,
        truncated: false,
        output_cap,
    };

    let status = loop {
        if let Some(status) = status
            && !out_open
            && !err_open
        {
            break status;
        }
        let read = tokio::select! {
            biased;
            () = sleep_until(deadline) => {
                scope.terminate().await;
                return notify(
                    wr,
                    &GuestStreamEvent::Error {
                        kind: GuestErrorKind::Timeout,
                        message: format!("command exceeded timeout {}ms", req.timeout_ms),
                    },
                )
                .await;
            }
            _ = host_rd.read(&mut host_probe) => {
                scope.terminate().await;
                return Err(host_abandoned());
            }
            () = sleep_until(drain_deadline), if status.is_some() => {
                // A process that left the group still holds a pipe; stop
                // draining.
                break status.unwrap_or_default();
            }
            exited = scope.child.wait(), if status.is_none() => match exited {
                Ok(exited) => {
                    scope.kill_group();
                    status = Some(exited);
                    drain_deadline = Some(tokio::time::Instant::now() + PIPE_DRAIN_TIMEOUT);
                    continue;
                }
                Err(e) => {
                    scope.terminate().await;
                    return fail(wr, GuestErrorKind::CommandFailed, e.to_string()).await;
                }
            },
            read = stdout.read(&mut out_buf), if out_open => (Pipe::Stdout, read),
            read = stderr.read(&mut err_buf), if err_open => (Pipe::Stderr, read),
        };
        let (pipe, n) = match read {
            (Pipe::Stdout, Ok(0)) => {
                out_open = false;
                continue;
            }
            (Pipe::Stderr, Ok(0)) => {
                err_open = false;
                continue;
            }
            (pipe, Ok(n)) => (pipe, n),
            (_, Err(e)) => {
                scope.terminate().await;
                return fail(wr, GuestErrorKind::CommandFailed, e.to_string()).await;
            }
        };
        let data = match pipe {
            Pipe::Stdout => &out_buf[..n],
            Pipe::Stderr => &err_buf[..n],
        };
        let Some(event) = next_chunk(&mut state, pipe, data)? else {
            continue;
        };
        match write_guarded(wr, host_rd, &event, deadline).await {
            Written::Ok => {}
            Written::Expired => {
                scope.terminate().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "host did not accept output before the {}ms timeout",
                        req.timeout_ms
                    ),
                ));
            }
            Written::HostGone => {
                scope.terminate().await;
                return Err(host_abandoned());
            }
            Written::Failed(e) => {
                scope.terminate().await;
                return Err(e);
            }
        }
    };
    drop(scope);

    let seq = state.next_seq();
    notify(
        wr,
        &GuestStreamEvent::Completed {
            seq,
            exit_code: status.code().unwrap_or(-1),
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            truncated: state.truncated,
        },
    )
    .await
}

fn host_abandoned() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "host abandoned the command stream",
    )
}

async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

/// Build the event for one chunk, applying the per-pipe byte cap and the
/// per-stream chunk cap. Returns `None` when the chunk is dropped.
fn next_chunk(
    state: &mut StreamState,
    pipe: Pipe,
    data: &[u8],
) -> std::io::Result<Option<GuestStreamEvent>> {
    let cap = state.output_cap;
    let sent = match pipe {
        Pipe::Stdout => &mut state.stdout_sent,
        Pipe::Stderr => &mut state.stderr_sent,
    };
    let room = usize::try_from(cap.saturating_sub(*sent)).unwrap_or(usize::MAX);
    let mut take = room.min(data.len());
    if take > 0 && state.chunk_events >= MAX_STREAM_CHUNK_EVENTS {
        take = 0;
    }
    if take < data.len() {
        state.truncated = true;
    }
    if take == 0 {
        return Ok(None);
    }
    *sent += take as u64;
    state.chunk_events += 1;
    let seq = state.next_seq();
    let event = match pipe {
        Pipe::Stdout => GuestStreamEvent::stdout(seq, &data[..take]),
        Pipe::Stderr => GuestStreamEvent::stderr(seq, &data[..take]),
    }
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(event))
}

/// Write one event while watching the deadline and the host connection.
async fn write_guarded<R, W>(
    wr: &mut W,
    host_rd: &mut R,
    event: &GuestStreamEvent,
    deadline: Option<tokio::time::Instant>,
) -> Written
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut probe = [0u8; 1];
    tokio::select! {
        biased;
        () = sleep_until(deadline) => Written::Expired,
        _ = host_rd.read(&mut probe) => Written::HostGone,
        written = write_event(wr, event) => match written {
            Ok(()) => Written::Ok,
            Err(e) => Written::Failed(e),
        },
    }
}

async fn fail<W: AsyncWrite + Unpin>(
    wr: &mut W,
    kind: GuestErrorKind,
    message: String,
) -> std::io::Result<()> {
    notify(wr, &GuestStreamEvent::Error { kind, message }).await
}

/// Write a terminal event within [`NOTIFY_TIMEOUT`].
async fn notify<W: AsyncWrite + Unpin>(
    wr: &mut W,
    event: &GuestStreamEvent,
) -> std::io::Result<()> {
    tokio::time::timeout(NOTIFY_TIMEOUT, write_event(wr, event))
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "host did not accept the terminal event",
            ))
        })
}

async fn write_event<W: AsyncWrite + Unpin>(
    wr: &mut W,
    event: &GuestStreamEvent,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(event).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    wr.write_all(&bytes).await?;
    wr.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ne_protocol::guest::{
        MAX_STREAM_LINE_BYTES, MAX_STREAM_OUTPUT_BYTES, decode_bounded_chunk,
    };
    use tokio::io::{AsyncBufReadExt, BufReader};

    fn sh(script: &str, timeout_ms: u32) -> RunCommandRequest {
        RunCommandRequest {
            command: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            timeout_ms,
        }
    }

    /// Run the handler against an in-memory host and collect every event.
    async fn collect(req: RunCommandRequest, cap: u64) -> Vec<GuestStreamEvent> {
        let (host, guest) = tokio::io::duplex(1 << 20);
        let (mut g_rd, mut g_wr) = tokio::io::split(guest);
        let task = tokio::spawn(async move {
            run_command_stream(req, &mut g_rd, &mut g_wr, cap)
                .await
                .expect("stream runs to a terminal event");
        });
        // Keep the host write half open so the guest does not see EOF.
        let (h_rd, _h_wr) = tokio::io::split(host);
        let mut lines = BufReader::new(h_rd);
        let mut events = Vec::new();
        loop {
            let mut line = String::new();
            let n = lines.read_line(&mut line).await.expect("read event");
            if n == 0 {
                break;
            }
            assert!(line.len() <= MAX_STREAM_LINE_BYTES, "line over bound");
            let event: GuestStreamEvent = serde_json::from_str(line.trim_end()).expect("event");
            let terminal = event.is_terminal();
            events.push(event);
            if terminal {
                break;
            }
        }
        task.await.expect("join");
        events
    }

    fn stdout_bytes(events: &[GuestStreamEvent]) -> Vec<u8> {
        let mut out = Vec::new();
        for event in events {
            if let GuestStreamEvent::Stdout { data_b64, .. } = event {
                out.extend(decode_bounded_chunk(data_b64, MAX_STREAM_CHUNK_BYTES).expect("chunk"));
            }
        }
        out
    }

    fn assert_contiguous_seq(events: &[GuestStreamEvent]) {
        let seqs: Vec<u64> = events.iter().filter_map(GuestStreamEvent::seq).collect();
        let expected: Vec<u64> = (1..=seqs.len() as u64).collect();
        assert_eq!(seqs, expected, "seq must start at 1 and increase by one");
    }

    /// Parse whitespace-separated PIDs from the stream's stdout.
    fn pids(events: &[GuestStreamEvent]) -> Vec<u32> {
        String::from_utf8(stdout_bytes(events))
            .expect("utf8")
            .split_whitespace()
            .map(|p| p.parse().expect("pid"))
            .collect()
    }

    /// Whether `pid` exists and is not a zombie.
    fn alive(pid: u32) -> bool {
        let pid = Pid::from_raw(i32::try_from(pid).expect("pid fits i32"));
        if nix::sys::signal::kill(pid, None) == Err(nix::errno::Errno::ESRCH) {
            return false;
        }
        // An orphan killed with its group may wait for init to reap it.
        #[cfg(target_os = "linux")]
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some((_, rest)) = stat.rsplit_once(") ")
            && rest.starts_with('Z')
        {
            return false;
        }
        true
    }

    /// Wait until `pid` is gone or a zombie that only init can reap.
    async fn assert_dead(pid: u32) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive(pid) {
            assert!(Instant::now() < deadline, "process {pid} still alive");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The handler reaps its own command: no process, not even a zombie,
    /// remains under that PID.
    fn assert_reaped(pid: u32) {
        let pid = Pid::from_raw(i32::try_from(pid).expect("pid fits i32"));
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH),
            "command {pid} not killed and reaped"
        );
    }

    #[tokio::test]
    async fn streams_stdout_stderr_and_exit_code() {
        let events = collect(
            sh("printf out; printf err >&2; exit 3", 5_000),
            MAX_STREAM_OUTPUT_BYTES,
        )
        .await;
        assert_contiguous_seq(&events);
        assert_eq!(stdout_bytes(&events), b"out");
        assert!(
            events
                .iter()
                .any(|e| matches!(e, GuestStreamEvent::Stderr { .. }))
        );
        match events.last() {
            Some(GuestStreamEvent::Completed {
                exit_code,
                truncated,
                ..
            }) => {
                assert_eq!(*exit_code, 3);
                assert!(!truncated);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn large_output_is_split_into_bounded_chunks() {
        let events = collect(
            sh("head -c 200000 /dev/zero", 10_000),
            MAX_STREAM_OUTPUT_BYTES,
        )
        .await;
        assert_contiguous_seq(&events);
        assert!(
            events
                .iter()
                .filter(|e| matches!(e, GuestStreamEvent::Stdout { .. }))
                .count()
                >= 4,
            "200000 bytes need at least four 64 KiB chunks"
        );
        assert_eq!(stdout_bytes(&events).len(), 200_000);
    }

    #[tokio::test]
    async fn output_past_the_cap_is_dropped_and_flagged() {
        let events = collect(sh("head -c 5000 /dev/zero", 5_000), 100).await;
        assert_eq!(stdout_bytes(&events).len(), 100);
        assert!(matches!(
            events.last(),
            Some(GuestStreamEvent::Completed {
                truncated: true,
                exit_code: 0,
                ..
            })
        ));
    }

    #[test]
    fn chunks_past_the_event_cap_are_dropped_and_flagged() {
        let mut state = StreamState {
            seq: 0,
            stdout_sent: 0,
            stderr_sent: 0,
            chunk_events: MAX_STREAM_CHUNK_EVENTS - 1,
            truncated: false,
            output_cap: MAX_STREAM_OUTPUT_BYTES,
        };
        assert!(
            next_chunk(&mut state, Pipe::Stdout, b"a")
                .unwrap()
                .is_some()
        );
        assert!(!state.truncated);
        assert!(
            next_chunk(&mut state, Pipe::Stderr, b"b")
                .unwrap()
                .is_none()
        );
        assert!(state.truncated);
        assert_eq!(state.chunk_events, MAX_STREAM_CHUNK_EVENTS);
    }

    #[tokio::test]
    async fn timeout_kills_the_command_and_reports_timeout() {
        let started = Instant::now();
        let events = collect(sh("sleep 30", 200), MAX_STREAM_OUTPUT_BYTES).await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(matches!(
            events.last(),
            Some(GuestStreamEvent::Error {
                kind: GuestErrorKind::Timeout,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn timeout_kills_and_reaps_the_command_and_its_descendants() {
        // `$$` is the command; `$!` is a background descendant.
        let events = collect(
            sh("sleep 30 & echo $$ $!; wait", 500),
            MAX_STREAM_OUTPUT_BYTES,
        )
        .await;
        assert!(matches!(
            events.last(),
            Some(GuestStreamEvent::Error {
                kind: GuestErrorKind::Timeout,
                ..
            })
        ));
        let [child, descendant] = pids(&events)[..] else {
            panic!("expected two pids, got {events:?}");
        };
        assert_reaped(child);
        assert_dead(descendant).await;
    }

    #[tokio::test]
    async fn exit_completes_even_when_a_descendant_holds_the_pipes() {
        // The background `sleep` inherits stdout and stderr; the command
        // itself exits at once.
        let started = Instant::now();
        let events = collect(
            sh("sleep 30 & echo $$ $!; exit 4", 30_000),
            MAX_STREAM_OUTPUT_BYTES,
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "completion must not wait for the descendant's pipe"
        );
        assert!(matches!(
            events.last(),
            Some(GuestStreamEvent::Completed { exit_code: 4, .. })
        ));
        let [child, descendant] = pids(&events)[..] else {
            panic!("expected two pids, got {events:?}");
        };
        assert_reaped(child);
        assert_dead(descendant).await;
    }

    #[tokio::test]
    async fn a_stalled_host_cannot_hold_the_command_past_its_timeout() {
        // A 4 KiB pipe that the host stops reading after the first line.
        let (host, guest) = tokio::io::duplex(4096);
        let (mut g_rd, mut g_wr) = tokio::io::split(guest);
        let started = Instant::now();
        let task = tokio::spawn(async move {
            run_command_stream(
                sh("echo $$; exec yes", 500),
                &mut g_rd,
                &mut g_wr,
                MAX_STREAM_OUTPUT_BYTES,
            )
            .await
        });
        let (h_rd, _h_wr) = tokio::io::split(host);
        let mut lines = BufReader::new(h_rd);
        let mut line = String::new();
        lines.read_line(&mut line).await.expect("first event");
        let first: GuestStreamEvent = serde_json::from_str(line.trim_end()).expect("event");
        let pid: u32 = String::from_utf8(stdout_bytes(&[first]))
            .expect("utf8")
            .split_whitespace()
            .next()
            .expect("pid line")
            .parse()
            .expect("pid");

        let result = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("handler must stop at the deadline while its write is blocked")
            .expect("join");
        let err = result.expect_err("a blocked write ends the stream with an error");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_reaped(pid);
    }

    #[tokio::test]
    async fn spawn_failure_reports_command_failed() {
        let events = collect(
            RunCommandRequest {
                command: "/this/does/not/exist".into(),
                args: vec![],
                timeout_ms: 1_000,
            },
            MAX_STREAM_OUTPUT_BYTES,
        )
        .await;
        assert!(matches!(
            events.as_slice(),
            [GuestStreamEvent::Error {
                kind: GuestErrorKind::CommandFailed,
                ..
            }]
        ));
    }

    #[tokio::test]
    async fn host_disconnect_kills_the_command_and_its_descendants() {
        let (host, guest) = tokio::io::duplex(1 << 16);
        let (mut g_rd, mut g_wr) = tokio::io::split(guest);
        let started = Instant::now();
        let task = tokio::spawn(async move {
            run_command_stream(
                sh("sleep 30 & echo $$ $!; wait", 0),
                &mut g_rd,
                &mut g_wr,
                1024,
            )
            .await
        });
        let (h_rd, h_wr) = tokio::io::split(host);
        let mut lines = BufReader::new(h_rd);
        let mut line = String::new();
        lines.read_line(&mut line).await.expect("first event");
        let first: GuestStreamEvent = serde_json::from_str(line.trim_end()).expect("event");
        let [child, descendant] = pids(&[first])[..] else {
            panic!("expected two pids");
        };
        drop(lines.into_inner().unsplit(h_wr));
        let result = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("handler must stop after the host disconnects")
            .expect("join");
        assert!(result.is_err(), "a disconnect is reported as an error");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_reaped(child);
        assert_dead(descendant).await;
    }
}
