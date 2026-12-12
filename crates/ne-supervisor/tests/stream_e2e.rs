// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Streaming IPC end to end: IPC client → supervisor IPC server → a mock
//! guest on a real Unix socket that speaks the Firecracker host-initiated
//! vsock handshake (`CONNECT <port>\n` → `OK <host_port>\n`).
//!
//! Cross-platform: no KVM, no Firecracker. The mock guest stands in for the
//! vsock UDS that Firecracker exposes on the host.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ne_protocol::audit::{EventType, ListEventsRequest};
use ne_protocol::guest::{
    GuestErrorKind, GuestRequest, GuestStreamEvent, MAX_STREAM_LINE_BYTES, MAX_VSOCK_FRAME_BYTES,
};
use ne_protocol::profile::ExecutionProfile;
use ne_protocol::supervisor::{
    OpenVsockChannelRequest, RunCommandRequest, SupervisorErrorKind, SupervisorRequest,
    SupervisorResponse, SupervisorStreamEvent, VsockChannelFrame,
};
use ne_supervisor::command::Dispatcher;
use ne_supervisor::ipc::{IpcServer, PeerAuth};
use ne_supervisor::stream::StreamLimits;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};

const WS: &str = "wks-stream-1";
const HOST_PORT: u32 = 1_073_741_824;

// ---- Mock guest -----------------------------------------------------

/// A Unix-socket peer that answers the vsock handshake with `reply` and then
/// hands the connection to `behavior`. Records every `CONNECT` line.
struct MockGuest {
    path: PathBuf,
    connects: Arc<Mutex<Vec<String>>>,
}

fn spawn_mock_guest<F, Fut>(dir: &Path, reply: &'static str, behavior: F) -> MockGuest
where
    F: Fn(BufReader<OwnedReadHalf>, OwnedWriteHalf) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let path = dir.join("vsock.sock");
    let listener = UnixListener::bind(&path).expect("bind mock guest");
    let connects = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&connects);
    let behavior = Arc::new(behavior);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&seen);
            let behavior = Arc::clone(&behavior);
            tokio::spawn(async move {
                let (rd, mut wr) = stream.into_split();
                let mut rd = BufReader::new(rd);
                let mut line = String::new();
                if rd.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                seen.lock().unwrap().push(line.clone());
                if reply.is_empty() {
                    // Never answer: exercises the handshake timeout.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    return;
                }
                if wr.write_all(reply.as_bytes()).await.is_err() {
                    return;
                }
                if reply.starts_with("OK ") {
                    behavior(rd, wr).await;
                }
            });
        }
    });
    MockGuest { path, connects }
}

/// Read the guest's `RunCommandStream` request line.
async fn read_guest_request(
    rd: &mut BufReader<OwnedReadHalf>,
) -> ne_protocol::guest::RunCommandRequest {
    let mut line = String::new();
    rd.read_line(&mut line).await.expect("guest request");
    match serde_json::from_str::<GuestRequest>(line.trim_end()).expect("guest request json") {
        GuestRequest::RunCommandStream(req) => req,
        other => panic!("expected RunCommandStream, got {other:?}"),
    }
}

async fn send_guest(wr: &mut OwnedWriteHalf, event: &GuestStreamEvent) {
    let mut bytes = serde_json::to_vec(event).unwrap();
    bytes.push(b'\n');
    let _ = wr.write_all(&bytes).await;
}

// ---- Supervisor stack ------------------------------------------------

struct Stack {
    sock: PathBuf,
    dispatcher: Arc<Dispatcher>,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    server: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn stand_up(profile: ExecutionProfile, vsock_uds: Option<&Path>) -> Stack {
    stand_up_with(profile, vsock_uds, StreamLimits::default()).await
}

async fn stand_up_with(
    profile: ExecutionProfile,
    vsock_uds: Option<&Path>,
    limits: StreamLimits,
) -> Stack {
    let sock_dir = tempfile::tempdir().expect("sock dir");
    let sock = sock_dir.path().join("supervisor.sock");
    let server = IpcServer::bind(&sock, PeerAuth::DevDisabled)
        .await
        .expect("bind server");
    let audit_dir = tempfile::tempdir().expect("audit dir");
    let audit = ne_supervisor::audit::AuditLog::open(audit_dir.path())
        .await
        .expect("audit open");
    let attestation = ne_supervisor::attestation_factory::build_provider(
        ne_protocol::profile::AttestationBackend::Software,
        audit.signing_key(),
    )
    .expect("software provider");
    let mut cfg = ne_supervisor::workspace::WorkspaceManagerConfig::dev_defaults();
    cfg.execution_profile = profile;
    let workspaces = Arc::new(
        ne_supervisor::workspace::WorkspaceManager::new(cfg, audit.clone(), attestation, 64, 32768)
            .expect("workspace manager"),
    );
    let dispatcher = Dispatcher::new(workspaces, audit).with_stream_limits(limits);
    if let Some(uds) = vsock_uds {
        dispatcher.insert_vsock_uds_for_test(WS, uds.to_path_buf());
    }
    let dispatcher = Arc::new(dispatcher);
    let serving = Arc::clone(&dispatcher);
    let server = tokio::spawn(async move { server.serve(serving).await });
    Stack {
        sock,
        dispatcher,
        _dirs: (sock_dir, audit_dir),
        server,
    }
}

/// Open an IPC connection and send one request line.
async fn send_request(
    sock: &Path,
    req: &SupervisorRequest,
) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let stream = UnixStream::connect(sock).await.expect("connect");
    let (rd, mut wr) = stream.into_split();
    let mut bytes = serde_json::to_vec(req).unwrap();
    bytes.push(b'\n');
    wr.write_all(&bytes).await.expect("send request");
    (BufReader::new(rd), wr)
}

async fn read_json<T: serde::de::DeserializeOwned>(rd: &mut BufReader<OwnedReadHalf>) -> Option<T> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), rd.read_line(&mut line))
        .await
        .expect("read within 10s")
        .expect("read line");
    (n != 0).then(|| serde_json::from_str(line.trim_end()).expect("json line"))
}

/// Collect stream events until a terminal one, then require a clean close.
async fn collect_events(rd: &mut BufReader<OwnedReadHalf>) -> Vec<SupervisorStreamEvent> {
    let mut events = Vec::new();
    loop {
        let event: SupervisorStreamEvent = read_json(rd).await.expect("event before close");
        let terminal = event.is_terminal();
        events.push(event);
        if terminal {
            break;
        }
    }
    assert!(
        read_json::<serde_json::Value>(rd).await.is_none(),
        "connection must close after the terminal event"
    );
    events
}

fn exec_request(timeout_ms: u32) -> SupervisorRequest {
    SupervisorRequest::RunCommandStream(RunCommandRequest {
        workspace_id: WS.into(),
        guest_port: 52,
        command: "/bin/build".into(),
        args: vec!["--all".into()],
        timeout_ms,
    })
}

fn channel_request(guest_port: u32) -> SupervisorRequest {
    SupervisorRequest::OpenVsockChannel(OpenVsockChannelRequest {
        workspace_id: WS.into(),
        guest_port,
        lease_token: None,
    })
}

fn error_kind(event: &SupervisorStreamEvent) -> SupervisorErrorKind {
    match event {
        SupervisorStreamEvent::Error { kind, .. } => *kind,
        other => panic!("expected Error, got {other:?}"),
    }
}

async fn audit_events(sock: &Path) -> Vec<ne_protocol::audit::AuditEvent> {
    let (mut rd, _wr) = send_request(
        sock,
        &SupervisorRequest::ListEvents(ListEventsRequest {
            workspace_id: Some(WS.into()),
            since_chain_index: 0,
            limit: 100,
        }),
    )
    .await;
    match read_json::<SupervisorResponse>(&mut rd).await {
        Some(SupervisorResponse::Events(events)) => events.events,
        other => panic!("expected events, got {other:?}"),
    }
}

// ---- RunCommandStream ----------------------------------------------

#[tokio::test]
async fn exec_stream_relays_chunks_exit_code_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let seen_timeout = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&seen_timeout);
    let guest = spawn_mock_guest(dir.path(), "OK 1073741824\n", move |mut rd, mut wr| {
        let seen = Arc::clone(&seen);
        async move {
            let req = read_guest_request(&mut rd).await;
            assert_eq!(req.command, "/bin/build");
            assert_eq!(req.args, vec!["--all".to_string()]);
            *seen.lock().unwrap() = Some(req.timeout_ms);
            send_guest(&mut wr, &GuestStreamEvent::stdout(1, b"hello ").unwrap()).await;
            send_guest(&mut wr, &GuestStreamEvent::stderr(2, b"warn").unwrap()).await;
            send_guest(&mut wr, &GuestStreamEvent::stdout(3, b"world").unwrap()).await;
            send_guest(
                &mut wr,
                &GuestStreamEvent::Completed {
                    seq: 4,
                    exit_code: 7,
                    elapsed_ms: 42,
                    truncated: true,
                },
            )
            .await;
        }
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;

    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(5_000)).await;
    let events = collect_events(&mut rd).await;

    let seqs: Vec<u64> = events
        .iter()
        .filter_map(SupervisorStreamEvent::seq)
        .collect();
    assert_eq!(seqs, vec![1, 2, 3, 4]);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for event in &events {
        match event {
            SupervisorStreamEvent::Stdout { .. } => {
                stdout.extend(event.decode_chunk().unwrap().unwrap());
            }
            SupervisorStreamEvent::Stderr { .. } => {
                stderr.extend(event.decode_chunk().unwrap().unwrap());
            }
            _ => {}
        }
    }
    assert_eq!(stdout, b"hello world");
    assert_eq!(stderr, b"warn");
    assert_eq!(
        events.last(),
        Some(&SupervisorStreamEvent::Completed {
            seq: 4,
            workspace_id: WS.into(),
            exit_code: 7,
            elapsed_ms: 42,
            truncated: true,
        })
    );
    assert_eq!(guest.connects.lock().unwrap().as_slice(), ["CONNECT 52\n"]);
    assert_eq!(*seen_timeout.lock().unwrap(), Some(5_000));

    let audit = audit_events(&stack.sock).await;
    let exec = audit
        .iter()
        .find(|e| e.event_type == EventType::CommandExecuted)
        .expect("CommandExecuted audit event");
    assert_eq!(exec.payload["streaming"], true);
    assert_eq!(exec.payload["exit_code"], 7);
    assert_eq!(exec.payload["stdout_bytes"], 11);
}

#[tokio::test]
async fn exec_stream_maps_guest_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |mut rd, mut wr| async move {
        let _ = read_guest_request(&mut rd).await;
        send_guest(
            &mut wr,
            &GuestStreamEvent::Error {
                kind: GuestErrorKind::Timeout,
                message: "command exceeded timeout 100ms".into(),
            },
        )
        .await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(100)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(events.len(), 1);
    assert_eq!(error_kind(&events[0]), SupervisorErrorKind::Timeout);
}

#[tokio::test]
async fn exec_stream_host_deadline_fires_when_the_guest_is_silent() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |mut rd, wr| async move {
        let _keep_open = wr;
        let _ = read_guest_request(&mut rd).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let started = Instant::now();
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(100)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(error_kind(&events[0]), SupervisorErrorKind::Timeout);
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[tokio::test]
async fn exec_stream_client_disconnect_cancels_the_guest_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    let closed_tx = Arc::new(Mutex::new(Some(closed_tx)));
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", move |mut rd, mut wr| {
        let closed_tx = Arc::clone(&closed_tx);
        async move {
            let _ = read_guest_request(&mut rd).await;
            send_guest(&mut wr, &GuestStreamEvent::stdout(1, b"tick").unwrap()).await;
            // A real guest kills the command when this read sees EOF.
            let mut buf = [0u8; 1];
            let n = rd.read(&mut buf).await.unwrap_or(0);
            assert_eq!(n, 0, "the supervisor sends nothing after the request");
            let tx = closed_tx.lock().unwrap().take();
            if let Some(tx) = tx {
                let _ = tx.send(());
            }
        }
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, wr) = send_request(&stack.sock, &exec_request(0)).await;
    let first: SupervisorStreamEvent = read_json(&mut rd).await.expect("first event");
    assert!(matches!(
        first,
        SupervisorStreamEvent::Stdout { seq: 1, .. }
    ));
    drop(wr);
    drop(rd);
    tokio::time::timeout(Duration::from_secs(5), closed_rx)
        .await
        .expect("guest connection must close after the client disconnects")
        .expect("signal");

    // The cancellation is audited.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let audit = audit_events(&stack.sock).await;
    assert!(
        audit
            .iter()
            .any(|e| e.event_type == EventType::CommandExecuted
                && e.payload["error_kind"] == "cancelled"),
        "cancellation audit event missing: {audit:?}"
    );
}

#[tokio::test]
async fn exec_stream_rejects_out_of_order_seq() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |mut rd, mut wr| async move {
        let _ = read_guest_request(&mut rd).await;
        send_guest(&mut wr, &GuestStreamEvent::stdout(2, b"skip").unwrap()).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(0)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(events.len(), 1, "no out-of-order chunk reaches the client");
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::GuestProtocolError
    );
}

#[tokio::test]
async fn exec_stream_rejects_an_oversized_guest_line() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |mut rd, mut wr| async move {
        let _ = read_guest_request(&mut rd).await;
        let huge = vec![b'a'; MAX_STREAM_LINE_BYTES + 10];
        let _ = wr.write_all(&huge).await;
        let _ = wr.write_all(b"\n").await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(0)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::GuestProtocolError
    );
}

#[tokio::test]
async fn exec_stream_rejects_an_oversized_guest_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |mut rd, mut wr| async move {
        let _ = read_guest_request(&mut rd).await;
        // 70 000 raw bytes fit the line bound but break the chunk bound.
        let forged = GuestStreamEvent::Stdout {
            seq: 1,
            data_b64: BASE64.encode(vec![0u8; 70_000]),
        };
        send_guest(&mut wr, &forged).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(0)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::GuestProtocolError
    );
}

#[tokio::test]
async fn exec_stream_handshake_rejection_is_guest_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "ERR no listener\n", |_rd, _wr| async {});
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(0)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::GuestUnreachable
    );
}

#[tokio::test]
async fn exec_stream_validates_the_request() {
    let stack = stand_up(ExecutionProfile::Standard, None).await;
    for req in [
        RunCommandRequest {
            workspace_id: String::new(),
            guest_port: 52,
            command: "/bin/true".into(),
            args: vec![],
            timeout_ms: 0,
        },
        RunCommandRequest {
            workspace_id: WS.into(),
            guest_port: 52,
            command: String::new(),
            args: vec![],
            timeout_ms: 0,
        },
        RunCommandRequest {
            workspace_id: WS.into(),
            guest_port: 0,
            command: "/bin/true".into(),
            args: vec![],
            timeout_ms: 0,
        },
    ] {
        let (mut rd, _wr) =
            send_request(&stack.sock, &SupervisorRequest::RunCommandStream(req)).await;
        let events = collect_events(&mut rd).await;
        assert_eq!(error_kind(&events[0]), SupervisorErrorKind::InvalidRequest);
    }
}

#[tokio::test]
async fn exec_stream_unknown_workspace_fails_closed() {
    let stack = stand_up(ExecutionProfile::Standard, None).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(0)).await;
    let events = collect_events(&mut rd).await;
    let kind = error_kind(&events[0]);
    // Linux resolves the registry; other platforms have no microVMs.
    assert!(
        matches!(
            kind,
            SupervisorErrorKind::WorkspaceNotFound | SupervisorErrorKind::Unsupported
        ),
        "got {kind:?}"
    );
}

#[tokio::test]
async fn confidential_profile_rejects_exec_stream() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |_rd, _wr| async {});
    let stack = stand_up(ExecutionProfile::ConfidentialAzure, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(0)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::UnsupportedForProfile
    );
    assert!(guest.connects.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unary_requests_still_work_after_streaming_support() {
    let stack = stand_up(ExecutionProfile::Standard, None).await;
    let (mut rd, mut wr) = send_request(&stack.sock, &SupervisorRequest::Ping).await;
    assert!(matches!(
        read_json::<SupervisorResponse>(&mut rd).await,
        Some(SupervisorResponse::Pong { .. })
    ));
    // Lockstep: the same connection serves a second unary request.
    let mut bytes = serde_json::to_vec(&SupervisorRequest::Ping).unwrap();
    bytes.push(b'\n');
    wr.write_all(&bytes).await.unwrap();
    assert!(matches!(
        read_json::<SupervisorResponse>(&mut rd).await,
        Some(SupervisorResponse::Pong { .. })
    ));
}

// ---- Handshake -----------------------------------------------------

#[tokio::test]
async fn vsock_connect_returns_the_host_port_and_keeps_early_guest_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 1073741824\n", |_rd, mut wr| async move {
        let _ = wr.write_all(b"early").await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let mut conn = ne_supervisor::stream::vsock_connect(&guest.path, 2049, Duration::from_secs(2))
        .await
        .expect("handshake");
    assert_eq!(conn.host_port, HOST_PORT);
    let mut buf = [0u8; 5];
    conn.reader.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"early");
    assert_eq!(
        guest.connects.lock().unwrap().as_slice(),
        ["CONNECT 2049\n"]
    );
}

#[tokio::test]
async fn vsock_connect_times_out_without_a_reply() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "", |_rd, _wr| async {});
    let started = Instant::now();
    let err = ne_supervisor::stream::vsock_connect(&guest.path, 9, Duration::from_millis(200))
        .await
        .expect_err("no reply");
    assert!(matches!(
        err,
        ne_supervisor::stream::VsockConnectError::Timeout(200)
    ));
    assert_eq!(err.kind(), SupervisorErrorKind::Timeout);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn vsock_connect_rejects_a_malformed_reply() {
    for reply in ["OK\n", "OK abc\n", "OK 1 2\n"] {
        let dir = tempfile::tempdir().unwrap();
        let guest = spawn_mock_guest(dir.path(), reply, |_rd, _wr| async {});
        let err = ne_supervisor::stream::vsock_connect(&guest.path, 9, Duration::from_secs(2))
            .await
            .expect_err("malformed reply");
        assert!(
            matches!(err, ne_supervisor::stream::VsockConnectError::Rejected(_)),
            "reply {reply:?} gave {err:?}"
        );
    }
}

// ---- OpenVsockChannel ----------------------------------------------

/// Mock guest that echoes every byte it receives.
fn spawn_echo_guest(dir: &Path) -> MockGuest {
    spawn_mock_guest(dir, "OK 1073741824\n", |mut rd, mut wr| async move {
        let mut buf = vec![0u8; 8192];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if wr.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    })
}

async fn send_frame(wr: &mut OwnedWriteHalf, frame: &VsockChannelFrame) {
    let mut bytes = serde_json::to_vec(frame).unwrap();
    bytes.push(b'\n');
    wr.write_all(&bytes).await.unwrap();
}

/// Read data frames until `want` bytes have arrived.
async fn read_data(rd: &mut BufReader<OwnedReadHalf>, want: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < want {
        let frame: VsockChannelFrame = read_json(rd).await.expect("data frame");
        let data = frame
            .decode_data()
            .expect("frame within bounds")
            .unwrap_or_else(|| panic!("expected data, got {frame:?}"));
        assert!(data.len() <= MAX_VSOCK_FRAME_BYTES);
        got.extend(data);
    }
    got
}

#[tokio::test]
async fn vsock_channel_relays_bytes_both_ways_and_closes_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, mut wr) = send_request(&stack.sock, &channel_request(1024)).await;

    let opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    assert_eq!(
        opened,
        VsockChannelFrame::Opened {
            workspace_id: WS.into(),
            guest_port: 1024,
            host_port: HOST_PORT,
        }
    );
    assert_eq!(
        guest.connects.lock().unwrap().as_slice(),
        ["CONNECT 1024\n"]
    );

    send_frame(&mut wr, &VsockChannelFrame::data(b"ping").unwrap()).await;
    assert_eq!(read_data(&mut rd, 4).await, b"ping");

    let max: Vec<u8> = (0..MAX_VSOCK_FRAME_BYTES)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    send_frame(&mut wr, &VsockChannelFrame::data(&max).unwrap()).await;
    assert_eq!(read_data(&mut rd, max.len()).await, max);

    send_frame(
        &mut wr,
        &VsockChannelFrame::Closed {
            reason: "done".into(),
        },
    )
    .await;
    let closed: VsockChannelFrame = read_json(&mut rd).await.expect("closed ack");
    assert!(matches!(closed, VsockChannelFrame::Closed { .. }));
    assert!(read_json::<serde_json::Value>(&mut rd).await.is_none());

    tokio::time::sleep(Duration::from_millis(100)).await;
    let audit = audit_events(&stack.sock).await;
    assert!(
        audit
            .iter()
            .any(|e| e.event_type == EventType::VsockChannelOpened
                && e.payload["guest_port"] == 1024)
    );
    let closed = audit
        .iter()
        .find(|e| e.event_type == EventType::VsockChannelClosed)
        .expect("VsockChannelClosed audit event");
    assert_eq!(closed.payload["bytes_to_guest"], 4 + MAX_VSOCK_FRAME_BYTES);
    assert_eq!(
        closed.payload["bytes_from_guest"],
        4 + MAX_VSOCK_FRAME_BYTES
    );
}

#[tokio::test]
async fn vsock_channel_rejects_an_oversized_frame_and_tears_down() {
    let dir = tempfile::tempdir().unwrap();
    let (got_tx, got_rx) = tokio::sync::oneshot::channel::<usize>();
    let got_tx = Arc::new(Mutex::new(Some(got_tx)));
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", move |mut rd, wr| {
        let got_tx = Arc::clone(&got_tx);
        async move {
            let _keep_open = wr;
            let mut total = Vec::new();
            let _ = rd.read_to_end(&mut total).await;
            let tx = got_tx.lock().unwrap().take();
            if let Some(tx) = tx {
                let _ = tx.send(total.len());
            }
        }
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, mut wr) = send_request(&stack.sock, &channel_request(1024)).await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd).await,
        Some(VsockChannelFrame::Opened { .. })
    ));

    let forged = VsockChannelFrame::Data {
        data_b64: BASE64.encode(vec![0u8; MAX_VSOCK_FRAME_BYTES + 1]),
    };
    send_frame(&mut wr, &forged).await;
    match read_json::<VsockChannelFrame>(&mut rd).await {
        Some(VsockChannelFrame::Error { kind, .. }) => {
            assert_eq!(kind, SupervisorErrorKind::InvalidRequest);
        }
        other => panic!("expected Error, got {other:?}"),
    }
    assert!(read_json::<serde_json::Value>(&mut rd).await.is_none());
    let delivered = tokio::time::timeout(Duration::from_secs(5), got_rx)
        .await
        .expect("guest side must close")
        .expect("signal");
    assert_eq!(
        delivered, 0,
        "no byte of the oversized frame reaches the guest"
    );
}

#[tokio::test]
async fn vsock_channel_rejects_an_oversized_line() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, mut wr) = send_request(&stack.sock, &channel_request(1024)).await;
    let _opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    let huge = vec![b'x'; MAX_STREAM_LINE_BYTES + 10];
    let _ = wr.write_all(&huge).await;
    let _ = wr.write_all(b"\n").await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd).await,
        Some(VsockChannelFrame::Error {
            kind: SupervisorErrorKind::InvalidRequest,
            ..
        })
    ));
}

#[tokio::test]
async fn vsock_channel_rejects_unexpected_client_frames() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, mut wr) = send_request(&stack.sock, &channel_request(1024)).await;
    let _opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    send_frame(
        &mut wr,
        &VsockChannelFrame::Opened {
            workspace_id: WS.into(),
            guest_port: 1,
            host_port: 1,
        },
    )
    .await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd).await,
        Some(VsockChannelFrame::Error {
            kind: SupervisorErrorKind::InvalidRequest,
            ..
        })
    ));
}

#[tokio::test]
async fn vsock_channel_reports_guest_close() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |_rd, mut wr| async move {
        let _ = wr.write_all(b"bye").await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &channel_request(1024)).await;
    let _opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    assert_eq!(read_data(&mut rd, 3).await, b"bye");
    match read_json::<VsockChannelFrame>(&mut rd).await {
        Some(VsockChannelFrame::Closed { reason }) => assert!(reason.contains("guest")),
        other => panic!("expected Closed, got {other:?}"),
    }
}

#[tokio::test]
async fn vsock_channel_rejects_invalid_ports_before_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    for port in [0, ne_protocol::guest::DEFAULT_GUEST_AGENT_VSOCK_PORT] {
        let (mut rd, _wr) = send_request(&stack.sock, &channel_request(port)).await;
        match read_json::<VsockChannelFrame>(&mut rd).await {
            Some(VsockChannelFrame::Error { kind, .. }) => {
                assert_eq!(kind, SupervisorErrorKind::InvalidRequest, "port {port}");
            }
            other => panic!("expected Error for port {port}, got {other:?}"),
        }
        assert!(read_json::<serde_json::Value>(&mut rd).await.is_none());
    }
    assert!(guest.connects.lock().unwrap().is_empty());
}

#[tokio::test]
async fn vsock_channel_handshake_rejection_is_guest_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "NO\n", |_rd, _wr| async {});
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &channel_request(1024)).await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd).await,
        Some(VsockChannelFrame::Error {
            kind: SupervisorErrorKind::GuestUnreachable,
            ..
        })
    ));
}

#[tokio::test]
async fn confidential_profile_rejects_vsock_channel() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let stack = stand_up(ExecutionProfile::ConfidentialAzure, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &channel_request(1024)).await;
    match read_json::<VsockChannelFrame>(&mut rd).await {
        Some(VsockChannelFrame::Error { kind, message }) => {
            assert_eq!(kind, SupervisorErrorKind::UnsupportedForProfile);
            assert!(message.contains("confidential-azure"), "got {message}");
        }
        other => panic!("expected UnsupportedForProfile, got {other:?}"),
    }
    assert!(guest.connects.lock().unwrap().is_empty());
}

// ---- Admission, deadlines, and fail-closed teardown -----------------

fn quick_limits() -> StreamLimits {
    StreamLimits {
        frame_timeout: Duration::from_millis(300),
        notify_timeout: Duration::from_millis(500),
        ..StreamLimits::default()
    }
}

/// Retry `req` until the supervisor admits it and answers `Opened`.
async fn open_until_admitted(
    sock: &Path,
    req: &SupervisorRequest,
) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (mut rd, wr) = send_request(sock, req).await;
        match read_json::<VsockChannelFrame>(&mut rd).await {
            Some(VsockChannelFrame::Opened { .. }) => return (rd, wr),
            Some(VsockChannelFrame::Error {
                kind: SupervisorErrorKind::CapacityExceeded,
                ..
            }) => {
                assert!(Instant::now() < deadline, "the slot was never released");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            other => panic!("expected Opened or CapacityExceeded, got {other:?}"),
        }
    }
}

/// Mock guest that writes 64 KiB chunks until the connection breaks.
fn spawn_flooding_guest(dir: &Path) -> MockGuest {
    spawn_mock_guest(dir, "OK 7\n", |rd, mut wr| async move {
        let _keep_open = rd;
        let chunk = vec![b'f'; MAX_VSOCK_FRAME_BYTES];
        while wr.write_all(&chunk).await.is_ok() {}
    })
}

/// Mock guest that never reads, and reports how many bytes it got once the
/// supervisor closes the connection.
fn spawn_collecting_guest(dir: &Path) -> (MockGuest, tokio::sync::oneshot::Receiver<usize>) {
    let (got_tx, got_rx) = tokio::sync::oneshot::channel::<usize>();
    let got_tx = Arc::new(Mutex::new(Some(got_tx)));
    let guest = spawn_mock_guest(dir, "OK 7\n", move |mut rd, wr| {
        let got_tx = Arc::clone(&got_tx);
        async move {
            let _keep_open = wr;
            let mut total = Vec::new();
            let _ = rd.read_to_end(&mut total).await;
            let tx = got_tx.lock().unwrap().take();
            if let Some(tx) = tx {
                let _ = tx.send(total.len());
            }
        }
    });
    (guest, got_rx)
}

async fn wait_for_audit(
    sock: &Path,
    what: &str,
    found: impl Fn(&ne_protocol::audit::AuditEvent) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if audit_events(sock).await.iter().any(&found) {
            return;
        }
        assert!(Instant::now() < deadline, "audit event missing: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn vsock_channel_admission_bounds_channels_per_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let limits = StreamLimits {
        max_open_per_workspace: 1,
        ..StreamLimits::default()
    };
    let stack = stand_up_with(ExecutionProfile::Standard, Some(&guest.path), limits).await;

    let (mut rd1, mut wr1) = send_request(&stack.sock, &channel_request(1024)).await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd1).await,
        Some(VsockChannelFrame::Opened { .. })
    ));

    let (mut rd2, _wr2) = send_request(&stack.sock, &channel_request(1025)).await;
    match read_json::<VsockChannelFrame>(&mut rd2).await {
        Some(VsockChannelFrame::Error { kind, .. }) => {
            assert_eq!(kind, SupervisorErrorKind::CapacityExceeded);
        }
        other => panic!("expected CapacityExceeded, got {other:?}"),
    }
    assert!(read_json::<serde_json::Value>(&mut rd2).await.is_none());
    assert_eq!(
        guest.connects.lock().unwrap().len(),
        1,
        "a refused channel never opens the guest socket"
    );

    send_frame(
        &mut wr1,
        &VsockChannelFrame::Closed {
            reason: "done".into(),
        },
    )
    .await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd1).await,
        Some(VsockChannelFrame::Closed { .. })
    ));
    let _reopened = open_until_admitted(&stack.sock, &channel_request(1026)).await;
}

#[tokio::test]
async fn stream_admission_is_host_wide_and_covers_exec() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let limits = StreamLimits {
        max_open: 1,
        ..StreamLimits::default()
    };
    let stack = stand_up_with(ExecutionProfile::Standard, Some(&guest.path), limits).await;
    let (mut rd1, _wr1) = send_request(&stack.sock, &channel_request(1024)).await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd1).await,
        Some(VsockChannelFrame::Opened { .. })
    ));
    let (mut rd2, _wr2) = send_request(&stack.sock, &exec_request(1_000)).await;
    let events = collect_events(&mut rd2).await;
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::CapacityExceeded
    );
    assert_eq!(guest.connects.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn vsock_channel_slot_is_released_when_the_client_never_reads() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_flooding_guest(dir.path());
    let limits = StreamLimits {
        max_open_per_workspace: 1,
        ..quick_limits()
    };
    let stack = stand_up_with(ExecutionProfile::Standard, Some(&guest.path), limits).await;

    // Read `Opened`, then never read again and keep the connection open.
    let (mut stalled_rd, _stalled_wr) = send_request(&stack.sock, &channel_request(1024)).await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut stalled_rd).await,
        Some(VsockChannelFrame::Opened { .. })
    ));

    let _next = open_until_admitted(&stack.sock, &channel_request(1025)).await;
    wait_for_audit(&stack.sock, "stalled channel closed with timeout", |e| {
        e.event_type == EventType::VsockChannelClosed
            && e.payload["guest_port"] == 1024
            && e.payload["error_kind"] == "timeout"
    })
    .await;
}

#[tokio::test]
async fn vsock_channel_closes_after_the_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let limits = StreamLimits {
        channel_idle_timeout: Duration::from_millis(300),
        ..quick_limits()
    };
    let stack = stand_up_with(ExecutionProfile::Standard, Some(&guest.path), limits).await;
    let started = Instant::now();
    let (mut rd, _wr) = send_request(&stack.sock, &channel_request(1024)).await;
    let _opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    match read_json::<VsockChannelFrame>(&mut rd).await {
        Some(VsockChannelFrame::Error { kind, message }) => {
            assert_eq!(kind, SupervisorErrorKind::Timeout);
            assert!(message.contains("idle"), "got {message}");
        }
        other => panic!("expected an idle Timeout, got {other:?}"),
    }
    assert!(read_json::<serde_json::Value>(&mut rd).await.is_none());
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn vsock_channel_closes_at_its_lifetime_even_when_busy() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let limits = StreamLimits {
        channel_lifetime: Duration::from_millis(800),
        ..quick_limits()
    };
    let stack = stand_up_with(ExecutionProfile::Standard, Some(&guest.path), limits).await;
    let started = Instant::now();
    let (mut rd, mut wr) = send_request(&stack.sock, &channel_request(1024)).await;
    let _opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    let pinger = tokio::spawn(async move {
        let frame = serde_json::to_vec(&VsockChannelFrame::data(b"ping").unwrap()).unwrap();
        loop {
            if wr.write_all(&frame).await.is_err() || wr.write_all(b"\n").await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let mut echoed = 0;
    loop {
        match read_json::<VsockChannelFrame>(&mut rd).await {
            Some(VsockChannelFrame::Data { .. }) => echoed += 1,
            Some(VsockChannelFrame::Error { kind, message }) => {
                assert_eq!(kind, SupervisorErrorKind::Timeout);
                assert!(message.contains("lifetime"), "got {message}");
                break;
            }
            other => panic!("expected data or a lifetime Timeout, got {other:?}"),
        }
    }
    pinger.abort();
    assert!(echoed > 0, "the channel carried traffic until the end");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(700) && elapsed < Duration::from_secs(5),
        "closed after {elapsed:?}"
    );
}

#[tokio::test]
async fn vsock_channel_rejects_a_client_frame_that_never_completes() {
    let dir = tempfile::tempdir().unwrap();
    let (guest, got_rx) = spawn_collecting_guest(dir.path());
    let stack = stand_up_with(
        ExecutionProfile::Standard,
        Some(&guest.path),
        quick_limits(),
    )
    .await;
    let (mut rd, mut wr) = send_request(&stack.sock, &channel_request(1024)).await;
    let _opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    wr.write_all(br#"{"frame":"data","data_b64":"cGl"#)
        .await
        .unwrap();
    match read_json::<VsockChannelFrame>(&mut rd).await {
        Some(VsockChannelFrame::Error { kind, message }) => {
            assert_eq!(kind, SupervisorErrorKind::Timeout);
            assert!(message.contains("did not complete"), "got {message}");
        }
        other => panic!("expected a frame Timeout, got {other:?}"),
    }
    let delivered = tokio::time::timeout(Duration::from_secs(5), got_rx)
        .await
        .expect("guest side must close")
        .expect("signal");
    assert_eq!(delivered, 0);
}

#[tokio::test]
async fn vsock_channel_guest_write_failure_is_an_error_not_a_close() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |rd, wr| async move {
        let _hold = (rd, wr);
        std::future::pending::<()>().await;
    });
    let stack = stand_up_with(
        ExecutionProfile::Standard,
        Some(&guest.path),
        quick_limits(),
    )
    .await;
    let (mut rd, mut wr) = send_request(&stack.sock, &channel_request(1024)).await;
    let _opened: VsockChannelFrame = read_json(&mut rd).await.expect("opened");
    // The guest never reads, so the supervisor's guest write stalls.
    let sender = tokio::spawn(async move {
        let mut frame = serde_json::to_vec(
            &VsockChannelFrame::data(&vec![1u8; MAX_VSOCK_FRAME_BYTES]).unwrap(),
        )
        .unwrap();
        frame.push(b'\n');
        while wr.write_all(&frame).await.is_ok() {}
    });
    match read_json::<VsockChannelFrame>(&mut rd).await {
        Some(VsockChannelFrame::Error { kind, .. }) => {
            assert_eq!(kind, SupervisorErrorKind::GuestUnreachable);
        }
        other => panic!("expected GuestUnreachable, got {other:?}"),
    }
    sender.abort();
}

#[tokio::test]
async fn exec_stream_stalled_client_cannot_hold_the_guest_past_the_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    let closed_tx = Arc::new(Mutex::new(Some(closed_tx)));
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", move |mut rd, mut wr| {
        let closed_tx = Arc::clone(&closed_tx);
        async move {
            let _ = read_guest_request(&mut rd).await;
            let chunk = vec![b'o'; ne_protocol::guest::MAX_STREAM_CHUNK_BYTES];
            for seq in 1.. {
                let mut line =
                    serde_json::to_vec(&GuestStreamEvent::stdout(seq, &chunk).unwrap()).unwrap();
                line.push(b'\n');
                if wr.write_all(&line).await.is_err() {
                    break;
                }
            }
            let tx = closed_tx.lock().unwrap().take();
            if let Some(tx) = tx {
                let _ = tx.send(());
            }
        }
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    // Send the request, then never read and never close.
    let (_rd, _wr) = send_request(&stack.sock, &exec_request(100)).await;
    tokio::time::timeout(Duration::from_secs(10), closed_rx)
        .await
        .expect("the guest connection must close at the host deadline")
        .expect("signal");
    wait_for_audit(&stack.sock, "host timeout of the stalled stream", |e| {
        e.event_type == EventType::CommandExecuted
            && e.payload["error_kind"] == "timeout"
            && e.payload["timeout_origin"] == "host"
    })
    .await;
}

#[tokio::test]
async fn exec_stream_deadline_covers_a_blocked_request_write() {
    let dir = tempfile::tempdir().unwrap();
    // The guest accepts the connection but never reads the request.
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |rd, wr| async move {
        let _keep_open = (rd, wr);
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let started = Instant::now();
    let req = SupervisorRequest::RunCommandStream(RunCommandRequest {
        workspace_id: WS.into(),
        guest_port: 52,
        command: "/bin/build".into(),
        args: vec!["x".repeat(900_000)],
        timeout_ms: 100,
    });
    let (mut rd, _wr) = send_request(&stack.sock, &req).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(error_kind(&events[0]), SupervisorErrorKind::Timeout);
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[tokio::test]
async fn exec_stream_client_cancel_interrupts_a_blocked_request_write() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |rd, wr| async move {
        let _keep_open = (rd, wr);
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let req = SupervisorRequest::RunCommandStream(RunCommandRequest {
        workspace_id: WS.into(),
        guest_port: 52,
        command: "/bin/build".into(),
        args: vec!["x".repeat(900_000)],
        timeout_ms: 0,
    });
    let (rd, wr) = send_request(&stack.sock, &req).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop((rd, wr));
    wait_for_audit(&stack.sock, "cancelled blocked stream", |e| {
        e.event_type == EventType::CommandExecuted && e.payload["error_kind"] == "cancelled"
    })
    .await;
}

#[tokio::test]
async fn exec_stream_rejects_an_empty_guest_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_mock_guest(dir.path(), "OK 7\n", |mut rd, mut wr| async move {
        let _ = read_guest_request(&mut rd).await;
        send_guest(
            &mut wr,
            &GuestStreamEvent::Stdout {
                seq: 1,
                data_b64: String::new(),
            },
        )
        .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(0)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(events.len(), 1, "the empty chunk never reaches the client");
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::GuestProtocolError
    );
}

#[tokio::test]
async fn vsock_channel_rejects_ports_used_by_typed_guest_operations() {
    let dir = tempfile::tempdir().unwrap();
    let guest = spawn_echo_guest(dir.path());
    let stack = stand_up(ExecutionProfile::Standard, Some(&guest.path)).await;

    // A unary command on an alternate agent port records that port, whatever
    // the command's own result is.
    let (mut rd, _wr) = send_request(
        &stack.sock,
        &SupervisorRequest::RunCommand(RunCommandRequest {
            workspace_id: WS.into(),
            guest_port: 2000,
            command: "/bin/true".into(),
            args: vec![],
            timeout_ms: 100,
        }),
    )
    .await;
    let _unary: SupervisorResponse = read_json(&mut rd).await.expect("unary response");

    // A streamed command records its port too.
    let stream_req = SupervisorRequest::RunCommandStream(RunCommandRequest {
        workspace_id: WS.into(),
        guest_port: 2002,
        command: "/bin/true".into(),
        args: vec![],
        timeout_ms: 100,
    });
    let (mut rd, _wr) = send_request(&stack.sock, &stream_req).await;
    let _events = collect_events(&mut rd).await;

    for port in [2000, 2002] {
        let connects_before = guest.connects.lock().unwrap().len();
        let (mut rd, _wr) = send_request(&stack.sock, &channel_request(port)).await;
        match read_json::<VsockChannelFrame>(&mut rd).await {
            Some(VsockChannelFrame::Error { kind, message }) => {
                assert_eq!(kind, SupervisorErrorKind::InvalidRequest, "port {port}");
                assert!(message.contains("agent port"), "got {message}");
            }
            other => panic!("expected InvalidRequest for port {port}, got {other:?}"),
        }
        assert_eq!(guest.connects.lock().unwrap().len(), connects_before);
    }
    let (mut rd, _wr) = send_request(&stack.sock, &channel_request(2001)).await;
    assert!(matches!(
        read_json::<VsockChannelFrame>(&mut rd).await,
        Some(VsockChannelFrame::Opened { .. })
    ));
}

#[tokio::test]
async fn streaming_open_fails_when_the_workspace_is_replaced_during_the_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vsock.sock");
    let listener = UnixListener::bind(&path).expect("bind mock guest");
    let slot: Arc<Mutex<Option<Arc<Dispatcher>>>> = Arc::default();
    let replacer = Arc::clone(&slot);
    let replaced_path = path.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (rd, mut wr) = stream.into_split();
            let mut rd = BufReader::new(rd);
            let mut line = String::new();
            let _ = rd.read_line(&mut line).await;
            // Destroy and re-create the workspace on the same socket path
            // before the handshake completes.
            let dispatcher = replacer.lock().unwrap().clone();
            if let Some(dispatcher) = dispatcher {
                dispatcher.insert_vsock_uds_for_test(WS, replaced_path.clone());
            }
            let _ = wr.write_all(b"OK 7\n").await;
            tokio::spawn(async move {
                let _keep_open = (rd, wr);
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });
    let stack = stand_up(ExecutionProfile::Standard, Some(&path)).await;
    *slot.lock().unwrap() = Some(Arc::clone(&stack.dispatcher));

    let (mut rd, _wr) = send_request(&stack.sock, &channel_request(1024)).await;
    match read_json::<VsockChannelFrame>(&mut rd).await {
        Some(VsockChannelFrame::Error { kind, message }) => {
            assert_eq!(kind, SupervisorErrorKind::WorkspaceNotFound);
            assert!(message.contains("replaced"), "got {message}");
        }
        other => panic!("expected WorkspaceNotFound, got {other:?}"),
    }
    let (mut rd, _wr) = send_request(&stack.sock, &exec_request(1_000)).await;
    let events = collect_events(&mut rd).await;
    assert_eq!(
        error_kind(&events[0]),
        SupervisorErrorKind::WorkspaceNotFound
    );
}
