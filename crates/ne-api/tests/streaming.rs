// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Streaming front doors end to end: gRPC `ExecuteCommandStream`, gRPC
//! `OpenVsockChannel`, and REST SSE `/v1/workspaces/{id}/exec/stream`,
//! each against an in-process fake supervisor that speaks the streaming
//! NDJSON IPC.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ne_api::core::RuntimeCore;
use ne_api::server::RuntimeService;
use ne_api::supervisor_client::SupervisorClient;
use ne_protocol::grpc::runtime::v1 as pb;
use ne_protocol::grpc::runtime::v1::runtime_client::RuntimeClient;
use ne_protocol::grpc::runtime::v1::runtime_server::RuntimeServer;
use ne_protocol::guest::{MAX_VSOCK_FRAME_BYTES, encode_bounded_chunk};
use ne_protocol::supervisor::{
    SupervisorErrorKind, SupervisorRequest, SupervisorResponse, SupervisorStreamEvent,
    VsockChannelFrame,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tower::ServiceExt;

// ---- Fake streaming supervisor -------------------------------------

/// Log of what the fake supervisor saw.
#[derive(Default)]
struct Seen {
    requests: Vec<SupervisorRequest>,
    data_frames: Vec<Vec<u8>>,
    client_closed: bool,
    connection_ended: bool,
}

type SeenLog = Arc<Mutex<Seen>>;

/// How the fake supervisor answers.
#[derive(Clone)]
enum Script {
    /// Reply to `RunCommandStream` with these events, then hold the
    /// connection open until the client goes away.
    Exec(Vec<SupervisorStreamEvent>),
    /// Reply to `OpenVsockChannel` with `Opened` and echo data frames.
    Echo,
    /// Reply to any streaming request with this one line.
    Reject(SupervisorErrorKind),
    /// Reply with a unary `SupervisorResponse::Error`, as the supervisor
    /// does when it rejects the peer before parsing the request.
    UnaryReject(SupervisorErrorKind),
    /// Reply to `RunCommandStream` with these events, then close the
    /// connection without a terminal event.
    ExecThenHangUp(Vec<SupervisorStreamEvent>),
}

fn spawn_fake_supervisor(dir: &Path, script: Script) -> (PathBuf, SeenLog) {
    let path = dir.join("super.sock");
    let listener = UnixListener::bind(&path).expect("bind fake supervisor");
    let seen: SeenLog = Arc::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let log = Arc::clone(&log);
            let script = script.clone();
            tokio::spawn(async move {
                let (rd, wr) = stream.into_split();
                serve_one(BufReader::new(rd), wr, script, &log).await;
                log.lock().unwrap().connection_ended = true;
            });
        }
    });
    (path, seen)
}

async fn write_line<T: serde::Serialize + Sync>(wr: &mut OwnedWriteHalf, value: &T) {
    let mut bytes = serde_json::to_vec(value).unwrap();
    bytes.push(b'\n');
    let _ = wr.write_all(&bytes).await;
}

async fn serve_one(
    mut rd: BufReader<OwnedReadHalf>,
    mut wr: OwnedWriteHalf,
    script: Script,
    log: &SeenLog,
) {
    let mut line = String::new();
    if rd.read_line(&mut line).await.unwrap_or(0) == 0 {
        return;
    }
    let req: SupervisorRequest = serde_json::from_str(line.trim_end()).expect("request json");
    let is_channel = matches!(req, SupervisorRequest::OpenVsockChannel(_));
    log.lock().unwrap().requests.push(req);
    match script {
        Script::UnaryReject(kind) => {
            write_line(
                &mut wr,
                &SupervisorResponse::Error {
                    kind,
                    message: "unauthorized peer uid 4242".into(),
                },
            )
            .await;
        }
        Script::ExecThenHangUp(events) => {
            for event in &events {
                write_line(&mut wr, event).await;
            }
        }
        Script::Reject(kind) => {
            if is_channel {
                write_line(
                    &mut wr,
                    &VsockChannelFrame::Error {
                        kind,
                        message: "rejected".into(),
                    },
                )
                .await;
            } else {
                write_line(
                    &mut wr,
                    &SupervisorStreamEvent::Error {
                        kind,
                        message: "rejected".into(),
                    },
                )
                .await;
            }
        }
        Script::Exec(events) => {
            for event in &events {
                write_line(&mut wr, event).await;
            }
            // Hold until the client goes away (EOF), like the supervisor's
            // cancellation watch.
            let mut rest = String::new();
            let _ = rd.read_line(&mut rest).await;
        }
        Script::Echo => {
            write_line(
                &mut wr,
                &VsockChannelFrame::Opened {
                    workspace_id: "wks-1".into(),
                    guest_port: 1024,
                    host_port: 1_073_741_824,
                },
            )
            .await;
            loop {
                let mut frame_line = String::new();
                if rd.read_line(&mut frame_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let frame: VsockChannelFrame =
                    serde_json::from_str(frame_line.trim_end()).expect("frame json");
                match frame {
                    VsockChannelFrame::Data { .. } => {
                        let data = frame.decode_data().expect("bounded").expect("data");
                        log.lock().unwrap().data_frames.push(data.clone());
                        write_line(&mut wr, &VsockChannelFrame::data(&data).unwrap()).await;
                    }
                    VsockChannelFrame::Closed { .. } => {
                        log.lock().unwrap().client_closed = true;
                        write_line(
                            &mut wr,
                            &VsockChannelFrame::Closed {
                                reason: "client closed the channel".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    other => panic!("unexpected client frame {other:?}"),
                }
            }
        }
    }
}

fn stdout(seq: u64, data: &[u8]) -> SupervisorStreamEvent {
    SupervisorStreamEvent::Stdout {
        seq,
        data_b64: encode_bounded_chunk(data, 64).unwrap(),
    }
}

fn stderr(seq: u64, data: &[u8]) -> SupervisorStreamEvent {
    SupervisorStreamEvent::Stderr {
        seq,
        data_b64: encode_bounded_chunk(data, 64).unwrap(),
    }
}

fn completed(seq: u64, exit_code: i32) -> SupervisorStreamEvent {
    SupervisorStreamEvent::Completed {
        seq,
        workspace_id: "wks-1".into(),
        exit_code,
        elapsed_ms: 9,
        truncated: false,
    }
}

// ---- gRPC stack ------------------------------------------------------

struct Grpc {
    client: RuntimeClient<tonic::transport::Channel>,
    seen: SeenLog,
    _dir: tempfile::TempDir,
}

async fn grpc_stack(script: Script) -> Grpc {
    let dir = tempfile::tempdir().expect("tmpdir");
    let (sock, seen) = spawn_fake_supervisor(dir.path(), script);
    let port = StdTcpListener::bind("127.0.0.1:0")
        .expect("bind 0")
        .local_addr()
        .expect("addr")
        .port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let svc = RuntimeService::new(Arc::new(RuntimeCore::new(SupervisorClient::new(sock))));
    tokio::spawn(async move {
        Server::builder()
            .add_service(RuntimeServer::new(svc))
            .serve(addr)
            .await
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while tokio::net::TcpStream::connect(addr).await.is_err() {
        assert!(Instant::now() < deadline, "gRPC server never started");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let client = RuntimeClient::connect(format!("http://{addr}"))
        .await
        .expect("connect");
    Grpc {
        client,
        seen,
        _dir: dir,
    }
}

fn exec_request(command: &str) -> pb::ExecuteCommandRequest {
    pb::ExecuteCommandRequest {
        workspace_id: "wks-1".into(),
        command: command.into(),
        args: vec!["-v".into()],
        timeout_ms: 1_000,
        guest_port: 0,
    }
}

fn open_message(guest_port: u32) -> pb::VsockChannelClientMessage {
    pb::VsockChannelClientMessage {
        msg: Some(pb::vsock_channel_client_message::Msg::Open(
            pb::VsockChannelOpen {
                workspace_id: "wks-1".into(),
                guest_port,
            },
        )),
    }
}

fn data_message(data: Vec<u8>) -> pb::VsockChannelClientMessage {
    pb::VsockChannelClientMessage {
        msg: Some(pb::vsock_channel_client_message::Msg::Data(
            pb::VsockChannelData { data },
        )),
    }
}

async fn next_event(
    stream: &mut tonic::Streaming<pb::VsockChannelServerMessage>,
) -> pb::vsock_channel_server_message::Event {
    tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("message within 5s")
        .expect("ok message")
        .expect("message before end")
        .event
        .expect("event set")
}

// ---- gRPC ExecuteCommandStream --------------------------------------

#[tokio::test]
async fn grpc_execute_command_stream_relays_output_and_completion() {
    let mut stack = grpc_stack(Script::Exec(vec![
        stdout(1, b"hello "),
        stderr(2, b"warn"),
        stdout(3, b"world"),
        completed(4, 3),
    ]))
    .await;
    let mut stream = stack
        .client
        .execute_command_stream(exec_request("/bin/build"))
        .await
        .expect("stream starts")
        .into_inner();

    let mut seqs = Vec::new();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut done = None;
    while let Some(event) = stream.message().await.expect("ok event") {
        assert_eq!(event.workspace_id, "wks-1");
        seqs.push(event.seq);
        match event.event.expect("event set") {
            pb::execute_command_event::Event::Stdout(c) => out.extend(c.data),
            pb::execute_command_event::Event::Stderr(c) => err.extend(c.data),
            pb::execute_command_event::Event::Completed(c) => done = Some(c),
        }
    }
    assert_eq!(seqs, vec![1, 2, 3, 4]);
    assert_eq!(out, b"hello world");
    assert_eq!(err, b"warn");
    let done = done.expect("completed event");
    assert_eq!(done.exit_code, 3);
    assert_eq!(done.elapsed_ms, 9);

    let seen = stack.seen.lock().unwrap();
    match seen.requests.as_slice() {
        [SupervisorRequest::RunCommandStream(r)] => {
            assert_eq!(r.guest_port, 52, "0 defaults to the agent port");
            assert_eq!(r.command, "/bin/build");
            assert_eq!(r.timeout_ms, 1_000);
        }
        other => panic!("unexpected requests {other:?}"),
    }
}

#[tokio::test]
async fn grpc_execute_command_stream_first_error_is_a_call_status() {
    let mut stack = grpc_stack(Script::Reject(SupervisorErrorKind::WorkspaceNotFound)).await;
    let status = stack
        .client
        .execute_command_stream(exec_request("/bin/true"))
        .await
        .expect_err("rejected");
    assert_eq!(status.code(), tonic::Code::NotFound);
}

#[tokio::test]
async fn grpc_execute_command_stream_unsupported_profile_is_failed_precondition() {
    let mut stack = grpc_stack(Script::Reject(SupervisorErrorKind::UnsupportedForProfile)).await;
    let status = stack
        .client
        .execute_command_stream(exec_request("/bin/true"))
        .await
        .expect_err("rejected");
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
}

#[tokio::test]
async fn grpc_execute_command_stream_mid_stream_error_ends_with_status() {
    let mut stack = grpc_stack(Script::Exec(vec![
        stdout(1, b"partial"),
        SupervisorStreamEvent::Error {
            kind: SupervisorErrorKind::Timeout,
            message: "late".into(),
        },
    ]))
    .await;
    let mut stream = stack
        .client
        .execute_command_stream(exec_request("/bin/slow"))
        .await
        .expect("stream starts")
        .into_inner();
    let first = stream.message().await.expect("first ok").expect("first");
    assert_eq!(first.seq, 1);
    let status = stream.message().await.expect_err("timeout status");
    assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
}

#[tokio::test]
async fn grpc_execute_command_stream_validates_input() {
    let mut stack = grpc_stack(Script::Exec(vec![])).await;
    let status = stack
        .client
        .execute_command_stream(exec_request(""))
        .await
        .expect_err("empty command");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    let mut no_ws = exec_request("/bin/true");
    no_ws.workspace_id.clear();
    let status = stack
        .client
        .execute_command_stream(no_ws)
        .await
        .expect_err("empty workspace");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(stack.seen.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn grpc_execute_command_stream_client_drop_closes_the_supervisor_connection() {
    let mut stack = grpc_stack(Script::Exec(vec![stdout(1, b"tick")])).await;
    let mut stream = stack
        .client
        .execute_command_stream(exec_request("/bin/long"))
        .await
        .expect("stream starts")
        .into_inner();
    let first = stream.message().await.expect("ok").expect("first");
    assert_eq!(first.seq, 1);
    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !stack.seen.lock().unwrap().connection_ended {
        assert!(
            Instant::now() < deadline,
            "supervisor connection must close after the client cancels"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---- gRPC OpenVsockChannel ------------------------------------------

#[tokio::test]
async fn grpc_open_vsock_channel_relays_both_ways_and_closes() {
    let mut stack = grpc_stack(Script::Echo).await;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(open_message(1024)).await.unwrap();
    let mut stream = stack
        .client
        .open_vsock_channel(ReceiverStream::new(rx))
        .await
        .expect("channel opens")
        .into_inner();

    match next_event(&mut stream).await {
        pb::vsock_channel_server_message::Event::Opened(o) => {
            assert_eq!(o.workspace_id, "wks-1");
            assert_eq!(o.guest_port, 1024);
        }
        other => panic!("expected opened, got {other:?}"),
    }

    tx.send(data_message(b"ping".to_vec())).await.unwrap();
    match next_event(&mut stream).await {
        pb::vsock_channel_server_message::Event::Data(d) => assert_eq!(d.data, b"ping"),
        other => panic!("expected data, got {other:?}"),
    }
    let max = vec![9u8; MAX_VSOCK_FRAME_BYTES];
    tx.send(data_message(max.clone())).await.unwrap();
    match next_event(&mut stream).await {
        pb::vsock_channel_server_message::Event::Data(d) => assert_eq!(d.data, max),
        other => panic!("expected data, got {other:?}"),
    }

    // Closing the client stream closes the channel.
    drop(tx);
    match next_event(&mut stream).await {
        pb::vsock_channel_server_message::Event::Closed(c) => {
            assert!(c.reason.contains("closed"), "got {}", c.reason);
        }
        other => panic!("expected closed, got {other:?}"),
    }
    assert!(stream.message().await.expect("clean end").is_none());

    let seen = stack.seen.lock().unwrap();
    assert!(matches!(
        seen.requests.as_slice(),
        [SupervisorRequest::OpenVsockChannel(r)] if r.guest_port == 1024 && r.workspace_id == "wks-1"
    ));
    assert_eq!(seen.data_frames, vec![b"ping".to_vec(), max]);
    assert!(seen.client_closed);
}

#[tokio::test]
async fn grpc_open_vsock_channel_requires_open_first() {
    let mut stack = grpc_stack(Script::Echo).await;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(data_message(b"early".to_vec())).await.unwrap();
    let status = stack
        .client
        .open_vsock_channel(ReceiverStream::new(rx))
        .await
        .expect_err("data before open");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(stack.seen.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn grpc_open_vsock_channel_rejects_a_second_open() {
    let mut stack = grpc_stack(Script::Echo).await;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(open_message(1024)).await.unwrap();
    let mut stream = stack
        .client
        .open_vsock_channel(ReceiverStream::new(rx))
        .await
        .expect("channel opens")
        .into_inner();
    let _opened = next_event(&mut stream).await;
    tx.send(open_message(2048)).await.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("within 5s")
        .expect_err("second open");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn grpc_open_vsock_channel_rejects_an_oversized_frame_and_tears_down() {
    let mut stack = grpc_stack(Script::Echo).await;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(open_message(1024)).await.unwrap();
    let mut stream = stack
        .client
        .open_vsock_channel(ReceiverStream::new(rx))
        .await
        .expect("channel opens")
        .into_inner();
    let _opened = next_event(&mut stream).await;
    tx.send(data_message(vec![0u8; MAX_VSOCK_FRAME_BYTES + 1]))
        .await
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("within 5s")
        .expect_err("oversized frame");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);

    let deadline = Instant::now() + Duration::from_secs(5);
    while !stack.seen.lock().unwrap().connection_ended {
        assert!(
            Instant::now() < deadline,
            "supervisor connection must close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        stack.seen.lock().unwrap().data_frames.is_empty(),
        "no oversized bytes reach the supervisor"
    );
    assert!(
        !stack.seen.lock().unwrap().client_closed,
        "a violation aborts the channel; it is not an orderly close"
    );
}

#[tokio::test]
async fn grpc_open_vsock_channel_validates_the_port() {
    let mut stack = grpc_stack(Script::Echo).await;
    for port in [0, 52] {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.send(open_message(port)).await.unwrap();
        let status = stack
            .client
            .open_vsock_channel(ReceiverStream::new(rx))
            .await
            .expect_err("invalid port");
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "port {port}");
    }
    assert!(stack.seen.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn grpc_open_vsock_channel_maps_profile_rejection() {
    let mut stack = grpc_stack(Script::Reject(SupervisorErrorKind::UnsupportedForProfile)).await;
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(open_message(1024)).await.unwrap();
    let status = stack
        .client
        .open_vsock_channel(ReceiverStream::new(rx))
        .await
        .expect_err("profile rejection");
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
}

// ---- REST SSE --------------------------------------------------------

fn rest_app(script: Script) -> (axum::Router, SeenLog, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tmpdir");
    let (sock, seen) = spawn_fake_supervisor(dir.path(), script);
    let core = Arc::new(RuntimeCore::new(SupervisorClient::new(sock)));
    (ne_api::rest::router(core), seen, dir)
}

fn sse_request(body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/workspaces/wks-1/exec/stream")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// Parse an SSE body into `(event, data)` pairs.
fn parse_sse(body: &str) -> Vec<(String, serde_json::Value)> {
    body.split("\n\n")
        .filter_map(|block| {
            let mut name = None;
            let mut data = None;
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("event:") {
                    name = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("data:") {
                    data = Some(serde_json::from_str(v.trim()).expect("data json"));
                }
            }
            Some((name?, data?))
        })
        .collect()
}

#[tokio::test]
async fn rest_exec_stream_emits_sse_events() {
    let (app, seen, _dir) = rest_app(Script::Exec(vec![
        stdout(1, b"hi"),
        stderr(2, b"oops"),
        completed(3, 0),
    ]));
    let resp = app
        .oneshot(sse_request(r#"{"command":"/bin/echo","args":["hi"]}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let body = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(resp.into_body(), usize::MAX),
    )
    .await
    .expect("body ends after the terminal event")
    .unwrap();
    let events = parse_sse(std::str::from_utf8(&body).unwrap());
    let names: Vec<&str> = events.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["stdout", "stderr", "completed"]);
    assert_eq!(events[0].1["seq"], 1);
    assert_eq!(events[0].1["data_b64"], "aGk=");
    assert_eq!(events[2].1["exit_code"], 0);
    assert_eq!(events[2].1["workspace_id"], "wks-1");
    assert!(matches!(
        seen.lock().unwrap().requests.as_slice(),
        [SupervisorRequest::RunCommandStream(r)] if r.guest_port == 52 && r.args == vec!["hi".to_string()]
    ));
}

#[tokio::test]
async fn rest_exec_stream_mid_stream_error_is_an_error_event() {
    let (app, _seen, _dir) = rest_app(Script::Exec(vec![
        stdout(1, b"x"),
        SupervisorStreamEvent::Error {
            kind: SupervisorErrorKind::Timeout,
            message: "late".into(),
        },
    ]));
    let resp = app
        .oneshot(sse_request(r#"{"command":"/bin/slow"}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let events = parse_sse(std::str::from_utf8(&body).unwrap());
    assert_eq!(events.last().unwrap().0, "error");
    assert_eq!(events.last().unwrap().1["code"], "TIMEOUT");
}

#[tokio::test]
async fn rest_exec_stream_rejection_before_the_first_event_is_an_http_error() {
    let (app, _seen, _dir) = rest_app(Script::Reject(SupervisorErrorKind::WorkspaceNotFound));
    let resp = app
        .oneshot(sse_request(r#"{"command":"/bin/true"}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "WORKSPACE_NOT_FOUND");
}

#[tokio::test]
async fn rest_exec_stream_validates_the_command() {
    let (app, seen, _dir) = rest_app(Script::Exec(vec![]));
    let resp = app.oneshot(sse_request(r#"{"command":""}"#)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(seen.lock().unwrap().requests.is_empty());
}

// ---- Fail-closed teardown, request bounds, and unary rejections ------

async fn wait_connection_ended(seen: &SeenLog) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !seen.lock().unwrap().connection_ended {
        assert!(
            Instant::now() < deadline,
            "supervisor connection must close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn grpc_open_vsock_channel_cancel_aborts_without_an_orderly_close() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let (sock, seen) = spawn_fake_supervisor(dir.path(), Script::Echo);
    let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let svc = RuntimeService::new(Arc::new(RuntimeCore::new(SupervisorClient::new(sock))));
    tokio::spawn(async move {
        Server::builder()
            .add_service(RuntimeServer::new(svc))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(
                server_listener,
            ))
            .await
    });
    // Route the client through a one-shot TCP relay so aborting the relay
    // tears down the HTTP/2 connection abruptly without an orderly half-close.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        let (mut client_side, _) = proxy_listener.accept().await.unwrap();
        let mut server_side = tokio::net::TcpStream::connect(server_addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client_side, &mut server_side).await;
    });
    let mut client = RuntimeClient::connect(format!("http://{proxy_addr}"))
        .await
        .expect("connect");

    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(open_message(1024)).await.unwrap();
    let mut stream = client
        .open_vsock_channel(ReceiverStream::new(rx))
        .await
        .expect("channel opens")
        .into_inner();
    let _opened = next_event(&mut stream).await;
    tx.send(data_message(b"ping".to_vec())).await.unwrap();
    let _echo = next_event(&mut stream).await;

    // Abruptly drop the transport while the client request stream is still open.
    relay.abort();
    wait_connection_ended(&seen).await;
    drop(stream);
    drop(tx);
    assert!(
        !seen.lock().unwrap().client_closed,
        "a cancelled call must not reach the supervisor as an orderly close"
    );
}

#[tokio::test]
async fn grpc_execute_command_stream_hang_up_is_an_error_status() {
    let mut stack = grpc_stack(Script::ExecThenHangUp(vec![stdout(1, b"partial")])).await;
    let mut stream = stack
        .client
        .execute_command_stream(exec_request("/bin/build"))
        .await
        .expect("stream starts")
        .into_inner();
    let first = stream.message().await.expect("ok").expect("first");
    assert_eq!(first.seq, 1);
    let status = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("within 5s")
        .expect_err("a lost supervisor connection is not a clean end");
    assert_ne!(status.code(), tonic::Code::Ok);
}

#[tokio::test]
async fn grpc_streaming_preserves_an_unauthorized_ipc_rejection() {
    let mut stack = grpc_stack(Script::UnaryReject(SupervisorErrorKind::Unauthorized)).await;
    let status = stack
        .client
        .execute_command_stream(exec_request("/bin/true"))
        .await
        .expect_err("unauthorized");
    assert_eq!(status.code(), tonic::Code::PermissionDenied);

    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tx.send(open_message(1024)).await.unwrap();
    let status = stack
        .client
        .open_vsock_channel(ReceiverStream::new(rx))
        .await
        .expect_err("unauthorized");
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn rest_exec_stream_preserves_an_unauthorized_ipc_rejection() {
    let (app, _seen, _dir) = rest_app(Script::UnaryReject(SupervisorErrorKind::Unauthorized));
    let resp = app
        .oneshot(sse_request(r#"{"command":"/bin/true"}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "UNAUTHORIZED");
}

#[tokio::test]
async fn rest_exec_stream_hang_up_ends_with_an_error_event() {
    let (app, _seen, _dir) = rest_app(Script::ExecThenHangUp(vec![stdout(1, b"x")]));
    let resp = app
        .oneshot(sse_request(r#"{"command":"/bin/slow"}"#))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(resp.into_body(), usize::MAX),
    )
    .await
    .expect("body ends")
    .unwrap();
    let events = parse_sse(std::str::from_utf8(&body).unwrap());
    assert_eq!(events.first().unwrap().0, "stdout");
    assert_eq!(events.last().unwrap().0, "error");
}

/// A command argument that pushes the encoded IPC request past 1 MiB.
fn oversized_arg() -> String {
    "a".repeat(ne_protocol::supervisor::MAX_IPC_REQUEST_BYTES)
}

#[tokio::test]
async fn grpc_execute_command_stream_rejects_an_oversized_request() {
    let mut stack = grpc_stack(Script::Exec(vec![])).await;
    let mut req = exec_request("/bin/echo");
    req.args = vec![oversized_arg()];
    let status = stack
        .client
        .execute_command_stream(req)
        .await
        .expect_err("oversized");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(stack.seen.lock().unwrap().requests.is_empty());
}

/// REST router whose supervisor socket does not exist: requests rejected
/// before IPC never need one.
fn rest_app_without_supervisor() -> (axum::Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tmpdir");
    let core = Arc::new(RuntimeCore::new(SupervisorClient::new(
        dir.path().join("absent.sock"),
    )));
    (ne_api::rest::router(core), dir)
}

#[tokio::test]
async fn rest_exec_stream_rejects_an_oversized_request_with_413() {
    let (app, _dir) = rest_app_without_supervisor();
    let body = serde_json::json!({ "command": "/bin/echo", "args": [oversized_arg()] });
    let resp = app.oneshot(sse_request(&body.to_string())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "PAYLOAD_TOO_LARGE");
}

#[tokio::test]
async fn rest_exec_stream_counts_json_escaping_toward_the_limit() {
    let (app, _dir) = rest_app_without_supervisor();
    // Each quote doubles on the wire, so this argument fits the limit raw
    // but not encoded.
    let arg = "\"".repeat(ne_protocol::supervisor::MAX_IPC_REQUEST_BYTES / 2 + 1);
    let body = serde_json::json!({ "command": "/bin/echo", "args": [arg] });
    let resp = app.oneshot(sse_request(&body.to_string())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn unary_exec_keeps_its_behavior_for_large_requests() {
    // The bound applies to the streaming operation only: a large unary
    // request still reaches the transport (here, a missing socket).
    let (app, _dir) = rest_app_without_supervisor();
    let body = serde_json::json!({ "command": "/bin/echo", "args": [oversized_arg()] });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/workspaces/wks-1/exec")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}
