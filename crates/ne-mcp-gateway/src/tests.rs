// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used)]
use super::*;
use serde_json::json;

#[test]
fn strict_json() {
    for (count, valid) in [(4094, true), (4095, false)] {
        let body = json!({"items":vec![0;count]}).to_string();
        assert_eq!(rpc::parse(body.as_bytes()).is_ok(), valid);
    }
    for input in [
        "[]",
        r#"{"a":{"b":0,"\u0062":1}}"#,
        &format!("{{\"a\":{}0{}}}", "[".repeat(32), "]".repeat(32)),
    ] {
        assert!(rpc::parse(input.as_bytes()).is_err());
    }
    assert!(
        rpc::parse(format!("{{\"a\":{}0{}}}", "[".repeat(31), "]".repeat(31)).as_bytes()).is_ok()
    );
}

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use serde_json::Value;
use std::{
    io::{self, IoSlice},
    mem::MaybeUninit,
    os::fd::AsFd,
    path::Path,
    sync::Arc,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
};

struct Mock(u16);
impl Authority for Mock {
    async fn exchange(&self, req: Value) -> io::Result<Value> {
        if req["method"] == "mcp.cancel" {
            return Ok(success(&req, json!({})));
        }
        if req["method"] == "mcp.open" {
            assert_eq!(req["params"], json!({"grant_id":"grant"}));
            return Ok(success(&req, opened()));
        }
        assert_eq!(req["method"], "mcp.list");
        assert_eq!(req["params"], json!({"mcp_channel_handle":"first"}));
        Ok(if self.0 == 0 {
            success(&req, catalog())
        } else {
            failure(
                &req,
                [
                    "DENIED",
                    "GRANT_REVOKED",
                    "CONCURRENCY_LIMIT",
                    "SCHEMA_MISMATCH",
                    "PENDING_APPROVAL",
                    "OUTCOME_UNCERTAIN",
                ][usize::from(self.0 - 4100)],
            )
        })
    }
}
fn failure(req: &Value, reason: &str) -> Value {
    json!({"v":1,"id":req["id"],"ok":false,"error":{"reason_code":reason,"message":"private"}})
}
fn success(req: &Value, result: Value) -> Value {
    json!({"v":1,"id":req["id"],"ok":true,"result":result})
}
fn opened() -> Value {
    json!({"mcp_channel_handle":"first","channel_generation":"gen-first"})
}
fn catalog() -> Value {
    json!({"tools":[
        {"service":"svc","tool":"visible","descriptor":{"name":"visible","inputSchema":{"type":"object"}}},
        {"service":"a","tool":"shared","descriptor":{"inputSchema":{}}},
        {"service":"b","tool":"shared","descriptor":{"inputSchema":{}}}
    ]})
}
fn request(method: &str, p: Value) -> Value {
    json!({"jsonrpc":"2.0","id":7,"method":method,"params":p})
}
async fn invoke(code: u16, v: Value) -> Value {
    rpc::Session::new(Arc::new(Mock(code)), "grant".into())
        .handle(&v, false)
        .await
        .unwrap_or_default()
}
#[tokio::test]
async fn handshake_and_closed_methods() {
    for (method, version) in [
        ("initialize", "2025-06-18"),
        ("server/discover", "2026-07-28"),
    ] {
        let result = invoke(0, request(method, json!({"protocolVersion":version}))).await;
        if method == "server/discover" {
            assert_eq!(result["result"]["cacheScope"], "private");
            assert_eq!(result["result"]["ttlMs"], 0);
            assert_eq!(result["result"]["resultType"], "complete");
            assert!(
                result["result"]["supportedVersions"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(version))
            );
        } else {
            assert_eq!(result["result"]["protocolVersion"], version);
        }
        assert_eq!(result["result"]["capabilities"], json!({"tools":{}}));
    }
    assert!(
        invoke(
            0,
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .await
        .is_null()
    );
    for method in [
        "resources/list",
        "resources/subscribe",
        "prompts/get",
        "sampling/createMessage",
        "tasks",
        "tasks/list",
        "elicitation/create",
        "roots/list",
        "completion/complete",
        "initialize",
    ] {
        assert_eq!(
            invoke(0, request(method, json!({}))).await["error"]["code"],
            4103
        );
    }
    for malformed in [
        request("tools/list", json!({"task":{}})),
        json!({"method":"tools/list","id":1}),
        json!({"jsonrpc":"2.0","method":"tools/list","id":true}),
        json!({"jsonrpc":"2.0","method":"tools/list","id":1,"grant_id":"x"}),
    ] {
        assert_eq!(invoke(0, malformed).await["error"]["code"], 4103);
    }
}
#[tokio::test]
async fn application_errors_and_withheld_tools() {
    for (code, message) in (4100..=4105).zip([
        "AUTHORITY_DENIED",
        "GRANT_REVOKED",
        "CONCURRENCY_LIMIT",
        "SCHEMA_MISMATCH",
        "PENDING_APPROVAL",
        "OUTCOME_UNCERTAIN",
    ]) {
        let reply = invoke(code, request("tools/list", json!({}))).await;
        assert_eq!(reply["error"], json!({"code":code,"message":message}));
    }
    let expected = invoke(4100, request("tools/list", json!({}))).await;
    for name in ["missing", "hidden", "changed", "shared", "bad/shared"] {
        assert_eq!(
            invoke(0, request("tools/call", json!({"name":name}))).await,
            expected
        );
    }
}

fn uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}
async fn register<A: Authority>(
    gateway: &Arc<Gateway<A>>,
    path: &Path,
    generation: u128,
) -> UnixStream {
    let listener = UnixListener::bind(path).unwrap();
    let (mut host, server) = UnixStream::pair().unwrap();
    let g = gateway.clone();
    tokio::spawn(async move { g.register(server).await });
    {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        let fds = [listener.as_fd()];
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(
            &host,
            &[IoSlice::new(&[2])],
            &mut ancillary,
            SendFlags::empty(),
        )
        .unwrap();
    }
    host.write_all(b"\x05grant").await.unwrap();
    host.write_u128(generation).await.unwrap();
    host.write_u32(uid()).await.unwrap();
    assert_eq!(host.read_u8().await.unwrap(), 1);
    host
}

#[tokio::test]
async fn pre_read_caps_and_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vsock");
    let other = dir.path().join("second");
    let gateway = Arc::new(Gateway::new(Mock(0), 2, 1));
    let mut old = register(&gateway, &path, 1).await;
    let _peer = register(&gateway, &other, 3).await;
    let mut idle = UnixStream::connect(&path).await.unwrap();
    assert_limit(&path).await;
    let _second = UnixStream::connect(&other).await.unwrap();
    while gateway.remaining() != 0 {
        tokio::task::yield_now().await;
    }
    let third = dir.path().join("third");
    let _third = register(&gateway, &third, 4).await;
    assert_limit(&third).await;
    std::fs::remove_file(&path).unwrap();
    let mut new = register(&gateway, &path, 2).await;
    assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(old.read_u8().await.unwrap(), 0);
    assert_eq!(gateway.remaining(), 1);
    let stale=post(&path,request("tools/list",json!({"mcp_channel_handle":format!("{:032x}",123),"channel_generation":format!("{:032x}",1)}))).await;
    assert!(stale.contains("AUTHORITY_DENIED"));
    let mut client = UnixStream::connect(&path).await.unwrap();
    client.write_all(format!("POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",MAX_REQUEST_BYTES+1).as_bytes()).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 400"));
    new.shutdown().await.unwrap();
    assert_eq!(new.read_u8().await.unwrap(), 0);
    assert!(UnixStream::connect(&path).await.is_err());
}

async fn assert_limit(path: &Path) {
    let response = post(path, request("tools/list", json!({}))).await;
    assert!(response.starts_with("HTTP/1.1 200"));
    let v: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(v["id"], 7);
    assert_eq!(
        v["error"],
        json!({"code":4102,"message":"CONCURRENCY_LIMIT"})
    );
}

async fn post(path: &Path, body: Value) -> String {
    post_with_header(path, body, "").await
}
async fn post_with_header(path: &Path, body: Value, header: &str) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let mut c = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (guest, _) = listener.accept().await.unwrap();
    let shim = tokio::spawn(forward(guest, UnixStream::connect(path).await.unwrap()));
    let b = body.to_string();
    c.write_all(
        format!(
            "POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{header}\r\n{b}",
            b.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut response = String::new();
    c.read_to_string(&mut response).await.unwrap();
    shim.await.unwrap().unwrap();
    response
}
#[tokio::test]
async fn loopback_to_local_authority() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority");
    let daemon = UnixListener::bind(&path).unwrap();
    let g = Arc::new(Gateway::new(LocalAuthority { path, uid: uid() }, 4, 2));
    let path = dir.path().join("vsock");
    let _lease = register(&g, &path, 99).await;
    let errors = [
        ("DENIED", 4100),
        ("UNRECOGNIZED_CODE", 4100),
        ("GRANT_REVOKED", 4101),
        ("CONCURRENCY_LIMIT", 4102),
        ("ACTION_ACTIVE", 4102),
        ("SCHEMA_MISMATCH", 4103),
        ("APPROVAL_REQUIRED", 4104),
        ("PENDING_APPROVAL", 4104),
        ("OUTCOME_UNCERTAIN", 4105),
        ("RECONCILE_NEEDED", 4105),
    ];
    let mock = tokio::spawn(async move {
        let list = json!({"mcp_channel_handle":"first"});
        let call =
            json!({"mcp_channel_handle":"first","service":"svc","tool":"visible","arguments":{}});
        let mut exchanges = vec![
            ("mcp.open", json!({"grant_id":"grant"}), opened()),
            ("mcp.list", list.clone(), catalog()),
            ("mcp.list", list, catalog()),
            (
                "mcp.call",
                call.clone(),
                json!({"action_id":"a","attempt_id":"b","outcome":"succeeded","result":{"content":vec![0;5000]}}),
            ),
            (
                "mcp.call",
                json!({"mcp_channel_handle":"first","service":"b","tool":"shared","arguments":{"x":1}}),
                json!({"action_id":"a","attempt_id":"b","state":"pending_approval"}),
            ),
            (
                "mcp.call",
                call.clone(),
                json!({"action_id":"a","attempt_id":"b","state":"uncertain"}),
            ),
        ];
        for (code, _) in errors {
            exchanges.push(("mcp.call", call.clone(), json!(code)));
        }
        exchanges.push((
            "mcp.cancel",
            json!({"mcp_channel_handle":"first"}),
            json!({}),
        ));
        for (method, params, result) in exchanges {
            let (mut s, _) = daemon.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut s).read_line(&mut line).await.unwrap();
            assert!(line.ends_with('\n'));
            let req = rpc::parse(line.as_bytes()).unwrap();
            assert_eq!(
                req,
                json!({"v":1,"id":req["id"].as_str().unwrap(),"method":method,"params":params})
            );
            let reply = match result {
                Value::String(code) => failure(&req, &code),
                other => success(&req, other),
            };
            s.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
        }
    });
    for _ in 0..2 {
        let reply = post(&path, request("tools/list", json!({}))).await;
        assert!(reply.contains("svc/visible") && !reply.contains("mcp_channel_handle"));
    }
    let call = request(
        "tools/call",
        json!({"name":"visible","tenant_id":"spoof","grant_id":"spoof"}),
    );
    let reply = post(&path, call.clone()).await;
    let result: Value = serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(result["result"], json!({"content":vec![0;5000]}));
    for (body, code) in [
        (
            request("tools/call", json!({"name":"b/shared","arguments":{"x":1}})),
            4104,
        ),
        (call.clone(), 4105),
    ]
    .into_iter()
    .chain(errors.map(|(_, code)| (call.clone(), code)))
    {
        let reply = post(&path, body).await;
        let v: Value = serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(v["error"]["code"], code);
        assert!(!reply.contains("private"));
    }
    let reply = post(
        &path,
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}),
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 202"));
    mock.await.unwrap();
}

#[tokio::test]
async fn authority_peer_and_frame_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("daemon");
    let listener = UnixListener::bind(&path).unwrap();
    let mut authority = LocalAuthority {
        path,
        uid: uid() ^ 1,
    };
    let (reply, peer) = tokio::join!(authority.exchange(json!({})), listener.accept());
    assert_eq!(reply.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(peer.unwrap().0.read(&mut [0]).await.unwrap(), 0);
    authority.uid = uid();
    let mock = async {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        BufReader::new(&mut s).read_line(&mut line).await.unwrap();
        assert_eq!(line, "{}\n");
        s.write_all(&vec![b' '; MAX_LOCAL_IPC_FRAME_BYTES])
            .await
            .unwrap();
        assert_eq!(s.read(&mut [0]).await.unwrap(), 0);
    };
    let (reply, ()) = tokio::join!(authority.exchange(json!({})), mock);
    assert_eq!(reply.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[tokio::test(start_paused = true)]
async fn deadline_returns_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("endpoint");
    let g = Arc::new(Gateway::new(Mock(0), 1, 1));
    let _control = register(&g, &path, 1).await;
    let mut idle = UnixStream::connect(&path).await.unwrap();
    while g.remaining() != 0 {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert_eq!(g.remaining(), 1);
    assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(g.remaining(), 1);
}

#[tokio::test]
async fn protocol_version_survives_shim() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("version");
    let g = Arc::new(Gateway::new(Mock(0), 1, 1));
    let _control = register(&g, &path, 1).await;
    let body = request(
        "tools/list",
        json!({"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}),
    );
    for header in [
        "MCP-Protocol-Version: 2025-06-18\r\n",
        "MCP-Protocol-Version: 2026-07-28\r\n",
    ] {
        let reply = post_with_header(&path, body.clone(), header).await;
        if header.contains("2025") {
            assert!(reply.starts_with("HTTP/1.1 400"));
            assert!(reply.contains("HeaderMismatch") && reply.contains("-32020"));
        } else {
            assert!(reply.contains("visible"));
            let v: Value = serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(v["result"]["resultType"], "complete");
            assert_eq!(v["result"]["ttlMs"], 0);
            assert_eq!(v["result"]["cacheScope"], "private");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn call_timeout_replies_with_request_id() {
    struct Hung;
    impl Authority for Hung {
        async fn exchange(&self, req: Value) -> io::Result<Value> {
            if req["method"] != "mcp.call" {
                return Mock(0).exchange(req).await;
            }
            std::future::pending().await
        }
    }
    let session = rpc::Session::new(Arc::new(Hung), "grant".into());
    let (mut client, server) = UnixStream::pair().unwrap();
    let body = request("tools/call", json!({"name":"visible"})).to_string();
    client.write_all(format!("POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    http::serve(server, &session).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    let v: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(v["id"], 7);
    assert_eq!(
        v["error"],
        json!({"code":4105,"message":"OUTCOME_UNCERTAIN"})
    );
}

#[tokio::test]
async fn reject_uncorrelated_or_malformed_replies() {
    struct BadReply(Value);
    impl Authority for BadReply {
        async fn exchange(&self, req: Value) -> io::Result<Value> {
            let mut reply = Mock(0).exchange(req).await?;
            for (key, value) in self.0.as_object().unwrap() {
                reply[key] = value.clone();
            }
            Ok(reply)
        }
    }
    for change in [
        json!({"id":7}),
        json!({"id":"wrong"}),
        json!({"v":2}),
        json!({"ok":null}),
    ] {
        let session = rpc::Session::new(Arc::new(BadReply(change)), "grant".into());
        let response = session
            .handle(&request("tools/list", json!({})), false)
            .await
            .unwrap();
        assert_eq!(response["error"]["code"], 4105);
    }
}

#[tokio::test]
async fn daemon_states_outcomes_and_reason_codes_map_accurately() {
    struct FixedCall(Value);
    impl Authority for FixedCall {
        async fn exchange(&self, req: Value) -> io::Result<Value> {
            if req["method"] != "mcp.call" {
                return Mock(0).exchange(req).await;
            }
            let mut reply = self.0.clone();
            reply["v"] = json!(1);
            reply["id"] = req["id"].clone();
            Ok(reply)
        }
    }
    let call = request("tools/call", json!({"name":"visible","arguments":{}}));
    for (reply, expected_code) in [
        (
            json!({"ok":true,"result":{"action_id":"a1","attempt_id":"t1","state":"ApprovalPending"}}),
            4104,
        ),
        (
            json!({"ok":true,"result":{"action_id":"a1","attempt_id":"t1","state":"ReconcileNeeded"}}),
            4105,
        ),
        (
            json!({"ok":true,"result":{"action_id":"a1","attempt_id":"t1","state":"Dispatching"}}),
            4105,
        ),
        (
            json!({"ok":true,"result":{"action_id":"a1","attempt_id":"t1","outcome":"unknown","result":null}}),
            4105,
        ),
        (
            json!({"ok":true,"result":{"action_id":"a1","attempt_id":"t1","outcome":"failed","result":null}}),
            4100,
        ),
        (
            json!({"ok":false,"error":{"reason_code":"OUTCOME_UNKNOWN"}}),
            4105,
        ),
        (
            json!({"ok":false,"error":{"reason_code":"RECONCILIATION_REQUIRED"}}),
            4105,
        ),
        (
            json!({"ok":false,"error":{"reason_code":"INPUT_AMBIGUOUS"}}),
            4103,
        ),
    ] {
        let session = rpc::Session::new(Arc::new(FixedCall(reply)), "grant".into());
        let response = session.handle(&call, false).await.unwrap();
        assert_eq!(response["error"]["code"], expected_code);
    }
    let succeeded =
        json!({"ok":true,"result":{"action_id":"a1","attempt_id":"t1","state":"Succeeded"}});
    let session = rpc::Session::new(Arc::new(FixedCall(succeeded)), "grant".into());
    let response = session.handle(&call, false).await.unwrap();
    assert_eq!(response["result"]["recorded_state"], "Succeeded");
}
