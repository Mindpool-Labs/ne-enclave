// SPDX-License-Identifier: Apache-2.0

use crate::{
    Authority, MAX_LOCAL_IPC_FRAME_BYTES, MAX_REQUEST_BYTES,
    rpc::{self, Session},
};
use serde_json::Value;
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

struct Request {
    body: Vec<u8>,
    version: Option<String>,
}

const HEADER: usize = 8192;
const BAD: io::ErrorKind = io::ErrorKind::InvalidData;

async fn request(s: &mut (impl AsyncRead + Unpin)) -> io::Result<Request> {
    let mut buf = vec![0; HEADER];
    let mut n = 0;
    let end = loop {
        let read = s.read(&mut buf[n..]).await?;
        if read == 0 {
            return Err(BAD.into());
        }
        let start = n.saturating_sub(3);
        n += read;
        if let Some(i) = buf[start..n].windows(4).position(|w| w == b"\r\n\r\n") {
            break start + i + 4;
        }
        if n == HEADER {
            return Err(BAD.into());
        }
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if !req.parse(&buf[..end]).map_err(|_| BAD)?.is_complete()
        || req.method != Some("POST")
        || req.path != Some("/mcp")
    {
        return Err(BAD.into());
    }
    let mut len = None;
    let mut json = false;
    let mut version = None;
    for h in req.headers.iter() {
        let value = std::str::from_utf8(h.value).map_err(|_| BAD)?;
        match h.name.to_ascii_lowercase().as_str() {
            "content-length" if len.is_none() && value.bytes().all(|b| b.is_ascii_digit()) => {
                len = Some(value.parse::<usize>().map_err(|_| BAD)?);
            }
            "content-type"
                if !json
                    && value
                        .split(';')
                        .next()
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json")) =>
            {
                json = true;
            }
            "mcp-protocol-version" => {
                if version.is_some() || !matches!(value, "2025-06-18" | "2026-07-28") {
                    return Err(BAD.into());
                }
                version = Some(value.to_owned());
            }
            "transfer-encoding" | "content-length" | "content-type" | "origin"
            | "content-encoding" => return Err(BAD.into()),
            _ => {}
        }
    }
    let size = len
        .filter(|&l| json && l <= MAX_REQUEST_BYTES && n - end <= l)
        .ok_or(BAD)?;
    buf.copy_within(end..n, 0);
    buf.resize(size, 0);
    s.read_exact(&mut buf[n - end..]).await?;
    Ok(Request { body: buf, version })
}
async fn receive(s: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<Request> {
    let body = timeout(Duration::from_secs(5), request(s)).await?;
    if body.is_err() {
        s.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await?;
    }
    body
}
pub(crate) async fn serve<A: Authority>(
    mut s: tokio::net::UnixStream,
    session: &Session<A>,
) -> io::Result<()> {
    let Request { body, version } = receive(&mut s).await?;
    let result = if let Ok(v) = rpc::parse(&body) {
        let meta = &v["params"]["_meta"];
        for key in ["io.modelcontextprotocol/protocolVersion", "protocolVersion"] {
            if meta.get(key).is_some_and(|declared| {
                declared.as_str().is_none() || declared.as_str() != version.as_deref()
            }) {
                let id = v.get("id").filter(|id| rpc::valid_id(id));
                return respond(&mut s,"400 Bad Request",&serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32020,"message":"HeaderMismatch"}})).await;
            }
        }
        let Some(reply) = session
            .handle(&v, version.as_deref() == Some("2026-07-28"))
            .await
        else {
            return s
                .write_all(
                    b"HTTP/1.1 202 Accepted\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        };
        reply
    } else {
        rpc::error(&Value::Null, 4103)
    };
    respond(&mut s, "200 OK", &result).await
}

/// Reject an excess request. Only read its ID if a refusal slot is available.
pub async fn refuse(mut s: impl AsyncRead + AsyncWrite + Unpin, read_id: bool) -> io::Result<()> {
    let id = if read_id
        && let Ok(Ok(req)) = timeout(Duration::from_millis(500), request(&mut s)).await
        && let Ok(mut v) = rpc::parse(&req.body)
        && rpc::valid_id(&v["id"])
    {
        v["id"].take()
    } else {
        Value::Null
    };
    timeout(
        Duration::from_millis(100),
        respond(&mut s, "200 OK", &rpc::error(&id, 4102)),
    )
    .await?
}

async fn respond(
    s: &mut (impl AsyncWrite + Unpin),
    status: &str,
    result: &Value,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(result)?;
    s.write_all(format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",bytes.len()).as_bytes()).await?;
    s.write_all(&bytes).await
}

/// Forward a single loopback POST. Forward only the validated protocol version and rebuilt framing.
pub async fn forward<S: AsyncRead + AsyncWrite + Unpin>(
    mut guest: tokio::net::TcpStream,
    mut host: S,
) -> io::Result<()> {
    let Request { body, version } = receive(&mut guest).await?;
    let header = version
        .map(|v| format!("MCP-Protocol-Version: {v}\r\n"))
        .unwrap_or_default();
    host.write_all(format!("POST /mcp HTTP/1.1\r\nHost: localhost\r\n{header}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",body.len()).as_bytes()).await?;
    host.write_all(&body).await?;
    let mut limited = host.take((MAX_LOCAL_IPC_FRAME_BYTES + MAX_REQUEST_BYTES + HEADER) as u64);
    tokio::io::copy(&mut limited, &mut guest).await?;
    Ok(())
}
