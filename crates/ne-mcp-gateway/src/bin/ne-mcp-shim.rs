// SPDX-License-Identifier: Apache-2.0

//! Guest loopback bridge. Arguments are the loopback and host vsock ports.
use std::{io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

#[cfg(target_os = "linux")]
async fn connect(port: u32) -> io::Result<tokio_vsock::VsockStream> {
    tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(2, port)).await
}
#[cfg(not(target_os = "linux"))]
fn connect(_: u32) -> std::future::Ready<io::Result<tokio::net::UnixStream>> {
    std::future::ready(Err(io::ErrorKind::Unsupported.into()))
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut port = || {
        args.next()
            .ok_or(io::ErrorKind::InvalidInput)?
            .parse::<u32>()
            .map_err(|_| io::ErrorKind::InvalidInput)
    };
    let local = u16::try_from(port()?).map_err(io::Error::other)?;
    let remote = port()?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, local)).await?;
    run(listener, remote, Arc::new(Semaphore::new(16))).await
}

async fn run(listener: TcpListener, remote: u32, slots: Arc<Semaphore>) -> io::Result<()> {
    let refusals = Arc::new(Semaphore::new(2));
    loop {
        let guest = match listener.accept().await {
            Ok((guest, _)) => guest,
            Err(error) => {
                use std::io::Write;
                let _ = writeln!(io::stderr(), "loopback accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            if let Ok(permit) = refusals.clone().try_acquire_owned() {
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = ne_mcp_gateway::refuse(guest, true).await;
                });
            } else {
                let _ = ne_mcp_gateway::refuse(guest, false).await;
            }
            continue;
        };
        tokio::spawn(async move {
            let _slot = slot;
            let _ = timeout(Duration::from_secs(37), async {
                ne_mcp_gateway::forward(guest, connect(remote).await?).await
            })
            .await;
        });
    }
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn saturated_shim_returns_limit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let slots = Arc::new(Semaphore::new(16));
    let _busy = slots.clone().acquire_many_owned(16).await.unwrap();
    let server = tokio::spawn(run(listener, 5200, slots));
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    let body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;
    client.write_all(format!("POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains("\"code\":4102") && response.contains("\"id\":3"));
    server.abort();
}
