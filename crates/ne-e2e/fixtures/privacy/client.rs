// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! The same HTTP/1.1 client runs on the host and inside the minimal guest.
#![forbid(unsafe_code)]

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Client {
    proxy: SocketAddr,
    config: Arc<ClientConfig>,
}

fn status(io: &mut impl Read) -> Result<u16> {
    let mut reader = BufReader::new(io);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head)? == 0 || head.len() > 16384 {
            return Err("invalid response head".into());
        }
    }
    Ok(head
        .split_whitespace()
        .nth(1)
        .ok_or("missing status")?
        .parse()?)
}

impl Client {
    fn request(&self, host: &str, tls: bool, path: &str, auth: bool, expected: u16) -> Result<()> {
        let timeout = Duration::from_secs(5);
        let mut tcp = TcpStream::connect_timeout(&self.proxy, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        let (method, body) = if path.starts_with("/pii") {
            ("POST", "my ssn is 123-45-6789")
        } else {
            ("GET", "")
        };
        let header = if auth {
            "Authorization: opaque-slot-7c4a\r\n"
        } else {
            ""
        };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let code = if tls {
            write!(tcp, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n")?;
            if status(&mut tcp)? != 200 {
                return Err("CONNECT failed".into());
            }
            let name = host.split_once(':').ok_or("missing port")?.0.to_owned();
            let session = ClientConnection::new(self.config.clone(), name.try_into()?)?;
            let mut stream = StreamOwned::new(session, tcp);
            stream.write_all(request.as_bytes())?;
            stream.flush()?;
            status(&mut stream)?
        } else {
            tcp.write_all(request.as_bytes())?;
            status(&mut tcp)?
        };
        if code != expected {
            return Err(format!("{path}: expected {expected}, received {code}").into());
        }
        Ok(())
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let [_, mode, proxy, http, https, registry, cert] = args.as_slice() else {
        return Err("expected mode, proxy, HTTP and HTTPS addresses, registry, and CA file".into());
    };
    let mut roots = RootCertStore::empty();
    roots.add(std::fs::read(cert)?.into())?;
    let client = Client {
        proxy: proxy.parse()?,
        config: Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ),
    };
    let expected = if mode == "redact" { 200 } else { 403 };
    client.request(http, false, "/pii-http", false, expected)?;
    client.request(https, true, "/pii-https", false, expected)?;
    if mode == "redact" {
        client.request(https, true, "/inject", true, 200)?;
        client.request(https, false, "/clear", true, 403)?;
        client.request(http, true, "/wrong-port", true, 403)?;
        client.request("other.test:443", true, "/wrong-host", true, 403)?;
        // npm metadata has no version, so the engine needs no OSV lookup.
        client.request(registry, true, "/left-pad", false, 403)?;
        if client.proxy.ip().is_loopback() {
            // Without a private resolver, stop after the allowed registry
            // decision at the credential gate. Test forwarding separately.
            client.request(registry, true, "/safe-package", true, 403)?;
            client.request(https, true, "/local-control", false, 200)?;
        } else {
            client.request(registry, true, "/safe-package", false, 200)?;
        }
    }
    Ok(())
}
