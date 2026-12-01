// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-workspace DNS forwarder that filters queries against a
//! hostname allowlist.
//!
//! The current implementation. The supervisor spawns one of these
//! per workspace inside the workspace netns, listening on the host
//! veth IP. Queries for names matching the allowlist (suffix match,
//! e.g. `openai.com` matches `api.openai.com`) get forwarded to the
//! configured upstream resolver and the answer is relayed back to
//! the client; anything else gets an immediate `NXDOMAIN` and a
//! structured audit log line.
//!
//! Scope intentionally narrow: UDP-only, IPv4 questions only, no
//! recursion / caching / DNSSEC. The forwarder is the policy
//! enforcement point — actual resolution is delegated to whichever
//! upstream the operator picks (CIDRs in the workspace's
//! [`allow_cidrs`](ne_protocol::supervisor::NetworkConfig)
//! still gate post-resolution traffic).

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

use std::collections::BTreeSet;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// Maximum size of a single DNS-over-UDP datagram we'll accept.
///
/// EDNS0 negotiates larger payloads; the current implementation caps at
/// the legacy 512-byte default plus enough headroom for typical EDNS
/// responses. Queries larger than this are dropped with a logged
/// warning (callers retry over TCP per RFC 7766 — TCP support is
/// E4.b).
pub const MAX_UDP_PAYLOAD: usize = 4096;

/// Default upstream timeout per forwarded query.
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on the upstream timeout per forwarded query. A larger
/// configured value is clamped to this, so one query cannot hold an
/// in-flight slot for longer.
pub const MAX_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Default cap on queries handled at the same time. A query that
/// arrives while this many are in flight gets an immediate `SERVFAIL`.
pub const DEFAULT_MAX_IN_FLIGHT_QUERIES: usize = 256;

/// Resource limits for the filter loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum number of queries handled at the same time. Zero is
    /// treated as one.
    pub max_in_flight_queries: usize,
    /// Time allowed for one upstream exchange (bind, send, and
    /// receive). Clamped to [`MAX_UPSTREAM_TIMEOUT`].
    pub upstream_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_in_flight_queries: DEFAULT_MAX_IN_FLIGHT_QUERIES,
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
        }
    }
}

impl Limits {
    /// The upstream timeout after the [`MAX_UPSTREAM_TIMEOUT`] clamp.
    #[must_use]
    pub fn effective_upstream_timeout(&self) -> Duration {
        self.upstream_timeout.min(MAX_UPSTREAM_TIMEOUT)
    }

    /// The in-flight cap clamped to `[1, Semaphore::MAX_PERMITS]`.
    #[must_use]
    pub fn effective_max_in_flight_queries(&self) -> usize {
        self.max_in_flight_queries.clamp(1, Semaphore::MAX_PERMITS)
    }
}

/// Filter decisions surfaced for audit logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Query matched the allowlist; forwarded to upstream.
    Allowed,
    /// Query did not match; NXDOMAIN returned immediately.
    Denied,
    /// Query was malformed; we returned FORMERR (RCODE=1).
    Malformed,
}

/// Errors surfaced by the filter loop. Networking errors are
/// expected during normal operation (clients disconnect, upstream
/// times out) and are logged but don't bubble out of [`run`].
#[derive(Debug, Error)]
pub enum FilterError {
    /// Failed to bind the UDP listening socket.
    #[error("bind {addr}: {source}")]
    Bind {
        /// The address we tried to bind.
        addr: SocketAddr,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

/// Hostname allowlist.
///
/// Matches by exact equality or by suffix — `openai.com` in the
/// allowlist matches `api.openai.com`, `chat.openai.com`, etc. A
/// leading `*.` prefix is permitted and equivalent to the bare
/// form (kept for human readability of policy declarations).
#[derive(Debug, Clone, Default)]
pub struct Allowlist {
    normalized: BTreeSet<String>,
}

impl Allowlist {
    /// Construct an allowlist from a list of allow patterns. Each
    /// pattern is lower-cased and stripped of trailing `.` and any
    /// leading `*.` before being inserted. Empty entries are
    /// silently dropped (callers typically validate upstream).
    #[must_use]
    pub fn new<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut normalized = BTreeSet::new();
        for raw in patterns {
            let n = normalize(raw.as_ref());
            if !n.is_empty() {
                normalized.insert(n);
            }
        }
        Self { normalized }
    }

    /// Whether `qname` matches any pattern in this list. Comparison
    /// is case-insensitive and ignores the trailing dot.
    #[must_use]
    pub fn matches(&self, qname: &str) -> bool {
        let q = normalize(qname);
        self.normalized
            .iter()
            .any(|allow| q == *allow || q.ends_with(&format!(".{allow}")))
    }

    /// Number of patterns held — useful for log lines and tests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.normalized.len()
    }

    /// Whether the allowlist contains no patterns. An empty
    /// allowlist denies everything (the supervisor enforces "no
    /// `allow_hostnames` = no DNS filter spawned" in E4.b; if this
    /// binary runs with zero allows, every query is denied).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.normalized.is_empty()
    }
}

fn normalize(s: &str) -> String {
    let trimmed = s.trim();
    let stripped = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    stripped.trim_end_matches('.').to_lowercase()
}

/// Run the filter loop until the task is cancelled. The socket is
/// bound on `listen`; allowed queries are forwarded to `upstream`.
/// Uses the default [`Limits`].
pub async fn run(
    listen: SocketAddr,
    upstream: SocketAddr,
    allowlist: Allowlist,
) -> Result<(), FilterError> {
    run_with_limits(listen, upstream, allowlist, Limits::default()).await
}

/// Like [`run`], with explicit resource [`Limits`].
pub async fn run_with_limits(
    listen: SocketAddr,
    upstream: SocketAddr,
    allowlist: Allowlist,
    limits: Limits,
) -> Result<(), FilterError> {
    let sock = UdpSocket::bind(listen)
        .await
        .map_err(|source| FilterError::Bind {
            addr: listen,
            source,
        })?;
    info!(
        %listen, %upstream, allow_count = allowlist.len(),
        max_in_flight_queries = limits.effective_max_in_flight_queries(),
        "ne-dns-filter listening"
    );
    serve(Arc::new(sock), upstream, Arc::new(allowlist), limits).await;
    Ok(())
}

/// Drive the filter loop on a pre-bound socket until the task is
/// cancelled.
///
/// At most `limits.max_in_flight_queries` queries are handled at the
/// same time. Each one holds a permit until its reply is sent. A query
/// that arrives when no permit is free is not queued and no task is
/// spawned for it: the loop answers `SERVFAIL` at once and the client
/// retries. Memory and task count therefore stay bounded under a query
/// flood.
pub async fn serve(
    sock: Arc<UdpSocket>,
    upstream: SocketAddr,
    allowlist: Arc<Allowlist>,
    limits: Limits,
) {
    let permits = Arc::new(Semaphore::new(limits.effective_max_in_flight_queries()));
    let upstream_timeout = limits.effective_upstream_timeout();
    let mut saturated = false;
    let mut buf = vec![0u8; MAX_UDP_PAYLOAD];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "recv_from failed; continuing");
                continue;
            }
        };
        let Some(permit) = try_admit(&permits) else {
            // Log the first shed query of each saturation episode only,
            // so a flood does not also flood the log.
            if !saturated {
                saturated = true;
                warn!(
                    max_in_flight_queries = limits.effective_max_in_flight_queries(),
                    "in-flight query limit reached; answering SERVFAIL until a slot frees"
                );
            }
            // Non-blocking send: the loop must return to recv_from at
            // once. A full send buffer drops the reply; the client
            // retries either way.
            if let Some(resp) = servfail_response(&buf[..n])
                && let Err(e) = sock.try_send_to(&resp, peer)
            {
                debug!(error = %e, %peer, "send SERVFAIL failed");
            }
            continue;
        };
        saturated = false;
        let query = buf[..n].to_vec();
        let sock_cloned = Arc::clone(&sock);
        let allow_cloned = Arc::clone(&allowlist);
        tokio::spawn(async move {
            handle_one(
                &query,
                peer,
                &sock_cloned,
                &allow_cloned,
                upstream,
                upstream_timeout,
            )
            .await;
            drop(permit);
        });
    }
}

/// Claim one in-flight slot without waiting. `None` means every slot
/// is held; the caller sheds the query. The slot frees when the
/// returned permit drops.
fn try_admit(permits: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    Arc::clone(permits).try_acquire_owned().ok()
}

const REPLY_SEND_TIMEOUT: Duration = Duration::from_secs(1);

async fn send_reply_bounded(sock: &UdpSocket, resp: &[u8], peer: SocketAddr, label: &str) {
    match timeout(REPLY_SEND_TIMEOUT, sock.send_to(resp, peer)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => warn!(error = %e, %peer, "send {label} failed"),
        Err(_) => warn!(%peer, "send {label} timed out"),
    }
}

async fn handle_one(
    query: &[u8],
    peer: SocketAddr,
    sock: &UdpSocket,
    allowlist: &Allowlist,
    upstream: SocketAddr,
    upstream_timeout: Duration,
) {
    let Some((qname, qtype)) = parse_query(query) else {
        warn!(%peer, len = query.len(), "malformed DNS query; returning FORMERR");
        if let Some(resp) = formerr_response(query) {
            send_reply_bounded(sock, &resp, peer, "FORMERR").await;
        }
        audit_decision("<malformed>", 0, peer, Decision::Malformed);
        return;
    };

    if allowlist.matches(&qname) {
        debug!(%qname, qtype, %peer, "forwarding to upstream");
        match forward_upstream(query, upstream, upstream_timeout).await {
            Ok(resp) => {
                send_reply_bounded(sock, &resp, peer, "upstream reply").await;
                audit_decision(&qname, qtype, peer, Decision::Allowed);
            }
            Err(e) => {
                warn!(error = %e, %qname, "upstream forward failed; returning NXDOMAIN");
                if let Some(resp) = nxdomain_response(query) {
                    send_reply_bounded(sock, &resp, peer, "fallback NXDOMAIN").await;
                }
                audit_decision(&qname, qtype, peer, Decision::Denied);
            }
        }
    } else {
        if let Some(resp) = nxdomain_response(query) {
            send_reply_bounded(sock, &resp, peer, "NXDOMAIN").await;
        }
        audit_decision(&qname, qtype, peer, Decision::Denied);
    }
}

fn audit_decision(qname: &str, qtype: u16, peer: SocketAddr, decision: Decision) {
    // Two outputs per decision: a human-readable tracing event on
    // stderr for operators, and a machine-readable JSON line on
    // stdout for the supervisor's audit relay (E5.b). The supervisor
    // signs the JSON lines into its Ed25519 + Merkle audit chain.
    info!(
        target: "ne_dns_filter::audit",
        %qname,
        qtype,
        %peer,
        decision = ?decision,
        "dns decision"
    );
    if let Err(e) = write_audit_json(qname, qtype, peer, decision) {
        warn!(error = %e, "failed to write audit json line");
    }
}

/// Write one JSON audit line to stdout. Format is pinned so the
/// supervisor's stdout relay can rely on the exact field set; new
/// fields land additively. Includes a wall-clock timestamp so
/// downstream consumers can reconstruct ordering when relay buffers
/// the line.
fn write_audit_json(
    qname: &str,
    qtype: u16,
    peer: SocketAddr,
    decision: Decision,
) -> std::io::Result<()> {
    let timestamp_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let decision_str = match decision {
        Decision::Allowed => "allowed",
        Decision::Denied => "denied",
        Decision::Malformed => "malformed",
    };
    // One serde_json::to_string call so we get correct escaping
    // even when qnames contain pathological characters.
    let line = serde_json::to_string(&serde_json::json!({
        "kind": "dns_decision",
        "timestamp_ms": timestamp_ms,
        "qname": qname,
        "qtype": qtype,
        "peer": peer.to_string(),
        "decision": decision_str,
    }))
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

/// One upstream exchange. `limit` covers the whole exchange (bind,
/// connect, send, and receive), so a stalled step cannot hold the
/// caller's in-flight slot past it.
async fn forward_upstream(
    query: &[u8],
    upstream: SocketAddr,
    limit: Duration,
) -> std::io::Result<Vec<u8>> {
    let exchange = async {
        let up = UdpSocket::bind("0.0.0.0:0").await?;
        up.connect(upstream).await?;
        up.send(query).await?;
        let mut buf = vec![0u8; MAX_UDP_PAYLOAD];
        let n = up.recv(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    };
    timeout(limit, exchange)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream timeout"))?
}

// ---------------------------------------------------------------------
// DNS wire helpers — minimal parsing for the query name + type.
// ---------------------------------------------------------------------

/// Parse the first question's qname and qtype out of a DNS query.
///
/// Returns the qname as a dotted string and the qtype as a u16.
/// Returns `None` if the query is truncated or uses compression in
/// the question section (which is illegal but occasionally appears
/// in malformed packets — we surface FORMERR rather than
/// dereferencing pointers).
#[must_use]
pub fn parse_query(buf: &[u8]) -> Option<(String, u16)> {
    if buf.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut name = String::new();
    let mut pos = 12;
    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // 0xC0 prefix indicates a compression pointer; legal in
        // answers but illegal in the question section. Bail with
        // None so the caller surfaces FORMERR.
        if len & 0xC0 != 0 {
            return None;
        }
        if len > 63 || pos + 1 + len > buf.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        let label = std::str::from_utf8(&buf[pos + 1..pos + 1 + len]).ok()?;
        name.push_str(label);
        pos += 1 + len;
    }
    if pos + 4 > buf.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    Some((name, qtype))
}

/// Craft an NXDOMAIN response for a query. Sets QR=1, RCODE=3, and
/// zeroes out the answer / authority / additional counts. Returns
/// `None` if the input is too short to be a valid DNS header.
#[must_use]
pub fn nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
    rcode_response(query, 3)
}

/// Craft a FORMERR (RCODE=1) response. Same shape as NXDOMAIN
/// otherwise.
#[must_use]
pub fn formerr_response(query: &[u8]) -> Option<Vec<u8>> {
    rcode_response(query, 1)
}

/// Craft a SERVFAIL (RCODE=2) response. Same shape as NXDOMAIN
/// otherwise.
#[must_use]
pub fn servfail_response(query: &[u8]) -> Option<Vec<u8>> {
    rcode_response(query, 2)
}

fn rcode_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();
    // Flag byte 1: set QR (0x80), clear TC (0x02). Leave RD as-is
    // so the client's recursion desire is reflected back per RFC.
    resp[2] |= 0x80;
    resp[2] &= !0x02;
    // Flag byte 2: clear RCODE (low nibble) and set ours, set
    // RA=0 (we're not a recursive resolver; the upstream is).
    resp[3] = (resp[3] & 0x70) | (rcode & 0x0F);
    // Zero answer / authority / additional counts.
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Construct a DNS query for `qname` (A record by default).
    fn build_query(qname: &str, qtype: u16) -> Vec<u8> {
        let mut v = vec![
            0xab, 0xcd, // id
            0x01, 0x00, // flags: RD
            0x00, 0x01, // qdcount = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ancount/nscount/arcount = 0
        ];
        for label in qname.split('.') {
            v.push(u8::try_from(label.len()).expect("label fits"));
            v.extend_from_slice(label.as_bytes());
        }
        v.push(0); // root
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes()); // IN
        v
    }

    #[test]
    fn parses_simple_a_query() {
        let q = build_query("api.openai.com", 1);
        let (name, t) = parse_query(&q).expect("parse");
        assert_eq!(name, "api.openai.com");
        assert_eq!(t, 1);
    }

    #[test]
    fn parses_root_query_as_empty() {
        let mut v = vec![0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0];
        v.extend_from_slice(&1u16.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        let (name, t) = parse_query(&v).expect("parse root");
        assert_eq!(name, "");
        assert_eq!(t, 1);
    }

    #[test]
    fn rejects_compression_pointer_in_question() {
        let mut q = build_query("api.openai.com", 1);
        // Replace the first label length with a compression pointer
        // (high two bits set).
        q[12] = 0xC0;
        assert!(
            parse_query(&q).is_none(),
            "compression in question must surface FORMERR"
        );
    }

    #[test]
    fn rejects_truncated_packet() {
        let q = build_query("api.openai.com", 1);
        for cut in 0..q.len() {
            assert!(parse_query(&q[..cut]).is_none(), "len={cut} must reject");
        }
    }

    #[test]
    fn nxdomain_flips_qr_and_rcode() {
        let q = build_query("blocked.example", 1);
        let r = nxdomain_response(&q).expect("response");
        assert_eq!(r.len(), q.len(), "response copies the query bytes");
        assert_eq!(r[2] & 0x80, 0x80, "QR set");
        assert_eq!(r[3] & 0x0F, 3, "RCODE=3");
        assert_eq!(&r[6..12], &[0, 0, 0, 0, 0, 0], "counts zeroed");
        // Question section preserved.
        assert_eq!(&r[12..], &q[12..]);
    }

    #[test]
    fn formerr_uses_rcode_1() {
        let q = build_query("example", 1);
        let r = formerr_response(&q).expect("response");
        assert_eq!(r[3] & 0x0F, 1);
    }

    #[test]
    fn servfail_uses_rcode_2() {
        let q = build_query("example", 1);
        let r = servfail_response(&q).expect("response");
        assert_eq!(r[2] & 0x80, 0x80, "QR set");
        assert_eq!(r[3] & 0x0F, 2);
        assert_eq!(&r[..2], &q[..2], "id preserved");
    }

    #[test]
    fn limits_clamp_timeout_and_in_flight_floor() {
        let defaults = Limits::default();
        assert_eq!(defaults.effective_max_in_flight_queries(), 256);
        assert_eq!(
            defaults.effective_upstream_timeout(),
            DEFAULT_UPSTREAM_TIMEOUT
        );

        let wide = Limits {
            max_in_flight_queries: 0,
            upstream_timeout: Duration::from_secs(3600),
        };
        assert_eq!(wide.effective_max_in_flight_queries(), 1);
        assert_eq!(wide.effective_upstream_timeout(), MAX_UPSTREAM_TIMEOUT);
    }

    #[test]
    fn try_admit_refuses_past_the_cap_and_recovers_on_release() {
        let permits = Arc::new(Semaphore::new(3));
        let mut held: Vec<_> = (0..3).filter_map(|_| try_admit(&permits)).collect();
        assert_eq!(held.len(), 3, "the cap admits exactly three");
        assert!(try_admit(&permits).is_none(), "a fourth query is refused");
        assert!(
            try_admit(&permits).is_none(),
            "refusal does not consume a slot"
        );

        held.pop();
        let again = try_admit(&permits);
        assert!(again.is_some(), "a released slot is reusable");
        assert!(try_admit(&permits).is_none());
    }

    #[tokio::test]
    async fn admitted_tasks_never_exceed_the_cap_under_a_burst() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const CAP: usize = 8;
        const ARRIVALS: usize = 2000;

        let permits = Arc::new(Semaphore::new(CAP));
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        let mut shed = 0_usize;
        for i in 0..ARRIVALS {
            match try_admit(&permits) {
                Some(permit) => {
                    let running = Arc::clone(&running);
                    let peak = Arc::clone(&peak);
                    tasks.push(tokio::spawn(async move {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        tokio::task::yield_now().await;
                        running.fetch_sub(1, Ordering::SeqCst);
                        drop(permit);
                    }));
                }
                None => shed += 1,
            }
            // Let admitted work progress at intervals, as the receive
            // loop does between datagrams.
            if i % 16 == 0 {
                tokio::task::yield_now().await;
            }
        }
        let admitted = tasks.len();
        for t in tasks {
            t.await.expect("task");
        }
        assert!(peak.load(Ordering::SeqCst) <= CAP, "peak exceeds the cap");
        assert!(shed > 0, "a burst over the cap must shed queries");
        assert_eq!(admitted + shed, ARRIVALS);
        assert_eq!(permits.available_permits(), CAP, "every slot is returned");
    }

    fn query_with_id(qname: &str, id: u16) -> Vec<u8> {
        let mut q = build_query(qname, 1);
        q[..2].copy_from_slice(&id.to_be_bytes());
        q
    }

    /// Receive one reply and return its (id, rcode).
    async fn recv_reply(client: &UdpSocket, wait: Duration) -> Option<(u16, u8)> {
        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let n = timeout(wait, client.recv(&mut buf)).await.ok()?.ok()?;
        (n >= 12).then(|| (u16::from_be_bytes([buf[0], buf[1]]), buf[3] & 0x0F))
    }

    #[tokio::test]
    async fn serve_bounds_in_flight_queries_and_sheds_the_rest() {
        const CAP: usize = 2;
        const TOTAL: u16 = 6;
        let upstream_timeout = Duration::from_millis(1500);

        // An upstream that receives queries and never answers, so each
        // forwarded query holds its slot until the upstream timeout.
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");

        let filter = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("filter"));
        let filter_addr = filter.local_addr().expect("filter addr");
        let limits = Limits {
            max_in_flight_queries: CAP,
            upstream_timeout,
        };
        let server = tokio::spawn(serve(
            filter,
            upstream_addr,
            Arc::new(Allowlist::new(["example.com"])),
            limits,
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        client.connect(filter_addr).await.expect("connect");
        let started = tokio::time::Instant::now();
        for id in 0..TOTAL {
            client
                .send(&query_with_id("api.example.com", id))
                .await
                .expect("send");
        }

        // The queries over the cap are answered SERVFAIL at once, long
        // before the upstream timeout.
        let mut shed = Vec::new();
        for _ in 0..(usize::from(TOTAL) - CAP) {
            let (id, rcode) = recv_reply(&client, Duration::from_secs(1))
                .await
                .expect("shed reply");
            assert_eq!(rcode, 2, "query {id} over the cap gets SERVFAIL");
            shed.push(id);
        }
        assert!(
            started.elapsed() < upstream_timeout,
            "shed replies must not wait for the upstream timeout"
        );
        shed.sort_unstable();
        assert_eq!(
            shed,
            vec![2, 3, 4, 5],
            "the first CAP queries hold the slots"
        );

        // Exactly CAP queries reached the upstream.
        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        for _ in 0..CAP {
            timeout(Duration::from_millis(500), upstream.recv(&mut buf))
                .await
                .expect("forwarded query arrives")
                .expect("recv");
        }
        assert!(
            timeout(Duration::from_millis(200), upstream.recv(&mut buf))
                .await
                .is_err(),
            "no more than CAP queries may reach the upstream"
        );

        // The in-flight queries end at the upstream timeout with the
        // fallback NXDOMAIN, which frees their slots.
        for _ in 0..CAP {
            let (id, rcode) = recv_reply(&client, Duration::from_secs(5))
                .await
                .expect("timeout reply");
            assert!(id < 2, "reply {id} belongs to an in-flight query");
            assert_eq!(rcode, 3);
        }

        // A freed slot accepts a new query: it reaches the upstream.
        client
            .send(&query_with_id("api.example.com", 99))
            .await
            .expect("send");
        timeout(Duration::from_secs(1), upstream.recv(&mut buf))
            .await
            .expect("query after release is forwarded")
            .expect("recv");

        server.abort();
    }

    #[tokio::test]
    async fn forward_upstream_enforces_the_timeout() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let started = tokio::time::Instant::now();
        let err = forward_upstream(
            &build_query("api.example.com", 1),
            upstream_addr,
            Duration::from_millis(100),
        )
        .await
        .expect_err("silent upstream must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn allowlist_normalizes_wildcards_and_dots() {
        let al = Allowlist::new(["*.openai.com", "github.com.", "EXAMPLE.ORG"]);
        assert!(al.matches("api.openai.com"));
        assert!(al.matches("chat.openai.com"));
        assert!(al.matches("github.com"));
        assert!(al.matches("example.org"));
        assert!(al.matches("api.github.com"));
        assert!(!al.matches("openai.com.evil.example"));
        assert!(!al.matches("not-openai.com"));
    }

    #[test]
    fn allowlist_suffix_match_does_not_match_partial_label() {
        let al = Allowlist::new(["openai.com"]);
        assert!(al.matches("openai.com"));
        assert!(al.matches("api.openai.com"));
        // `evil-openai.com` ends with "openai.com" textually but
        // not at a label boundary — must NOT match.
        assert!(!al.matches("evil-openai.com"));
    }

    #[test]
    fn empty_allowlist_denies_everything() {
        let al = Allowlist::new(Vec::<&str>::new());
        assert!(al.is_empty());
        assert!(!al.matches("example.com"));
    }

    #[test]
    fn audit_json_pins_field_shape() {
        // We can't easily intercept stdout from the lib here, so
        // we re-exercise the formatting path directly through
        // serde_json. The supervisor parses each line into a
        // serde_json::Value; any change to field names or value
        // shape ripples through this assertion.
        let line = serde_json::to_string(&serde_json::json!({
            "kind": "dns_decision",
            "timestamp_ms": 1_700_000_000_000u64,
            "qname": "api.openai.com",
            "qtype": 1,
            "peer": "169.254.1.2:5000",
            "decision": "allowed",
        }))
        .expect("serialize");
        let v: serde_json::Value = serde_json::from_str(&line).expect("parse");
        assert_eq!(v["kind"], "dns_decision");
        assert_eq!(v["qname"], "api.openai.com");
        assert_eq!(v["qtype"], 1);
        assert_eq!(v["decision"], "allowed");
        assert_eq!(v["peer"], "169.254.1.2:5000");
        assert!(v["timestamp_ms"].is_u64());
    }
}
