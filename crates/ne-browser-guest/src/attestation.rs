// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Signed oags-browser-v1 session ledgers. A direct `oags-browser-core` import
//! can replace this bridge once `ne-supervisor` removes its `pkcs8 = "=0.11.0-rc.11"` pin.
//! A ledger authenticates a reference. The operator must verify the actual quote,
//! its measurement, fresh challenge, nonce and session key separately.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ne_protocol::browser_workspace::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_LEDGER: usize = 16 * 1024 * 1024;
const TERMINATION_RESERVE: usize = 2048;
const GENESIS: &str = "oags.browser.genesis.v1";
const RECEIPT: &str = "oags.browser.receipt.v1";
const GRANT: &str = "oags.browser.grant.v1";
const APPROVAL: &str = "oags.browser.approval.v1";

/// Encode the integer subset of RFC 8785 used by signed records.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    write_jcs(value, 0, &mut bytes)?;
    Ok(bytes)
}

fn write_jcs(value: &Value, depth: usize, out: &mut Vec<u8>) -> Result<()> {
    ensure!(depth <= 128, "JCS depth exceeded");
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i != 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key)?;
                out.push(b':');
                write_jcs(item, depth + 1, out)?;
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i != 0 {
                    out.push(b',');
                }
                write_jcs(item, depth + 1, out)?;
            }
            out.push(b']');
        }
        _ => {
            if value.is_number() {
                ensure!(
                    value
                        .as_i64()
                        .is_some_and(|n| n.unsigned_abs() <= 9_007_199_254_740_991),
                    "invalid signed number"
                );
            }
            serde_json::to_writer(out, value)?;
        }
    }
    Ok(())
}

fn hash(bytes: &[u8]) -> String {
    format!("sha-256:{}", hex::encode(Sha256::digest(bytes)))
}

/// Digest the complete signed record or policy.
pub fn digest(value: &impl Serialize) -> Result<String> {
    Ok(hash(&canonicalize(&serde_json::to_value(value)?)?))
}

fn preimage(record: &impl Serialize, domain: &str) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(record)?;
    ensure!(value["schema"] == domain, "wrong signature domain");
    value
        .as_object_mut()
        .context("expected object")?
        .remove("signature_b64")
        .context("missing signature")?;
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(0);
    write_jcs(&value, 0, &mut bytes)?;
    Ok(bytes)
}

fn verify(record: &impl Serialize, domain: &str, sig: &str, key: &VerifyingKey) -> Result<()> {
    let signature = Signature::from_slice(&STANDARD.decode(sig)?)?;
    key.verify_strict(&preimage(record, domain)?, &signature)?;
    Ok(())
}

// Serde normally accepts a positional array for a struct. Force map access
// before the derived decoder checks field names, duplicates and types.
fn object<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a signed object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
}

// A nullable field must still be present.
fn required<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    T::deserialize(d)
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct ObjectOnly<T>(#[serde(deserialize_with = "object")] T);

fn nested<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Ok(Option::<ObjectOnly<T>>::deserialize(d)?.map(|v| v.0))
}

/// Signed issuer grant on the v1 wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Signature domain and wire version.
    pub schema: String,
    /// Grant identifier.
    pub grant_id: String,
    /// Hex encoding of the 16-byte handshake nonce.
    pub session_nonce: String,
    /// Issuer key identifier.
    pub issuer_kid: String,
    /// SHA-256 of the raw session public key.
    pub audience_sha256: String,
    /// Allowed origins.
    pub allowed_origins: Vec<String>,
    /// Allowed subresource origins.
    pub allowed_subresource_origins: Vec<String>,
    /// Allowed read path prefixes.
    pub allowed_read_path_prefixes: Vec<String>,
    /// Private IP networks in CIDR notation.
    pub allowed_ip_cidrs: Vec<String>,
    /// Allowed actions.
    pub allowed_actions: Vec<String>,
    /// Maximum tool calls.
    pub max_tool_calls: u64,
    /// Maximum navigations.
    pub max_navigations: u64,
    /// Maximum mutations.
    pub max_mutations: u64,
    /// Maximum snapshot size in bytes.
    pub max_snapshot_bytes: u64,
    /// Issue time in Unix seconds.
    pub issued_at_unix: u64,
    /// Expiration time in Unix seconds.
    pub expires_at_unix: u64,
    /// Standard Base64 Ed25519 signature.
    pub signature_b64: String,
}
impl Grant {
    /// Domain-separated bytes signed by the issuer.
    pub fn preimage(&self) -> Result<Vec<u8>> {
        preimage(self, GRANT)
    }
}

/// Signed mutation approval on the v1 wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Signature domain and wire version.
    pub schema: String,
    /// Approval identifier.
    pub approval_id: String,
    /// Nonce.
    pub nonce: String,
    /// Hex encoding of the 16-byte handshake nonce.
    pub session_nonce: String,
    /// Issuer key identifier.
    pub issuer_kid: String,
    /// SHA-256 of the raw session public key.
    pub audience_sha256: String,
    /// Digest of the signed issuer grant.
    pub grant_sha256: String,
    /// Pause handle.
    pub pause_handle: String,
    /// Action digest.
    pub action_digest: String,
    /// Approval time in Unix seconds.
    pub approved_at_unix: u64,
    /// Expiration time in Unix seconds.
    pub expires_at_unix: u64,
    /// Standard Base64 Ed25519 signature.
    pub signature_b64: String,
}
impl Approval {
    /// Domain-separated bytes signed by the issuer.
    pub fn preimage(&self) -> Result<Vec<u8>> {
        preimage(self, APPROVAL)
    }
}

/// Signed session genesis on the v1 wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisRecordV1 {
    /// Signature domain and wire version.
    pub schema: String,
    /// Ledger identifier.
    pub ledger_id: String,
    /// Sequence number, starting at zero.
    pub seq: u64,
    #[serde(deserialize_with = "required")]
    /// Digest of the preceding signed record, null at genesis.
    pub prev_receipt_sha256: Option<String>,
    /// Standard Base64 session public key.
    pub session_pubkey_b64: String,
    /// Hex encoding of the 16-byte handshake nonce.
    pub session_nonce: String,
    #[serde(deserialize_with = "nested")]
    /// Grant.
    pub grant: Option<Grant>,
    #[serde(deserialize_with = "required")]
    /// Digest of the signed issuer grant.
    pub grant_sha256: Option<String>,
    #[serde(deserialize_with = "required")]
    /// Digest of the local read-only policy.
    pub readonly_policy_sha256: Option<String>,
    /// SHA-256 of the raw session public key.
    pub audience_sha256: String,
    #[serde(deserialize_with = "required")]
    /// Opaque reference to session evidence.
    pub attestation_ref: Option<String>,
    /// Standard Base64 Ed25519 signature.
    pub signature_b64: String,
}
impl GenesisRecordV1 {
    /// Domain-separated bytes signed by the session key.
    pub fn preimage(&self) -> Result<Vec<u8>> {
        preimage(self, GENESIS)
    }
}

/// Signed session receipt on the v1 wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRecordV1 {
    /// Signature domain and wire version.
    pub schema: String,
    /// Ledger identifier.
    pub ledger_id: String,
    /// Receipt sequence number, starting at one.
    pub seq: u64,
    /// Digest of the preceding signed record.
    pub prev_receipt_sha256: String,
    #[serde(deserialize_with = "required")]
    /// Tool call identifier.
    pub tool_call_id: Option<String>,
    #[serde(deserialize_with = "required")]
    /// Origin.
    pub origin: Option<String>,
    #[serde(deserialize_with = "required")]
    /// Action digest.
    pub action_digest: Option<String>,
    #[serde(deserialize_with = "required")]
    /// Tool call digest.
    pub tool_call_digest: Option<String>,
    /// Outcome.
    pub outcome: String,
    #[serde(deserialize_with = "required")]
    /// Reason code.
    pub reason_code: Option<String>,
    #[serde(deserialize_with = "nested")]
    /// Approval.
    pub approval: Option<Approval>,
    /// Standard Base64 Ed25519 signature.
    pub signature_b64: String,
}
impl ReceiptRecordV1 {
    /// Domain-separated bytes signed by the session key.
    pub fn preimage(&self) -> Result<Vec<u8>> {
        preimage(self, RECEIPT)
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha-256:").is_some_and(|v| is_hex(v, 64))
}
fn is_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Select trust explicitly. A read-only ledger cannot carry a grant.
#[derive(Clone, Copy)]
pub enum Trust<'a> {
    /// Verify the grant and approvals with this trusted issuer key.
    Issuer(&'a VerifyingKey),
    /// Accept a self-signed read-only ledger.
    UnanchoredReadonly,
}

impl GenesisRecordV1 {
    fn validate(&self, trust: Trust<'_>) -> Result<VerifyingKey> {
        ensure!(
            self.seq == 0
                && self.prev_receipt_sha256.is_none()
                && is_id(&self.ledger_id)
                && is_hex(&self.session_nonce, 32),
            "invalid genesis"
        );
        let raw: [u8; 32] = STANDARD
            .decode(&self.session_pubkey_b64)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid session key length"))?;
        ensure!(self.audience_sha256 == hash(&raw), "wrong audience");
        let key = VerifyingKey::from_bytes(&raw)?;
        verify(self, GENESIS, &self.signature_b64, &key)?;
        match (
            trust,
            &self.grant,
            &self.grant_sha256,
            &self.readonly_policy_sha256,
        ) {
            (Trust::Issuer(issuer), Some(g), Some(d), None) => {
                verify(g, GRANT, &g.signature_b64, issuer)?;
                ensure!(
                    digest(g)? == *d
                        && g.session_nonce == self.session_nonce
                        && g.audience_sha256 == self.audience_sha256,
                    "grant binding mismatch"
                );
                ensure!(
                    !g.grant_id.is_empty()
                        && !g.issuer_kid.is_empty()
                        && g.max_snapshot_bytes <= 65536
                        && g.expires_at_unix > g.issued_at_unix
                        && g.expires_at_unix - g.issued_at_unix <= 3600,
                    "invalid grant"
                );
                ensure!(
                    !g.allowed_origins.is_empty()
                        && g.allowed_origins
                            .iter()
                            .chain(&g.allowed_subresource_origins)
                            .all(|o| grant_origin(o, &g.allowed_ip_cidrs)),
                    "invalid grant origin"
                );
                ensure!(
                    g.allowed_actions.iter().collect::<BTreeSet<_>>().len()
                        == g.allowed_actions.len()
                        && g.allowed_actions.iter().all(|s| matches!(
                            s.as_str(),
                            "browser.navigate"
                                | "browser.snapshot"
                                | "browser.screenshot"
                                | "browser.scroll"
                                | "browser.wait"
                                | "browser.click"
                                | "browser.fill"
                                | "browser.submit"
                        )),
                    "invalid grant actions"
                );
                ensure!(
                    g.allowed_read_path_prefixes
                        .iter()
                        .all(|p| p.starts_with('/')
                            && !p.contains(['%', '?', '#', '\\'])
                            && !p.chars().any(char::is_control)
                            && !p
                                .split('/')
                                .any(|s| matches!(s.split(';').next(), Some("." | ".."))))
                        && g.allowed_ip_cidrs.iter().all(|c| private_cidr(c)),
                    "invalid grant scope"
                );
            }
            (Trust::UnanchoredReadonly, None, None, Some(d)) if is_digest(d) => {}
            _ => bail!("ledger does not match trust mode"),
        }
        Ok(key)
    }
}

fn private_cidr(cidr: &str) -> bool {
    let Some((host, bits)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(n)) = (host.parse::<std::net::IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    if format!("{ip}/{n}") != cidr {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v) => {
            v.is_private()
                && n >= match v.octets()[0] {
                    10 => 8,
                    172 => 12,
                    _ => 16,
                }
                && n <= 32
                && u32::from(v).trailing_zeros() >= 32 - n
        }
        std::net::IpAddr::V6(v) => {
            v.is_unique_local()
                && (7..=128).contains(&n)
                && u128::from(v).trailing_zeros() >= 128 - n
        }
    }
}

fn grant_origin(origin: &str, networks: &[String]) -> bool {
    use std::net::IpAddr;
    let Some(host) = origin_host(origin) else {
        return false;
    };
    let host = host.trim_matches(['[', ']']);
    let Ok(ip) = host.parse::<IpAddr>() else {
        return true;
    };
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v) if !v.is_private() => !matches!(
            v.octets(),
            [0 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v) if !v.is_unique_local() => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
        _ => networks.iter().any(|cidr| {
            let Some((base, prefix)) = cidr.split_once('/') else {
                return false;
            };
            let Ok(n) = prefix.parse::<u32>() else {
                return false;
            };
            match (ip, base.parse::<IpAddr>()) {
                (IpAddr::V4(a), Ok(IpAddr::V4(b))) => {
                    (u32::from(a) ^ u32::from(b)).leading_zeros() >= n
                }
                (IpAddr::V6(a), Ok(IpAddr::V6(b))) => {
                    (u128::from(a) ^ u128::from(b)).leading_zeros() >= n
                }
                _ => false,
            }
        }),
    }
}

// Signed origins can include literals. This check never grants guest navigation.
fn valid_origin(s: &str) -> bool {
    origin_host(s).is_some()
}

fn origin_host(s: &str) -> Option<&str> {
    let authority = s.strip_prefix("https://")?;
    let (host, port) = if authority.ends_with(']') {
        (authority, None)
    } else {
        authority
            .rsplit_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)))
    };
    if let Some(p) = port
        && !p
            .parse::<u16>()
            .is_ok_and(|n| n != 0 && n != 443 && n.to_string() == p)
    {
        return None;
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return ip
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|v| url_ipv6(v) == ip)
            .then_some(host);
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(host);
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    (!last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
        }))
    .then_some(host)
}

fn url_ipv6(ip: std::net::Ipv6Addr) -> String {
    if ip.to_ipv4_mapped().is_some() {
        let segments = ip.segments();
        format!("::ffff:{:x}:{:x}", segments[6], segments[7])
    } else {
        ip.to_string()
    }
}

/// Verified checkpoint. A valid prefix alone does not prove completeness.
#[derive(Debug, PartialEq, Eq)]
pub struct LedgerHead {
    /// Ledger identifier from genesis.
    pub ledger_id: String,
    /// Last sequence number.
    pub receipt_seq: u64,
    /// Digest of the last signed record.
    pub head_digest: String,
    /// Calls with unresolved intents.
    pub uncertain: BTreeSet<String>,
}

#[derive(Default)]
struct History {
    nonces: BTreeSet<String>,
    open: BTreeMap<String, BTreeMap<String, usize>>,
    terminated: bool,
}

impl History {
    fn apply(&mut self, g: &GenesisRecordV1, r: &ReceiptRecordV1, trust: Trust<'_>) -> Result<()> {
        ensure!(
            !self.terminated && r.ledger_id == g.ledger_id,
            "closed or different ledger"
        );
        ensure!(
            r.tool_call_id.as_deref().is_none_or(is_id)
                && r.origin.as_deref().is_none_or(valid_origin)
                && r.action_digest.as_deref().is_none_or(is_digest)
                && r.tool_call_digest.as_deref().is_none_or(is_digest),
            "invalid receipt fields"
        );
        ensure!(
            matches!(
                r.reason_code.as_deref(),
                None | Some(
                    "BACKGROUND_REQUEST_DENIED"
                        | "UNSUPPORTED_HTTP_METHOD"
                        | "UNINSPECTABLE_REQUEST_BODY"
                        | "READ_ONLY"
                        | "PENDING_LIMIT"
                        | "INVALID_APPROVAL"
                        | "EXPIRED"
                        | "BUDGET_EXCEEDED"
                        | "ACTION_DENIED"
                        | "STALE_ELEMENT"
                        | "SECRET_FIELD"
                        | "URL_DENIED"
                        | "INVALID_REQUEST"
                )
            ),
            "unknown reason"
        );
        ensure!(
            r.approval.is_some() == (r.outcome == "intent"),
            "invalid approval presence"
        );
        match r.outcome.as_str() {
            "intent" => {
                let (Some(a), Some(grant), Trust::Issuer(key), Some(call), Some(action)) = (
                    &r.approval,
                    &g.grant,
                    trust,
                    &r.tool_call_id,
                    &r.action_digest,
                ) else {
                    bail!("incomplete intent")
                };
                verify(a, APPROVAL, &a.signature_b64, key)?;
                ensure!(
                    a.issuer_kid == grant.issuer_kid
                        && a.session_nonce == g.session_nonce
                        && a.audience_sha256 == g.audience_sha256
                        && Some(&a.grant_sha256) == g.grant_sha256.as_ref()
                        && a.action_digest == *action,
                    "approval binding mismatch"
                );
                ensure!(
                    !a.approval_id.is_empty()
                        && !a.pause_handle.is_empty()
                        && !a.nonce.is_empty()
                        && a.approved_at_unix >= grant.issued_at_unix.saturating_sub(30)
                        && a.expires_at_unix <= grant.expires_at_unix
                        && a.expires_at_unix > a.approved_at_unix
                        && a.expires_at_unix - a.approved_at_unix <= 60,
                    "invalid approval"
                );
                ensure!(self.nonces.insert(a.nonce.clone()), "reused approval");
                *self
                    .open
                    .entry(call.clone())
                    .or_default()
                    .entry(action.clone())
                    .or_default() += 1;
            }
            "executed" | "aborted" => {
                if let Some(action) = &r.action_digest {
                    let call = r.tool_call_id.as_ref().context("missing call")?;
                    let pending = self.open.get_mut(call).context("no open call")?;
                    let count = pending.get_mut(action).context("no matching intent")?;
                    *count -= 1;
                    if *count == 0 {
                        pending.remove(action);
                    }
                    if pending.is_empty() {
                        self.open.remove(call);
                    }
                } else if let Some(call) = &r.tool_call_id {
                    ensure!(!self.open.contains_key(call), "unresolved intent");
                }
            }
            "session_terminated" => self.terminated = true,
            "denied" | "approval_required" | "uncertain" => {}
            _ => bail!("unknown outcome"),
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Record {
    Genesis(GenesisRecordV1),
    Receipt(ReceiptRecordV1),
}

/// Optional checks against independently trusted session evidence and checkpoints.
#[derive(Clone, Debug, Default)]
pub struct VerificationOptions {
    /// Require this ledger identifier.
    pub expected_ledger_id: Option<String>,
    /// Reject chains ending before this sequence number.
    pub min_seq: Option<u64>,
    /// Require this exact digest of the final signed record.
    pub expected_head_sha256: Option<String>,
    /// Require a supplied guest binding that matches the signed genesis.
    pub require_attestation: bool,
}

/// Verify a JSON array from its original bytes. Supply the independently
/// expected binding for attested sessions. Compare the returned head with
/// a durable checkpoint to detect truncation.
pub fn verify_ledger_chain(
    bytes: &[u8],
    trust: Trust<'_>,
    expected: Option<&GuestAttestationBinding>,
) -> Result<LedgerHead> {
    verify_ledger_chain_with_options(bytes, trust, expected, &VerificationOptions::default())
}

/// Verify the chain and enforce each supplied checkpoint. A valid prefix
/// can only be detected with a trusted minimum sequence or head digest.
pub fn verify_ledger_chain_with_options(
    bytes: &[u8],
    trust: Trust<'_>,
    expected: Option<&GuestAttestationBinding>,
    options: &VerificationOptions,
) -> Result<LedgerHead> {
    ensure!(bytes.len() <= MAX_LEDGER, "ledger too large");
    let records: Vec<ObjectOnly<Record>> = serde_json::from_slice(bytes)?;
    let Some((ObjectOnly(Record::Genesis(g)), tail)) = records.split_first() else {
        bail!("missing genesis")
    };
    let key = g.validate(trust)?;
    if let Some(id) = &options.expected_ledger_id {
        ensure!(id == &g.ledger_id, "unexpected ledger ID");
    }
    ensure!(
        !options.require_attestation || expected.is_some(),
        "missing attestation binding"
    );
    if let Some(binding) = expected {
        binding.check(g)?;
    }
    let mut head = digest(g)?;
    let mut history = History::default();
    for (index, ObjectOnly(record)) in tail.iter().enumerate() {
        let Record::Receipt(r) = record else {
            bail!("unexpected genesis")
        };
        ensure!(
            r.seq == index as u64 + 1 && r.prev_receipt_sha256 == head,
            "broken receipt chain"
        );
        verify(r, RECEIPT, &r.signature_b64, &key)?;
        history.apply(g, r, trust)?;
        head = digest(r)?;
    }
    let receipt_seq = tail.len() as u64;
    if let Some(min) = options.min_seq {
        ensure!(receipt_seq >= min, "ledger shorter than checkpoint");
    }
    if let Some(expected_head) = &options.expected_head_sha256 {
        ensure!(expected_head == &head, "unexpected ledger head");
    }
    Ok(LedgerHead {
        ledger_id: g.ledger_id.clone(),
        receipt_seq,
        head_digest: head,
        uncertain: history.open.into_keys().collect(),
    })
}

/// Public pins for one guest session. Obtain these from authenticated evidence,
/// independently of the ledger. The challenge is never added as a wire field.
#[derive(Clone, Debug)]
pub struct GuestAttestationBinding {
    /// Raw ephemeral Ed25519 public key.
    pub session_pubkey: [u8; 32],
    /// Fresh handshake nonce.
    pub session_nonce: [u8; 16],
    /// Operator challenge bytes.
    pub challenge: Vec<u8>,
    /// SHA-256 of the measurement or quote.
    pub quote_sha256: [u8; 32],
}

impl GuestAttestationBinding {
    /// Compute the handshake audience over the raw key.
    pub fn audience_sha256(&self) -> String {
        hash(&self.session_pubkey)
    }

    /// Guest convention for the opaque reference. Hash a canonical object
    /// containing the challenge, quote digest, nonce and key.
    pub fn attestation_ref(&self) -> Result<String> {
        ensure!(!self.challenge.is_empty(), "missing challenge");
        digest(&json!({
            "session_pubkey_b64":STANDARD.encode(self.session_pubkey),
            "session_nonce":hex::encode(self.session_nonce),
            "challenge_b64":STANDARD.encode(&self.challenge),
            "quote_sha256":format!("sha-256:{}",hex::encode(self.quote_sha256)),
        }))
    }

    fn check(&self, g: &GenesisRecordV1) -> Result<()> {
        ensure!(
            g.session_pubkey_b64 == STANDARD.encode(self.session_pubkey)
                && g.session_nonce == hex::encode(self.session_nonce)
                && g.attestation_ref.as_ref() == Some(&self.attestation_ref()?),
            "unexpected session evidence"
        );
        Ok(())
    }

    /// Consume the matching ephemeral signing key to start a signed ledger.
    /// The grant must come from the selected issuer. For read-only use, supply
    /// the digest of the local origins and read path prefixes instead.
    pub fn start<'a>(&self, key: SigningKey, authority: Authority<'a>) -> Result<GuestLedger<'a>> {
        ensure!(
            key.verifying_key().to_bytes() == self.session_pubkey,
            "wrong signing key"
        );
        let (grant, policy, trust) = match authority {
            Authority::Issuer(grant, issuer) => (Some(*grant), None, Trust::Issuer(issuer)),
            Authority::Readonly {
                allowed_origins,
                allowed_read_path_prefixes,
            } => (
                None,
                Some(digest(
                    &json!({"allowed_origins":allowed_origins,"allowed_read_path_prefixes":allowed_read_path_prefixes}),
                )?),
                Trust::UnanchoredReadonly,
            ),
        };
        let nonce = hex::encode(self.session_nonce);
        let mut genesis = GenesisRecordV1 {
            schema: GENESIS.into(),
            ledger_id: nonce.clone(),
            seq: 0,
            prev_receipt_sha256: None,
            session_pubkey_b64: STANDARD.encode(self.session_pubkey),
            session_nonce: nonce,
            grant_sha256: grant.as_ref().map(digest).transpose()?,
            grant,
            readonly_policy_sha256: policy,
            audience_sha256: self.audience_sha256(),
            attestation_ref: Some(self.attestation_ref()?),
            signature_b64: String::new(),
        };
        genesis.signature_b64 = STANDARD.encode(key.sign(&genesis.preimage()?).to_bytes());
        genesis.validate(trust)?;
        let wire = canonicalize(&serde_json::to_value(&genesis)?)?;
        ensure!(
            wire.len() + 2 <= MAX_LEDGER - TERMINATION_RESERVE,
            "genesis too large"
        );
        Ok(GuestLedger {
            head: hash(&wire),
            wire_bytes: wire.len() + 2, // Array brackets.
            genesis,
            key,
            seq: 0,
            trust,
            history: History::default(),
        })
    }
}

/// Generate a new session key and nonce before requesting a grant or quote.
pub fn new_session() -> (SigningKey, [u8; 16]) {
    let mut nonce = [0; 16];
    OsRng.fill_bytes(&mut nonce);
    (SigningKey::generate(&mut OsRng), nonce)
}

/// Policy material for genesis.
pub enum Authority<'a> {
    /// Signed grant and trusted issuer.
    Issuer(Box<Grant>, &'a VerifyingKey),
    /// Local policy without an issuer.
    Readonly {
        /// Allowed origins.
        allowed_origins: &'a [String],
        /// Read path prefixes.
        allowed_read_path_prefixes: &'a [String],
    },
}

/// Caller-supplied receipt fields. The writer owns sequence and signature.
#[derive(Default)]
pub struct ReceiptEvent {
    /// Tool call identifier.
    pub tool_call_id: Option<String>,
    /// Normalized HTTPS origin.
    pub origin: Option<String>,
    /// Digest of the action.
    pub action_digest: Option<String>,
    /// Digest of the tool call.
    pub tool_call_digest: Option<String>,
    /// Profile outcome.
    pub outcome: String,
    /// Optional profile reason.
    pub reason_code: Option<String>,
    /// Signed approval for an intent only.
    pub approval: Option<Approval>,
}

/// Single-session ledger signer. Persist genesis before appending receipts.
pub struct GuestLedger<'a> {
    genesis: GenesisRecordV1,
    key: SigningKey,
    head: String,
    seq: u64,
    trust: Trust<'a>,
    history: History,
    wire_bytes: usize,
}

impl GuestLedger<'_> {
    /// Borrow the immutable signed genesis.
    pub const fn genesis(&self) -> &GenesisRecordV1 {
        &self.genesis
    }

    /// Sign and advance the chain only for a valid event.
    pub fn append(&mut self, event: ReceiptEvent) -> Result<ReceiptRecordV1> {
        let mut r = ReceiptRecordV1 {
            schema: RECEIPT.into(),
            ledger_id: self.genesis.ledger_id.clone(),
            seq: self.seq + 1,
            prev_receipt_sha256: self.head.clone(),
            tool_call_id: event.tool_call_id,
            origin: event.origin,
            action_digest: event.action_digest,
            tool_call_digest: event.tool_call_digest,
            outcome: event.outcome,
            reason_code: event.reason_code,
            approval: event.approval,
            signature_b64: String::new(),
        };
        r.signature_b64 = STANDARD.encode(self.key.sign(&r.preimage()?).to_bytes());
        let wire = canonicalize(&serde_json::to_value(&r)?)?;
        let size = self.wire_bytes + 1 + wire.len(); // Include the separating comma.
        let limit = if r.outcome == "session_terminated" {
            MAX_LEDGER
        } else {
            MAX_LEDGER - TERMINATION_RESERVE
        };
        ensure!(size <= limit, "ledger size limit reached");
        self.history.apply(&self.genesis, &r, self.trust)?;
        self.wire_bytes = size;
        self.head = hash(&wire);
        self.seq = r.seq;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_reserves_space_for_termination() -> Result<()> {
        let (key, session_nonce) = new_session();
        let binding = GuestAttestationBinding {
            session_nonce,
            session_pubkey: key.verifying_key().to_bytes(),
            challenge: vec![1],
            quote_sha256: [2; 32],
        };
        let mut ledger = binding.start(
            key,
            Authority::Readonly {
                allowed_origins: &[],
                allowed_read_path_prefixes: &[],
            },
        )?;
        let event = |outcome: &str| ReceiptEvent {
            outcome: outcome.into(),
            ..ReceiptEvent::default()
        };
        ledger.wire_bytes = MAX_LEDGER - TERMINATION_RESERVE;
        assert!(ledger.append(event("denied")).is_err());
        let end = ledger.append(event("session_terminated"))?;
        assert_eq!(end.seq, 1);
        assert!(ledger.wire_bytes <= MAX_LEDGER);
        Ok(())
    }

    #[test]
    fn grant_literals_obey_address_scope() {
        let networks = vec!["10.1.0.0/16".to_owned(), "fd00::/8".to_owned()];
        for origin in [
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://[::ffff:a9fe:a9fe]",
            "https://[::1]",
            "https://[2001:db8::1]",
            "https://10.2.0.1",
            "https://[fc00::1]",
        ] {
            assert!(!grant_origin(origin, &networks), "{origin}");
        }
        for origin in [
            "https://10.1.2.3",
            "https://[::ffff:a01:203]",
            "https://[fd00::1]",
            "https://8.8.8.8:8443",
            "https://[2606:4700:4700::1111]",
        ] {
            assert!(grant_origin(origin, &networks), "{origin}");
        }
    }
}
