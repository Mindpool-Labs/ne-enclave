// SPDX-License-Identifier: Apache-2.0

use crate::MAX_LOCAL_IPC_FRAME_BYTES;
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::{fmt, io, path::PathBuf};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const MAX_DAEMON_JSON_NODES: usize = 65_536;
const MAX_JSON_NODES: usize = 4096;

#[derive(Clone, Copy)]
struct Node<'a>(u8, &'a std::cell::Cell<usize>);
impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.1.set(
            self.1
                .get()
                .checked_sub(1)
                .ok_or_else(|| D::Error::custom("node limit"))?,
        );
        d.deserialize_any(self)
    }
}
impl Node<'_> {
    fn child<E: Error>(&self) -> Result<Self, E> {
        if self.0 >= 32 {
            return Err(E::custom("depth"));
        }
        Ok(Self(self.0 + 1, self.1))
    }
}
impl<'de> Visitor<'de> for Node<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let child = self.child()?;
        let mut map = Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if map.contains_key(&k) {
                return Err(A::Error::custom("duplicate"));
            }
            map.insert(k, a.next_value_seed(child)?);
        }
        Ok(Value::Object(map))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let child = self.child()?;
        let mut items = Vec::new();
        while let Some(v) = a.next_element_seed(child)? {
            items.push(v);
        }
        Ok(Value::Array(items))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
}
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, ()> {
    parse_bounded(bytes, MAX_JSON_NODES)
}
fn parse_bounded(bytes: &[u8], limit: usize) -> Result<Value, ()> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let v = Node(0, &std::cell::Cell::new(limit))
        .deserialize(&mut d)
        .map_err(|_| ())?;
    d.end().map_err(|_| ())?;
    v.is_object().then_some(v).ok_or(())
}

/// Local authority boundary. The daemon validates the grant and binds calls to its channel.
pub trait Authority: Send + Sync + 'static {
    /// Exchange one host-built envelope for a result or application error.
    fn exchange(&self, request: Value) -> impl Future<Output = io::Result<Value>> + Send;
}

/// One newline-delimited exchange per authenticated local connection.
pub struct LocalAuthority {
    /// Customer-local daemon socket.
    pub path: PathBuf,
    /// Required daemon UID.
    pub uid: u32,
}

struct Frame(Vec<u8>);
impl io::Write for Frame {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.len() > MAX_LOCAL_IPC_FRAME_BYTES - self.0.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Authority for LocalAuthority {
    async fn exchange(&self, request: Value) -> io::Result<Value> {
        let mut frame = Frame(Vec::new());
        serde_json::to_writer(&mut frame, &request)?;
        let mut s = UnixStream::connect(&self.path).await?;
        if s.peer_cred()?.uid() != self.uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        io::Write::write_all(&mut frame, b"\n")?;
        s.write_all(&frame.0).await?;
        let mut buf = Vec::new();
        BufReader::new(s.take(MAX_LOCAL_IPC_FRAME_BYTES as u64))
            .read_until(b'\n', &mut buf)
            .await?;
        if buf.pop() != Some(b'\n') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        parse_bounded(&buf, MAX_DAEMON_JSON_NODES).map_err(|()| io::ErrorKind::InvalidData.into())
    }
}

const DENIED: u16 = 4100;
const INVALID: u16 = 4103;
const UNCERTAIN: u16 = 4105;
pub(crate) fn error(id: &Value, code: u16) -> Value {
    let message = match code {
        4100 => "AUTHORITY_DENIED",
        4101 => "GRANT_REVOKED",
        4102 => "CONCURRENCY_LIMIT",
        4103 => "SCHEMA_MISMATCH",
        4104 => "PENDING_APPROVAL",
        _ => "OUTCOME_UNCERTAIN",
    };
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn reason(code: &str) -> u16 {
    match code {
        "GRANT_REVOKED" => 4101,
        "CONCURRENCY_LIMIT" | "ACTION_ACTIVE" => 4102,
        "SCHEMA_MISMATCH" | "INPUT_AMBIGUOUS" | "SCHEMA_UNSUPPORTED" => INVALID,
        "APPROVAL_REQUIRED" | "PENDING_APPROVAL" | "APPROVALPENDING" => 4104,
        "OUTCOME_UNCERTAIN"
        | "OUTCOME_UNKNOWN"
        | "RECONCILE_NEEDED"
        | "RECONCILENEEDED"
        | "RECONCILIATION_REQUIRED"
        | "DISPATCHING"
        | "ACKNOWLEDGED"
        | "UNCERTAIN"
        | "UNKNOWN" => UNCERTAIN,
        _ => DENIED,
    }
}

struct Channel {
    handle: String,
    generation: String,
    tools: Option<Vec<(String, String)>>,
}

pub(crate) struct Session<A> {
    authority: std::sync::Arc<A>,
    grant_id: String,
    channel: tokio::sync::Mutex<Option<Channel>>,
}
pub(crate) fn valid_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}
fn field(v: &Value) -> Result<&str, u16> {
    v.as_str().filter(|s| !s.is_empty()).ok_or(UNCERTAIN)
}
impl<A: Authority> Session<A> {
    pub(crate) fn new(authority: std::sync::Arc<A>, grant_id: String) -> Self {
        Self {
            authority,
            grant_id,
            channel: tokio::sync::Mutex::default(),
        }
    }
    async fn relay(&self, method: &str, params: Value) -> Result<Value, u16> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed).to_string();
        let req = json!({"v":1,"id":id,"method":method,"params":params});
        let mut v = self.authority.exchange(req).await.map_err(|_| UNCERTAIN)?;
        if v["v"] != 1 || v["id"] != id {
            return Err(UNCERTAIN);
        }
        match v["ok"].as_bool() {
            Some(false) => Err(reason(field(&v["error"]["reason_code"])?)),
            Some(true) if v.get("error").is_none() && v["result"].is_object() => {
                Ok(v["result"].take())
            }
            _ => Err(UNCERTAIN),
        }
    }
    async fn cancel(&self, handle: &str) {
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            self.relay("mcp.cancel", json!({"mcp_channel_handle":handle})),
        )
        .await;
    }
    pub(crate) async fn retire(&self) {
        let old = self.channel.lock().await.take();
        if let Some(old) = old {
            self.cancel(&old.handle).await;
        }
    }
    async fn open(&self) -> Result<Channel, u16> {
        let result = self
            .relay("mcp.open", json!({"grant_id":self.grant_id}))
            .await?;
        Ok(Channel {
            handle: field(&result["mcp_channel_handle"])?.to_owned(),
            generation: field(&result["channel_generation"])?.to_owned(),
            tools: None,
        })
    }
    async fn list(&self, slot: &mut Option<Channel>) -> Result<Vec<Value>, u16> {
        let channel = match slot {
            Some(channel) => channel,
            None => slot.insert(self.open().await?),
        };
        let mut result = self
            .relay("mcp.list", json!({"mcp_channel_handle":channel.handle}))
            .await?;
        let mut names = Vec::new();
        let mut tools = Vec::new();
        for item in result["tools"].as_array_mut().ok_or(UNCERTAIN)? {
            let service = field(&item["service"])?.to_owned();
            let tool = field(&item["tool"])?.to_owned();
            let mut descriptor = item["descriptor"].take();
            if !descriptor.is_object() {
                return Err(UNCERTAIN);
            }
            descriptor["name"] = format!("{service}/{tool}").into();
            tools.push(descriptor);
            names.push((service, tool));
        }
        channel.tools = Some(names);
        Ok(tools)
    }
    async fn call(&self, name: &str, arguments: Value) -> Result<Value, u16> {
        let (handle, generation, params) = {
            let mut slot = self.channel.lock().await;
            if slot.as_ref().is_none_or(|c| c.tools.is_none()) {
                self.list(&mut slot).await?;
            }
            let channel = slot.as_ref().ok_or(DENIED)?;
            let names = channel.tools.as_ref().ok_or(DENIED)?;
            let mut matches = names.iter().filter(|(service, tool)| {
                if name.contains('/') {
                    name == format!("{service}/{tool}")
                } else {
                    name == tool
                }
            });
            let (service, tool) = matches.next().ok_or(DENIED)?;
            if matches.next().is_some() {
                return Err(DENIED);
            }
            (
                channel.handle.clone(),
                channel.generation.clone(),
                json!({"mcp_channel_handle":channel.handle,"service":service,"tool":tool,"arguments":arguments}),
            )
        };
        let mut response = self.relay("mcp.call", params).await?;
        if !self
            .channel
            .lock()
            .await
            .as_ref()
            .is_some_and(|c| c.handle == handle && c.generation == generation)
        {
            return Err(UNCERTAIN);
        }
        if let Some(state) = response.get("state") {
            let state_str = field(state)?;
            if state_str.eq_ignore_ascii_case("succeeded") {
                return Ok(json!({
                    "recorded_state": "Succeeded",
                    "action_id": response.get("action_id").cloned().unwrap_or(Value::Null),
                    "attempt_id": response.get("attempt_id").cloned().unwrap_or(Value::Null),
                }));
            }
            return Err(reason(&state_str.to_ascii_uppercase()));
        }
        let outcome = field(&response["outcome"])?;
        if outcome.eq_ignore_ascii_case("succeeded") {
            let result = response
                .get_mut("result")
                .map(Value::take)
                .ok_or(UNCERTAIN)?;
            if result.is_null() {
                return Err(UNCERTAIN);
            }
            return Ok(result);
        }
        Err(reason(&outcome.to_ascii_uppercase()))
    }
    async fn dispatch(&self, v: &Value, modern: bool) -> Result<Value, u16> {
        let id = &v["id"];
        let p = &v["params"];
        let method = v["method"].as_str().ok_or(INVALID)?;
        if !valid_id(id) {
            return Err(INVALID);
        }
        match method {
            "initialize" if p["protocolVersion"] == "2025-06-18" => Ok(info("2025-06-18")),
            "server/discover" if p.get("protocolVersion").is_none_or(|v| v == "2026-07-28") => {
                let mut result = info("2026-07-28");
                result["supportedVersions"] = json!(["2026-07-28", "2025-06-18"]);
                cache_fields(&mut result);
                Ok(result)
            }
            "tools/list" => {
                let tools = self.list(&mut *self.channel.lock().await).await?;
                let mut result = json!({"tools":tools});
                if modern {
                    cache_fields(&mut result);
                }
                Ok(result)
            }
            "tools/call" => {
                let name = p["name"].as_str().ok_or(INVALID)?;
                if p.get("arguments").is_some_and(|a| !a.is_object()) {
                    return Err(INVALID);
                }
                self.call(
                    name,
                    p.get("arguments").cloned().unwrap_or_else(|| json!({})),
                )
                .await
            }
            _ => Err(INVALID),
        }
    }
    pub(crate) async fn handle(&self, v: &Value, modern: bool) -> Option<Value> {
        let id = &v["id"];
        let response_id = if valid_id(id) { id } else { &Value::Null };
        let params = &v["params"];
        if v["jsonrpc"] != "2.0"
            || v.get("params").is_some() && !params.is_object()
            || v.as_object()?
                .keys()
                .any(|k| !matches!(k.as_str(), "jsonrpc" | "method" | "params" | "id"))
            || params.get("task").is_some()
            || params.get("tasks").is_some()
        {
            return Some(error(response_id, INVALID));
        }
        if params.get("mcp_channel_handle").is_some() || params.get("channel_generation").is_some()
        {
            return Some(error(response_id, DENIED));
        }
        if v.get("id").is_none() {
            match v["method"].as_str() {
                Some("notifications/initialized") => return None,
                Some("notifications/cancelled") if valid_id(&v["params"]["requestId"]) => {
                    self.retire().await;
                    return None;
                }
                _ => {}
            }
        }
        let outcome =
            tokio::time::timeout(std::time::Duration::from_secs(30), self.dispatch(v, modern))
                .await
                .unwrap_or(Err(UNCERTAIN));
        Some(match outcome {
            Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
            Err(code) => error(response_id, code),
        })
    }
}
fn info(version: &str) -> Value {
    json!({"protocolVersion":version,"capabilities":{"tools":{}},"serverInfo":{"name":"ne-mcp-gateway","version":env!("CARGO_PKG_VERSION")}})
}
fn cache_fields(v: &mut Value) {
    v["resultType"] = "complete".into();
    v["ttlMs"] = 0.into();
    v["cacheScope"] = "private".into();
}
