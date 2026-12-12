// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Live Chromium `--remote-debugging-pipe` executor for `ne-browser-guest`.
//!
//! Launches Debian-packaged Chromium with inherited pipe file descriptors (fd 3 for CDP input,
//! fd 4 for CDP output) via POSIX `exec "$@" 3<&0 4>&1 0</dev/null 1>/dev/null` so the crate
//! retains `#![forbid(unsafe_code)]`, opens zero TCP `DevTools` ports, and leaves zero shell
//! process in the process tree.

use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use ne_protocol::browser_tool::{
    BrowserToolRequest, BrowserToolResponse, INTENT_TOKEN_HEADER, MAX_SNAPSHOT_BYTES,
    UntrustedPageContent,
};
use rand::RngCore as _;
use serde_json::{Value, json};
use tokio::process::Command;

use crate::ResolvedFillElement;
use crate::chromium::HardenedChromiumConfig;
use crate::runtime::{BrowserToolExecutor, CdpPipeTransport};

/// Hard per-command deadline for synchronous CDP calls from the vsock tool server.
const CDP_CALL_TIMEOUT: Duration = Duration::from_secs(15);

enum ActorCommand {
    ResolveFill {
        ref_id: String,
        reply: mpsc::SyncSender<Option<ResolvedFillElement>>,
    },
    Execute {
        req: Box<BrowserToolRequest>,
        reply: mpsc::SyncSender<BrowserToolResponse>,
    },
}

/// Live [`BrowserToolExecutor`] backed by a dedicated headless Chromium process over
/// `--remote-debugging-pipe`.
#[derive(Debug)]
pub struct ChromiumPipeExecutor {
    tx: mpsc::SyncSender<ActorCommand>,
}

impl ChromiumPipeExecutor {
    /// Spawn headless Chromium with [`HardenedChromiumConfig`] and attach a flattened CDP page
    /// session over `--remote-debugging-pipe`.
    ///
    /// # Errors
    /// Returns an error if Chromium arguments are invalid, the process cannot be spawned, or the
    /// initial CDP target handshake fails.
    pub fn spawn(cfg: &HardenedChromiumConfig) -> Result<Self> {
        let args = cfg
            .build_args()
            .map_err(|e| anyhow!("invalid Chromium config: {e}"))?;
        let binary_path = cfg.binary_path.clone();

        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<ActorCommand>(16);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<()>>(1);

        thread::Builder::new()
            .name("ne-cdp-pipe-actor".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(anyhow!("failed to build CDP runtime: {e}")));
                        return;
                    }
                };
                rt.block_on(run_cdp_actor(binary_path, args, cmd_rx, ready_tx));
            })
            .context("failed to spawn CDP actor thread")?;

        ready_rx
            .recv_timeout(CDP_CALL_TIMEOUT)
            .map_err(|_| anyhow!("timed out waiting for Chromium CDP pipe handshake"))??;

        Ok(Self { tx: cmd_tx })
    }
}

impl BrowserToolExecutor for ChromiumPipeExecutor {
    fn resolve_fill_element(&self, ref_id: &str) -> Option<ResolvedFillElement> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(ActorCommand::ResolveFill {
                ref_id: ref_id.to_owned(),
                reply: reply_tx,
            })
            .ok()?;
        reply_rx.recv_timeout(CDP_CALL_TIMEOUT).ok().flatten()
    }

    fn execute(
        &self,
        req: &BrowserToolRequest,
        _verified_fill_element: Option<&ResolvedFillElement>,
    ) -> BrowserToolResponse {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self
            .tx
            .send(ActorCommand::Execute {
                req: Box::new(req.clone()),
                reply: reply_tx,
            })
            .is_err()
        {
            return err_resp("CDP_DISCONNECTED", "Chromium CDP actor channel closed");
        }
        reply_rx
            .recv_timeout(CDP_CALL_TIMEOUT)
            .unwrap_or_else(|_| err_resp("CDP_TIMEOUT", "Chromium CDP command timed out"))
    }
}

struct CdpClient {
    transport: CdpPipeTransport<tokio::process::ChildStdout, tokio::process::ChildStdin>,
    next_id: u64,
    session_id: String,
}

impl CdpClient {
    async fn send_command(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut msg = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id
            && let Some(obj) = msg.as_object_mut()
        {
            obj.insert("sessionId".to_owned(), Value::String(sid.to_owned()));
        }
        self.transport
            .send_json(&msg)
            .await
            .context("failed sending CDP frame")?;

        let deadline = tokio::time::Instant::now() + CDP_CALL_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("CDP response timeout for {method}"));
            }
            let frame = tokio::time::timeout(remaining, self.transport.recv_json())
                .await
                .map_err(|_| anyhow!("CDP read timeout for {method}"))?
                .context("failed reading CDP frame")?
                .ok_or_else(|| anyhow!("Chromium closed CDP pipe unexpectedly"))?;

            if frame.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = frame.get("error") {
                    return Err(anyhow!("CDP error for {method}: {err}"));
                }
                return Ok(frame.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }

    async fn wait_for_load_event(&mut self, max_wait: Duration) {
        let deadline = tokio::time::Instant::now() + max_wait;
        while let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) {
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.transport.recv_json()).await {
                Ok(Ok(Some(frame))) => {
                    if frame.get("method").and_then(Value::as_str) == Some("Page.loadEventFired") {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    async fn eval_json(&mut self, expression: &str) -> Result<Value> {
        let sid = self.session_id.clone();
        let res = self
            .send_command(
                Some(&sid),
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            return Err(anyhow!("JS evaluation failed: {exc}"));
        }
        Ok(res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }
}

async fn run_cdp_actor(
    binary_path: String,
    args: Vec<String>,
    cmd_rx: mpsc::Receiver<ActorCommand>,
    ready_tx: mpsc::SyncSender<Result<()>>,
) {
    // POSIX `exec "$@" 3<&0 4>&1 0</dev/null 1>/dev/null` maps Rust's stdin/stdout pipes onto
    // Chromium's `--remote-debugging-pipe` fds 3 & 4 without `unsafe` pre_exec and replaces `sh`.
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("exec \"$@\" 3<&0 4>&1 0</dev/null 1>/dev/null")
        .arg("--")
        .arg(&binary_path)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = ready_tx.send(Err(anyhow!(
                "failed to spawn Chromium ({binary_path}): {e}"
            )));
            return;
        }
    };
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = ready_tx.send(Err(anyhow!("Chromium child lacked stdin/stdout pipes")));
        return;
    };

    let mut client = CdpClient {
        transport: CdpPipeTransport::new(stdout, stdin),
        next_id: 1,
        session_id: String::new(),
    };

    let init_res: Result<()> = async {
        let created = client
            .send_command(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
        let target_id = created
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Target.createTarget missing targetId"))?
            .to_owned();
        let attached = client
            .send_command(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
            )
            .await?;
        attached
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Target.attachToTarget missing sessionId"))?
            .clone_into(&mut client.session_id);
        let sid = client.session_id.clone();
        client
            .send_command(Some(&sid), "Page.enable", json!({}))
            .await?;
        client
            .send_command(Some(&sid), "Runtime.enable", json!({}))
            .await?;
        Ok(())
    }
    .await;

    if let Err(e) = init_res {
        let _ = ready_tx.send(Err(e));
        let _ = child.kill().await;
        return;
    }
    let _ = ready_tx.send(Ok(()));

    while let Ok(cmd_msg) = cmd_rx.recv() {
        match cmd_msg {
            ActorCommand::ResolveFill { ref_id, reply } => {
                let resolved = resolve_fill_in_dom(&mut client, &ref_id).await;
                let _ = reply.send(resolved);
            }
            ActorCommand::Execute { req, reply } => {
                let resp = execute_request(&mut client, &req).await;
                let _ = reply.send(resp);
            }
        }
    }
    let _ = child.kill().await;
}

async fn resolve_fill_in_dom(client: &mut CdpClient, ref_id: &str) -> Option<ResolvedFillElement> {
    let ref_json = serde_json::to_string(ref_id).ok()?;
    let js = format!(
        "(() => {{ const el = document.querySelector('[data-ne-ref=' + {ref_json} + ']') || document.getElementById({ref_json}); if (!el) return null; return {{ type: el.getAttribute('type'), autocomplete: el.getAttribute('autocomplete') }}; }})()"
    );
    let val = client.eval_json(&js).await.ok()?;
    if val.is_null() {
        return None;
    }
    Some(ResolvedFillElement {
        input_type: val.get("type").and_then(Value::as_str).map(str::to_owned),
        autocomplete: val
            .get("autocomplete")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

async fn execute_request(client: &mut CdpClient, req: &BrowserToolRequest) -> BrowserToolResponse {
    match req {
        BrowserToolRequest::BrowserNavigate { url } => {
            let sid = client.session_id.clone();
            match client
                .send_command(Some(&sid), "Page.navigate", json!({ "url": url }))
                .await
            {
                Ok(res) => {
                    if let Some(err_text) = res.get("errorText").and_then(Value::as_str) {
                        return err_resp("NAVIGATION_FAILED", err_text);
                    }
                    client.wait_for_load_event(Duration::from_secs(5)).await;
                    let title = client
                        .eval_json("document.title || ''")
                        .await
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    BrowserToolResponse {
                        ok: true,
                        error_code: None,
                        message: Some(format!("navigated to {url} (title: {title})")),
                        untrusted_page_content: None,
                        screenshot_png_b64: None,
                        held_capture_id: None,
                    }
                }
                Err(e) => err_resp("CDP_NAVIGATE_ERROR", &e.to_string()),
            }
        }
        BrowserToolRequest::BrowserSnapshot { .. } => {
            let js = "JSON.stringify({ url: location.href, title: document.title, text: (document.body ? document.body.innerText : '').slice(0, 32768) })";
            match client.eval_json(js).await {
                Ok(val) => {
                    let mut raw = val.as_str().unwrap_or("{}").to_owned();
                    let truncated = raw.len() > MAX_SNAPSHOT_BYTES;
                    if truncated {
                        raw.truncate(MAX_SNAPSHOT_BYTES);
                    }
                    let mut nonce = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut nonce);
                    BrowserToolResponse {
                        ok: true,
                        error_code: None,
                        message: Some("snapshot captured".to_owned()),
                        untrusted_page_content: Some(UntrustedPageContent {
                            nonce_hex: hex::encode(nonce),
                            snapshot_json: raw,
                            stripped_hidden_nodes: 0,
                            truncated,
                        }),
                        screenshot_png_b64: None,
                        held_capture_id: None,
                    }
                }
                Err(e) => err_resp("CDP_SNAPSHOT_ERROR", &e.to_string()),
            }
        }
        BrowserToolRequest::BrowserScreenshot { .. } => {
            let sid = client.session_id.clone();
            match client
                .send_command(
                    Some(&sid),
                    "Page.captureScreenshot",
                    json!({ "format": "png" }),
                )
                .await
            {
                Ok(res) => res.get("data").and_then(Value::as_str).map_or_else(
                    || err_resp("CDP_SCREENSHOT_EMPTY", "missing screenshot data"),
                    |b64| BrowserToolResponse {
                        ok: true,
                        error_code: None,
                        message: Some("screenshot captured".to_owned()),
                        untrusted_page_content: None,
                        screenshot_png_b64: Some(b64.to_owned()),
                        held_capture_id: None,
                    },
                ),
                Err(e) => err_resp("CDP_SCREENSHOT_ERROR", &e.to_string()),
            }
        }
        BrowserToolRequest::BrowserScroll { delta_x, delta_y } => {
            let js = format!("window.scrollBy({delta_x}, {delta_y}); true");
            match client.eval_json(&js).await {
                Ok(_) => ok_msg("scrolled"),
                Err(e) => err_resp("CDP_SCROLL_ERROR", &e.to_string()),
            }
        }
        BrowserToolRequest::BrowserWait {
            timeout_ms,
            selector,
        } => {
            if let Some(sel) = selector {
                let Ok(sel_json) = serde_json::to_string(sel) else {
                    return err_resp("INVALID_SELECTOR", "cannot encode selector");
                };
                let js = format!("Boolean(document.querySelector({sel_json}))");
                let deadline =
                    tokio::time::Instant::now() + Duration::from_millis((*timeout_ms).min(15_000));
                while tokio::time::Instant::now() < deadline {
                    if client
                        .eval_json(&js)
                        .await
                        .ok()
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        return ok_msg("selector matched");
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                err_resp("WAIT_TIMEOUT", "selector not matched before timeout")
            } else {
                tokio::time::sleep(Duration::from_millis((*timeout_ms).min(15_000))).await;
                ok_msg("wait complete")
            }
        }
        BrowserToolRequest::BrowserClick { ref_id } => {
            let Ok(ref_json) = serde_json::to_string(ref_id) else {
                return err_resp("INVALID_REF", "cannot encode ref_id");
            };
            let js = format!(
                "(() => {{ const el = document.querySelector('[data-ne-ref=' + {ref_json} + ']') || document.getElementById({ref_json}); if (!el) return false; el.click(); return true; }})()"
            );
            match client.eval_json(&js).await {
                Ok(Value::Bool(true)) => ok_msg("clicked"),
                Ok(_) => err_resp("ELEMENT_NOT_FOUND", "click target not found"),
                Err(e) => err_resp("CDP_CLICK_ERROR", &e.to_string()),
            }
        }
        BrowserToolRequest::BrowserFill { ref_id, value } => {
            let (Ok(ref_json), Ok(val_json)) =
                (serde_json::to_string(ref_id), serde_json::to_string(value))
            else {
                return err_resp("INVALID_FILL", "cannot encode fill arguments");
            };
            let js = format!(
                "(() => {{ const el = document.querySelector('[data-ne-ref=' + {ref_json} + ']') || document.getElementById({ref_json}); if (!el) return false; el.value = {val_json}; el.dispatchEvent(new Event('input', {{ bubbles: true }})); return true; }})()"
            );
            match client.eval_json(&js).await {
                Ok(Value::Bool(true)) => ok_msg("filled"),
                Ok(_) => err_resp("ELEMENT_NOT_FOUND", "fill target not found"),
                Err(e) => err_resp("CDP_FILL_ERROR", &e.to_string()),
            }
        }
        BrowserToolRequest::BrowserSubmit {
            intent_id,
            intent_secret,
            ref_id,
            expected_origin,
            expected_path,
            expected_method,
            expected_content_type,
            ..
        } => {
            // Execute the declared mutation with the single-use `X-NE-Intent-Token` header so
            // host `ne-privacy-router` binds, strips the header, and holds the exact request.
            let target_url = format!("{expected_origin}{expected_path}");
            let token = format!("{intent_id}.{intent_secret}");
            let (
                Ok(url_json),
                Ok(method_json),
                Ok(ct_json),
                Ok(hdr_json),
                Ok(tok_json),
                Ok(ref_json),
            ) = (
                serde_json::to_string(&target_url),
                serde_json::to_string(expected_method),
                serde_json::to_string(expected_content_type),
                serde_json::to_string(INTENT_TOKEN_HEADER),
                serde_json::to_string(&token),
                serde_json::to_string(ref_id),
            )
            else {
                return err_resp("INVALID_SUBMIT", "cannot encode submit payload");
            };
            let js = format!(
                "(async () => {{ const el = document.querySelector('[data-ne-ref=' + {ref_json} + ']') || document.getElementById({ref_json}); const body = el && el.dataset && el.dataset.payload ? el.dataset.payload : 'action=submit'; const r = await fetch({url_json}, {{ method: {method_json}, headers: {{ 'Content-Type': {ct_json}, [{hdr_json}]: {tok_json} }}, body }}); return {{ status: r.status, text: (await r.text()).slice(0, 1024) }}; }})()"
            );
            match client.eval_json(&js).await {
                Ok(val) => {
                    let status = val.get("status").and_then(Value::as_u64).unwrap_or(0);
                    let text = val
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let held_capture_id = serde_json::from_str::<Value>(&text).ok().and_then(|v| {
                        v.get("capture_id")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    });
                    BrowserToolResponse {
                        ok: (200..300).contains(&status)
                            || status == 428
                            || held_capture_id.is_some(),
                        error_code: if status == 428 || held_capture_id.is_some() {
                            Some("MUTATION_HELD".to_owned())
                        } else if (200..300).contains(&status) {
                            None
                        } else {
                            Some(format!("HTTP_{status}"))
                        },
                        message: Some(format!("submit status={status} body={text}")),
                        untrusted_page_content: None,
                        screenshot_png_b64: None,
                        held_capture_id,
                    }
                }
                Err(e) => err_resp("CDP_SUBMIT_ERROR", &e.to_string()),
            }
        }
        BrowserToolRequest::BrowserUpload { .. } => err_resp(
            "UPLOAD_NOT_IMPLEMENTED",
            "browser_upload CDP handler is not yet wired",
        ),
    }
}

fn ok_msg(msg: &str) -> BrowserToolResponse {
    BrowserToolResponse {
        ok: true,
        error_code: None,
        message: Some(msg.to_owned()),
        untrusted_page_content: None,
        screenshot_png_b64: None,
        held_capture_id: None,
    }
}

fn err_resp(code: &str, msg: &str) -> BrowserToolResponse {
    BrowserToolResponse {
        ok: false,
        error_code: Some(code.to_owned()),
        message: Some(msg.to_owned()),
        untrusted_page_content: None,
        screenshot_png_b64: None,
        held_capture_id: None,
    }
}
