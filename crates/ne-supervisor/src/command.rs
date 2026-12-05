// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Request dispatcher.
//!
//! Maps a typed [`SupervisorRequest`] to a typed [`SupervisorResponse`].
//! This is the only path from public API to privileged
//! operation; no free-form strings reach the supervisor through here.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use ne_protocol::audit::EventType;
use ne_protocol::guest::DEFAULT_GUEST_AGENT_VSOCK_PORT;
use ne_protocol::supervisor::{
    OpenVsockChannelRequest, RunCommandRequest, SupervisorErrorKind, SupervisorRequest,
    SupervisorResponse, SupervisorStreamEvent, VsockChannelFrame,
};
use serde::Serialize;
use tokio::io::{AsyncBufRead, AsyncWrite};
use tracing::{error, info, warn};

use crate::audit::AuditLog;
use crate::stream::{
    ExecStreamEnd, StreamLimits, VSOCK_HANDSHAKE_TIMEOUT, VsockConnection, write_line_within,
};
use crate::workspace::{GuestVsockTarget, WorkspaceManager};

/// Longest workspace id a streaming request may name.
const MAX_WORKSPACE_ID_BYTES: usize = 64;

/// Most distinct agent ports recorded for one workspace. A workspace that
/// reaches this bound accepts no raw vsock channel.
const MAX_AGENT_PORTS_PER_WORKSPACE: usize = 64;

/// Check a workspace id named by a streaming request: non-empty, at most
/// [`MAX_WORKSPACE_ID_BYTES`], ASCII letters, digits, `-`, or `_`.
fn validate_workspace_id(workspace_id: &str) -> Result<(), String> {
    if workspace_id.is_empty() {
        return Err("workspace_id must not be empty".to_string());
    }
    if workspace_id.len() > MAX_WORKSPACE_ID_BYTES {
        return Err(format!(
            "workspace_id exceeds {MAX_WORKSPACE_ID_BYTES} bytes"
        ));
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(
            "workspace_id may contain only ASCII letters, digits, '-', and '_'".to_string(),
        );
    }
    Ok(())
}

fn validate_run_command_stream(req: &RunCommandRequest) -> Result<(), String> {
    validate_workspace_id(&req.workspace_id)?;
    if req.command.is_empty() {
        return Err("command must not be empty".to_string());
    }
    if req.guest_port == 0 {
        return Err("guest_port must be non-zero".to_string());
    }
    Ok(())
}

fn validate_open_vsock_channel(req: &OpenVsockChannelRequest) -> Result<(), String> {
    validate_workspace_id(&req.workspace_id)?;
    if req.guest_port == 0 {
        return Err("guest_port must be non-zero".to_string());
    }
    if req.guest_port == DEFAULT_GUEST_AGENT_VSOCK_PORT {
        return Err(format!(
            "guest_port {DEFAULT_GUEST_AGENT_VSOCK_PORT} is the guest agent port; use the typed guest operations"
        ));
    }
    Ok(())
}

fn capacity_message(workspace_id: &str) -> String {
    format!("streaming capacity reached on this host or for workspace {workspace_id}")
}

#[allow(dead_code)]
fn replaced(workspace_id: &str) -> (SupervisorErrorKind, String) {
    (
        SupervisorErrorKind::WorkspaceNotFound,
        format!("workspace {workspace_id} was replaced while its guest connection opened"),
    )
}

/// Host-wide and per-workspace count of open streaming operations.
#[derive(Debug, Default)]
struct StreamAdmission {
    open: Mutex<(usize, HashMap<String, usize>)>,
}

/// One admitted streaming operation. Dropping it releases the slot.
#[derive(Debug)]
struct StreamPermit<'a> {
    admission: &'a StreamAdmission,
    workspace_id: String,
}

impl StreamAdmission {
    fn try_admit<'a>(
        &'a self,
        workspace_id: &str,
        limits: &StreamLimits,
    ) -> Option<StreamPermit<'a>> {
        let mut open = self.open.lock().ok()?;
        let (total, per_workspace) = &mut *open;
        let in_workspace = per_workspace.get(workspace_id).copied().unwrap_or(0);
        if *total >= limits.max_open || in_workspace >= limits.max_open_per_workspace {
            return None;
        }
        *total += 1;
        per_workspace.insert(workspace_id.to_string(), in_workspace + 1);
        Some(StreamPermit {
            admission: self,
            workspace_id: workspace_id.to_string(),
        })
    }
}

impl Drop for StreamPermit<'_> {
    fn drop(&mut self) {
        let mut open = self
            .admission
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (total, per_workspace) = &mut *open;
        *total = total.saturating_sub(1);
        if let Some(count) = per_workspace.get_mut(&self.workspace_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_workspace.remove(&self.workspace_id);
            }
        }
    }
}

/// Test-only vsock target: a UDS path and a generation that changes when
/// the target is replaced.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
struct VsockOverrides {
    next_generation: u64,
    targets: HashMap<String, GuestVsockTarget>,
}

/// Stateful dispatcher. Owned by [`crate::ipc::IpcServer`] and shared
/// across connections behind an [`std::sync::Arc`].
#[derive(Debug)]
pub struct Dispatcher {
    started_at: Instant,
    version: &'static str,
    workspaces: Arc<WorkspaceManager>,
    audit: AuditLog,
    stream_limits: StreamLimits,
    admission: StreamAdmission,
    /// Guest vsock ports that typed guest operations used, per workspace.
    /// Raw channels may not open these ports.
    agent_ports: Mutex<HashMap<String, HashSet<u32>>>,
    /// Test-only vsock targets keyed by workspace id, so streaming tests
    /// can drive a mock guest without a live microVM.
    #[cfg(any(test, feature = "test-support"))]
    vsock_overrides: Mutex<VsockOverrides>,
}

impl Dispatcher {
    /// Construct a dispatcher. Records the supervisor's start time so
    /// [`SupervisorRequest::Ping`] can report uptime.
    #[must_use]
    pub fn new(workspaces: Arc<WorkspaceManager>, audit: AuditLog) -> Self {
        Self {
            started_at: Instant::now(),
            version: env!("CARGO_PKG_VERSION"),
            workspaces,
            audit,
            stream_limits: StreamLimits::default(),
            admission: StreamAdmission::default(),
            agent_ports: Mutex::new(HashMap::new()),
            #[cfg(any(test, feature = "test-support"))]
            vsock_overrides: Mutex::new(VsockOverrides::default()),
        }
    }

    /// Replace the streaming admission and time bounds.
    #[must_use]
    pub fn with_stream_limits(mut self, limits: StreamLimits) -> Self {
        self.stream_limits = limits;
        self
    }

    /// Route streaming requests for `workspace_id` to the vsock UDS at
    /// `uds`. Calling it again for the same id stands for a replaced
    /// workspace: the target gets a new generation. Test support only; not
    /// compiled into production builds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn insert_vsock_uds_for_test(
        &self,
        workspace_id: impl Into<String>,
        uds: std::path::PathBuf,
    ) {
        if let Ok(mut overrides) = self.vsock_overrides.lock() {
            overrides.next_generation += 1;
            let generation = format!("test-{}", overrides.next_generation);
            overrides
                .targets
                .insert(workspace_id.into(), GuestVsockTarget { uds, generation });
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn vsock_override(&self, workspace_id: &str) -> Option<GuestVsockTarget> {
        self.vsock_overrides
            .lock()
            .ok()
            .and_then(|overrides| overrides.targets.get(workspace_id).cloned())
    }

    async fn resolve_vsock_target(
        &self,
        workspace_id: &str,
    ) -> Result<GuestVsockTarget, (SupervisorErrorKind, String)> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(target) = self.vsock_override(workspace_id) {
            return Ok(target);
        }
        self.workspaces.guest_vsock_target(workspace_id).await
    }

    /// Confirm that `target` still belongs to the registered workspace.
    async fn confirm_vsock_target(
        &self,
        workspace_id: &str,
        target: &GuestVsockTarget,
    ) -> Result<(), (SupervisorErrorKind, String)> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(current) = self.vsock_override(workspace_id) {
            return if current.generation == target.generation {
                Ok(())
            } else {
                Err(replaced(workspace_id))
            };
        }
        self.workspaces
            .confirm_guest_vsock_target(workspace_id, target)
            .await
    }

    /// Open a guest vsock connection bound to one workspace instance.
    ///
    /// The connection is accepted only if the workspace instance that owned
    /// the socket path at lookup still owns it after the handshake. A
    /// destroy and re-create in between makes the open fail.
    async fn connect_guest(
        &self,
        workspace_id: &str,
        guest_port: u32,
    ) -> Result<VsockConnection, (SupervisorErrorKind, String)> {
        let target = self.resolve_vsock_target(workspace_id).await?;
        let conn = crate::stream::vsock_connect(&target.uds, guest_port, VSOCK_HANDSHAKE_TIMEOUT)
            .await
            .map_err(|e| (e.kind(), e.to_string()))?;
        self.confirm_vsock_target(workspace_id, &target).await?;
        Ok(conn)
    }

    /// Record `guest_port` (`0` means the default) as an agent port of
    /// `workspace_id`.
    fn record_agent_port(&self, workspace_id: &str, guest_port: u32) {
        let port = if guest_port == 0 {
            DEFAULT_GUEST_AGENT_VSOCK_PORT
        } else {
            guest_port
        };
        if port == DEFAULT_GUEST_AGENT_VSOCK_PORT {
            return;
        }
        let mut ports = self
            .agent_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let set = ports.entry(workspace_id.to_string()).or_default();
        if set.len() < MAX_AGENT_PORTS_PER_WORKSPACE {
            set.insert(port);
        }
    }

    fn forget_agent_ports(&self, workspace_id: &str) {
        self.agent_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(workspace_id);
    }

    /// Reject a raw channel to a port that a typed guest operation used.
    fn check_agent_port(&self, workspace_id: &str, guest_port: u32) -> Result<(), String> {
        let ports = self
            .agent_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(set) = ports.get(workspace_id) else {
            return Ok(());
        };
        if set.len() >= MAX_AGENT_PORTS_PER_WORKSPACE {
            return Err(format!(
                "workspace {workspace_id} has {MAX_AGENT_PORTS_PER_WORKSPACE} agent ports; raw channels are closed"
            ));
        }
        if set.contains(&guest_port) {
            return Err(format!(
                "guest_port {guest_port} is a guest agent port of workspace {workspace_id}; use the typed guest operations"
            ));
        }
        Ok(())
    }

    async fn audit_emit(
        &self,
        event_type: EventType,
        workspace_id: &str,
        payload: serde_json::Value,
    ) {
        if let Err(e) = self
            .audit
            .emit(event_type, Some(workspace_id.to_string()), payload)
            .await
        {
            warn!(error = %e, ?event_type, "audit emit failed");
        }
    }

    /// Send one rejection line within the notification bound.
    async fn reject<W, T>(&self, client_wr: &mut W, line: &T) -> std::io::Result<()>
    where
        W: AsyncWrite + Unpin + Send,
        T: Serialize + Sync,
    {
        write_line_within(client_wr, line, self.stream_limits.notify_timeout).await
    }

    /// Serve one streaming request on an IPC connection.
    ///
    /// The request owns the rest of the connection. Every rejection is sent
    /// as one terminal line in the request's own framing:
    /// [`SupervisorStreamEvent::Error`] for `RunCommandStream` and
    /// [`VsockChannelFrame::Error`] for `OpenVsockChannel`.
    ///
    /// A valid request must take an admission slot (host-wide and per
    /// workspace, see [`StreamLimits`]) before the guest socket opens; a
    /// full host or workspace answers `CapacityExceeded`. The slot is held
    /// until the stream ends.
    ///
    /// # Errors
    /// IO failure writing a rejection line to the client.
    pub async fn dispatch_stream<R, W>(
        &self,
        req: SupervisorRequest,
        client_rd: &mut R,
        client_wr: &mut W,
    ) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let rejection = req
            .profile_rejection(self.workspaces.execution_profile())
            .map(|message| (SupervisorErrorKind::UnsupportedForProfile, message));
        match req {
            SupervisorRequest::RunCommandStream(r) => {
                let rejection = rejection.or_else(|| {
                    validate_run_command_stream(&r)
                        .err()
                        .map(|m| (SupervisorErrorKind::InvalidRequest, m))
                });
                if let Some((kind, message)) = rejection {
                    return self
                        .reject(client_wr, &SupervisorStreamEvent::Error { kind, message })
                        .await;
                }
                self.record_agent_port(&r.workspace_id, r.guest_port);
                let Some(_permit) = self
                    .admission
                    .try_admit(&r.workspace_id, &self.stream_limits)
                else {
                    return self
                        .reject(
                            client_wr,
                            &SupervisorStreamEvent::Error {
                                kind: SupervisorErrorKind::CapacityExceeded,
                                message: capacity_message(&r.workspace_id),
                            },
                        )
                        .await;
                };
                let conn = match self.connect_guest(&r.workspace_id, r.guest_port).await {
                    Ok(conn) => conn,
                    Err((kind, message)) => {
                        warn!(workspace_id = %r.workspace_id, ?kind, %message, "run_command_stream open failed");
                        return self
                            .reject(client_wr, &SupervisorStreamEvent::Error { kind, message })
                            .await;
                    }
                };
                self.serve_run_command_stream(conn, &r, client_rd, client_wr)
                    .await;
                Ok(())
            }
            SupervisorRequest::OpenVsockChannel(r) => {
                let rejection = rejection.or_else(|| {
                    validate_open_vsock_channel(&r)
                        .and_then(|()| self.check_agent_port(&r.workspace_id, r.guest_port))
                        .err()
                        .map(|m| (SupervisorErrorKind::InvalidRequest, m))
                });
                if let Some((kind, message)) = rejection {
                    return self
                        .reject(client_wr, &VsockChannelFrame::Error { kind, message })
                        .await;
                }
                let Some(_permit) = self
                    .admission
                    .try_admit(&r.workspace_id, &self.stream_limits)
                else {
                    return self
                        .reject(
                            client_wr,
                            &VsockChannelFrame::Error {
                                kind: SupervisorErrorKind::CapacityExceeded,
                                message: capacity_message(&r.workspace_id),
                            },
                        )
                        .await;
                };
                let conn = match self.connect_guest(&r.workspace_id, r.guest_port).await {
                    Ok(conn) => conn,
                    Err((kind, message)) => {
                        warn!(workspace_id = %r.workspace_id, guest_port = r.guest_port, ?kind, %message, "vsock channel open failed");
                        return self
                            .reject(client_wr, &VsockChannelFrame::Error { kind, message })
                            .await;
                    }
                };
                self.serve_vsock_channel(conn, &r, client_rd, client_wr)
                    .await
            }
            other => {
                warn!(?other, "non-streaming request reached the streaming path");
                self.reject(
                    client_wr,
                    &SupervisorResponse::Error {
                        kind: SupervisorErrorKind::InvalidRequest,
                        message: "not a streaming request".to_string(),
                    },
                )
                .await
            }
        }
    }

    async fn serve_run_command_stream<R, W>(
        &self,
        conn: VsockConnection,
        req: &RunCommandRequest,
        client_rd: &mut R,
        client_wr: &mut W,
    ) where
        R: AsyncBufRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let outcome =
            crate::stream::run_command_stream(conn, req, client_rd, client_wr, &self.stream_limits)
                .await;
        let mut payload = serde_json::json!({
            "command": req.command,
            "args": req.args,
            "streaming": true,
            "stdout_bytes": outcome.stdout_bytes,
            "stderr_bytes": outcome.stderr_bytes,
        });
        if let Some(obj) = payload.as_object_mut() {
            match &outcome.end {
                ExecStreamEnd::Completed {
                    exit_code,
                    elapsed_ms,
                    truncated,
                } => {
                    info!(workspace_id = %req.workspace_id, exit_code, elapsed_ms, "run_command_stream completed");
                    obj.insert("exit_code".into(), (*exit_code).into());
                    obj.insert("elapsed_ms".into(), (*elapsed_ms).into());
                    obj.insert("truncated".into(), (*truncated).into());
                }
                ExecStreamEnd::Failed {
                    kind,
                    message,
                    timeout_origin,
                } => {
                    warn!(workspace_id = %req.workspace_id, ?kind, %message, "run_command_stream failed");
                    obj.insert(
                        "error_kind".into(),
                        serde_json::to_value(kind).unwrap_or(serde_json::Value::Null),
                    );
                    obj.insert("error".into(), message.clone().into());
                    if let Some(origin) = timeout_origin {
                        obj.insert("timeout_origin".into(), (*origin).into());
                    }
                }
                ExecStreamEnd::ClientCancelled => {
                    info!(workspace_id = %req.workspace_id, "run_command_stream cancelled by client");
                    obj.insert("error_kind".into(), "cancelled".into());
                }
            }
        }
        self.audit_emit(EventType::CommandExecuted, &req.workspace_id, payload)
            .await;
    }

    async fn serve_vsock_channel<R, W>(
        &self,
        conn: VsockConnection,
        req: &OpenVsockChannelRequest,
        client_rd: &mut R,
        client_wr: &mut W,
    ) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let host_port = conn.host_port;
        write_line_within(
            client_wr,
            &VsockChannelFrame::Opened {
                workspace_id: req.workspace_id.clone(),
                guest_port: req.guest_port,
                host_port,
            },
            self.stream_limits.frame_timeout,
        )
        .await?;
        info!(workspace_id = %req.workspace_id, guest_port = req.guest_port, host_port, "vsock channel opened");
        self.audit_emit(
            EventType::VsockChannelOpened,
            &req.workspace_id,
            serde_json::json!({ "guest_port": req.guest_port, "host_port": host_port }),
        )
        .await;

        let outcome =
            crate::stream::relay_vsock_channel(conn, client_rd, client_wr, &self.stream_limits)
                .await;
        info!(workspace_id = %req.workspace_id, guest_port = req.guest_port, reason = %outcome.reason, "vsock channel closed");
        let mut payload = serde_json::json!({
            "guest_port": req.guest_port,
            "reason": outcome.reason,
            "bytes_to_guest": outcome.bytes_to_guest,
            "bytes_from_guest": outcome.bytes_from_guest,
        });
        if let (Some(kind), Some(obj)) = (outcome.error, payload.as_object_mut()) {
            obj.insert(
                "error_kind".into(),
                serde_json::to_value(kind).unwrap_or(serde_json::Value::Null),
            );
        }
        self.audit_emit(EventType::VsockChannelClosed, &req.workspace_id, payload)
            .await;
        Ok(())
    }

    /// Dispatch one request. Always returns a response — error paths
    /// surface as [`SupervisorResponse::Error`] rather than panicking,
    /// because the IPC loop must remain alive after a bad call.
    pub async fn dispatch(&self, req: SupervisorRequest) -> SupervisorResponse {
        if let Some(message) = req.profile_rejection(self.workspaces.execution_profile()) {
            return SupervisorResponse::Error {
                kind: SupervisorErrorKind::UnsupportedForProfile,
                message,
            };
        }

        match req {
            SupervisorRequest::Ping => SupervisorResponse::Pong {
                version: self.version.to_string(),
                uptime_ms: u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            SupervisorRequest::GetCapabilities => {
                SupervisorResponse::Capabilities(self.workspaces.execution_profile().capabilities(
                    self.version,
                    ne_protocol::attestation::PUBLIC_EVIDENCE_SCHEMA_VERSION,
                ))
            }
            SupervisorRequest::CreateWorkspace(req) => Box::pin(self.workspaces.create(req)).await,
            SupervisorRequest::Terminate(req) => {
                let workspace_id = req.workspace_id.clone();
                let resp = self.workspaces.terminate(req).await;
                if !matches!(resp, SupervisorResponse::Error { .. }) {
                    self.forget_agent_ports(&workspace_id);
                }
                resp
            }
            SupervisorRequest::RunCommand(req) => {
                self.record_agent_port(&req.workspace_id, req.guest_port);
                self.workspaces.run_command(req).await
            }
            SupervisorRequest::WriteFile(req) => {
                self.record_agent_port(&req.workspace_id, req.guest_port);
                self.workspaces.write_file(req).await
            }
            SupervisorRequest::ReadFile(req) => {
                self.record_agent_port(&req.workspace_id, req.guest_port);
                self.workspaces.read_file(req).await
            }
            SupervisorRequest::ListEvents(req) => match self.audit.list(&req).await {
                Ok(resp) => SupervisorResponse::Events(resp),
                Err(e) => {
                    error!(error = %e, "audit list failed");
                    SupervisorResponse::Error {
                        kind: SupervisorErrorKind::Internal,
                        message: format!("audit list failed: {e}"),
                    }
                }
            },
            SupervisorRequest::PauseWorkspace(r) => self.workspaces.pause(r).await,
            SupervisorRequest::ResumeWorkspace(r) => self.workspaces.resume(r).await,
            SupervisorRequest::SnapshotWorkspace(r) => self.workspaces.snapshot(r).await,
            SupervisorRequest::RestoreWorkspace(r) => self.workspaces.restore(r).await,
            SupervisorRequest::ForkWorkspace(r) => Box::pin(self.workspaces.fork(r)).await,
            SupervisorRequest::PoolStatus(r) => self.workspaces.pool_status(r).await,
            SupervisorRequest::CapacitySnapshot(_) => self.workspaces.capacity_snapshot(),
            SupervisorRequest::ExposePort(r) => self.workspaces.expose_port(r).await,
            SupervisorRequest::UnexposePort(r) => self.workspaces.unexpose_port(r).await,
            SupervisorRequest::GetAttestationEvidence(r) => {
                self.workspaces.get_attestation_evidence(r).await
            }
            SupervisorRequest::RunCommandStream(_) | SupervisorRequest::OpenVsockChannel(_) => {
                SupervisorResponse::Error {
                    kind: SupervisorErrorKind::InvalidRequest,
                    message: "streaming requests are served by the streaming IPC path".to_string(),
                }
            }
            // `SupervisorRequest` is `#[non_exhaustive]`; a new variant
            // landing in the protocol crate before the supervisor has
            // implemented it must return Unsupported rather than panic.
            _ => SupervisorResponse::Error {
                kind: SupervisorErrorKind::Unsupported,
                message: "operation not implemented in this supervisor build".to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::WorkspaceManagerConfig;

    async fn test_dispatcher_for(
        execution_profile: ne_protocol::profile::ExecutionProfile,
    ) -> Dispatcher {
        let tmp = tempfile::tempdir().expect("tmpdir");
        // Leak the tempdir so the audit log file stays alive for
        // the test's duration; tests don't share the dispatcher so
        // this leak is bounded per-test.
        let state_dir = Box::leak(Box::new(tmp)).path().to_path_buf();
        let audit = AuditLog::open(&state_dir).await.expect("audit open");
        let attestation = crate::attestation_factory::build_provider(
            ne_protocol::profile::AttestationBackend::Software,
            audit.signing_key(),
        )
        .expect("software provider");
        // Generous test ceilings: these dispatcher tests aren't exercising
        // admission control and must not spuriously hit it.
        let mut cfg = WorkspaceManagerConfig::dev_defaults();
        cfg.execution_profile = execution_profile;
        let mgr = WorkspaceManager::new(cfg, audit.clone(), attestation, 1024, 32768)
            .expect("workspace manager");
        Dispatcher::new(Arc::new(mgr), audit)
    }

    async fn test_dispatcher() -> Dispatcher {
        test_dispatcher_for(ne_protocol::profile::ExecutionProfile::Standard).await
    }

    #[tokio::test]
    async fn ping_returns_pong_with_crate_version() {
        let d = test_dispatcher().await;
        let resp = d.dispatch(SupervisorRequest::Ping).await;
        match resp {
            SupervisorResponse::Pong { version, .. } => {
                assert_eq!(version, env!("CARGO_PKG_VERSION"));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn uptime_is_monotonic_across_two_pings() {
        let d = test_dispatcher().await;
        let first = match d.dispatch(SupervisorRequest::Ping).await {
            SupervisorResponse::Pong { uptime_ms, .. } => uptime_ms,
            other => panic!("unexpected: {other:?}"),
        };
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let second = match d.dispatch(SupervisorRequest::Ping).await {
            SupervisorResponse::Pong { uptime_ms, .. } => uptime_ms,
            other => panic!("unexpected: {other:?}"),
        };
        assert!(second >= first, "uptime must not move backwards");
    }

    #[tokio::test]
    async fn confidential_profile_rejects_snapshot_before_dispatch() {
        use ne_protocol::supervisor::SnapshotRequest;

        let d =
            test_dispatcher_for(ne_protocol::profile::ExecutionProfile::ConfidentialAzure).await;
        let req = SupervisorRequest::SnapshotWorkspace(SnapshotRequest {
            workspace_id: "w".into(),
            live: false,
        });
        match d.dispatch(req).await {
            SupervisorResponse::Error { kind, .. } => {
                assert_eq!(kind, SupervisorErrorKind::UnsupportedForProfile);
            }
            other => panic!("expected UnsupportedForProfile, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn capabilities_are_derived_from_the_selected_profile() {
        let d =
            test_dispatcher_for(ne_protocol::profile::ExecutionProfile::ConfidentialAzure).await;
        match d.dispatch(SupervisorRequest::GetCapabilities).await {
            SupervisorResponse::Capabilities(capabilities) => {
                assert_eq!(
                    capabilities.execution_profile,
                    ne_protocol::profile::ExecutionProfile::ConfidentialAzure
                );
                assert_eq!(capabilities.hard_workspace_capacity, Some(1));
                assert_eq!(
                    capabilities.evidence_schema_version,
                    ne_protocol::attestation::PUBLIC_EVIDENCE_SCHEMA_VERSION
                );
            }
            other => panic!("expected capabilities, got {other:?}"),
        }
    }

    // Break caught: omitting the dispatcher route would return Unsupported
    // instead of the supervisor's atomic capacity inventory.
    #[tokio::test]
    async fn capacity_snapshot_comes_from_the_workspace_manager() {
        let d = test_dispatcher().await;
        let response = d
            .dispatch(SupervisorRequest::CapacitySnapshot(
                ne_protocol::supervisor::CapacitySnapshotRequest {},
            ))
            .await;
        match response {
            SupervisorResponse::CapacitySnapshot(capacity) => {
                assert_eq!(capacity.configured_workspace_ceiling, 1024);
                assert_eq!(capacity.registered_workspaces, 0);
                assert_eq!(capacity.revision, 0);
            }
            other => panic!("expected capacity snapshot, got {other:?}"),
        }
    }

    // Break caught: an accepted IPC connection could start a new mutating
    // request after shutdown had begun.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn closed_lifecycle_rejects_new_mutating_dispatch() {
        use ne_protocol::supervisor::CreateWorkspaceRequest;

        let dispatcher = test_dispatcher().await;
        dispatcher.workspaces.close_lifecycle();
        let response = dispatcher
            .dispatch(SupervisorRequest::CreateWorkspace(CreateWorkspaceRequest {
                workspace_id: "closed".to_string(),
                kernel_sha256: "11".repeat(32),
                rootfs_sha256: "22".repeat(32),
                rootfs_read_only: true,
                vcpu_count: 1,
                mem_size_mib: 128,
                guest_vsock_cid: 3,
                kernel_boot_args: None,
                network: None,
                tier: None,
            }))
            .await;
        assert!(matches!(
            response,
            SupervisorResponse::Error {
                kind: SupervisorErrorKind::Internal,
                ref message,
            } if message == "supervisor is shutting down"
        ));
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn fork_workspace_returns_unsupported_on_non_linux() {
        use ne_protocol::supervisor::ForkRequest;
        let d = test_dispatcher().await;
        let req = SupervisorRequest::ForkWorkspace(ForkRequest {
            snapshot_id: "s".into(),
            new_workspace_id: "fork-x".into(),
            hostname: None,
        });
        match d.dispatch(req).await {
            SupervisorResponse::Error { kind, .. } => {
                assert_eq!(kind, SupervisorErrorKind::Unsupported);
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn create_workspace_returns_unsupported_on_non_linux() {
        use ne_protocol::supervisor::CreateWorkspaceRequest;
        let d = test_dispatcher().await;
        let req = SupervisorRequest::CreateWorkspace(CreateWorkspaceRequest {
            workspace_id: "wks_test".into(),
            kernel_sha256: "11".repeat(32),
            rootfs_sha256: "22".repeat(32),
            rootfs_read_only: true,
            vcpu_count: 1,
            mem_size_mib: 256,
            guest_vsock_cid: 3,
            kernel_boot_args: None,
            network: None,
            tier: None,
        });
        match d.dispatch(req).await {
            SupervisorResponse::Error { kind, .. } => {
                assert_eq!(kind, SupervisorErrorKind::Unsupported);
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    async fn channel_reply(d: &Dispatcher, guest_port: u32) -> VsockChannelFrame {
        let (client, server) = tokio::io::duplex(1 << 16);
        let (rd, mut wr) = tokio::io::split(server);
        let mut rd = tokio::io::BufReader::new(rd);
        d.dispatch_stream(
            SupervisorRequest::OpenVsockChannel(OpenVsockChannelRequest {
                workspace_id: "ws-ports".into(),
                guest_port,
            }),
            &mut rd,
            &mut wr,
        )
        .await
        .expect("reply written");
        drop(wr);
        let mut line = String::new();
        let mut client = tokio::io::BufReader::new(client);
        tokio::io::AsyncBufReadExt::read_line(&mut client, &mut line)
            .await
            .expect("read reply");
        serde_json::from_str(line.trim_end()).expect("frame")
    }

    #[tokio::test]
    async fn raw_channels_reject_ports_that_typed_operations_used() {
        let d = test_dispatcher().await;
        let _ = d
            .dispatch(SupervisorRequest::RunCommand(RunCommandRequest {
                workspace_id: "ws-ports".into(),
                guest_port: 2000,
                command: "/bin/true".into(),
                args: vec![],
                timeout_ms: 100,
            }))
            .await;
        match channel_reply(&d, 2000).await {
            VsockChannelFrame::Error { kind, message } => {
                assert_eq!(kind, SupervisorErrorKind::InvalidRequest);
                assert!(message.contains("agent port"), "got {message}");
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }
        // Another port passes the check and fails later, at the connection.
        match channel_reply(&d, 2001).await {
            VsockChannelFrame::Error { kind, .. } => {
                assert_ne!(kind, SupervisorErrorKind::InvalidRequest);
            }
            other => panic!("expected a connection error, got {other:?}"),
        }
    }

    #[test]
    fn agent_port_records_are_bounded_and_fail_closed() {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let d = rt.block_on(test_dispatcher());
        for port in 0..u32::try_from(MAX_AGENT_PORTS_PER_WORKSPACE).unwrap() + 10 {
            d.record_agent_port("ws-many", 3000 + port);
        }
        let err = d
            .check_agent_port("ws-many", 9999)
            .expect_err("a saturated workspace accepts no raw channel");
        assert!(err.contains("raw channels are closed"), "got {err}");
        d.forget_agent_ports("ws-many");
        assert!(d.check_agent_port("ws-many", 9999).is_ok());
        // `0` means the default agent port, which needs no record.
        d.record_agent_port("ws-default", 0);
        assert!(d.check_agent_port("ws-default", 1024).is_ok());
    }

    #[test]
    fn admission_bounds_streams_per_workspace_and_host_and_releases_on_drop() {
        let admission = StreamAdmission::default();
        let limits = StreamLimits {
            max_open: 3,
            max_open_per_workspace: 2,
            ..StreamLimits::default()
        };
        let a1 = admission.try_admit("a", &limits).expect("first");
        let a2 = admission.try_admit("a", &limits).expect("second");
        assert!(
            admission.try_admit("a", &limits).is_none(),
            "per-workspace bound"
        );
        let b1 = admission.try_admit("b", &limits).expect("other workspace");
        assert!(admission.try_admit("c", &limits).is_none(), "host bound");
        drop(a1);
        let a3 = admission.try_admit("a", &limits).expect("slot released");
        drop((a2, a3, b1));
        let open = admission.open.lock().expect("lock");
        assert_eq!(open.0, 0);
        assert!(open.1.is_empty(), "no stale workspace entries");
    }

    #[tokio::test]
    async fn a_replaced_vsock_target_fails_confirmation() {
        let d = test_dispatcher().await;
        d.insert_vsock_uds_for_test("ws-gen", "/unused/vsock.sock".into());
        let target = d.resolve_vsock_target("ws-gen").await.expect("target");
        d.confirm_vsock_target("ws-gen", &target)
            .await
            .expect("same instance");
        // Destroy and re-create on the same path.
        d.insert_vsock_uds_for_test("ws-gen", "/unused/vsock.sock".into());
        let (kind, message) = d
            .confirm_vsock_target("ws-gen", &target)
            .await
            .expect_err("replaced instance");
        assert_eq!(kind, SupervisorErrorKind::WorkspaceNotFound);
        assert!(message.contains("replaced"), "got {message}");
    }
}
