// SPDX-License-Identifier: Apache-2.0

//! Grant-keyed delegated workspaces. Each handle refers to one registration,
//! even when its key is reused after confirmed teardown.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, sleep_until, timeout};

/// Maximum time between supervisor renewals.
pub const MAX_SUBRUN_LEASE_RENEWAL_SECS: u64 = 15;
const MAX_LEASE: Duration = Duration::from_secs(MAX_SUBRUN_LEASE_RENEWAL_SECS);
const MAX_ENTRIES: usize = 1024;
const MAX_TOMBSTONES: usize = 65_536;
const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAX_WAITERS: usize = 16;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

fn valid(id: &str) -> bool {
    (1..=128).contains(&id.len())
}

const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether this library enforces grant-keyed leases.
pub const fn supports_grant_keyed_subruns() -> bool {
    true
}

/// Unique identity within one tenant.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SubRunKey {
    /// Owning task.
    pub task_id: String,
    /// Task execution generation.
    pub run_epoch: u64,
    /// Delegated grant.
    pub grant_id: String,
}

/// Identity and quota scopes supplied by the trusted grant verifier.
#[derive(Clone, Debug)]
pub struct SubRunGrant {
    /// Registration identity.
    pub key: SubRunKey,
    /// Owning organization.
    pub tenant_id: String,
    /// Root of the delegation tree.
    pub root_grant_id: String,
}

/// Evidence returned only after a successful stop.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubRunTeardownAck {
    /// Owning task.
    pub task_id: String,
    /// Task execution generation.
    pub run_epoch: u64,
    /// Delegated grant.
    pub grant_id: String,
    /// Stopped workspace.
    pub workspace_id: String,
    /// Confirmation time in Unix seconds.
    pub confirmed_at_unix: u64,
}

/// Public lifecycle state. Failed stops remain terminating.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubRunState {
    /// Accepts writes before its deadline.
    Active,
    /// Rejects writes and retains capacity.
    Terminating,
    /// Stop succeeded and capacity was returned.
    TeardownConfirmed,
}

/// Fail-closed admission, input and teardown errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SubRunError {
    /// Key or workspace is already in use.
    #[error("duplicate delegated workspace or key")]
    Duplicate,
    /// A registry, quota, queue or frame limit was reached.
    #[error("delegated workspace capacity exhausted")]
    Capacity,
    /// Grant lifetime or supervisor lease elapsed.
    #[error("delegated lease expired")]
    Expired,
    /// Explicitly cancelled.
    #[error("delegated grant revoked")]
    Revoked,
    /// No successful stop within the allowed time.
    #[error("workspace exit unconfirmed")]
    StopFailed,
    /// Internal state or guest transport unavailable.
    #[error("delegated workspace unavailable")]
    Unavailable,
}

#[derive(Clone, Debug)]
enum Status {
    Active(Instant, SystemTime),
    Terminating(SubRunError),
    Failed(SubRunError),
    Confirmed(SubRunError, SubRunTeardownAck),
}

impl Status {
    fn deadlines(&self) -> Result<(Instant, SystemTime), SubRunError> {
        match self {
            Self::Active(deadline, wall) => Ok((*deadline, *wall)),
            Self::Terminating(e) | Self::Failed(e) | Self::Confirmed(e, _) => Err(*e),
        }
    }
}

#[derive(Debug)]
struct Entry {
    channel: crate::mcp_channel::McpChannel,
    tenant: String,
    root: String,
    workspace: String,
    status: watch::Sender<Status>,
    tenant_slot: OwnedSemaphorePermit,
    root_slot: OwnedSemaphorePermit,
}

impl Entry {
    fn end(&self, reason: SubRunError) {
        self.status.send_if_modified(|s| {
            if matches!(s, Status::Active(..)) {
                self.channel.revoke();
                *s = Status::Terminating(reason);
                true
            } else {
                false
            }
        });
    }
}

type Key = (String, SubRunKey);

#[derive(Debug, Default)]
struct Registry {
    entries: HashMap<Key, Entry>,
    grants: HashSet<(String, String)>,
    roots: HashSet<(String, String)>,
}

impl Registry {
    fn full(&self) -> bool {
        self.grants.len() + self.roots.len() >= MAX_TOMBSTONES
    }
}

/// Share one registry across all tenants on the supervisor.
#[derive(Clone, Debug, Default)]
pub struct SubRunRegistry(Arc<Mutex<Registry>>);

fn slot(
    existing: Option<&OwnedSemaphorePermit>,
    limit: usize,
) -> Result<OwnedSemaphorePermit, SubRunError> {
    existing
        .map_or_else(
            || Arc::new(Semaphore::new(limit)),
            |p| Arc::clone(p.semaphore()),
        )
        .try_acquire_owned()
        .map_err(|_| SubRunError::Capacity)
}

impl SubRunRegistry {
    fn lock(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.0.lock().unwrap_or_else(|poison| {
            let registry = poison.into_inner();
            for entry in registry.entries.values() {
                entry.end(SubRunError::Unavailable);
            }
            registry
        })
    }

    /// Bind an exclusive guest writer and a stop future to a verified grant.
    /// The future must report success only after exit. It is dropped without
    /// polling on admission failure, so its owner must be cancellation-safe.
    pub fn register(
        &self,
        grant: SubRunGrant,
        workspace: String,
        remaining: Duration,
        writer: OwnedWriteHalf,
        stop: impl Future<Output = Result<(), ()>> + Send + 'static,
    ) -> Result<SubRun, SubRunError> {
        self.admit(grant, workspace, remaining, Some(writer), stop)
    }

    pub(crate) fn admit(
        &self,
        grant: SubRunGrant,
        workspace: String,
        remaining: Duration,
        writer: Option<OwnedWriteHalf>,
        stop: impl Future<Output = Result<(), ()>> + Send + 'static,
    ) -> Result<SubRun, SubRunError> {
        let wall = SystemTime::now() + remaining.min(MAX_LEASE);
        let until = Instant::now() + remaining.min(MAX_LEASE);
        if ![
            &grant.key.task_id,
            &grant.key.grant_id,
            &grant.tenant_id,
            &grant.root_grant_id,
            &workspace,
        ]
        .into_iter()
        .all(|id| valid(id))
        {
            return Err(SubRunError::Unavailable);
        }
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| SubRunError::Unavailable)?;
        let mut registry = self.lock();
        if self.0.is_poisoned() {
            return Err(SubRunError::Unavailable);
        }
        if registry.full() || registry.entries.len() >= MAX_ENTRIES {
            return Err(SubRunError::Capacity);
        }
        let key = (grant.tenant_id.clone(), grant.key);
        if registry
            .grants
            .contains(&(key.0.clone(), key.1.grant_id.clone()))
            || registry
                .roots
                .contains(&(key.0.clone(), grant.root_grant_id.clone()))
        {
            return Err(SubRunError::Revoked);
        }
        let entries = &mut registry.entries;
        if until <= Instant::now() || SystemTime::now() >= wall {
            return Err(SubRunError::Expired);
        }
        if entries.contains_key(&key) || entries.values().any(|e| e.workspace == workspace) {
            return Err(SubRunError::Duplicate);
        }
        // Reuse the semaphore held by any peer. Removing the last entry
        // automatically retires the quota scope without a separate cache.
        let tenant_slot = slot(
            entries
                .values()
                .find(|e| e.tenant == grant.tenant_id)
                .map(|e| &e.tenant_slot),
            64,
        )?;
        let root_slot = slot(
            entries
                .values()
                .find(|e| e.tenant == grant.tenant_id && e.root == grant.root_grant_id)
                .map(|e| &e.root_slot),
            16,
        )?;
        let channel = crate::mcp_channel::McpChannel::for_grant(key.1.grant_id.clone());
        let (status, rx) = watch::channel(Status::Active(until, wall));
        entries.insert(
            key.clone(),
            Entry {
                channel: channel.clone(),
                tenant: grant.tenant_id,
                root: grant.root_grant_id,
                workspace,
                status,
                tenant_slot,
                root_slot,
            },
        );
        let run = SubRun {
            channel,
            registry: self.clone(),
            key,
            writers: Arc::new(Semaphore::new(MAX_WAITERS + 1)),
            status: rx,
            writer: Arc::new(tokio::sync::Mutex::new(writer)),
        };
        let worker = run.clone();
        runtime.spawn(async move { worker.supervise(stop).await });
        Ok(run)
    }

    /// Revoke these grants for this tenant, including future admissions.
    /// At 65,536 distinct grant and root revocations, all admissions close.
    pub fn revoke_grants(&self, tenant: &str, grants: &[&str]) {
        let mut registry = self.lock();
        for &grant in grants {
            if registry.full() {
                break;
            }
            if valid(tenant) && valid(grant) {
                registry.grants.insert((tenant.into(), grant.into()));
            }
        }
        for ((owner, key), entry) in &registry.entries {
            if owner == tenant && grants.contains(&key.grant_id.as_str()) {
                entry.end(SubRunError::Revoked);
            }
        }
    }

    /// Revoke a tenant's delegation tree, including future admissions.
    pub fn revoke_root(&self, tenant: &str, root: &str) {
        let mut registry = self.lock();
        if !registry.full() && valid(tenant) && valid(root) {
            registry.roots.insert((tenant.into(), root.into()));
        }
        for entry in registry.entries.values() {
            if entry.tenant == tenant && entry.root == root {
                entry.end(SubRunError::Revoked);
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn shutdown(&self) {
        for entry in self.lock().entries.values() {
            entry.end(SubRunError::Revoked);
        }
    }
}

struct Frame<'a> {
    run: &'a SubRun,
    writer: Option<OwnedWriteHalf>,
}

impl Drop for Frame<'_> {
    fn drop(&mut self) {
        if self.writer.is_some() {
            let _ = self.run.active(|e, _, _| e.end(SubRunError::Unavailable));
        }
    }
}

/// A generation-specific capability. Clones share the same FIFO writer.
#[derive(Clone, Debug)]
pub struct SubRun {
    channel: crate::mcp_channel::McpChannel,
    registry: SubRunRegistry,
    key: Key,
    writers: Arc<Semaphore>,
    status: watch::Receiver<Status>,
    writer: Arc<tokio::sync::Mutex<Option<OwnedWriteHalf>>>,
}

impl SubRun {
    /// Channel for this grant registration only.
    pub fn mcp_channel(&self) -> &crate::mcp_channel::McpChannel {
        &self.channel
    }

    // Only this registration's sender can publish Active. It must publish
    // confirmation before releasing the lock for another use of the key.
    fn active<T>(
        &self,
        action: impl FnOnce(&Entry, Instant, Instant) -> T,
    ) -> Result<T, SubRunError> {
        let registry = self.registry.lock();
        let (deadline, wall) = self.status.borrow().deadlines()?;
        let entry = registry
            .entries
            .get(&self.key)
            .ok_or(SubRunError::Unavailable)?;
        let now = Instant::now();
        if now >= deadline || SystemTime::now() >= wall {
            entry.end(SubRunError::Expired);
            return Err(SubRunError::Expired);
        }
        Ok(action(entry, now, deadline))
    }

    /// Cancel this registration and block new uses of its grant. A stale
    /// handle cannot revoke a later registration.
    pub fn revoke(&self) {
        let mut registry = self.registry.lock();
        if !matches!(*self.status.borrow(), Status::Active(..)) {
            return;
        }
        if !registry.full() {
            registry
                .grants
                .insert((self.key.0.clone(), self.key.1.grant_id.clone()));
        }
        if let Some(entry) = registry.entries.get(&self.key) {
            entry.end(SubRunError::Revoked);
        }
    }

    /// A local boot failure does not revoke the underlying grant.
    #[cfg(target_os = "linux")]
    pub(crate) fn cancel_boot(&self) {
        let _ = self.active(|entry, _, _| entry.end(SubRunError::Revoked));
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn bind(&self, writer: OwnedWriteHalf) -> Result<(), SubRunError> {
        let mut guard = self.writer.lock().await;
        self.active(|_, _, _| *guard = Some(writer))
    }

    /// Read the current strict monotonic deadline.
    pub fn deadline(&self) -> Result<Instant, SubRunError> {
        self.active(|_, _, d| d)
    }

    /// Recheck the lease and replace its deadline using a fresh verified lifetime.
    /// Convert elapsed signed lifetimes to zero before calling.
    pub fn renew(&self, remaining: Duration) -> Result<Instant, SubRunError> {
        // Time spent waiting for the registry lock consumes grant lifetime.
        let wall = SystemTime::now() + remaining.min(MAX_LEASE);
        let deadline = Instant::now() + remaining.min(MAX_LEASE);
        self.active(|entry, now, _| {
            if now >= deadline || SystemTime::now() >= wall {
                entry.end(SubRunError::Expired);
                return Err(SubRunError::Expired);
            }
            entry.status.send_replace(Status::Active(deadline, wall));
            Ok(deadline)
        })?
    }

    /// Observe the lifecycle, including confirmation after registry removal.
    pub fn state(&self) -> SubRunState {
        let _ = self.deadline();
        match *self.status.borrow() {
            Status::Active(..) => SubRunState::Active,
            Status::Confirmed(..) => SubRunState::TeardownConfirmed,
            _ => SubRunState::Terminating,
        }
    }

    /// Wait for stop confirmation or a failed stop.
    pub async fn teardown_ack(&self) -> Result<SubRunTeardownAck, SubRunError> {
        let mut rx = self.status.clone();
        loop {
            match &*rx.borrow_and_update() {
                Status::Confirmed(_, ack) => return Ok(ack.clone()),
                Status::Failed(_) => return Err(SubRunError::StopFailed),
                _ => {}
            }
            rx.changed().await.map_err(|_| SubRunError::Unavailable)?;
        }
    }

    /// Accept up to 8 MiB per frame, one writer and 16 waiters. The five
    /// second timeout includes queueing. No registry lock is held over an
    /// await. Every actual nonblocking write, including retries, holds it.
    pub async fn write(&self, bytes: &[u8]) -> Result<(), SubRunError> {
        self.deadline()?;
        if bytes.len() > MAX_FRAME {
            return Err(SubRunError::Capacity);
        }
        let _permit = self
            .writers
            .try_acquire()
            .map_err(|_| SubRunError::Capacity)?;
        let mut rx = self.status.clone();
        tokio::select! {
            biased;
            result = rx.wait_for(|s| !matches!(s, Status::Active(..))) => {
                Err(result.ok().and_then(|s| s.deadlines().err()).unwrap_or(SubRunError::Unavailable))
            }
            result = timeout(WRITE_TIMEOUT, self.write_frame(bytes)) => result.unwrap_or(Err(SubRunError::Unavailable)),
        }
    }

    async fn write_frame(&self, mut bytes: &[u8]) -> Result<(), SubRunError> {
        let mut guard = self.writer.lock().await;
        let mut frame = Frame {
            run: self,
            writer: guard.take(),
        };
        let writer = frame.writer.as_ref().ok_or_else(|| {
            let _ = self.active(|e, _, _| e.end(SubRunError::Unavailable));
            SubRunError::Unavailable
        })?;
        while !bytes.is_empty() {
            writer
                .writable()
                .await
                .map_err(|_| SubRunError::Unavailable)?;
            match self.active(|_, _, _| writer.try_write(bytes))? {
                Ok(0) => return Err(SubRunError::Unavailable),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(SubRunError::Unavailable),
            }
        }
        *guard = frame.writer.take();
        Ok(())
    }

    async fn supervise(mut self, stop: impl Future<Output = Result<(), ()>> + Send + 'static) {
        let reason = loop {
            let deadline = self.status.borrow_and_update().deadlines();
            let until = match deadline {
                Ok((d, _)) => d,
                Err(reason) => break reason,
            };
            tokio::select! {
                () = sleep_until(until.min(Instant::now() + Duration::from_secs(1))) => { let _ = self.deadline(); }
                update = self.status.changed() => if update.is_err() { return },
            }
        };
        let mut task = tokio::spawn(stop);
        let result = if let Ok(result) = timeout(STOP_TIMEOUT, &mut task).await {
            result
        } else {
            if let Some(entry) = self.registry.lock().entries.get(&self.key) {
                entry.status.send_replace(Status::Failed(reason));
            }
            task.await
        };
        let mut registry = self.registry.lock();
        let entries = &mut registry.entries;
        let Some(entry) = entries.get(&self.key) else {
            return;
        };
        if !matches!(result, Ok(Ok(()))) {
            entry.status.send_replace(Status::Failed(reason));
            return;
        }
        let ack = SubRunTeardownAck {
            task_id: self.key.1.task_id.clone(),
            run_epoch: self.key.1.run_epoch,
            grant_id: self.key.1.grant_id.clone(),
            workspace_id: entry.workspace.clone(),
            confirmed_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        entry.status.send_replace(Status::Confirmed(reason, ack));
        entries.remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admit(registry: &SubRunRegistry, id: usize) -> Result<SubRun, SubRunError> {
        registry.admit(
            SubRunGrant {
                tenant_id: id.to_string(),
                root_grant_id: "root".into(),
                key: SubRunKey {
                    task_id: "task".into(),
                    run_epoch: 1,
                    grant_id: "grant".into(),
                },
            },
            id.to_string(),
            MAX_LEASE,
            None,
            async { Ok(()) },
        )
    }

    #[tokio::test(start_paused = true)]
    async fn wall_expiry_prevents_renewal_before_monotonic_deadline() {
        let registry = SubRunRegistry::default();
        let run = admit(&registry, 0).unwrap();
        let until = run.deadline().unwrap();
        registry.lock().entries[&run.key]
            .status
            .send_replace(Status::Active(until, UNIX_EPOCH));
        assert_eq!(run.renew(MAX_LEASE), Err(SubRunError::Expired));
        run.teardown_ack().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn poisoned_registry_terminates_and_confirms_existing_runs() {
        let registry = SubRunRegistry::default();
        let run = admit(&registry, 0).unwrap();
        let broken = registry.clone();
        assert!(
            std::thread::spawn(move || {
                let _guard = broken.lock();
                panic!("injected registry failure");
            })
            .join()
            .is_err()
        );
        run.teardown_ack().await.unwrap();
        assert_eq!(run.deadline(), Err(SubRunError::Unavailable));
        assert_eq!(admit(&registry, 1).err(), Some(SubRunError::Unavailable));
    }

    #[tokio::test(start_paused = true)]
    async fn registry_limits_close_admission_across_tenants() {
        let registry = SubRunRegistry::default();
        for i in 0..MAX_ENTRIES {
            admit(&registry, i).unwrap();
        }
        assert_eq!(
            admit(&registry, MAX_ENTRIES).err(),
            Some(SubRunError::Capacity)
        );
        let registry = SubRunRegistry::default();
        for i in 0..MAX_TOMBSTONES {
            registry.revoke_root("tenant", &i.to_string());
        }
        registry.revoke_grants("other", &["extra"]);
        assert_eq!(registry.lock().roots.len(), MAX_TOMBSTONES);
        assert!(registry.lock().grants.is_empty());
        assert_eq!(admit(&registry, 0).err(), Some(SubRunError::Capacity));
    }
}
