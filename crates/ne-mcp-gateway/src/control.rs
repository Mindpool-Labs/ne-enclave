// SPDX-License-Identifier: Apache-2.0

use crate::{Authority, http, rpc::Session};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use std::{
    collections::HashMap,
    io::{self, IoSliceMut},
    mem::MaybeUninit,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore, oneshot},
    task::JoinSet,
    time::{Instant, timeout},
};

async fn accept(listener: &UnixListener) -> UnixStream {
    loop {
        match listener.accept().await {
            Ok((s, _)) => return s,
            Err(error) => {
                use std::io::Write;
                let _ = writeln!(io::stderr(), "socket accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}
const DENY: io::ErrorKind = io::ErrorKind::PermissionDenied;

struct Lease {
    stop: oneshot::Sender<()>,
    drained: oneshot::Receiver<()>,
    generation: u128,
}

/// Shared host capacity and exclusive ownership of each vsock endpoint.
pub struct Gateway<A> {
    authority: Arc<A>,
    slots: Arc<Semaphore>,
    refusals: Arc<Semaphore>,
    endpoints: Mutex<HashMap<PathBuf, Lease>>,
    per_workspace: usize,
    discovery: std::sync::Mutex<Window>,
}
impl<A: Authority> Gateway<A> {
    /// Each slot reserves the full header, request and IPC byte allowances.
    pub fn new(authority: A, host: usize, per_workspace: usize) -> Self {
        Self {
            authority: Arc::new(authority),
            slots: Arc::new(Semaphore::new(host)),
            refusals: Arc::new(Semaphore::new(8)),
            endpoints: Mutex::default(),
            per_workspace,
            discovery: std::sync::Mutex::new(Window::new(1024)),
        }
    }
    #[cfg(test)]
    pub(crate) fn remaining(&self) -> usize {
        self.slots.available_permits()
    }

    /// Only the privileged supervisor may pass listeners and mint bindings.
    pub async fn run(self: Arc<Self>, listener: UnixListener) -> io::Result<()> {
        let controls = Arc::new(Semaphore::new(4096));
        loop {
            let stream = accept(&listener).await;
            if !stream.peer_cred().is_ok_and(|c| c.uid() == 0) {
                continue;
            }
            let Ok(permit) = controls.clone().try_acquire_owned() else {
                continue;
            };
            let gateway = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = gateway.register(stream).await;
            });
        }
    }
    pub(crate) async fn register(&self, mut control: UnixStream) -> io::Result<()> {
        let (listener, grant_id, generation, uid) =
            timeout(Duration::from_secs(5), receive(&mut control)).await??;
        let path = listener.local_addr()?.as_pathname().ok_or(DENY)?.to_owned();
        let (stop, mut retired) = oneshot::channel();
        let (done, drained) = oneshot::channel();
        {
            let mut endpoints = self.endpoints.lock().await;
            if endpoints
                .get(&path)
                .is_some_and(|old| old.generation == generation)
            {
                return Err(DENY.into());
            }
            if let Some(old) = endpoints.remove(&path) {
                let _ = old.stop.send(());
                let _ = old.drained.await;
            }
            endpoints.insert(
                path.clone(),
                Lease {
                    stop,
                    drained,
                    generation,
                },
            );
        }
        let session = Arc::new(Session::new(self.authority.clone(), grant_id));
        let local = Arc::new(Semaphore::new(self.per_workspace));
        let mut jobs = JoinSet::new();
        let mut rate = Window::new(64);
        if control.write_u8(1).await.is_ok() {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut retired => break,
                    _ = control.read_u8() => break,
                    Some(_) = jobs.join_next(), if !jobs.is_empty() => {},
                    s = accept(&listener) => {
                        if !s.peer_cred().is_ok_and(|c| c.uid() == uid) { continue }
                        let reservation = self.slots.clone().try_acquire_owned().ok()
                            .zip(local.clone().try_acquire_owned().ok())
                            .filter(|_| rate.take() && self.discovery.lock().is_ok_and(|mut w| w.take()));
                        if let Some(permits) = reservation {
                            let session = session.clone();
                            jobs.spawn(async move {
                                let _reservation = permits;
                                // Leave time for the read deadline and the error response.
                                let _ = timeout(Duration::from_secs(40), http::serve(s,&session)).await;
                            });
                        } else if let Ok(permit) = self.refusals.clone().try_acquire_owned() {
                            // Bound memory for reading rejected requests to recover their IDs.
                            jobs.spawn(async move {
                                let _permit = permit;
                                let _ = http::refuse(s,true).await;
                            });
                        } else {
                            let _ = http::refuse(s,false).await;
                        }
                    }
                }
            }
        }
        drop(listener);
        jobs.shutdown().await;
        session.retire().await;
        let _ = done.send(());
        {
            let mut endpoints = self.endpoints.lock().await;
            if endpoints
                .get(&path)
                .is_some_and(|l| l.generation == generation)
            {
                endpoints.remove(&path);
            }
        }
        control.write_u8(0).await
    }
}

struct Window {
    start: Instant,
    left: u32,
    limit: u32,
}
impl Window {
    fn new(limit: u32) -> Self {
        Self {
            start: Instant::now(),
            left: limit,
            limit,
        }
    }
    fn take(&mut self) -> bool {
        if self.start.elapsed() >= Duration::from_secs(1) {
            *self = Self::new(self.limit);
        }
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        true
    }
}

async fn receive(s: &mut UnixStream) -> io::Result<(UnixListener, String, u128, u32)> {
    let fd = s
        .async_io(Interest::READABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut ancillary = RecvAncillaryBuffer::new(&mut space);
            let mut tag = [0];
            #[cfg(target_os = "linux")]
            let flags = RecvFlags::CMSG_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = RecvFlags::empty();
            recvmsg(&*s, &mut [IoSliceMut::new(&mut tag)], &mut ancillary, flags)?;
            if tag != [2] {
                return Err(DENY.into());
            }
            for msg in ancillary.drain() {
                if let RecvAncillaryMessage::ScmRights(mut fds) = msg {
                    return fds.next().ok_or_else(|| DENY.into());
                }
            }
            Err(DENY.into())
        })
        .await?;
    let listener = std::os::unix::net::UnixListener::from(fd);
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let len = s.read_u8().await?;
    if !(1..=128).contains(&len) {
        return Err(DENY.into());
    }
    let mut grant = vec![0; usize::from(len)];
    s.read_exact(&mut grant).await?;
    let grant_id = String::from_utf8(grant).map_err(|_| DENY)?;
    let generation = s.read_u128().await?;
    let uid = s.read_u32().await?;
    if uid == nix::unistd::geteuid().as_raw() && !cfg!(test) {
        return Err(DENY.into());
    }
    Ok((listener, grant_id, generation, uid))
}

#[tokio::test(start_paused = true)]
async fn discovery_window_recovers() {
    let mut window = Window::new(2);
    assert!(window.take() && window.take() && !window.take());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(window.take());
}
