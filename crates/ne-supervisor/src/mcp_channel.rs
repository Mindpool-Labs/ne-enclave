// SPDX-License-Identifier: Apache-2.0

//! Per-boot host identity. Only the supervisor opens the jail path.
//! The control connection leases the listener to the unprivileged gateway.
use std::{
    net::Shutdown,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
};

#[derive(Debug, Default)]
struct State {
    retired: bool,
    control: Option<UnixStream>,
}

/// A host-only channel shared with the grant revocation path.
#[derive(Clone)]
pub struct McpChannel {
    #[cfg(any(target_os = "linux", test))]
    grant_id: Option<String>,
    #[cfg(any(target_os = "linux", test))]
    lease_id: u128,
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for McpChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpChannel").finish_non_exhaustive()
    }
}

impl McpChannel {
    /// Mint an independent identity for each admission.
    pub fn fresh() -> Self {
        Self {
            #[cfg(any(target_os = "linux", test))]
            grant_id: None,
            #[cfg(any(target_os = "linux", test))]
            lease_id: rand::random(),
            state: Arc::default(),
        }
    }
    pub(crate) fn for_grant(grant_id: String) -> Self {
        #[cfg(any(target_os = "linux", test))]
        {
            Self {
                grant_id: Some(grant_id),
                ..Self::fresh()
            }
        }
        #[cfg(not(any(target_os = "linux", test)))]
        {
            drop(grant_id);
            Self::fresh()
        }
    }
    pub(crate) fn revoke(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.retired = true;
        if let Some(s) = &state.control {
            let _ = s.shutdown(Shutdown::Write);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
mod transport {
    use super::McpChannel;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::{
        io::{self, IoSlice},
        mem::MaybeUninit,
        os::{
            fd::AsFd,
            unix::{
                fs::{FileTypeExt, MetadataExt, PermissionsExt},
                net::UnixListener,
            },
        },
        path::Path,
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, Interest},
        net::UnixStream,
        time::timeout,
    };

    // The parent directory must be private to the binder. Only a refused
    // connection to the same socket inode permits removal.
    async fn bind_socket(path: &Path) -> io::Result<UnixListener> {
        match UnixListener::bind(path) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                let before = path.symlink_metadata()?;
                if !before.file_type().is_socket() {
                    return Err(e);
                }
                match UnixStream::connect(path).await {
                    Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {}
                    _ => return Err(e),
                }
                let after = path.symlink_metadata()?;
                if !after.file_type().is_socket()
                    || (before.dev(), before.ino()) != (after.dev(), after.ino())
                {
                    return Err(e);
                }
                std::fs::remove_file(path)?;
                UnixListener::bind(path)
            }
            result => result,
        }
    }

    async fn connect(socket: &Path, jailer: u32, expected: Option<u32>) -> io::Result<UnixStream> {
        let parent = socket.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let parent = parent.symlink_metadata()?;
        if !parent.is_dir()
            || parent.mode() & 0o022 != 0
            || expected.is_some_and(|uid| parent.uid() != 0 && parent.uid() != uid)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let metadata = socket.symlink_metadata()?;
        if !metadata.file_type().is_socket() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let stream = UnixStream::connect(socket).await?;
        let peer = stream.peer_cred()?.uid();
        if (parent.uid() != 0 && parent.uid() != peer)
            || peer != metadata.uid()
            || !expected.map_or(peer != 0 && peer != jailer, |uid| peer == uid)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }

    impl McpChannel {
        #[cfg(target_os = "linux")]
        pub(crate) async fn attach(&self, dir: &Path, uid: u32, gid: u32) -> io::Result<()> {
            let socket = Path::new("/run/ne-mcp/gateway.sock");
            let expected = std::env::var_os("NE_MCP_GATEWAY_UID")
                .map(|v| {
                    v.to_str()
                        .and_then(|s| s.parse::<u32>().ok())
                        .ok_or(io::ErrorKind::InvalidInput)
                })
                .transpose()?;
            self.register(socket, dir, uid, gid, expected).await
        }

        pub(super) async fn register(
            &self,
            socket: &Path,
            dir: &Path,
            uid: u32,
            gid: u32,
            expected: Option<u32>,
        ) -> io::Result<()> {
            let Some(grant) = &self.grant_id else {
                return Ok(());
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut stream = match tokio::time::timeout_at(deadline, connect(socket, uid, expected))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            {
                Ok(stream) => stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    tracing::warn!(%error,"optional MCP gateway unavailable");
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            // Before the jailer starts, the root-owned directory admits only
            // the jail group for traversal. The jailer takes ownership at boot.
            std::os::unix::fs::chown(dir, None, Some(gid))?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o710))?;
            let endpoint = dir.join("vsock.sock_5200");
            let Ok(listener) = tokio::time::timeout_at(deadline, bind_socket(&endpoint)).await
            else {
                tracing::warn!("optional MCP endpoint probe timed out");
                return Ok(());
            };
            let listener = listener?;
            let mut installed = false;
            let exchange = async {
                std::os::unix::fs::chown(&endpoint, None, Some(gid))?;
                std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o660))?;
                stream
                    .async_io(Interest::WRITABLE, || {
                        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                        let mut ancillary = SendAncillaryBuffer::new(&mut space);
                        let fds = [listener.as_fd()];
                        if !ancillary.push(SendAncillaryMessage::ScmRights(&fds)) {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        sendmsg(
                            &stream,
                            &[IoSlice::new(&[2])],
                            &mut ancillary,
                            SendFlags::empty(),
                        )?;
                        Ok(())
                    })
                    .await?;
                stream
                    .write_u8(u8::try_from(grant.len()).map_err(|_| io::ErrorKind::InvalidInput)?)
                    .await?;
                stream.write_all(grant.as_bytes()).await?;
                stream.write_u128(self.lease_id).await?;
                {
                    let mut state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
                    if state.retired || state.control.is_some() {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let control = stream.into_std()?;
                    stream = UnixStream::from_std(control.try_clone()?)?;
                    state.control = Some(control);
                    installed = true;
                }
                stream.write_u32(uid).await?;
                match stream.read_u8().await? {
                    1 => Ok(()),
                    0 => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                    _ => Err(io::ErrorKind::InvalidData.into()),
                }
            };
            let result = tokio::time::timeout_at(deadline, exchange)
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            if let Err(error) = result {
                if installed {
                    self.state
                        .lock()
                        .map_err(|_| io::ErrorKind::Other)?
                        .control
                        .take();
                }
                std::fs::remove_file(endpoint)?;
                if !matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::NotConnected
                ) {
                    return Err(error);
                }
                tracing::warn!(%error,"optional MCP registration failed");
            }
            Ok(())
        }

        pub(crate) async fn retire(&self) {
            self.revoke();
            let control = self.state.lock().ok().and_then(|mut s| s.control.take());
            if let Some(Ok(mut s)) = control.map(UnixStream::from_std) {
                // Replacement is also serialized in the gateway if the ACK is lost.
                let _ = timeout(Duration::from_secs(5), s.read_u8()).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    #[tokio::test]
    async fn optional_gateway_checks_identity_and_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control");
        let uid = nix::unistd::geteuid().as_raw();
        let channel = McpChannel::for_grant("grant".into());
        let attach = |expected| channel.register(&path, dir.path(), uid, uid, expected);
        attach(None).await.unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        for expected in [None, Some(uid ^ 1)] {
            assert_eq!(
                attach(expected).await.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        for mode in [0o770, 0o777] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                attach(Some(uid)).await.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        drop(listener);
        attach(Some(uid)).await.unwrap();
        assert!(!dir.path().join("vsock.sock_5200").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_registration_removes_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctrl");
        let listener = UnixListener::bind(&path).unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        let gid = nix::unistd::getegid().as_raw();
        let channel = McpChannel::for_grant("grant".into());
        for mode in 0..3 {
            let peer = async {
                let (mut s, _) = listener.accept().await.unwrap();
                s.read_exact(&mut [0; 27]).await.unwrap();
                match mode {
                    0 => s.write_u8(0).await.unwrap(),
                    1 => (),
                    _ => {
                        tokio::time::advance(std::time::Duration::from_secs(6)).await;
                        assert_eq!(s.read(&mut [0]).await.unwrap(), 0);
                    }
                }
            };
            let ((), result) = tokio::join!(
                peer,
                channel.register(&path, dir.path(), uid, gid, Some(uid))
            );
            result.unwrap();
            assert!(!dir.path().join("vsock.sock_5200").exists());
            assert!(channel.state.lock().unwrap().control.is_none());
        }
    }

    #[tokio::test]
    async fn fresh_binding_and_retirement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctrl");
        let listener = UnixListener::bind(&path).unwrap();
        let registry = crate::subrun::SubRunRegistry::default();
        let (writer, _reader) = tokio::net::UnixStream::pair().unwrap();
        let run = registry
            .register(
                crate::subrun::SubRunGrant {
                    key: crate::subrun::SubRunKey {
                        task_id: "job".into(),
                        run_epoch: 1,
                        grant_id: "grant".into(),
                    },
                    tenant_id: "tenant".into(),
                    root_grant_id: "root".into(),
                },
                "workspace".into(),
                std::time::Duration::from_secs(10),
                writer.into_split().1,
                async { Ok(()) },
            )
            .unwrap();
        let channel = run.mcp_channel();
        assert_ne!(channel.lease_id, McpChannel::fresh().lease_id);
        let uid = nix::unistd::geteuid().as_raw();
        let gid = nix::unistd::getegid().as_raw();
        let peer = async {
            let (mut s, _) = listener.accept().await.unwrap();
            assert_eq!(s.read_u8().await.unwrap(), 2);
            assert_eq!(s.read_u8().await.unwrap(), 5);
            let mut grant = [0; 5];
            s.read_exact(&mut grant).await.unwrap();
            assert_eq!(&grant, b"grant");
            assert_eq!(s.read_u128().await.unwrap(), channel.lease_id);
            assert_eq!(s.read_u32().await.unwrap(), uid);
            s.write_u8(1).await.unwrap();
            assert_eq!(s.read(&mut [0]).await.unwrap(), 0);
            s.write_u8(0).await.unwrap();
        };
        let supervisor = async {
            drop(UnixListener::bind(dir.path().join("vsock.sock_5200")).unwrap());
            channel
                .register(&path, dir.path(), uid, gid, Some(uid))
                .await
                .unwrap();
            for (path, mode) in [
                (dir.path().to_owned(), 0o710),
                (dir.path().join("vsock.sock_5200"), 0o660),
            ] {
                assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, mode);
            }
            run.revoke();
            assert!(channel.state.lock().unwrap().retired);
            channel.retire().await;
        };
        tokio::join!(peer, supervisor);
    }
}
