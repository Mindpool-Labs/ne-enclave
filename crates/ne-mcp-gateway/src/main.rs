// SPDX-License-Identifier: Apache-2.0

//! Unprivileged gateway. Run in a private runtime directory owned by this UID.
use ne_mcp_gateway::{Gateway, LocalAuthority};
use std::{
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::Arc,
};
use tokio::net::{UnixListener, UnixStream};
// The parent directory must be private to the binder. Only a refused
// connection to the same socket inode permits removal.
async fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    let parent = path
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?
        .symlink_metadata()?;
    if !parent.is_dir()
        || parent.mode() & 0o022 != 0
        || parent.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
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

#[tokio::main]
async fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or(io::ErrorKind::InvalidInput)?.into();
    let uid = args
        .next()
        .and_then(|s| s.to_str()?.parse::<u32>().ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let own = nix::unistd::geteuid().as_raw();
    if own == 0 || own == uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let control = "/run/ne-mcp/gateway.sock";
    let listener = bind_socket(Path::new(control)).await?;
    std::fs::set_permissions(control, std::fs::Permissions::from_mode(0o600))?;
    Arc::new(Gateway::new(LocalAuthority { path, uid }, 128, 16))
        .run(listener)
        .await
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn only_replace_stale_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        bind_socket(&path).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&path, b"keep").unwrap();
    assert!(bind_socket(&path).await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    std::fs::remove_file(&path).unwrap();
    let live = bind_socket(&path).await.unwrap();
    assert!(bind_socket(&path).await.is_err());
    assert!(UnixStream::connect(&path).await.is_ok());
    drop(live);
    assert!(bind_socket(&path).await.is_ok());
}
