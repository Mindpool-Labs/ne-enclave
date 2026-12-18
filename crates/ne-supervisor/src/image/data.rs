// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;

use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use sha2::{Digest, Sha256};

use super::{ImageError, ImageKind, ImageStore, map_resolve_io, rejected};

const MAX_FILES: usize = 1024;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const OPEN: OFlags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC);

/// Published, sector-aligned USTAR image, readable directly from the guest block device.
#[derive(Debug, PartialEq, Eq)]
pub struct DataImage {
    /// Digest of all image bytes, including the archive headers and padding.
    pub snapshot_sha256: String,
}

pub(super) fn filename(digest: &str) -> String {
    format!("data-{digest}.img")
}

fn archive(files: &BTreeMap<String, Vec<u8>>) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid data bundle");
    if files.len() > MAX_FILES {
        return Err(invalid());
    }
    let mut remaining = MAX_BYTES;
    for (path, bytes) in files {
        remaining = remaining.checked_sub(bytes.len()).ok_or_else(invalid)?;
        if path.len() > 100
            || path.split('/').any(|segment| {
                matches!(segment, "" | "." | "..")
                    || !segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            || path
                .match_indices('/')
                .any(|(i, _)| files.contains_key(&path[..i]))
        {
            return Err(invalid());
        }
    }
    let mut builder = tar::Builder::new(Vec::new());
    for (path, bytes) in files {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o444);
        header.set_size(bytes.len() as u64);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        builder.append_data(&mut header, path, bytes.as_slice())?;
    }
    builder.into_inner()
}

impl ImageStore {
    fn data_root(&self) -> io::Result<File> {
        Ok(fs::open(
            &self.root,
            OPEN | OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?
        .into())
    }

    pub(super) fn open_data(&self, digest: &str) -> Result<File, ImageError> {
        let kind = ImageKind::Data;
        let map = |e| map_resolve_io(kind, digest, e);
        let dir = self.data_root().map_err(map)?;
        let file = File::from(
            fs::openat(
                &dir,
                filename(digest),
                OPEN | OFlags::RDONLY | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|e| map(e.into()))?,
        );
        let meta = file.metadata().map_err(map)?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o222 != 0
            || meta.len() == 0
            || meta.len() > (MAX_BYTES + MAX_FILES * 1024 + 1024) as u64
            || meta.len() % 512 != 0
        {
            return Err(rejected(
                kind,
                digest,
                "expected a read-only, single-link block image",
            ));
        }
        Ok(file)
    }

    /// Publish an allowlist of up to 1024 regular files (16 MiB total).
    /// Relative paths use up to 100 bytes. Each segment uses only ASCII letters,
    /// digits, dots, underscores and hyphens. No host paths are read.
    /// The trusted image store directory must already exist.
    pub async fn build_data_image(
        &self,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> io::Result<DataImage> {
        let bytes = archive(files)?;
        let snapshot_sha256 = hex::encode(Sha256::digest(&bytes));
        let dir = self.data_root()?;
        let tmp = format!(".data-{}", ulid::Ulid::new());
        let mut file = File::from(fs::openat(
            &dir,
            &tmp,
            OPEN | OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
            Mode::RUSR,
        )?);
        let publish = || -> io::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::renameat_with(
                &dir,
                &tmp,
                &dir,
                filename(&snapshot_sha256),
                RenameFlags::NOREPLACE,
            )?;
            Ok(())
        };
        if let Err(error) = publish() {
            fs::unlinkat(&dir, &tmp, AtFlags::empty())?;
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        self.resolve(ImageKind::Data, &snapshot_sha256)
            .await
            .map_err(io::Error::other)?;
        Ok(DataImage { snapshot_sha256 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn rejects_unsafe_names_and_excessive_bundles() {
        for path in [
            "",
            "/a",
            "../a",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "a\0b",
            "a\\b",
            "a/b c",
            "a/é",
            "a:b",
            "a/b\n",
            &"a".repeat(101),
        ] {
            assert!(archive(&BTreeMap::from([(path.to_owned(), vec![])])).is_err());
        }
        assert!(
            archive(&BTreeMap::from([
                ("a".into(), vec![]),
                ("a/b".into(), vec![])
            ]))
            .is_err()
        );
        assert!(archive(&(0..=MAX_FILES).map(|i| (i.to_string(), vec![])).collect()).is_err());
        assert!(
            archive(&BTreeMap::from([
                ("a".into(), vec![0; MAX_BYTES]),
                ("b".into(), vec![1])
            ]))
            .is_err()
        );
    }

    #[test]
    fn rejects_oversized_aligned_images() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path().into());
        let digest = "ab".repeat(32);
        let file = File::create(dir.path().join(filename(&digest))).unwrap();
        file.set_permissions(Permissions::from_mode(0o400)).unwrap();
        let limit = (MAX_BYTES + MAX_FILES * 1024 + 1024) as u64;
        file.set_len(limit).unwrap();
        store.open_data(&digest).unwrap();
        file.set_len(limit + 512).unwrap();
        assert!(store.open_data(&digest).is_err());
    }

    #[tokio::test]
    async fn deterministic_regular_files_and_pinned_staging() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path().into());
        let files = BTreeMap::from([("z".into(), vec![0, 255]), ("a/b".into(), b"text".to_vec())]);
        let image = store.build_data_image(&files).await.unwrap();
        assert_eq!(image, store.build_data_image(&files).await.unwrap());
        let digest = &image.snapshot_sha256;
        let path = dir.path().join(filename(digest));
        let bytes = fs::read(&path).unwrap();
        assert_eq!(*digest, hex::encode(Sha256::digest(&bytes)));
        let mut tar = tar::Archive::new(bytes.as_slice());
        let mut decoded = BTreeMap::new();
        for entry in tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            assert!(entry.header().entry_type().is_file());
            let mut body = vec![];
            io::Read::read_to_end(&mut entry, &mut body).unwrap();
            decoded.insert(entry.path().unwrap().to_str().unwrap().to_string(), body);
        }
        assert_eq!(files, decoded);
        let mut verified = store.resolve(ImageKind::Data, digest).await.unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        let dest = dir.path().join("staged");
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        assert!(verified.stage(&dest, 0o600, uid, gid).await.is_err());
        verified.stage(&dest, 0o400, uid, gid).await.unwrap();
        assert_eq!(fs::read(&dest).unwrap(), bytes);
        assert_eq!(fs::metadata(dest).unwrap().mode() & 0o777, 0o400);
    }

    #[tokio::test]
    async fn rejects_missing_invalid_linked_and_modified_images() {
        let dir = tempfile::tempdir().unwrap();
        let store = ImageStore::new(dir.path().into());
        for bad in [
            "../image",
            "",
            &"aa".repeat(31),
            &"AA".repeat(32),
            &"gg".repeat(32),
        ] {
            assert!(matches!(
                store.resolve(ImageKind::Data, bad).await,
                Err(ImageError::InvalidDigest { .. })
            ));
        }
        assert!(matches!(
            store.resolve(ImageKind::Data, &"ab".repeat(32)).await,
            Err(ImageError::NotFound { .. })
        ));
        let files = BTreeMap::from([("a".into(), vec![42])]);
        let digest = store
            .build_data_image(&files)
            .await
            .unwrap()
            .snapshot_sha256;
        let path = dir.path().join(filename(&digest));
        let other = dir.path().join("other");
        fs::rename(&path, &other).unwrap();
        symlink(&other, &path).unwrap();
        assert!(store.build_data_image(&files).await.is_err());
        assert!(store.resolve(ImageKind::Data, &digest).await.is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(store.build_data_image(&files).await.is_err());
        fs::remove_file(other).unwrap();
        let mut verified = store.resolve(ImageKind::Data, &digest).await.unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, [0; 512]).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(
            store.resolve(ImageKind::Data, &digest).await,
            Err(ImageError::DigestMismatch { .. })
        ));
        let dest = dir.path().join("staged");
        assert!(
            verified
                .stage(
                    &dest,
                    0o400,
                    nix::unistd::getuid().as_raw(),
                    nix::unistd::getgid().as_raw()
                )
                .await
                .is_err()
        );
        assert!(!dest.exists());
    }
}
