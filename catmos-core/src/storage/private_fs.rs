//! Hardened private directory and file helpers for local secrets, metadata, and logs.
//!
//! Ensures directories are created with `0o700` permissions on Unix and files are
//! created with `0o600` permissions and `O_NOFOLLOW` before any bytes are written,
//! eliminating TOCTOU permission windows and symlink-following attacks.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

/// Platform-specific `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags`
/// without requiring an external `libc` dependency or `unsafe` code.
#[cfg(unix)]
const O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        )
    ))]
    {
        0o100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        ))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
    )))]
    {
        0
    }
};

/// Create `dir` (and any missing parent directories) with `0o700` permissions on Unix.
///
/// Rejects symlinks and non-directory entries at `dir`. If `dir` already exists on Unix
/// with group/other permission bits set, tightens `dir` to `0o700`.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)?;

    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to use non-directory or symlink at {}",
                dir.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }

    Ok(())
}

/// Reject an existing target path if it is a symlink or non-regular file.
fn reject_symlink_or_non_regular(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to access symlink or non-regular file at {}",
                        path.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Atomically write `contents` to `path` with `0o600` permissions and `O_NOFOLLOW` on Unix.
///
/// Ensures the parent directory exists with `0o700` permissions, writes to a uniquely named
/// sibling temp file created with `create_new(true)` + `0o600` + `O_NOFOLLOW`, syncs it to
/// disk, and atomically renames it over `path`. Refuses to overwrite a symlink or non-regular
/// file at `path`.
pub fn write_private_file_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    ensure_private_dir(parent)?;
    reject_symlink_or_non_regular(path)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW);

    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = reject_symlink_or_non_regular(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Open a private file for writing (creating it with `0o600` and `O_NOFOLLOW` on Unix).
///
/// Ensures the parent directory exists with `0o700` permissions, rejects symlinks and
/// non-regular files, and tightens any pre-existing wider permissions on the opened file
/// descriptor to `0o600` on Unix.
pub fn open_private_file_for_write(path: &Path, truncate: bool) -> io::Result<File> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path has no parent directory: {}", path.display()),
        )
    })?;
    ensure_private_dir(parent)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(O_NOFOLLOW);

    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to write non-regular file at {}", path.display()),
        ));
    }

    #[cfg(unix)]
    {
        if meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }

    Ok(file)
}

/// Read an existing private file after verifying it is a regular file (not a symlink).
///
/// Opens with `O_NOFOLLOW` on Unix and tightens permissions to `0o600` on the opened
/// file descriptor if wider group/other bits are present.
pub fn read_private_file(path: &Path) -> io::Result<Vec<u8>> {
    let link_meta = fs::symlink_metadata(path)?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to read symlink or non-regular file at {}",
                path.display()
            ),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW);

    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to read non-regular file at {}", path.display()),
        ));
    }

    #[cfg(unix)]
    {
        if meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }

    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_and_read_private_file_sets_0700_dir_and_0600_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("nested").join("secrets");
        let file_path = dir.join("secret.bin");

        write_private_file_atomic(&file_path, b"super-secret").expect("atomic write");
        assert_eq!(
            read_private_file(&file_path).expect("read"),
            b"super-secret"
        );

        #[cfg(unix)]
        {
            let dir_mode = fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::symlink_metadata(&file_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_on_write_open_and_read() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("real-target.txt");
        fs::write(&target, b"original").unwrap();

        let link = tmp.path().join("link.txt");
        symlink(&target, &link).unwrap();

        assert!(write_private_file_atomic(&link, b"overwrite").is_err());
        assert!(open_private_file_for_write(&link, true).is_err());
        assert!(read_private_file(&link).is_err());
        // Original target must remain untouched.
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn tightens_wider_permissions_on_read_and_open_for_write() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("dir");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let path = dir.join("wide.key");
        fs::write(&path, b"existing-data").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let bytes = read_private_file(&path).expect("read tightens mode");
        assert_eq!(bytes, b"existing-data");
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let _file = open_private_file_for_write(&path, false).expect("open tightens mode");
        assert_eq!(
            fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
