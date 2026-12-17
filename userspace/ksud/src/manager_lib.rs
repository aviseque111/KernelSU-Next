//! Native replacement for the external `90-app-lib-perms.sh` boot script.
//!
//! Keeps the manager's native library directories at `0750`, owned by
//! `system:<manager uid>`, with a POSIX ACL granting traverse/read only to the
//! currently installed DFRoot UID. The hardening runs inside `ksud` as soon as
//! DFRoot late-loads KernelSU (or at post-fs-data on a normal boot), so it does
//! not depend on `/data/adb/service.d`, `/data/adb/tools/setfacl`, or a shell.
//!
//! The applied state (manager APK directory + manager/DFRoot UIDs) is recorded
//! once. Later boots skip the work entirely unless the manager/DFRoot install
//! changed or the directory mode/ACL actually drifted, in which case the
//! directories are repaired and the marker is refreshed.

use anyhow::{Context, Result, bail};
use log::{debug, info, warn};
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MANAGER_PACKAGE: &str = "gtoxhe.oxavjy.hhgkpy";
const MANAGER_PACKAGE_PREFIX: &str = "gtoxhe.oxavjy.hhgkpy-";
const DFROOT_PACKAGE: &str = "df.root";
const STATE_FILE: &str = "/data/adb/ksu/.manager_lib_perms";

const ACL_ACCESS: &[u8] = b"system.posix_acl_access\0";
const ACL_DEFAULT: &[u8] = b"system.posix_acl_default\0";
const ACL_VERSION: u32 = 2;
const ACL_UNDEFINED_ID: u32 = u32::MAX;

/// Apply the manager native-library permission hardening at most once per
/// installed manager/DFRoot identity. Safe to call on every boot/root event.
pub fn harden_manager_libs_once() -> Result<()> {
    // Without root there is nothing we can (or should) change. This is the
    // "manager opened without DFRoot root" case: ksud simply returns.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }

    let package_dirs = find_manager_package_dirs();
    if package_dirs.is_empty() {
        return Ok(());
    }

    let Some(manager_uid) = package_uid(MANAGER_PACKAGE) else {
        warn!("manager package UID not found; skipping native lib hardening");
        return Ok(());
    };
    let dfroot_uid = package_uid(DFROOT_PACKAGE);

    let mut targets = Vec::new();
    for package_dir in &package_dirs {
        for subdir in ["lib", "lib/arm64"] {
            let target = package_dir.join(subdir);
            if target.is_dir() {
                targets.push(target);
            }
        }
    }
    if targets.is_empty() {
        return Ok(());
    }

    let state = fingerprint(&package_dirs, manager_uid, dfroot_uid);
    if read_state().as_deref() == Some(state.as_str())
        && targets
            .iter()
            .all(|path| dir_is_hardened(path, manager_uid, dfroot_uid))
    {
        debug!("manager native lib permissions already hardened, skipping");
        return Ok(());
    }

    let mut all_ok = true;
    for target in &targets {
        match harden_dir(target, manager_uid, dfroot_uid) {
            Ok(()) => info!(
                "hardened manager native lib dir {} (group={manager_uid}, dfroot_acl={dfroot_uid:?})",
                target.display()
            ),
            Err(e) => {
                all_ok = false;
                warn!("failed to harden {}: {e:#}", target.display());
            }
        }
    }

    if all_ok
        && let Err(e) = write_state(&state)
    {
        warn!("failed to persist manager lib hardening state: {e:#}");
    }
    Ok(())
}

fn find_manager_package_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Ok(apps) = fs::read_dir("/data/app") else {
        return dirs;
    };
    for stage in apps.flatten() {
        if !stage.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(stage.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !name.starts_with(MANAGER_PACKAGE_PREFIX) {
                continue;
            }
            let package_dir = entry.path();
            if package_dir.join("base.apk").is_file() {
                dirs.push(package_dir);
            }
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

fn package_uid(package: &str) -> Option<u32> {
    for base in ["/data/user_de/0", "/data/user/0"] {
        let path = Path::new(base).join(package);
        if let Ok(metadata) = fs::metadata(path) {
            return Some(metadata.uid());
        }
    }
    None
}

fn fingerprint(package_dirs: &[PathBuf], manager_uid: u32, dfroot_uid: Option<u32>) -> String {
    let mut state = String::from("v1\n");
    for dir in package_dirs {
        state.push_str("manager_dir=");
        state.push_str(&dir.to_string_lossy());
        state.push('\n');
    }
    state.push_str(&format!("manager_uid={manager_uid}\n"));
    match dfroot_uid {
        Some(uid) => state.push_str(&format!("dfroot_uid={uid}\n")),
        None => state.push_str("dfroot_uid=none\n"),
    }
    state
}

fn read_state() -> Option<String> {
    fs::read_to_string(STATE_FILE).ok()
}

fn write_state(state: &str) -> Result<()> {
    let path = Path::new(STATE_FILE);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = format!("{STATE_FILE}.tmp");
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC)
        .open(&tmp)
        .with_context(|| format!("create {tmp}"))?;
    file.write_all(state.as_bytes())
        .with_context(|| format!("write {tmp}"))?;
    let _ = file.sync_all();
    fs::rename(&tmp, path).with_context(|| format!("rename {tmp} to {STATE_FILE}"))?;
    Ok(())
}

fn dir_is_hardened(path: &Path, manager_uid: u32, dfroot_uid: Option<u32>) -> bool {
    open_dir(path)
        .is_ok_and(|dir| fd_is_hardened(dir.as_raw_fd(), manager_uid, dfroot_uid))
}

fn harden_dir(path: &Path, manager_uid: u32, dfroot_uid: Option<u32>) -> Result<()> {
    let dir = open_dir(path).with_context(|| format!("open {}", path.display()))?;
    let fd = dir.as_raw_fd();
    let stat = fd_stat(fd).with_context(|| format!("stat {}", path.display()))?;
    if (stat.st_mode & 0o170000) != 0o040000 {
        bail!("{} is not a directory", path.display());
    }

    // Match chgrp $MGR_UID: change only the group, keep owner (system).
    if unsafe { libc::fchown(fd, u32::MAX, manager_uid) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("chgrp {} to {manager_uid}", path.display()));
    }
    if let Err(e) = remove_xattr(fd, ACL_DEFAULT) {
        warn!(
            "failed to clear default ACL on {}: {e}",
            path.display()
        );
    }
    if let Some(uid) = dfroot_uid {
        let acl = posix_acl_bytes(uid);
        if unsafe {
            libc::fsetxattr(
                fd,
                ACL_ACCESS.as_ptr().cast(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("set ACL on {} for uid {uid}", path.display()));
        }
    } else if let Err(e) = remove_xattr(fd, ACL_ACCESS) {
        return Err(e).with_context(|| format!("clear ACL on {}", path.display()));
    }
    if unsafe { libc::fchmod(fd, 0o750) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("chmod 0750 {}", path.display()));
    }
    if !fd_is_hardened(fd, manager_uid, dfroot_uid) {
        bail!("{} did not reach the expected mode/ACL", path.display());
    }
    Ok(())
}

fn open_dir(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn fd_stat(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

fn fd_is_hardened(fd: RawFd, manager_uid: u32, dfroot_uid: Option<u32>) -> bool {
    let Ok(stat) = fd_stat(fd) else {
        return false;
    };
    if (stat.st_mode & 0o170000) != 0o040000
        || (stat.st_mode & 0o7777) != 0o750
        || stat.st_gid != manager_uid
    {
        return false;
    }
    if read_xattr(fd, ACL_DEFAULT).is_some() {
        return false;
    }
    match dfroot_uid {
        Some(uid) => read_xattr(fd, ACL_ACCESS)
            .is_some_and(|acl| acl.as_slice() == posix_acl_bytes(uid).as_slice()),
        None => read_xattr(fd, ACL_ACCESS).is_none(),
    }
}

fn read_xattr(fd: RawFd, name: &[u8]) -> Option<Vec<u8>> {
    let size =
        unsafe { libc::fgetxattr(fd, name.as_ptr().cast(), std::ptr::null_mut(), 0) };
    if size < 0 {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(size).ok()?];
    let read = unsafe {
        libc::fgetxattr(
            fd,
            name.as_ptr().cast(),
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
        )
    };
    if read < 0 {
        return None;
    }
    buf.truncate(usize::try_from(read).ok()?);
    Some(buf)
}

fn remove_xattr(fd: RawFd, name: &[u8]) -> io::Result<()> {
    if unsafe { libc::fremovexattr(fd, name.as_ptr().cast()) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    let code = error.raw_os_error();
    if code == Some(libc::ENODATA)
        || code == Some(libc::ENOTSUP)
        || code == Some(libc::EOPNOTSUPP)
    {
        return Ok(());
    }
    Err(error)
}

/// Linux `system.posix_acl_access` xattr for:
/// user::rwx, user:<dfroot_uid>:r-x, group::r-x, mask::r-x, other::---
fn posix_acl_bytes(dfroot_uid: u32) -> [u8; 44] {
    const ENTRY_SIZE: usize = 8;
    let entries = [
        (0x01u16, 7u16, ACL_UNDEFINED_ID),
        (0x02u16, 5u16, dfroot_uid),
        (0x04u16, 5u16, ACL_UNDEFINED_ID),
        (0x10u16, 5u16, ACL_UNDEFINED_ID),
        (0x20u16, 0u16, ACL_UNDEFINED_ID),
    ];
    let mut buf = [0u8; 4 + ENTRY_SIZE * 5];
    buf[..4].copy_from_slice(&ACL_VERSION.to_le_bytes());
    for (index, (tag, perm, id)) in entries.iter().enumerate() {
        let offset = 4 + index * ENTRY_SIZE;
        buf[offset..offset + 2].copy_from_slice(&tag.to_le_bytes());
        buf[offset + 2..offset + 4].copy_from_slice(&perm.to_le_bytes());
        buf[offset + 4..offset + 8].copy_from_slice(&id.to_le_bytes());
    }
    buf
}
