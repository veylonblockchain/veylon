//! Protection of the data kept on this computer.
//!
//! The wallet file is always password-encrypted by veylon-wallet. On top of that the
//! Veylon folders are encrypted by the operating system where it can do that
//! (Windows EFS). On Linux the folders are readable only by their owner; full disk
//! encryption (LUKS) is the operating system's job.

use crate::{veylon_home, Env};
use std::fs;
use std::path::Path;

#[cfg(windows)]
pub fn is_encrypted(p: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_ENCRYPTED: u32 = 0x4000;
    fs::metadata(p).map(|m| m.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0).unwrap_or(false)
}

#[cfg(not(windows))]
pub fn is_encrypted(_: &Path) -> bool {
    false
}

#[cfg(windows)]
fn cipher(args: &[std::ffi::OsString]) {
    let _ = crate::quiet("cipher").args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}

/// Encrypt (or lock down) one folder. `deep` includes subfolders.
#[cfg(windows)]
fn lock(dir: &Path, deep: bool) {
    // New files inherit the folder's encryption, so this is needed only once.
    if is_encrypted(dir) {
        return;
    }
    if deep {
        let mut s = std::ffi::OsString::from("/s:");
        s.push(dir);
        cipher(&["/e".into(), "/a".into(), s]);
    } else {
        cipher(&["/e".into(), dir.into()]);
        let files: Vec<std::ffi::OsString> = fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.path().is_file()).map(|e| e.path().into()).collect();
        for f in files {
            cipher(&["/e".into(), "/a".into(), f]);
        }
    }
}

#[cfg(not(windows))]
fn lock(dir: &Path, _deep: bool) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

/// Protect the data of this network. Returns true when the operating system encrypts it.
pub fn protect(env: &Env) -> bool {
    let _ = fs::create_dir_all(&env.data);
    let home = veylon_home();
    // The shared folder holds settings, history and wallet files. Its "app" folder
    // only holds the programs, so it is not included.
    if env.data.starts_with(&home) {
        let _ = fs::create_dir_all(&home);
        lock(&home, false);
        if let Some(p) = env.data.parent() {
            if p != home {
                lock(p, false);
            }
        }
    }
    lock(&env.data, true);
    is_encrypted(&env.data)
}

/// A file for a short-lived secret, inside the protected folder instead of the
/// shared temporary folder.
pub fn secret_file(env: &Env, name: &str) -> std::path::PathBuf {
    protect(env);
    env.data.join(format!("{name}-{}.tmp", std::process::id()))
}
