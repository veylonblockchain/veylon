//! A bare node updates itself, safely.
//!
//! What it does (once the signed manifest says a NEWER release exists):
//!  1. waits a random time (up to 3 h) so that a thousand nodes do not all download at the same minute;
//!  2. downloads the package of its own platform from the release page;
//!  3. checks the SHA-256 of the package against the list that the release key SIGNED (the same
//!     ML-DSA-65 signature the update check already verifies; a wrong or tampered file is dropped);
//!  4. unpacks only the node program (and the wallet / miner next to it, when present);
//!  5. starts the new program once with `--version` to prove it runs and is the promised version;
//!  6. swaps the file (the old one stays as `.old`) and restarts itself with the same arguments.
//!
//! It never goes back to an older version, never runs when the operator switched it off
//! (`auto_update = false` in node.toml or QV_NO_AUTO_UPDATE=1), and the desktop app, which updates
//! the programs itself, starts its nodes with QV_NO_UPDATE_CHECK=1, so the two never race.
use crate::release::{parse_ver, verify_manifest, Manifest, MANIFEST_URLS, RELEASE_PK_HEX};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Set when the node runs as a Windows service: the service manager owns the restart.
pub static AS_SERVICE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Where the release packages live (same place the desktop app reads).
const PACKAGES: &str = "https://github.com/aegisai-sol/veylon-site/releases/download/";
/// Hard limit for one package (the flat package holds node + miner + wallet + console).
const MAX_PACKAGE: u64 = 400 * 1024 * 1024;

/// The package that holds this platform's programs, `None` where no package is built.
pub fn package_name() -> Option<&'static str> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("veylon-windows-x86_64.tar.gz")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("veylon-linux-x86_64.tar.gz")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("veylon-linux-aarch64.tar.gz")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("veylon-macos-aarch64.tar.gz")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("veylon-macos-x86_64.tar.gz")
    } else {
        None
    }
}

/// Programs this updater may replace, best effort for all but the node itself.
fn program(name: &str) -> String {
    if cfg!(windows) { format!("{name}.exe") } else { name.to_string() }
}

/// The SHA-256 that the signed list gives for `file` ("<hash>  <file>" per line).
pub fn signed_hash(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let (h, f) = (it.next()?, it.next()?);
        (f.trim_start_matches('*') == file && h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
    })
}

/// Is `latest` strictly newer than `current`? (An older or equal release never installs.)
pub fn is_newer(latest: &str, current: &str) -> bool {
    parse_ver(latest) > parse_ver(current)
}

/// The programs inside a `.tar.gz` (flat or in one folder): (file name, bytes) for the wanted names only.
pub fn untar_wanted(gz: &[u8], wanted: &[String]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(gz).take(MAX_PACKAGE * 2).read_to_end(&mut tar).map_err(|e| format!("package is not a valid .tar.gz: {e}"))?;
    let (mut out, mut i) = (vec![], 0usize);
    while i + 512 <= tar.len() {
        let h = &tar[i..i + 512];
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let name = String::from_utf8_lossy(&h[..100]).trim_end_matches('\0').to_string();
        let size = usize::from_str_radix(String::from_utf8_lossy(&h[124..136]).trim_matches(|c: char| c == '\0' || c == ' '), 8).map_err(|_| "bad size in package")?;
        let kind = h[156];
        let start = i + 512;
        let end = start.checked_add(size).filter(|e| *e <= tar.len()).ok_or("package is cut off")?;
        let base = name.rsplit('/').next().unwrap_or("").to_string();
        if (kind == b'0' || kind == 0) && wanted.iter().any(|w| *w == base) {
            out.push((base, tar[start..end].to_vec()));
        }
        i = start + size.div_ceil(512) * 512;
    }
    Ok(out)
}

/// Put `new` in place of `exe`: the old file is kept as `<exe>.old`, and put back if the swap fails.
/// (A running program can be renamed on every system we support, so the node keeps running meanwhile.)
pub fn swap_file(exe: &Path, new_bytes: &[u8]) -> Result<(), String> {
    let (staged, old) = (with_suffix(exe, ".new"), with_suffix(exe, ".old"));
    std::fs::write(&staged, new_bytes).map_err(|e| format!("cannot write {}: {e}", staged.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    let _ = std::fs::remove_file(&old);
    if exe.exists() {
        std::fs::rename(exe, &old).map_err(|e| {
            let _ = std::fs::remove_file(&staged);
            format!("cannot move the old program aside: {e}")
        })?;
    }
    if let Err(e) = std::fs::rename(&staged, exe) {
        let _ = std::fs::rename(&old, exe);
        let _ = std::fs::remove_file(&staged);
        return Err(format!("cannot put the new program in place (old one restored): {e}"));
    }
    Ok(())
}

fn with_suffix(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_owned();
    o.push(s);
    PathBuf::from(o)
}

/// Does the staged program run and say it is `version`?
fn runs_as(path: &Path, version: &str) -> Result<(), String> {
    let out = std::process::Command::new(path).arg("--version").output().map_err(|e| format!("the new program does not start: {e}"))?;
    let said = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && said.contains(version) {
        Ok(())
    } else {
        Err(format!("the new program does not report version {version} (it said: {})", said.trim()))
    }
}

fn download(url: &str) -> Result<Vec<u8>, String> {
    let resp = ureq::get(url).timeout(Duration::from_secs(900)).call().map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    resp.into_reader().take(MAX_PACKAGE + 1).read_to_end(&mut body).map_err(|e| e.to_string())?;
    if body.len() as u64 > MAX_PACKAGE {
        return Err("package is larger than the limit".into());
    }
    Ok(body)
}

fn newest_manifest() -> Result<Manifest, String> {
    let mut errs = vec![];
    for u in MANIFEST_URLS {
        match crate::pownode::fetch(u).and_then(|b| serde_json::from_slice::<Manifest>(&b).map_err(|e| e.to_string())) {
            Ok(m) if verify_manifest(&m, RELEASE_PK_HEX) => return Ok(m),
            Ok(_) => errs.push(format!("{u}: manifest signature INVALID (ignored)")),
            Err(e) => errs.push(format!("{u}: {e}")),
        }
    }
    Err(errs.join("; "))
}

/// The place of the program that this process was started as.
///
/// On Linux `current_exe()` follows a rename, so after `swap_file` it names the OLD program
/// (`veylon-node.old`) and a restart would run the old version again. The path is therefore read
/// once, before any swap, and a process that was already restarted that way is led back to the
/// real name.
fn program_path() -> std::io::Result<PathBuf> {
    std::env::current_exe().map(real_name)
}

/// `…/veylon-node.old (deleted)` and `…/veylon-node.old.old` are `…/veylon-node`, when that file exists.
fn real_name(exe: PathBuf) -> PathBuf {
    let Some(text) = exe.to_str() else { return exe };
    let mut base = text.strip_suffix(" (deleted)").unwrap_or(text);
    while let Some(shorter) = base.strip_suffix(".old") {
        base = shorter;
    }
    let real = PathBuf::from(base);
    if real != exe && real.is_file() {
        real
    } else {
        exe
    }
}

/// One full update attempt. `Ok(Some(version))` = installed (restart needed), `Ok(None)` = nothing to do.
fn attempt(exe: &Path, log: &dyn Fn(&str)) -> Result<Option<String>, String> {
    let current = env!("CARGO_PKG_VERSION");
    let m = newest_manifest()?;
    if !is_newer(&m.version, current) {
        return Ok(None);
    }
    let Some(file) = package_name() else {
        log(&format!("update {} is available but there is no package for this system; update by hand", m.version));
        return Ok(None);
    };
    let want = signed_hash(&m.sha256sums, file).ok_or_else(|| format!("the signed list has no {file}"))?;
    // spread the load: each node waits its own random time (up to 3 h), a different time for every start
    let spread = if std::env::var("QV_AUTO_UPDATE_NOW").is_ok() { 0 } else { jitter_secs() };
    log(&format!("update {} found (you run {current}); installing in about {} min after checking the signature", m.version, spread / 60));
    std::thread::sleep(Duration::from_secs(spread));
    let base = std::env::var("VEYLON_UPDATE_BASE").unwrap_or_else(|_| format!("{PACKAGES}v{}/", m.version));
    let bytes = download(&format!("{}{file}", if base.ends_with('/') { base } else { format!("{base}/") }))?;
    let got = veylon_crypto::hash::to_hex(Sha256::digest(&bytes).as_slice());
    if got != want {
        return Err(format!("downloaded {file} does not match the signed SHA-256 (got {got}); dropped"));
    }
    let node = program("veylon-node");
    let dir = exe.parent().ok_or("no program folder")?.to_path_buf();
    let names: Vec<String> = ["veylon-node", "veylon-wallet", "veylon-miner"].iter().map(|n| program(n)).collect();
    let files = untar_wanted(&bytes, &names)?;
    let new_node = files.iter().find(|(n, _)| *n == node).ok_or("the package has no node program")?;
    // prove the new node runs before anything is replaced
    let probe = with_suffix(exe, ".probe");
    std::fs::write(&probe, &new_node.1).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755));
    }
    let ok = runs_as(&probe, &m.version);
    let _ = std::fs::remove_file(&probe);
    ok?;
    swap_file(exe, &new_node.1)?;
    // the wallet and the miner beside the node, when they exist (a running one can still be renamed)
    for (n, b) in files.iter().filter(|(n, _)| *n != node) {
        let p = dir.join(n);
        if p.exists() {
            if let Err(e) = swap_file(&p, b) {
                log(&format!("{n} not updated: {e}"));
            }
        }
    }
    Ok(Some(m.version))
}

fn jitter_secs() -> u64 {
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0).to_le_bytes());
    let d = h.finalize();
    u64::from_le_bytes(d[..8].try_into().unwrap()) % (3 * 3600)
}

/// Start the program again with the same arguments, in place of this one.
/// `exe` is the path read before the swap (see `program_path`).
fn restart(exe: &Path, log: &dyn Fn(&str)) {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        log("restarting on the new version");
        let e = std::process::Command::new(exe).args(&args).exec();
        log(&format!("restart failed ({e}); the new version starts at the next start"));
    }
    #[cfg(not(unix))]
    {
        if AS_SERVICE.load(std::sync::atomic::Ordering::Relaxed) {
            log("the new program is in place; it runs after the service is restarted");
            return;
        }
        log("restarting on the new version");
        // the new copy waits a few seconds so that this one has let go of its ports
        match std::process::Command::new(exe).args(&args).env("QV_START_DELAY_MS", "4000").spawn() {
            Ok(_) => std::process::exit(0),
            Err(e) => log(&format!("restart failed ({e}); the new version starts at the next start")),
        }
    }
}

/// Run in the background for the life of the node: check every 6 hours, install, restart.
pub fn start(name: String) {
    if std::env::var("QV_NO_AUTO_UPDATE").is_ok() || std::env::var("QV_NO_UPDATE_CHECK").is_ok() {
        return;
    }
    std::thread::spawn(move || {
        let log = |m: &str| crate::pownode::log(&name, &format!("auto-update: {m}"));
        // read before any swap: later `current_exe()` would name the renamed old program
        let exe = match program_path() {
            Ok(p) => p,
            Err(e) => return log(&format!("cannot find this program ({e}); update by hand")),
        };
        std::thread::sleep(Duration::from_secs(120));
        loop {
            match attempt(&exe, &log) {
                Ok(Some(v)) => {
                    log(&format!("version {v} installed (the old program is kept as .old)"));
                    restart(&exe, &log);
                    return;
                }
                Ok(None) => {}
                Err(e) => log(&format!("{e} (will retry)")),
            }
            std::thread::sleep(Duration::from_secs(6 * 3600));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut t = vec![];
        for (name, data) in files {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            let size = format!("{:011o}\0", data.len());
            h[124..136].copy_from_slice(size.as_bytes());
            h[156] = b'0';
            t.extend_from_slice(&h);
            t.extend_from_slice(data);
            t.resize(t.len().div_ceil(512) * 512, 0);
        }
        t.extend_from_slice(&[0u8; 1024]);
        t
    }
    fn gz(b: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn only_a_newer_signed_release_installs() {
        assert!(is_newer("3.0.24", "3.0.23"));
        assert!(!is_newer("3.0.23", "3.0.23"));
        assert!(!is_newer("3.0.22", "3.0.23"), "never go back");
        assert!(!is_newer("3.1.0-rc.1", "3.1.0"), "a pre-release is not newer than the final");
    }

    #[test]
    fn hash_comes_only_from_the_signed_list() {
        let h = "a".repeat(64);
        let sums = format!("{h}  veylon-linux-x86_64.tar.gz\n{}  other.zip\nnot a line\n", "b".repeat(64));
        assert_eq!(signed_hash(&sums, "veylon-linux-x86_64.tar.gz").unwrap(), h);
        assert!(signed_hash(&sums, "veylon-windows-x86_64.tar.gz").is_none());
        assert!(signed_hash("zz  veylon-linux-x86_64.tar.gz\n", "veylon-linux-x86_64.tar.gz").is_none(), "a short or non-hex hash is refused");
    }

    #[test]
    fn unpacks_only_the_wanted_programs_flat_or_in_a_folder() {
        let t = gz(&tar_of(&[("veylon-node", b"NODE-BYTES"), ("pack/veylon-wallet", b"W"), ("veylon-console", b"C"), ("../evil", b"X")]));
        let got = untar_wanted(&t, &["veylon-node".into(), "veylon-wallet".into()]).unwrap();
        assert_eq!(got, vec![("veylon-node".to_string(), b"NODE-BYTES".to_vec()), ("veylon-wallet".to_string(), b"W".to_vec())]);
        // only a base name is ever used: no path from the package reaches the disk
        assert!(untar_wanted(&t, &["evil".into()]).unwrap().iter().all(|(n, _)| !n.contains('/')));
        assert!(untar_wanted(b"not gzip", &[]).is_err());
        let cut = gz(&tar_of(&[("veylon-node", &[7u8; 2000])]));
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(&cut[..]).read_to_end(&mut raw).unwrap();
        raw.truncate(700);
        assert!(untar_wanted(&gz(&raw), &["veylon-node".into()]).is_err(), "a cut-off package is refused");
    }

    #[test]
    fn swap_keeps_the_old_program_and_restores_it_on_failure() {
        let d = std::env::temp_dir().join(format!("veylon-selfupdate-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("veylon-node");
        std::fs::write(&exe, b"OLD").unwrap();
        swap_file(&exe, b"NEW").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"NEW");
        assert_eq!(std::fs::read(with_suffix(&exe, ".old")).unwrap(), b"OLD");
        assert!(!with_suffix(&exe, ".new").exists());
        // a folder in the way of the staged file: nothing changes
        let blocked = d.join("blocked");
        std::fs::write(&blocked, b"KEEP").unwrap();
        std::fs::create_dir(with_suffix(&blocked, ".new")).unwrap();
        assert!(swap_file(&blocked, b"X").is_err());
        assert_eq!(std::fs::read(&blocked).unwrap(), b"KEEP");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_restart_goes_to_the_new_program_not_to_the_renamed_old_one() {
        let d = std::env::temp_dir().join(format!("veylon-selfupdate-name-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("veylon-node");
        std::fs::write(&exe, b"NEW").unwrap();
        // what Linux reports for a process whose file was renamed by an update, once or twice
        for seen in ["veylon-node.old", "veylon-node.old.old", "veylon-node.old (deleted)"] {
            assert_eq!(real_name(d.join(seen)), exe, "{seen}");
        }
        assert_eq!(real_name(exe.clone()), exe);
        // nothing under the short name: the path is left as it is
        assert_eq!(real_name(d.join("other.old")), d.join("other.old"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_program_that_does_not_run_is_never_swapped_in() {
        let d = std::env::temp_dir().join(format!("veylon-selfupdate-probe-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let junk = d.join("junk");
        std::fs::write(&junk, b"not a program").unwrap();
        assert!(runs_as(&junk, "9.9.9").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
