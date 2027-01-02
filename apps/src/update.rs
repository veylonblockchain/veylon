//! Automatic updates of the apps, checked at every start and restart.
//!
//! The site publishes `updates.json` (version and SHA-256 of every package) and
//! an ML-DSA-65 signature of it. The public key is built into the program, so a
//! changed site, mirror or connection cannot push anything: without a valid
//! signature nothing is downloaded. Only a strictly newer version is accepted
//! (no rollback), every package is checked against the signed SHA-256, and the
//! new program must start and report the expected version before files are
//! replaced. A node that was running must come back up after the change; if it
//! does not, the previous programs are put back and that version is not tried
//! again. Any failure keeps the installed version.

use crate::{exe_dir, exe_name, loading, node_status, quiet, running_pid, sha256_file, start_miner, start_node_with, stop, Edition, Env, RELEASE_BASE};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use veylon_crypto::agility::{verify_any, AlgId};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const UPDATE_PK_HEX: &str = include_str!("update_pk.hex");
const MANIFEST: &str = "updates.json";
/// Holds the version whose node did not start here.
const FAILED: &str = ".update.failed";
/// Where the update packages of version `v<V>` are published.
const RELEASE_PACKAGES: &str = "https://github.com/aegisai-sol/veylon-site/releases/download/";

#[derive(Clone, Debug)]
pub struct Package {
    pub edition: String,
    pub file: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct Update {
    pub version: String,
    base: String,
    packages: Vec<Package>,
}

/// What was done, so that the caller can restart itself.
#[derive(Debug, Default)]
pub struct Applied {
    pub miner_was_running: bool,
}

fn base_url() -> String {
    // A mirror or a test server may be used: the signature is what is trusted.
    std::env::var("VEYLON_UPDATE_BASE").unwrap_or_else(|_| RELEASE_BASE.into())
}

fn platform() -> &'static str {
    // ARM computers must never install the x86_64 package; until a release lists
    // "linux-aarch64" they simply find no update.
    if cfg!(windows) {
        "windows-x86_64"
    } else if cfg!(target_os = "macos") {
        // no macOS package is published: a Mac must never install a Linux program
        "macos-unlisted"
    } else if cfg!(target_arch = "aarch64") {
        "linux-aarch64"
    } else {
        "linux-x86_64"
    }
}

fn number(v: &str) -> Option<Vec<u64>> {
    let n: Option<Vec<u64>> = v.split('.').map(|p| p.parse().ok()).collect();
    n.filter(|n| n.len() == 3)
}

pub fn newer(candidate: &str, current: &str) -> bool {
    matches!((number(candidate), number(current)), (Some(a), Some(b)) if a > b)
}

fn safe_name(f: &str) -> bool {
    !f.is_empty() && !f.starts_with('.') && f.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Check the signature and read the manifest. `Ok(None)`: nothing newer.
fn read_manifest(data: &[u8], sig_hex: &str, pk_hex: &str, current: &str, base: &str) -> Result<Option<Update>, String> {
    let bad = "The update list has no valid signature. Nothing was changed.";
    let (Ok(pk), Ok(sig)) = (hex::decode(pk_hex.trim()), hex::decode(sig_hex.trim())) else { return Err(bad.into()) };
    let msg = veylon_crypto::hash::hash("veylon.release.file.v1", &[data]);
    if verify_any(&pk, &msg, &sig, |a| a == AlgId::MlDsa65).is_none() {
        return Err(bad.into());
    }
    let v: Value = serde_json::from_slice(data).map_err(|e| format!("bad update list: {e}"))?;
    if v["product"] != "veylon-apps" {
        return Err("The update list is for another product.".into());
    }
    let version = v["version"].as_str().unwrap_or("").to_string();
    if !newer(&version, current) {
        return Ok(None);
    }
    let mut packages = Vec::new();
    for f in v["files"].as_array().into_iter().flatten().filter(|f| f["platform"] == platform()) {
        let text = |k: &str| f[k].as_str().unwrap_or("").to_string();
        let p = Package { edition: text("edition"), file: text("file"), sha256: text("sha256").to_lowercase(), size: f["size"].as_u64().unwrap_or(0) };
        if !safe_name(&p.file) || p.sha256.len() != 64 || p.size == 0 || p.size > 500_000_000 {
            return Err("The update list has a strange entry. Nothing was changed.".into());
        }
        packages.push(p);
    }
    Ok(Some(Update { version, base: base.into(), packages }))
}

/// What the user reads when the update server cannot be reached.
pub const NO_INTERNET: &str = "No internet connection. Check it and try again.";
pub const NO_ANSWER: &str = "The update server did not answer. Check the internet connection and try again.";

/// A plain sentence instead of the library's text for a network that is not there.
fn net_error(e: ureq::Error) -> String {
    use ureq::ErrorKind as K;
    match e.kind() {
        K::Dns => NO_INTERNET.into(),
        K::ConnectionFailed | K::Io | K::ProxyConnect => NO_ANSWER.into(),
        _ => e.to_string(),
    }
}

fn fetch(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    let r = ureq::get(url).set("Cache-Control", "no-cache").timeout(Duration::from_secs(6)).call().map_err(net_error)?;
    let mut out = Vec::new();
    r.into_reader().take(limit).read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Ask the site whether a newer signed version exists.
pub fn check_update() -> Result<Option<Update>, String> {
    cleanup(&exe_dir());
    let base = base_url();
    let data = fetch(&format!("{base}{MANIFEST}"), 100_000)?;
    let sig = fetch(&format!("{base}{MANIFEST}.mldsa65.sig"), 20_000)?;
    let found = read_manifest(&data, &String::from_utf8_lossy(&sig), UPDATE_PK_HEX, APP_VERSION, &base)?;
    Ok(found.filter(|u| !failed_before(&exe_dir(), &u.version)))
}

fn failed_before(dir: &Path, version: &str) -> bool {
    fs::read_to_string(dir.join(FAILED)).is_ok_and(|v| v.trim() == version)
}

/// The flat Windows package (also the one-file installer): `veylon-app` is the window program of
/// the full suite and no edition-named window program lies beside it.
fn flat_layout(dir: &Path) -> bool {
    let app = dir.join(exe_name("veylon-app"));
    app.is_file()
        && dir.join(exe_name("veylon-console")).is_file()
        && ![Edition::Suite, Edition::Node, Edition::Miner, Edition::Wallet].iter().any(|e| dir.join(exe_name(&e.app_file())).is_file())
}

/// Editions whose window program lies in this folder.
fn editions(dir: &Path) -> Vec<&'static str> {
    let found: Vec<&'static str> = [(Edition::Suite, "node-miner"), (Edition::Node, "node"), (Edition::Miner, "miner"), (Edition::Wallet, "wallet")]
        .into_iter()
        .filter(|(e, _)| dir.join(exe_name(&e.app_file())).is_file())
        .map(|(_, n)| n)
        .collect();
    // The one-file installer and the flat zip name the window program `veylon-app`: it is the full suite.
    if found.is_empty() && flat_layout(dir) {
        return vec!["node-miner"];
    }
    // A Linux server has no window program, only the console programs (node, miner, wallet, console):
    // it takes the "node-miner" package, which holds exactly those.
    if found.is_empty() && cfg!(all(unix, not(target_os = "macos"))) && dir.join("veylon-console").is_file() && dir.join("veylon-node").is_file() {
        return vec!["node-miner"];
    }
    found
}

struct Lock(PathBuf);

impl Lock {
    fn take(dir: &Path) -> Result<Lock, String> {
        let path = dir.join(".update.lock");
        let old = fs::metadata(&path).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|d| d > Duration::from_secs(900));
        if old {
            let _ = fs::remove_file(&path);
        }
        fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|_| "Another update is running, or this folder cannot be written.".to_string())?;
        Ok(Lock(path))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Remove programs replaced by an earlier update (in use files stay until later). Never while an
/// update is running: its previous programs are the only way back.
fn cleanup(dir: &Path) {
    if locked(dir) {
        return;
    }
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().contains(".old-") {
            let _ = fs::remove_file(e.path());
        }
    }
}

fn download(url: &str, p: &Package, to: &Path) -> Result<(), String> {
    let resp = ureq::get(url).timeout(Duration::from_secs(900)).call().map_err(net_error)?;
    let mut out = fs::File::create(to).map_err(|e| e.to_string())?;
    std::io::copy(&mut resp.into_reader().take(p.size + 1), &mut out).map_err(|e| e.to_string())?;
    drop(out);
    if sha256_file(to)? != p.sha256 {
        return Err("A package does not match its signed SHA-256. Nothing was changed.".into());
    }
    Ok(())
}

/// The system's own tar reads both .zip (Windows 10 and later) and .tar.gz.
fn extract(archive: &Path, to: &Path) -> Result<(), String> {
    let tar = match std::env::var_os("SystemRoot") {
        Some(root) if cfg!(windows) => PathBuf::from(root).join("System32").join("tar.exe"),
        _ => PathBuf::from("tar"),
    };
    let ok = quiet(tar).arg("-xf").arg(archive).arg("-C").arg(to).status().map_err(|e| format!("cannot unpack: {e}"))?.success();
    ok.then_some(()).ok_or_else(|| "cannot unpack the package".into())
}

fn same_content(a: &Path, b: &Path) -> bool {
    matches!((sha256_file(a), sha256_file(b)), (Ok(x), Ok(y)) if x == y)
}

/// Files that were replaced, with the place where the previous one now lies.
type Replaced = Vec<(PathBuf, Option<PathBuf>)>;

/// Put the previous files back.
fn restore(done: &Replaced) {
    for (dst, old) in done.iter().rev() {
        // Never leave the folder without a program: keep the new one when the previous one is gone.
        if old.as_ref().is_some_and(|o| !o.exists()) {
            continue;
        }
        // A program that has just ended can stay locked for a moment.
        for _ in 0..20 {
            if fs::remove_file(dst).is_ok() || !dst.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if let Some(o) = old {
            let _ = fs::rename(o, dst);
        }
    }
}

/// Put the new files in place. All of them, or none.
fn swap(dir: &Path, files: &BTreeMap<String, PathBuf>) -> Result<Replaced, String> {
    let mut done: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for (name, src) in files {
        let dst = dir.join(name);
        // A program that is running can be renamed, but not overwritten.
        let old = dst.exists().then(|| dir.join(format!("{name}.old-{}", std::process::id())));
        let r = match &old {
            Some(o) => fs::rename(&dst, o),
            None => Ok(()),
        }
        .and_then(|()| {
            done.push((dst.clone(), old.clone()));
            fs::copy(src, &dst).map(|_| ())
        });
        if let Err(e) = r {
            restore(&done);
            return Err(format!("cannot replace {name}: {e}. The old version stays."));
        }
    }
    Ok(done)
}

/// The restarted node has to answer and still be there a few seconds later. A node that says it is
/// still reading its stored chain is alive. A busy node may miss a reading: only silence for the
/// whole limit, counted from its last answer, or a process that ended means it did not start.
fn node_healthy(env: &Env) -> bool {
    let limit: u64 = std::env::var("VEYLON_UPDATE_HEALTH_S").ok().and_then(|v| v.parse().ok()).unwrap_or(180);
    let lock = exe_dir().join(".update.lock");
    let read = || {
        // a long start must not make the update lock look abandoned
        let _ = fs::write(&lock, b"");
        node_status(env)
    };
    healthy(Duration::from_secs(limit), Duration::from_secs(5), Duration::from_millis(500), read, || running_pid(env, "node").is_some())
}

/// `limit`: longest silence; four times as long in all for a node that keeps loading.
fn healthy(limit: Duration, confirm: Duration, pause: Duration, mut read: impl FnMut() -> Option<serde_json::Value>, running: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    let grace = confirm.min(Duration::from_secs(3));
    let mut answered: Option<Instant> = None;
    loop {
        if let Some(s) = read() {
            answered = Some(Instant::now());
            if loading(&s).is_none() {
                std::thread::sleep(confirm);
                if read().is_some() {
                    return true;
                }
            }
        }
        if start.elapsed() > grace && !running() {
            return false;
        }
        if answered.unwrap_or(start).elapsed() >= limit {
            return false;
        }
        if start.elapsed() >= limit.saturating_mul(4) {
            return answered.is_some();
        }
        std::thread::sleep(pause);
    }
}

fn locked(dir: &Path) -> bool {
    let age = fs::metadata(dir.join(".update.lock")).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    age.is_some_and(|d| d <= Duration::from_secs(900))
}

/// Whether an update is replacing programs right now.
pub fn update_running() -> bool {
    locked(&exe_dir())
}

/// Version of the programs on disk, when newer than the one running now.
pub fn newer_installed() -> Option<String> {
    let console = exe_dir().join(exe_name("veylon-console"));
    if update_running() || !console.is_file() {
        return None;
    }
    let out = quiet(console).arg("version").output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).split_whitespace().last()?.to_string();
    newer(&v, APP_VERSION).then_some(v)
}

/// Seconds between update checks of a running installation.
pub fn update_interval() -> u64 {
    std::env::var("VEYLON_UPDATE_INTERVAL_S").ok().and_then(|v| v.parse().ok()).unwrap_or(1800).max(10)
}

/// Sign of life of the background updater; at most one runs per installation folder.
pub fn watch_beat(env: &Env) -> PathBuf {
    env.logs().join("updater.alive")
}

/// Start the background updater (`veylon-console update-watch`), so that an installation that is
/// never restarted still receives signed versions.
pub fn spawn_watch(env: &Env) {
    let console = exe_dir().join(exe_name("veylon-console"));
    if !env.load_settings().auto_update || !console.is_file() {
        return;
    }
    let beat = watch_beat(env);
    let alive = fs::metadata(&beat).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|d| d < Duration::from_secs(60));
    // an updater busy installing does not refresh its sign of life; a second one must not start
    if alive || update_running() || fs::create_dir_all(env.logs()).is_err() || fs::write(&beat, APP_VERSION).is_err() {
        return;
    }
    let log = env.log_file("updater");
    let append = fs::metadata(&log).map(|m| m.len() < 1024 * 1024).unwrap_or(false);
    let Ok(out) = fs::OpenOptions::new().create(true).write(true).append(append).truncate(!append).open(log) else { return };
    let Ok(err) = out.try_clone() else { return };
    let mut c = quiet(console);
    c.arg("update-watch").env("VEYLON_NETWORK", &env.network).env("VEYLON_DATA", &env.data).env("VEYLON_RPC", &env.rpc);
    match c.stdin(std::process::Stdio::null()).stdout(out).stderr(err).spawn() {
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        Err(_) => {
            let _ = fs::remove_file(beat);
        }
    }
}

/// Download, verify and install `u` over the programs in this folder, and
/// restart the node if it was running. `Ok(None)`: this folder has no app.
pub fn apply_update(env: &Env, u: &Update) -> Result<Option<Applied>, String> {
    let dir = exe_dir();
    let editions = editions(&dir);
    if editions.is_empty() {
        return Ok(None);
    }
    let _lock = Lock::take(&dir)?;
    let work = dir.join(".update");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let result = (|| {
        let mut files = BTreeMap::new();
        for edition in editions {
            let p = u.packages.iter().find(|p| p.edition == edition).ok_or("The new version has no package for this app yet.")?;
            let archive = work.join(&p.file);
            // The big packages lie in the GitHub Release of that version, the signed list on the site.
            // A mirror or test server (VEYLON_UPDATE_BASE) serves both from its own folder. The
            // SHA-256 in the signed list decides what is accepted, wherever the file came from.
            let own = format!("{}{}", u.base, p.file);
            if std::env::var_os("VEYLON_UPDATE_BASE").is_some() {
                download(&own, p, &archive)?;
            } else {
                let release = format!("{RELEASE_PACKAGES}v{}/{}", u.version, p.file);
                download(&release, p, &archive).or_else(|_| download(&own, p, &archive))?;
            }
            let out = work.join(edition);
            fs::create_dir_all(&out).map_err(|e| e.to_string())?;
            extract(&archive, &out)?;
            let folder = p.file.trim_end_matches(".zip").trim_end_matches(".tar.gz");
            for e in fs::read_dir(out.join(folder)).map_err(|e| format!("unexpected package layout: {e}"))?.flatten() {
                if e.path().is_file() {
                    files.insert(e.file_name().to_string_lossy().to_string(), e.path());
                }
            }
        }
        // Flat folder: the window program keeps its name `veylon-app`; the installer helpers stay out.
        if flat_layout(&dir) {
            if let Some(window) = files.remove(&exe_name(&Edition::Suite.app_file())) {
                files.insert(exe_name("veylon-app"), window);
            }
            files.remove("README.txt");
            files.remove("Install.cmd");
        }
        // The new program must run here and be the version that was announced.
        let console = files.get(&exe_name("veylon-console")).ok_or("The package has no console program.")?;
        let out = quiet(console).arg("version").output().map_err(|e| format!("the new version does not start: {e}"))?;
        if String::from_utf8_lossy(&out.stdout).split_whitespace().last() != Some(u.version.as_str()) {
            return Err("The new version does not start as announced. The old version stays.".to_string());
        }
        if let Some(node) = files.get(&exe_name("veylon-node")) {
            if !quiet(node).arg("--version").output().is_ok_and(|o| o.status.success()) {
                return Err("The new node does not start. The old version stays.".to_string());
            }
        }
        files.retain(|name, src| !same_content(src, &dir.join(name)));
        let changes = |what: &str| files.contains_key(&exe_name(what));
        let mining = running_pid(env, "miner").is_some();
        let node = changes("veylon-node") && running_pid(env, "node").is_some();
        let settings = env.load_settings();
        // A new node or miner stops mining for a moment; the caller starts it again.
        let miner = mining && (node || changes("veylon-miner"));
        if miner {
            stop(env, "miner");
        }
        if node {
            stop(env, "node");
            std::thread::sleep(Duration::from_millis(800));
        }
        let swapped = swap(&dir, &files).and_then(|replaced| {
            if !node || (start_node_with(env, &settings).is_ok() && node_healthy(&env.host())) {
                return Ok(());
            }
            stop(env, "node");
            std::thread::sleep(Duration::from_millis(800));
            restore(&replaced);
            let _ = fs::write(dir.join(FAILED), &u.version);
            Err(format!("the node of version {} did not start here. The previous version is back.", u.version))
        });
        // The node runs again, with the new programs or with the previous ones.
        if node {
            let _ = start_node_with(env, &settings);
        }
        if let Err(e) = swapped {
            // The old programs are back: mining goes on as before.
            if miner {
                for _ in 0..30 {
                    if !settings.pool.trim().is_empty() || node_status(env).is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                let _ = start_miner(env, &settings);
            }
            return Err(e);
        }
        Ok(Some(Applied { miner_was_running: miner }))
    })();
    let _ = fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_crypto::mldsa::SigningKey;

    fn signed(k: &SigningKey, data: &[u8]) -> String {
        hex::encode(k.sign(&veylon_crypto::hash::hash("veylon.release.file.v1", &[data])))
    }

    fn manifest(version: &str, file: &str) -> Vec<u8> {
        format!(r#"{{"product":"veylon-apps","version":"{version}","files":[{{"platform":"{}","edition":"node","file":"{file}","sha256":"{}","size":5}}]}}"#, platform(), "a".repeat(64)).into_bytes()
    }

    #[test]
    fn only_newer_versions() {
        assert!(newer("2.3.0", "2.2.0") && newer("2.10.0", "2.9.9"));
        for v in ["2.2.0", "2.1.9", "1.9.9", "", "2.3", "x.y.z"] {
            assert!(!newer(v, "2.2.0"), "{v}");
        }
    }

    #[test]
    fn manifest_needs_the_right_signature() {
        let (k, other) = (SigningKey::from_seed(&[7; 32]), SigningKey::from_seed(&[8; 32]));
        let pk = hex::encode(k.public_key());
        let m = manifest("9.0.0", "veylon-node-9.0.0.zip");
        let read = |data: &[u8], sig: &str| read_manifest(data, sig, &pk, "2.3.0", "x/");
        assert_eq!(read(&m, &signed(&k, &m)).unwrap().unwrap().version, "9.0.0");
        assert!(read(&m, &signed(&other, &m)).is_err(), "other key");
        assert!(read(&manifest("9.0.1", "veylon-node-9.0.0.zip"), &signed(&k, &m)).is_err(), "changed list");
        assert!(read(&m, "").is_err() && read(&m, "zz").is_err());
        // A real old list, correctly signed, cannot bring an old version back.
        let old = manifest("2.2.0", "veylon-node-2.2.0.zip");
        assert!(read(&old, &signed(&k, &old)).unwrap().is_none());
        let path = manifest("9.0.0", "../evil.zip");
        assert!(read(&path, &signed(&k, &path)).is_err());
    }

    #[test]
    fn built_in_key_is_well_formed() {
        assert_eq!(hex::decode(UPDATE_PK_HEX.trim()).unwrap().len(), veylon_crypto::mldsa::PK_LEN);
    }

    #[test]
    fn a_busy_node_is_not_dead_and_a_silent_one_is() {
        let ms = Duration::from_millis;
        let ready = serde_json::json!({"height": 1});
        let loading = serde_json::json!({"loading": true, "loading_percent": 100});
        // loads for longer than the silence limit, misses readings, then answers
        let mut n = 0;
        let read = || {
            n += 1;
            match n {
                1..=30 => Some(loading.clone()),
                31..=35 => None,
                _ => Some(ready.clone()),
            }
        };
        assert!(healthy(ms(200), ms(1), ms(10), read, || true));
        // never answers
        assert!(!healthy(ms(100), ms(1), ms(10), || None, || true));
        // process ended
        assert!(!healthy(ms(5000), ms(1), ms(10), || None, || false));
    }

    #[test]
    fn previous_programs_survive_a_second_updater() {
        let dir = std::env::temp_dir().join(format!("veylon-restore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (new, old) = (dir.join("veylon-node"), dir.join("veylon-node.old-1"));
        fs::write(&new, "new").unwrap();
        fs::write(&old, "old").unwrap();
        // while an update holds the lock, nothing is cleaned away
        fs::write(dir.join(".update.lock"), "").unwrap();
        cleanup(&dir);
        assert!(old.exists());
        // if the previous program is gone anyway, the rollback keeps the new one
        fs::remove_file(&old).unwrap();
        restore(&vec![(new.clone(), Some(old.clone()))]);
        assert_eq!(fs::read_to_string(&new).unwrap(), "new");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swap_replaces_all_or_nothing() {
        let d = std::env::temp_dir().join(format!("veylon-swap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a"), "old-a").unwrap();
        fs::write(d.join("new"), "new").unwrap();
        let mut files = BTreeMap::from([("a".to_string(), d.join("new")), ("b".to_string(), d.join("missing"))]);
        assert!(swap(&d, &files).is_err());
        assert_eq!(fs::read_to_string(d.join("a")).unwrap(), "old-a");
        assert!(!d.join("b").exists());
        files.remove("b");
        let replaced = swap(&d, &files).unwrap();
        assert_eq!(fs::read_to_string(d.join("a")).unwrap(), "new");
        restore(&replaced);
        assert_eq!(fs::read_to_string(d.join("a")).unwrap(), "old-a");
        swap(&d, &files).unwrap();
        fs::write(d.join(FAILED), "9.0.0\n").unwrap();
        assert!(failed_before(&d, "9.0.0") && !failed_before(&d, "9.0.1"));
        fs::remove_file(d.join(FAILED)).unwrap();
        cleanup(&d);
        assert_eq!(fs::read_dir(&d).unwrap().count(), 2);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_mac_never_gets_a_linux_package() {
        if cfg!(target_os = "macos") {
            assert_eq!(platform(), "macos-unlisted");
        }
        assert_ne!(platform(), "");
    }

    #[test]
    fn the_flat_package_and_the_one_file_installer_get_updates() {
        let dir = std::env::temp_dir().join(format!("veylon-flat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(!flat_layout(&dir), "empty folder");
        fs::write(dir.join(exe_name("veylon-app")), "x").unwrap();
        assert!(!flat_layout(&dir), "window program alone");
        fs::write(dir.join(exe_name("veylon-console")), "x").unwrap();
        assert!(flat_layout(&dir) && editions(&dir) == vec!["node-miner"]);
        // an edition-named window program means a normal install, not the flat one
        fs::write(dir.join(exe_name("Veylon-Node-Miner")), "x").unwrap();
        assert!(!flat_layout(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_headless_linux_server_takes_the_node_miner_package() {
        let dir = std::env::temp_dir().join(format!("veylon-editions-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(editions(&dir).is_empty(), "empty folder");
        fs::write(dir.join("veylon-console"), "x").unwrap();
        assert!(editions(&dir).is_empty(), "console alone");
        fs::write(dir.join("veylon-node"), "x").unwrap();
        assert_eq!(editions(&dir), vec!["node-miner"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
