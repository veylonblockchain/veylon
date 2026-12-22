//! Managed Tor onion service: lets a node behind any router, NAT or office firewall be reached
//! from outside, with no port opened on the router.
//!
//! It starts only after the operator said yes to the public door (and did not say no to Tor).
//! What it does, and nothing more:
//!   * runs the `tor` program that ships with Veylon (or `VEYLON_TOR`) as a child of the node,
//!   * publishes ONE hidden service whose single port maps to this node's peer-only port
//!     (wallet, RPC and admin ports are never mapped),
//!   * keeps the onion key in `<data>/tor/hs`, so the address is the same after a restart,
//!   * gives the node a local SOCKS port that is used for `.onion` hosts only.
//! Tor exits when the node exits (it watches the node's process id) and when the operator turns the
//! public door off (the handle is dropped).
use crate::engine::log;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub struct Onion {
    child: Child,
    /// `abc...xyz.onion` (no scheme, no port)
    pub host: String,
    /// local SOCKS5 of this Tor, `127.0.0.1:port`
    pub socks: String,
}

impl Onion {
    /// The address other nodes can dial. The hidden service listens on port 80.
    pub fn address(&self) -> String {
        format!("ws://{}/p2p/ws", self.host)
    }
}

impl Drop for Onion {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

static RUNNING: OnceLock<Mutex<Option<Onion>>> = OnceLock::new();
static STARTING: AtomicBool = AtomicBool::new(false);

fn slot() -> &'static Mutex<Option<Onion>> {
    RUNNING.get_or_init(|| Mutex::new(None))
}

/// The onion address of this node while Tor runs.
pub fn current() -> Option<String> {
    slot().lock().unwrap().as_ref().map(|o| o.address())
}

/// Stop Tor and forget the address (public door turned off).
pub fn stop() {
    *slot().lock().unwrap() = None;
}

/// Where the Tor program is: `VEYLON_TOR`, next to the node (`tor/tor.exe`, `tor.exe`, `../seed/bin`), or on PATH.
pub fn find_tor() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("VEYLON_TOR") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    let names: &[&str] = if cfg!(windows) { &["tor.exe"] } else { &["tor"] };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for n in names {
                for c in [dir.join("tor").join(n), dir.join(n), dir.join("..").join("seed").join("bin").join(n), dir.join("..").join("tor").join(n)] {
                    if c.is_file() {
                        return Some(c);
                    }
                }
            }
        }
    }
    let sep = if cfg!(windows) { ';' } else { ':' };
    std::env::var("PATH").ok().and_then(|path| path.split(sep).flat_map(|d| names.iter().map(move |n| Path::new(d).join(n))).find(|c| c.is_file()))
}

fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(l.local_addr().map_err(|e| e.to_string())?.port())
}

/// torrc for one hidden service: `onion_port` -> 127.0.0.1:`p2p_port`, nothing else.
pub fn torrc(tor_dir: &Path, p2p_port: u16, socks_port: u16, owner_pid: u32) -> String {
    let p = |x: &Path| x.display().to_string().replace('\\', "/");
    format!(
        "DataDirectory {data}\nSocksPort 127.0.0.1:{socks}\nControlPort 0\nClientOnly 1\nAvoidDiskWrites 1\nSafeLogging 1\nLog notice stdout\n__OwningControllerProcess {pid}\nHiddenServiceDir {hs}\nHiddenServiceVersion 3\nHiddenServicePort 80 127.0.0.1:{p2p}\n",
        data = p(&tor_dir.join("data")),
        socks = socks_port,
        pid = owner_pid,
        hs = p(&tor_dir.join("hs")),
        p2p = p2p_port,
    )
}

/// Start Tor and wait until the onion service is published. Blocks for up to `wait`.
pub fn start(data_dir: &Path, p2p_port: u16, name: &str, wait: Duration) -> Result<Onion, String> {
    let tor = find_tor().ok_or("Tor was not found next to the node (install the Tor package of Veylon, or set VEYLON_TOR)")?;
    // Tor must get absolute paths: the node's folder may be relative to where the node was started
    let data_dir = if data_dir.is_absolute() { data_dir.to_path_buf() } else { std::env::current_dir().map_err(|e| e.to_string())?.join(data_dir) };
    let tor_dir = data_dir.join("tor");
    let hs = tor_dir.join("hs");
    std::fs::create_dir_all(&hs).map_err(|e| format!("{}: {e}", hs.display()))?;
    std::fs::create_dir_all(tor_dir.join("data")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in [&tor_dir, &hs, &tor_dir.join("data")] {
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
    }
    let socks_port = free_port()?;
    let rc = tor_dir.join("torrc");
    std::fs::write(&rc, torrc(&tor_dir, p2p_port, socks_port, std::process::id())).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(&tor);
    cmd.arg("-f").arg(&rc).arg("--ignore-missing-torrc").stdout(Stdio::piped()).stderr(Stdio::null()).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn().map_err(|e| format!("{}: {e}", tor.display()))?;
    let done = Arc::new(AtomicBool::new(false));
    let last = Arc::new(Mutex::new(String::new()));
    if let Some(out) = child.stdout.take() {
        let (done, last, name) = (done.clone(), last.clone(), name.to_string());
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if line.contains("Bootstrapped 100%") {
                    done.store(true, Ordering::SeqCst);
                    log(&name, "Tor: connected to the Tor network");
                } else if line.contains("[err]") || line.contains("[warn]") {
                    *last.lock().unwrap() = line.chars().take(200).collect();
                }
            }
        });
    }
    let t = Instant::now();
    let hostname = hs.join("hostname");
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            return Err(format!("Tor stopped ({st}); {}", last.lock().unwrap()));
        }
        if done.load(Ordering::SeqCst) {
            if let Ok(h) = std::fs::read_to_string(&hostname) {
                let host = h.trim().to_string();
                if host.ends_with(".onion") {
                    let socks = format!("127.0.0.1:{socks_port}");
                    return Ok(Onion { child, host, socks });
                }
            }
        }
        if t.elapsed() > wait {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("Tor did not finish starting in {} s; {}", wait.as_secs(), last.lock().unwrap()));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Start Tor once, keep it alive in this module, and tell the caller its address.
/// Safe to call again: a second call while one runs (or starts) returns the same answer.
pub fn ensure(data_dir: &Path, p2p_port: u16, name: &str) -> Result<String, String> {
    if let Some(a) = current() {
        return Ok(a);
    }
    if STARTING.swap(true, Ordering::SeqCst) {
        return Err("Tor is still starting".into());
    }
    let r = start(data_dir, p2p_port, name, Duration::from_secs(240));
    STARTING.store(false, Ordering::SeqCst);
    let o = r?;
    let _ = veylon_net::proxy::set_onion(&o.socks);
    let a = o.address();
    *slot().lock().unwrap() = Some(o);
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn torrc_maps_one_port_only() {
        let rc = torrc(Path::new("/d/tor"), 19546, 9150, 42);
        let maps: Vec<&str> = rc.lines().filter(|l| l.starts_with("HiddenServicePort")).collect();
        assert_eq!(maps, ["HiddenServicePort 80 127.0.0.1:19546"]);
        assert!(rc.contains("HiddenServiceVersion 3"));
        assert!(rc.contains("__OwningControllerProcess 42"));
        assert!(rc.contains("ControlPort 0"));
        // never the RPC / wallet port
        assert!(!rc.contains("8545") && !rc.contains("9545"));
    }
}
