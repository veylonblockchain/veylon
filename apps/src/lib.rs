//! Shared engine for the Veylon GUI and console apps.
//! It drives the released veylon-node / veylon-miner / veylon-wallet programs
//! as separate processes; consensus code is not touched.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod data;
pub use data::*;
mod protect;
pub use protect::*;
mod update;
pub use update::*;

pub const MAINNET_GENESIS: &str = "0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0";
pub const SEEDS: [&str; 1] = ["https://veylon-gcp.fthelper.app"];
/// Public nodes of the test network (coins there have no value).
/// Every node carries the test network next to mainnet and serves it under `/testnet`.
pub const TEST_SEEDS: [&str; 1] = ["https://veylon-gcp.fthelper.app/testnet"];
pub const MAINNET: &str = "mainnet";
pub const TESTNET: &str = "testnet-v3";
/// Where a mainnet node keeps the test chain it carries.
const CARRIED: &str = "chain-testnet-v3";
/// Full mining needs the 2 GiB dataset plus the cache.
pub const FULL_MINE_BYTES: u64 = 2_600 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Edition {
    Suite,
    Node,
    Miner,
    Wallet,
}

impl Edition {
    pub fn from_name(name: &str) -> Edition {
        let n = name.to_lowercase();
        let (node, miner) = (n.contains("node"), n.contains("miner"));
        if n.contains("wallet") {
            Edition::Wallet
        } else if node && !miner {
            Edition::Node
        } else if miner && !node {
            Edition::Miner
        } else {
            Edition::Suite
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Edition::Suite => "Veylon Node + Miner",
            Edition::Node => "Veylon Node",
            Edition::Miner => "Veylon Miner",
            Edition::Wallet => "Veylon Wallet",
        }
    }
    /// File name of the window program. Windows (and macOS) ignore letter case, so "Veylon-Node"
    /// would be the same file as the node itself ("veylon-node"): single editions get "-App".
    pub fn app_file(self) -> String {
        match self {
            Edition::Suite => self.slug().into(),
            _ => format!("{}-App", self.slug()),
        }
    }
    pub fn slug(self) -> &'static str {
        match self {
            Edition::Suite => "Veylon-Node-Miner",
            Edition::Node => "Veylon-Node",
            Edition::Miner => "Veylon-Miner",
            Edition::Wallet => "Veylon-Wallet",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
pub enum Storage {
    Full,
    /// Keeps all headers and the last 2048 blocks. Can mine.
    #[default]
    Pruned,
    /// Headers only. Cannot mine.
    Light,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
pub enum MineMem {
    #[default]
    Auto,
    Fast,
    Light,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub bulgarian: bool,
    pub storage: Storage,
    pub threads: u32,
    pub cpu_percent: u32,
    pub mine_mem: MineMem,
    pub address: String,
    /// The user's wallet opened last. It is opened again at every start; empty = none yet.
    pub wallet_file: String,
    /// Address of that wallet. Rewards that went to it follow when another wallet takes its place.
    pub own_address: String,
    /// The user agreed that rewards go to the key the node made by itself.
    pub node_key_ok: bool,
    /// Empty = solo mining on the local node.
    pub pool: String,
    /// Key of a private pool (from an invite). Empty for the public pool. Passed to the miner by environment, never on the command line.
    #[serde(default)]
    pub pool_key: String,
    pub keep_running: bool,
    /// Persistent preference: keep the local node active in the background when the desktop window closes.
    #[serde(default = "default_true")]
    pub keep_node_running_in_background: bool,
    /// Persistent preference: minimize to background/tray on window close on desktop platforms.
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    pub autostart_mine: bool,
    /// Light colour theme instead of the brand dark one.
    pub light: bool,
    /// Install newer signed versions at start and restart.
    pub auto_update: bool,
    /// Version whose "what was fixed" note the user has seen.
    pub seen_notes: String,
    /// First-run answer: become a public gate. None = not asked yet. Ports never open without Some(true).
    pub become_gate: Option<bool>,
    /// Show dots instead of the wallet amount (someone may be looking).
    pub hide_balance: bool,
    /// Merge many small coins into few big ones quietly in the background (one small fee per merge),
    /// so that any amount can be sent at once. Only for wallets with a password.
    pub auto_merge: bool,
    /// Address book: (label, short name or address). Kept on this computer only.
    pub contacts: Vec<(String, String)>,
    /// The last five recipients that were paid (short name or address), newest first.
    pub recent_to: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            bulgarian: false,
            storage: Storage::Pruned,
            threads: (cores() / 2).max(1),
            cpu_percent: 100,
            mine_mem: MineMem::Auto,
            address: String::new(),
            wallet_file: String::new(),
            own_address: String::new(),
            node_key_ok: false,
            pool: String::new(),
            pool_key: String::new(),
            keep_running: true,
            keep_node_running_in_background: true,
            minimize_to_tray: true,
            autostart_mine: false,
            light: false,
            auto_update: true,
            seen_notes: String::new(),
            become_gate: None,
            hide_balance: false,
            auto_merge: true,
            contacts: Vec::new(),
            recent_to: Vec::new(),
        }
    }
}

pub fn cores() -> u32 {
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1)
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default())
}

/// Folder with the program files (node, miner, wallet and these apps).
pub fn exe_dir() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_else(|| PathBuf::from("."))
}

/// The folder that is used when the user does not choose another one.
pub fn default_install_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("Veylon").join("app")
    } else {
        home().join(".veylon").join("app")
    }
}

/// The install folder: the one the setup wizard wrote down (`install-dir` in the Veylon data folder),
/// else the default. VEYLON_INSTALL_DIR overrides both (tests).
pub fn install_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("VEYLON_INSTALL_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    if let Ok(t) = fs::read_to_string(veylon_home().join("install-dir")) {
        let p = PathBuf::from(t.trim());
        if !t.trim().is_empty() && p.is_absolute() {
            return p;
        }
    }
    default_install_dir()
}

/// Remember the folder the user chose in the setup wizard (the default folder needs no note).
pub fn set_install_dir(dir: &Path) -> Result<(), String> {
    let note = veylon_home().join("install-dir");
    if fs::canonicalize(dir).ok() == fs::canonicalize(default_install_dir()).ok() || dir == default_install_dir() {
        let _ = fs::remove_file(note);
        return Ok(());
    }
    fs::create_dir_all(veylon_home()).map_err(|e| e.to_string())?;
    fs::write(note, dir.to_string_lossy().as_bytes()).map_err(|e| e.to_string())
}

/// The Veylon icon, to be written next to the programs.
pub fn app_icon_png() -> &'static [u8] {
    APP_ICON_PNG
}

/// Windows: show the Veylon folder in "Apps & features" so it can be removed like any other program.
pub fn register_uninstall(dir: &Path, version: &str) -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(());
    }
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Veylon";
    let console = dir.join(exe_name("veylon-console"));
    let app = dir.join(exe_name("veylon-app"));
    let uninstall = format!("\"{}\" uninstall", console.display());
    let size = fs::read_dir(dir).map(|d| d.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum::<u64>() / 1024).unwrap_or(0);
    let entries: [(&str, &str, String); 7] = [
        ("DisplayName", "REG_SZ", "Veylon".into()),
        ("DisplayVersion", "REG_SZ", version.into()),
        ("Publisher", "REG_SZ", "Veylon".into()),
        ("InstallLocation", "REG_SZ", dir.display().to_string()),
        ("DisplayIcon", "REG_SZ", app.display().to_string()),
        ("UninstallString", "REG_SZ", uninstall),
        ("EstimatedSize", "REG_DWORD", size.to_string()),
    ];
    for (name, kind, value) in entries {
        let ok = quiet("reg.exe").args(["add", key, "/v", name, "/t", kind, "/d", &value, "/f"]).output().map(|o| o.status.success()).unwrap_or(false);
        if !ok {
            return Err(format!("could not write the Apps & features entry ({name})"));
        }
    }
    for flag in ["NoModify", "NoRepair"] {
        let _ = quiet("reg.exe").args(["add", key, "/v", flag, "/t", "REG_DWORD", "/d", "1", "/f"]).output();
    }
    Ok(())
}

/// Windows: make `veylon-console` and `veylon-wallet` work in every new terminal (add or remove the folder in the user PATH).
pub fn set_user_path(dir: &Path, add: bool) {
    if !cfg!(windows) {
        return;
    }
    let script = "$d=$env:VEY_DST; $u=[Environment]::GetEnvironmentVariable('Path','User'); if(-not $u){$u=''}; $parts=@($u -split ';' | Where-Object { $_ -and ($_ -ne $d) }); if($env:VEY_ADD -eq '1'){ $parts += $d }; [Environment]::SetEnvironmentVariable('Path',($parts -join ';'),'User')";
    let _ = quiet("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]).env("VEY_DST", dir).env("VEY_ADD", if add { "1" } else { "0" }).output();
}

/// Windows: create or remove the "Veylon" shortcuts. VEYLON_SHORTCUT_DIR (tests only) replaces the real places.
pub fn set_shortcuts(app: &Path, desktop: bool, start_menu: bool, remove: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(());
    }
    let script = "$e=$env:VEY_EXE; $w=Split-Path $e; $sh=New-Object -ComObject WScript.Shell; \
        $places=@(); if($env:VEYLON_SHORTCUT_DIR){ $places=@($env:VEYLON_SHORTCUT_DIR) } else { if($env:VEY_DESK -eq '1'){ $places+=[Environment]::GetFolderPath('Desktop') }; if($env:VEY_MENU -eq '1'){ $places+=[Environment]::GetFolderPath('Programs') } }; \
        foreach($d in $places){ $f=Join-Path $d 'Veylon.lnk'; if($env:VEY_REMOVE -eq '1'){ if(Test-Path $f){ Remove-Item $f -Force } } else { $l=$sh.CreateShortcut($f); $l.TargetPath=$e; $l.WorkingDirectory=$w; $l.IconLocation=$e+',0'; $l.Description='Veylon wallet, node and miner'; $l.Save() } }";
    let b = |v: bool| if v { "1" } else { "0" };
    let out = quiet("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("VEY_EXE", app)
        .env("VEY_DESK", b(desktop))
        .env("VEY_MENU", b(start_menu))
        .env("VEY_REMOVE", b(remove))
        .output()
        .map_err(|e| e.to_string())?;
    out.status.success().then_some(()).ok_or_else(|| String::from_utf8_lossy(&out.stderr).trim().to_string())
}

/// Remove Veylon from this computer: close the programs, take away the shortcuts, the sign-in start, the PATH entry
/// and the "Apps & features" entry, then delete the program folder. The wallet and the chain data are kept.
pub fn uninstall() -> Result<PathBuf, String> {
    let dir = exe_dir();
    let here = dir.join(exe_name("veylon-console"));
    if !here.is_file() || !dir.join(exe_name("veylon-node")).is_file() {
        return Err("this is not a Veylon program folder".into());
    }
    let console = here;
    let _ = quiet(&console).arg("stop").output();
    if cfg!(windows) {
        let me = std::process::id().to_string();
        let kill = "$d=$env:VEY_DST; $me=[int]$env:VEY_ME; Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'veylon-*' -and $_.Id -ne $me -and $_.Path -and $_.Path.StartsWith($d, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { try { $_.Kill(); $_.WaitForExit(8000) | Out-Null } catch {} }";
        let _ = quiet("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", kill]).env("VEY_DST", &dir).env("VEY_ME", me).output();
    }
    let system = std::env::var_os("VEYLON_SETUP_NO_SYSTEM").is_none();
    if system {
        let _ = set_autostart(false);
        set_user_path(&dir, false);
        if cfg!(windows) {
            let _ = quiet("reg.exe").args(["delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Veylon", "/f"]).output();
        }
    }
    let _ = set_shortcuts(&dir.join(exe_name("veylon-app")), true, true, true);
    let _ = fs::remove_file(veylon_home().join("install-dir"));
    // the running console cannot delete itself: a small helper waits a moment and removes the folder
    if cfg!(windows) {
        // raw argument: Rust would escape the inner quotes and cmd.exe would reject the line
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let line = format!("/C \"ping -n 4 127.0.0.1 >nul & rmdir /s /q \"{}\"\"", dir.display());
            let _ = quiet("cmd.exe").raw_arg(line).spawn();
        }
    } else {
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(dir)
}

#[derive(Clone)]
pub struct Env {
    pub data: PathBuf,
    pub rpc: String,
    /// "mainnet" unless overridden for local tests.
    pub network: String,
    pub bin: PathBuf,
}

/// Folder that holds both networks.
pub(crate) fn veylon_home() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("Veylon")
    } else {
        home().join(".veylon")
    }
}

/// The network chosen in the app or with `veylon-console network`.
pub fn saved_network() -> &'static str {
    match fs::read_to_string(veylon_home().join("network")) {
        Ok(t) if t.trim().starts_with("testnet") => TESTNET,
        _ => MAINNET,
    }
}

pub fn save_network(network: &str) -> Result<(), String> {
    let dir = veylon_home();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("network"), network).map_err(|e| e.to_string())
}

impl Env {
    /// Mainnet and testnet have separate folders, ports, wallets and settings,
    /// so test coins and real coins can never be mixed up.
    pub fn for_network(network: &str) -> Env {
        let own_test_chain = std::env::var_os("VEYLON_GENESIS_FILE").is_some();
        let (network, data, rpc) = if network == TESTNET && own_test_chain {
            (TESTNET, veylon_home().join("testnet").join("node"), "127.0.0.1:8545")
        } else if network == TESTNET {
            // the test chain the mainnet node runs next to itself, on its port + 10000
            (TESTNET, veylon_home().join(MAINNET).join(CARRIED), "127.0.0.1:19545")
        } else {
            (MAINNET, veylon_home().join(MAINNET), "127.0.0.1:9545")
        };
        let exe = exe_dir();
        let bin = [std::env::var_os("VEYLON_BIN").map(PathBuf::from), Some(exe.clone()), Some(exe.join("bin"))]
            .into_iter()
            .flatten()
            .find(|d| d.join(exe_name("veylon-node")).exists() || d.join(exe_name("veylon-wallet")).exists() || d.join(exe_name("veylon-miner")).exists())
            .unwrap_or(exe);
        Env { data, rpc: rpc.into(), network: network.into(), bin }
    }
    pub fn detect() -> Env {
        let mut chosen = std::env::var("VEYLON_NETWORK").unwrap_or_else(|_| saved_network().into());
        if chosen.starts_with("testnet") {
            chosen = TESTNET.into();
        }
        let mut env = Env::for_network(&chosen);
        env.network = chosen;
        if let Some(d) = std::env::var_os("VEYLON_DATA") {
            env.data = d.into();
        }
        if let Ok(r) = std::env::var("VEYLON_RPC") {
            env.rpc = r;
        }
        env
    }
    /// The test chain has no node of its own: the mainnet node carries it.
    pub fn carried(&self) -> bool {
        self.data == veylon_home().join(MAINNET).join(CARRIED)
    }
    /// The node program behind this network.
    pub fn host(&self) -> Env {
        if !self.carried() {
            return self.clone();
        }
        let mut host = Env::for_network(MAINNET);
        host.bin = self.bin.clone();
        host
    }
    /// Where the settings, history and the user's wallet of this network are kept.
    pub fn folder(&self) -> PathBuf {
        if self.carried() {
            veylon_home().join("testnet")
        } else {
            self.data.parent().unwrap_or(&self.data).to_path_buf()
        }
    }
    /// Public nodes of this network. Local test chains have none.
    pub fn seeds(&self) -> Vec<String> {
        if let Ok(s) = std::env::var("VEYLON_SEEDS") {
            return s.split(',').map(str::to_string).collect();
        }
        let list: &[&str] = if self.mainnet() {
            &SEEDS
        } else if std::env::var_os("VEYLON_GENESIS_FILE").is_none() {
            &TEST_SEEDS
        } else {
            &[]
        };
        list.iter().map(|s| s.to_string()).collect()
    }
    pub fn mainnet(&self) -> bool {
        self.network == "mainnet"
    }
    pub fn address_prefix(&self) -> &'static str {
        if self.mainnet() {
            "vey1"
        } else {
            "veyt1"
        }
    }
    pub fn program(&self, name: &str) -> PathBuf {
        self.bin.join(exe_name(name))
    }
    pub fn logs(&self) -> PathBuf {
        self.data.join("logs")
    }
    pub fn log_file(&self, what: &str) -> PathBuf {
        if what == "node" && self.carried() {
            return self.data.join("companion.log");
        }
        self.logs().join(format!("{what}.log"))
    }
    fn pid_file(&self, what: &str) -> PathBuf {
        if what == "node" && self.carried() {
            return self.host().pid_file(what);
        }
        self.logs().join(format!("{what}.pid"))
    }
    fn settings_file(&self) -> PathBuf {
        self.folder().join("desktop.json")
    }
    /// False on the very first start: the app then shows the setup assistant.
    pub fn has_settings(&self) -> bool {
        self.settings_file().exists()
    }
    pub fn load_settings(&self) -> Settings {
        fs::read_to_string(self.settings_file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }
    pub fn save_settings(&self, s: &Settings) {
        let f = self.settings_file();
        if let Some(p) = f.parent() {
            let _ = fs::create_dir_all(p);
        }
        let _ = fs::write(f, serde_json::to_string_pretty(s).unwrap_or_default());
    }
    /// Address of the node's own mining wallet, if the node folder exists.
    pub fn node_address(&self) -> Option<String> {
        let a = fs::read_to_string(self.data.join("wallet.addr")).ok()?.trim().to_string();
        (!a.is_empty()).then_some(a)
    }
}

pub fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// A command that never flashes a console window on Windows.
pub fn quiet(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new(program);
    c.env("QV_NO_UPDATE_CHECK", "1");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    c
}

fn spawn_logged(env: &Env, what: &str, mut cmd: Command) -> Result<(), String> {
    fs::create_dir_all(env.logs()).map_err(|e| e.to_string())?;
    let path = env.log_file(what);
    // Keep the log small: start over above 5 MB.
    let append = fs::metadata(&path).map(|m| m.len() < 5 * 1024 * 1024).unwrap_or(false);
    let out = fs::OpenOptions::new().create(true).write(true).append(append).truncate(!append).open(&path).map_err(|e| e.to_string())?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let child = cmd.stdin(Stdio::null()).stdout(out).stderr(err).spawn().map_err(|e| format!("cannot start {what}: {e}"))?;
    fs::write(env.pid_file(what), child.id().to_string()).map_err(|e| e.to_string())?;
    // Reap the child when it ends, so it does not linger as a zombie on Linux.
    std::thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
    });
    Ok(())
}

/// PID of the running background program, only if that PID still is that program.
pub fn running_pid(env: &Env, what: &str) -> Option<u32> {
    let pid: u32 = fs::read_to_string(env.pid_file(what)).ok()?.trim().parse().ok()?;
    let spid = sysinfo::Pid::from_u32(pid);
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[spid]), true);
    let p = sys.process(spid)?;
    let name = p.name().to_string_lossy().to_lowercase();
    let alive = !matches!(p.status(), sysinfo::ProcessStatus::Zombie | sysinfo::ProcessStatus::Dead);
    (alive && name.starts_with(&format!("veylon-{what}")[..])).then_some(pid)
}

pub fn stop(env: &Env, what: &str) {
    if let Some(pid) = running_pid(env, what) {
        let mut sys = sysinfo::System::new();
        let spid = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[spid]), true);
        if let Some(p) = sys.process(spid) {
            p.kill();
        }
    }
    let _ = fs::remove_file(env.pid_file(what));
}

fn http_json(url: &str, secs: u64) -> Option<Value> {
    ureq::get(url).timeout(Duration::from_secs(secs)).call().ok()?.into_json().ok()
}

/// One line about a pool for the miner page: whether it is live, workers, blocks, fee, and what this
/// address is owed in the share bank. Runs on a worker thread because it uses the network.
pub fn pool_summary(url: &str, address: &str, bulgarian: bool) -> String {
    let t = |en: &str, bg: &str| if bulgarian { bg.to_string() } else { en.to_string() };
    let base = url.trim().trim_end_matches('/');
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        return t("Pool address must start with http:// or https://", "Адресът на пула трябва да започва с http:// или https://");
    }
    let Some(p) = http_json(&format!("{base}/api/pool"), 8) else {
        return t("Pool not reachable", "Пулът не отговаря");
    };
    if p["enabled"].as_bool() != Some(true) {
        return t("This node runs no pool", "Този нод не държи пул");
    }
    let mut out = format!(
        "{}: {} {}, {} {}, {} {}%",
        t("Pool live", "Пулът работи"),
        p["active_workers"].as_u64().unwrap_or(0),
        t("workers", "работници"),
        p["blocks_found"].as_u64().unwrap_or(0),
        t("blocks found", "намерени блока"),
        t("fee", "такса"),
        p["fee_bps"].as_f64().unwrap_or(0.0) / 100.0
    );
    let a = address.trim();
    if a.starts_with("vey") && a.len() > 60 && a.bytes().all(|b| b.is_ascii_alphanumeric()) && p["ledger"].is_object() {
        if let Some(l) = http_json(&format!("{base}/api/pool/ledger?address={a}"), 8) {
            let owed = l["you"]["owed"].as_str().and_then(|x| x.parse::<f64>().ok()).or_else(|| l["you"]["owed"].as_f64()).unwrap_or(0.0) / 1e9;
            out.push_str(&format!(". {} {:.6}", t("Waiting for you:", "Чака теб:"), owed));
        }
    }
    out
}

/// Percent of the stored chain read, while a starting node is still reading it.
pub fn loading(status: &Value) -> Option<u64> {
    (status["loading"].as_bool() == Some(true)).then(|| status["loading_percent"].as_u64().unwrap_or(0))
}

/// What was wrong and what this version fixes. Shown once after an update.
pub fn whats_new(bulgarian: bool) -> (&'static str, [&'static str; 3]) {
    if bulgarian {
        ("Нодове зад рутер се свързват директно", [
            "Ако си отговорил „Да“ на въпроса дали нодът да е публичен, нодът може да отвори директна връзка с друг нод зад рутер. Публичен нод само помага да се срещнат (пробиване на NAT).",
            "Ако директна връзка не стане (например при симетричен NAT), остава ретранслацията през обикновени нодове.",
            "Тествано само в локална лаборатория с два NAT рутера, не през два реални рутера.",
        ])
    } else {
        ("Nodes behind routers connect directly", [
            "If you answered Yes to \"make this node public?\", your node can open a direct connection to another node behind a router. A public node only helps them meet (NAT hole punching).",
            "When a direct path is not possible (for example symmetric NAT), the relay through ordinary nodes stays as the fallback.",
            "Tested only in a local lab with two NAT routers, not across two real routers.",
        ])
    }
}

/// The node's warning about its place in the network (nodes older than 2.3.0 send none).
pub fn health_warning(status: &Value, bulgarian: bool) -> Option<String> {
    let h = &status["health"];
    let text = h["warning"].as_str()?;
    if !bulgarian {
        return Some(text.to_string());
    }
    let overridden = h["override"].as_bool() == Some(true);
    let what = match h["state"].as_str() {
        Some("isolated") => "Изолиран: няма връзка с мрежата. Потвържденията на транзакциите са неизвестни.",
        Some("syncing") => "Друг нод има по-тежка верига. Изтеглям я.",
        Some("forked") => "Разделена верига: нодът не може да се прехвърли сам. Синхронизирай наново.",
        _ => "Стар връх: отдавна няма нов блок от мрежата.",
    };
    let mining = match h["mining_allowed"].as_bool() {
        Some(false) => " Копаенето е на пауза.",
        _ if overridden => " ВНИМАНИЕ: копаенето е пуснато насила, наградите вероятно ще се загубят.",
        _ => "",
    };
    Some(format!("{what}{mining}"))
}

pub fn node_status(env: &Env) -> Option<Value> {
    http_json(&format!("http://{}/api/status", env.rpc), 2)
}

/// Turn holographic archive storage on or off for this node (applies at the next start).
pub fn set_holo(env: &Env, on: bool) -> Result<(), String> {
    let env = &env.host();
    init_node(env)?;
    let mut c = quiet(env.program("veylon-node"));
    c.arg("storage").arg(if on { "on" } else { "off" }).arg("--dir").arg(&env.data);
    let out = c.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(strip_ansi(&String::from_utf8_lossy(&out.stderr)))
    }
}

/// What node.toml says; None when the node has no storage section (older installs: off).
/// Before the node folder exists the answer is "on": a new node starts with storage enabled.
pub fn holo_configured(env: &Env) -> Option<bool> {
    let file = env.host().data.join("node.toml");
    if !file.exists() {
        return Some(true);
    }
    let text = fs::read_to_string(file).ok()?;
    let section = text.split("[storage]").nth(1)?.split("\n[").next()?;
    Some(!section.lines().any(|l| l.replace(' ', "") == "enabled=false"))
}

/// Ask the running node to rebuild its archive from other nodes' fragments (read only).
pub fn holo_restore(env: &Env) -> std::sync::mpsc::Receiver<Result<Value, String>> {
    let url = format!("http://{}/api/storage/restore", env.rpc);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let answer = ureq::post(&url)
            .timeout(Duration::from_secs(600))
            .call()
            .map_err(|e| e.to_string())
            .and_then(|r| r.into_string().map_err(|e| e.to_string()))
            .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()));
        let _ = tx.send(answer);
    });
    rx
}

/// Holographic pieces this computer keeps, read from the node's folder.
/// Asking the node instead makes it re-read every piece, which can take minutes.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Pieces {
    pub periods: u64,
    pub pieces: u64,
    pub bytes: u64,
}

pub fn holo_pieces(env: &Env) -> Pieces {
    count_pieces(&env.data.join("data").join("holo"))
}

fn count_pieces(dir: &Path) -> Pieces {
    let mut all = Pieces::default();
    for period in fs::read_dir(dir).into_iter().flatten().flatten() {
        let before = all.pieces;
        for file in fs::read_dir(period.path()).into_iter().flatten().flatten() {
            let name = file.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("shard-") && name.ends_with(".bin") {
                all.pieces += 1;
                all.bytes += file.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
        if all.pieces > before {
            all.periods += 1;
        }
    }
    all
}

/// Highest block reported by the public seed nodes.
pub fn network_height(env: &Env) -> Option<u64> {
    env.seeds().iter().filter_map(|u| http_json(&format!("{u}/api/status"), 8)?.get("height")?.as_u64()).max()
}

/// Average block size in bytes over the latest blocks.
pub fn average_block_bytes(env: &Env) -> Option<u64> {
    let v = http_json(&format!("http://{}/api/blocks/latest?limit=50", env.rpc), 3)?;
    let sizes: Vec<u64> = v.as_array()?.iter().filter_map(|b| b.get("size_bytes")?.as_u64()).collect();
    (!sizes.is_empty()).then(|| sizes.iter().sum::<u64>() / sizes.len() as u64)
}

pub fn dir_size(p: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(p) else { return 0 };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

pub fn free_disk(p: &Path) -> Option<u64> {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks.list().iter().filter(|d| p.starts_with(d.mount_point())).max_by_key(|d| d.mount_point().as_os_str().len()).map(|d| d.available_space())
}

pub fn free_ram() -> u64 {
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    sys.available_memory()
}

pub fn human(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1e9 {
        format!("{:.2} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else {
        format!("{:.0} KB", b / 1e3)
    }
}

pub fn tail(path: &Path, max: u64) -> String {
    let Ok(mut f) = fs::File::open(path) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(max)));
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    strip_ansi(&String::from_utf8_lossy(&buf))
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            for d in it.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Create the node folder on first use.
pub fn init_node(env: &Env) -> Result<(), String> {
    // the carried test chain is set up by the mainnet node itself
    let env = &env.host();
    if env.data.join("node.toml").exists() {
        return Ok(());
    }
    if let Some(p) = env.data.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let mut c = quiet(env.program("veylon-node"));
    c.arg("init").arg("--dir").arg(&env.data).args(["--rpc", &env.rpc]);
    if env.mainnet() {
        c.args(["--network", "mainnet", "--yes"]);
    } else if let Some(g) = std::env::var_os("VEYLON_GENESIS_FILE") {
        c.args(["--network", "devnet"]).arg("--genesis").arg(g);
    } else {
        c.args(["--network", TESTNET]);
    }
    let out = c.stdin(Stdio::null()).output().map_err(|e| format!("cannot run veylon-node: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("node setup failed: {}", strip_ansi(&String::from_utf8_lossy(&out.stderr))))
    }
}

pub fn start_node(env: &Env, storage: Storage) -> Result<(), String> {
    start_node_gate(env, storage, None)
}

pub fn start_node_with(env: &Env, s: &Settings) -> Result<(), String> {
    start_node_gate(env, s.storage, s.become_gate)
}

/// Start the node. `become_gate` is the user's answer: Some(true) opens a public entry,
/// Some(false) syncs without being a gate, None lets the node ask the user itself.
pub fn start_node_gate(env: &Env, mut storage: Storage, mut become_gate: Option<bool>) -> Result<(), String> {
    // one node runs both networks: its own settings decide, not those of the test view
    if env.carried() && env.host().has_settings() {
        let s = env.host().load_settings();
        (storage, become_gate) = (s.storage, s.become_gate);
    }
    let env = &env.host();
    if running_pid(env, "node").is_some() || node_status(env).is_some() {
        return Ok(());
    }
    init_node(env)?;
    let mut c = quiet(env.program("veylon-node"));
    c.arg("start").arg("--dir").arg(&env.data);
    match storage {
        Storage::Full => c.arg("--archive"),
        Storage::Pruned => c.arg("--pruned"),
        Storage::Light => c.arg("--light-node"),
    };
    // Environment, not flags: an older node ignores what it does not know. With no answer yet the
    // node asks by itself, without holding up its start.
    match become_gate {
        Some(yes) => {
            c.env("VEYLON_PUBLIC_DOOR", if yes { "1" } else { "0" });
        }
        None => {}
    }
    // one installation holds both public chains, each as its own process with its own data
    c.env("QV_HOLD_BOTH", "1");
    protect(env);
    spawn_logged(env, "node", c)?;
    spawn_watch(env);
    Ok(())
}

const INVITE: &str = "veylon://peer/";

/// Accepts an invite link, a node address (wss://, ws://, pq://), an https://
/// address or a bare host:port, and returns it in the form the node reads.
pub fn parse_peer(text: &str) -> Result<String, String> {
    let t = text.trim();
    let t = t.strip_prefix(INVITE).unwrap_or(t).trim_end_matches('/');
    // The address is written into node.toml, so nothing may break out of the quotes.
    let safe = |c: char| c.is_ascii_alphanumeric() || "._-:/@[]".contains(c);
    let bad = || "this is not a Veylon node address or invite link".to_string();
    if t.is_empty() || t.len() > 300 || !t.chars().all(safe) {
        return Err(bad());
    }
    let (scheme, rest) = match t.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("pq", t),
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(bad());
    }
    let host = rest.split('/').next().unwrap_or(rest);
    match scheme {
        "wss" | "ws" if rest.ends_with("/p2p/ws") => Ok(format!("{scheme}://{rest}")),
        "wss" | "ws" | "https" | "http" if host == rest || rest.strip_prefix(host) == Some("/testnet") => {
            let s = if matches!(scheme, "wss" | "https") { "wss" } else { "ws" };
            Ok(format!("{s}://{rest}/p2p/ws"))
        }
        "pq" if host == rest && rest.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) => Ok(format!("pq://{rest}")),
        _ => Err(bad()),
    }
}

/// "veylon://node/<40 hex>" with an optional "@<where it was last>".
pub fn parse_node_address(text: &str) -> Result<String, String> {
    let bad = || "this is not a Veylon node address".to_string();
    let t = text.trim().strip_prefix("veylon://node/").ok_or_else(bad)?;
    let (id, hint) = match t.split_once('@') {
        Some((id, hint)) => (id, Some(parse_peer(hint)?)),
        None => (t.trim_end_matches('/'), None),
    };
    if id.len() != 40 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let id = id.to_ascii_lowercase();
    Ok(match hint {
        Some(h) => format!("veylon://node/{id}@{h}"),
        None => format!("veylon://node/{id}"),
    })
}

pub fn peer_invite(address: &str) -> String {
    format!("{INVITE}{address}")
}

/// Put `address` first in the `bootnodes` list of node.toml. None: already there.
fn with_bootnode(config: &str, address: &str) -> Result<Option<String>, String> {
    with_entry(config, "bootnodes", address)
}

/// Put `address` first in the list `key` of node.toml.
fn with_entry(config: &str, key: &str, address: &str) -> Result<Option<String>, String> {
    let open = format!("{key} = [");
    let start = config.find(&open).ok_or_else(|| format!("node.toml has no {key} list"))? + open.len();
    let end = start + config[start..].find("\n]").map(|i| i + 1).or_else(|| config[start..].find(']')).ok_or("node.toml: broken bootnodes list")?;
    if config[start..end].contains(&format!("\"{address}\"")) {
        return Ok(None);
    }
    Ok(Some(format!("{}\n    \"{address}\",{}", &config[..start], &config[start..])))
}

/// Remember a node from an invite. It is used the next time the node starts.
/// Returns the address and whether it is new.
pub fn add_peer(env: &Env, text: &str) -> Result<(String, bool), String> {
    // a permanent node address (veylon://node/...) is resolved by the node itself
    let permanent = text.trim().starts_with("veylon://node/");
    let address = if permanent { parse_node_address(text)? } else { parse_peer(text)? };
    init_node(env)?;
    // A running node (2.1 or newer) joins through it right away; otherwise it is read at the next start.
    let _ = ureq::post(&format!("http://{}/api/peers/add", env.rpc))
        .timeout(Duration::from_secs(2))
        .send_json(serde_json::json!({ "peer": address }));
    let path = env.data.join("node.toml");
    let config = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let new = if !permanent {
        with_bootnode(&config, &address)?
    } else if config.contains("add_peers = [") {
        with_entry(&config, "add_peers", &address)?
    } else {
        Some(format!("add_peers = [\"{address}\"]\n{config}"))
    };
    match new {
        Some(new) => {
            fs::write(&path, new).map_err(|e| e.to_string())?;
            Ok((address, true))
        }
        None => Ok((address, false)),
    }
}

/// The address others can connect to: this node's own public one if it has one,
/// otherwise a public node of the network. The flag says which.
pub fn invite_address(env: &Env) -> Option<(String, bool)> {
    let own = fs::read_to_string(env.data.join("node.toml")).ok().and_then(|c| {
        let line = c.lines().find(|l| l.trim_start().starts_with("p2p_external"))?;
        parse_peer(line.split('"').nth(1)?).ok()
    });
    match own {
        Some(a) => Some((a, true)),
        None => env.seeds().first().and_then(|u| parse_peer(u).ok()).map(|a| (a, false)),
    }
}

/// The address mining pays to: the one the user chose. A key that an older version made by
/// itself is used only after the user said yes to it.
pub fn payout_address(env: &Env, s: &Settings) -> Option<String> {
    let a = s.address.trim();
    if !a.is_empty() {
        Some(a.to_string())
    } else if s.node_key_ok {
        env.node_address()
    } else {
        None
    }
}

pub fn use_light_mining(mode: MineMem) -> bool {
    match mode {
        MineMem::Fast => false,
        MineMem::Light => true,
        MineMem::Auto => free_ram() < FULL_MINE_BYTES,
    }
}

/// Solo mining on a node that is behind the network only makes orphan blocks.
pub fn synced(env: &Env, status: &Value, net: Option<u64>) -> bool {
    if loading(status).is_some() {
        return false;
    }
    let height = status.get("height").and_then(Value::as_u64).unwrap_or(0);
    let peers = status.get("peers").and_then(Value::as_u64).unwrap_or(0);
    match net {
        Some(n) => (peers > 0 || !env.mainnet()) && height + 2 >= n,
        // A test chain may be mined alone; real mining needs other nodes.
        None => peers > 0 || !env.mainnet(),
    }
}

pub fn start_miner(env: &Env, s: &Settings) -> Result<(), String> {
    if running_pid(env, "miner").is_some() {
        return Ok(());
    }
    let solo = s.pool.trim().is_empty();
    if solo && s.storage == Storage::Light {
        return Err("A light node cannot mine. Choose Pruned or Full storage, or join a pool.".into());
    }
    let address = payout_address(env, s).ok_or("Mining waits: choose where the rewards go. Create a wallet, restore yours, or paste your address.")?;
    if is_name(&address) {
        return Err("Check the short name first (\"Use this name\" on the Mine page, or 'address vey1@name' in the console).".into());
    }
    if !full_address(env, &address) {
        return Err(format!("This is not a full {}... address. Copy the whole address from the wallet.", env.address_prefix()));
    }
    let mut c = quiet(env.program("veylon-miner"));
    fs::create_dir_all(env.logs()).map_err(|e| e.to_string())?;
    c.arg("-c").arg(env.logs().join("miner.json"));
    if solo {
        c.arg("--url").arg(format!("http://{}", env.rpc));
    } else {
        c.arg("--pool").arg(s.pool.trim());
        if !s.pool_key.trim().is_empty() {
            c.env("VEYLON_POOL_KEY", s.pool_key.trim());
        }
    }
    c.arg("--address").arg(address);
    c.arg("--threads").arg(s.threads.clamp(1, cores()).to_string());
    c.arg("--cpu-percent").arg(s.cpu_percent.clamp(10, 100).to_string());
    c.args(["--print-time", "5"]);
    // The miner saves "light" in its config file, so remove the old file first.
    let _ = fs::remove_file(env.logs().join("miner.json"));
    if use_light_mining(s.mine_mem) {
        c.arg("--light");
    }
    // A fresh log, so the speed on screen belongs to this run. The blocks of the last run are kept first.
    keep_mined(env);
    let _ = fs::remove_file(env.log_file("miner"));
    spawn_logged(env, "miner", c)
}

fn mined_file(env: &Env) -> PathBuf {
    env.folder().join(format!("mined-{}.txt", env.network))
}

/// What mining brought on this computer: blocks that are in the chain, blocks that lost to
/// another one and paid nothing, and the VEY of the first kind.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Mined {
    pub blocks: u64,
    pub lost: u64,
    pub earned: f64,
}

/// The earlier mining runs. An update or a restart never sets them back to zero.
pub fn mined_before(env: &Env) -> Mined {
    let text = fs::read_to_string(mined_file(env)).unwrap_or_default();
    let mut w = text.split_whitespace();
    Mined {
        blocks: w.next().and_then(|v| v.parse().ok()).unwrap_or(0),
        lost: w.next().and_then(|v| v.parse().ok()).unwrap_or(0),
        earned: w.next().and_then(|v| v.parse().ok()).unwrap_or(0.0),
    }
}

/// Add the finished run to the kept totals. Called once, just before its log is removed.
pub fn keep_mined(env: &Env) {
    let run = miner_stats(&tail(&env.log_file("miner"), 16_000));
    if run.accepted > 0 || run.lost > 0 {
        let b = mined_before(env);
        let _ = fs::write(mined_file(env), format!("{} {} {}", b.blocks + run.accepted, b.lost + run.lost, b.earned + run.earned));
    }
}

/// True when rewards go to an address that is not the wallet open on screen, so they never show there.
pub fn pays_elsewhere(payout: Option<&str>, wallet: &str) -> bool {
    let (p, w) = (payout.unwrap_or("").trim(), wallet.trim());
    w.len() > 100 && p.len() > 100 && p != w
}

#[derive(Clone, Default, Debug)]
pub struct MinerStats {
    pub hashrate: f64,
    pub found: u64,
    pub accepted: u64,
    pub lost: u64,
    pub earned: f64,
    pub building_dataset: bool,
    pub rejected: Option<String>,
}

pub fn miner_stats(log: &str) -> MinerStats {
    let mut m = MinerStats::default();
    let word_after = |line: &str, key: &str| -> Option<String> {
        let mut it = line.split_whitespace();
        it.by_ref().find(|w| *w == key)?;
        it.next().map(str::to_string)
    };
    for line in log.lines() {
        if line.contains("building") && line.contains("dataset") {
            m.building_dataset = true;
        }
        if line.contains("ready in") || line.contains("new job") {
            m.building_dataset = false;
        }
        if let Some(v) = word_after(line, "speed") {
            m.hashrate = v.parse().unwrap_or(m.hashrate);
            // Only the solo line has these. In a pool line "accepted" counts shares, not blocks.
            if let Some(found) = word_after(line, "found") {
                m.found = found.parse().unwrap_or(m.found);
                m.accepted = word_after(line, "accepted").and_then(|v| v.parse().ok()).unwrap_or(m.accepted);
                m.lost = word_after(line, "lost").and_then(|v| v.parse().ok()).unwrap_or(m.lost);
                m.earned = word_after(line, "earned").and_then(|v| v.parse().ok()).unwrap_or(m.earned);
            }
        }
        if line.contains("BLOCK FOUND") {
            m.rejected = None;
        }
        if line.contains("rejected:") || line.starts_with("error") {
            m.rejected = Some(line.to_string());
        }
    }
    m
}

/// The wallet uses the local node only when it is caught up. Otherwise it asks a
/// public node, so nothing has to be downloaded ("lite mode").
pub fn wallet_rpc(env: &Env) -> (String, bool) {
    let seeds = env.seeds();
    let height = |url: &str, secs| http_json(&format!("{url}/api/status"), secs)?.get("height")?.as_u64();
    let local = height(&format!("http://{}", env.rpc), 2);
    for seed in &seeds {
        if let Some(n) = height(seed, 8) {
            return match local {
                Some(l) if l + 2 >= n => (env.rpc.clone(), false),
                _ => (seed.clone(), true),
            };
        }
    }
    (env.rpc.clone(), false)
}

/// One wallet program at a time: the background balance refresh and a payment both write the wallet file.
static WALLET_BUSY: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Process id of the quiet background tidying (0 = none runs). A payment the user starts must not
/// wait minutes behind it (a tidy-up round can take 10+ minutes): it asks it to stop, and ends it
/// if it does not stop in time. Everything merged so far stays merged (the wallet file is written
/// piece by piece, each time through a temporary file).
static BG_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Payments of the user that wait for the wallet right now.
static URGENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// How long a payment waits for the tidy-up to stop by itself before it is ended.
const BG_GRACE: Duration = Duration::from_secs(20);

fn bg_stop_file() -> PathBuf {
    std::env::temp_dir().join(format!("veylon-merge-stop-{}", std::process::id()))
}

/// True while a payment of the user waits for the background tidy-up to stop.
pub fn waiting_for_background() -> bool {
    URGENT.load(std::sync::atomic::Ordering::Relaxed) > 0 && BG_PID.load(std::sync::atomic::Ordering::Relaxed) != 0
}

fn end_background() {
    let pid = BG_PID.load(std::sync::atomic::Ordering::Relaxed);
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    let _ = quiet("taskkill").args(["/PID", &pid.to_string(), "/T", "/F"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    #[cfg(unix)]
    let _ = Command::new("kill").args(["-9", &pid.to_string()]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// The wallet lock. A payment of the user (`urgent`) first asks the quiet tidy-up to stop and takes
/// its place; every other command waits its turn behind such a payment.
fn lock_wallet(urgent: bool) -> std::sync::MutexGuard<'static, ()> {
    use std::sync::atomic::Ordering::Relaxed;
    if !urgent {
        while URGENT.load(Relaxed) > 0 {
            std::thread::sleep(Duration::from_millis(100));
        }
        return WALLET_BUSY.lock().unwrap_or_else(|e| e.into_inner());
    }
    URGENT.fetch_add(1, Relaxed);
    let started = Instant::now();
    let mut asked = false;
    let guard = loop {
        match WALLET_BUSY.try_lock() {
            Ok(g) => break g,
            Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                if !asked {
                    asked = true;
                    let _ = fs::write(bg_stop_file(), "stop");
                }
                if started.elapsed() > BG_GRACE {
                    end_background();
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    };
    let _ = fs::remove_file(bg_stop_file());
    URGENT.fetch_sub(1, Relaxed);
    guard
}

/// The wallet's amounts in the smallest unit (1 VEY = 1,000,000,000).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Funds {
    pub spendable: u64,
    pub pending: u64,
    pub public: u64,
    /// How many separate coins the shielded amount is made of (one payment can spend 4).
    pub notes: u64,
    /// The most one payment can move right now without merging (0 = not reported by an older wallet program).
    pub instant: u64,
    /// How many coins one payment can spend (4 or 16; 0 = not reported).
    pub per_payment: u64,
}

impl Funds {
    /// What the owner has now. Pending notes are shown apart until the network confirms.
    pub fn total(&self) -> u64 {
        self.spendable.saturating_add(self.public)
    }

    /// Read the output of `veylon-wallet balance`.
    pub fn parse(output: &str) -> Option<Funds> {
        let get = |k: &str| field(output, k).and_then(|v| parse_vey(v.split('(').next()?));
        let notes = field(output, "unspent notes").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        let instant = get("instant send max").unwrap_or(0);
        let per_payment = field(output, "coins per payment").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        Some(Funds { spendable: get("shielded spendable")?, pending: get("shielded pending")?, public: get("transparent balance")?, notes, instant, per_payment })
    }
}

/// "7,971.359711495 VEY" -> smallest units.
pub fn parse_vey(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches("VEY").trim().replace(',', "");
    let (whole, frac) = s.split_once('.').unwrap_or((s.as_str(), ""));
    if whole.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let frac: u64 = format!("{frac:0<9}").parse().ok()?;
    whole.parse::<u64>().ok()?.checked_mul(1_000_000_000)?.checked_add(frac)
}

/// ("7,971", ".359711495"): the large and the small part of an amount. Always at least two decimals.
pub fn split_vey(v: u64) -> (String, String) {
    let mut whole = (v / 1_000_000_000).to_string();
    let mut i = whole.len() as isize - 3;
    while i > 0 {
        whole.insert(i as usize, ',');
        i -= 3;
    }
    let frac = format!("{:09}", v % 1_000_000_000);
    let keep = frac.trim_end_matches('0').len().max(2);
    (whole, format!(".{}", &frac[..keep]))
}

#[cfg(test)]
mod funds_tests {
    use super::*;

    #[test]
    fn reads_wallet_output() {
        let out = "synced to height 7\nshielded spendable : 7,971.359711495 VEY\nshielded pending   : 20 VEY\nunspent notes      : 3\ntransparent balance: 0.5 VEY (mining rewards on networks where shielded txs are disabled)\n";
        let f = Funds::parse(out).unwrap();
        assert_eq!(f, Funds { spendable: 7_971_359_711_495, pending: 20_000_000_000, public: 500_000_000, notes: 3, instant: 0, per_payment: 0 });
        let live = format!("{out}instant send max   : 47.5 VEY\ncoins per payment  : 16\n");
        let g = Funds::parse(&live).unwrap();
        assert_eq!((g.instant, g.per_payment), (47_500_000_000, 16));
        assert_eq!(Funds::parse("shielded spendable : 1 VEY\nshielded pending   : 0 VEY\ntransparent balance: 0 VEY\n").map(|f| f.notes), Some(0));
        assert_eq!(f.total(), 7_971_859_711_495);
        assert_eq!(split_vey(f.total()), ("7,971".into(), ".859711495".into()));
        assert_eq!(split_vey(0), ("0".into(), ".00".into()));
        assert_eq!(split_vey(1_000_000_000_000_000_000), ("1,000,000,000".into(), ".00".into()));
        assert!(Funds::parse("error: wrong password").is_none());
    }

    /// The bug of 3.0.24: a payment waited behind the quiet background tidy-up (one round takes
    /// minutes) and showed 0:00. Now the payment asks it to stop and goes first.
    #[test]
    fn a_payment_does_not_wait_for_the_background_tidy_up() {
        let stop = bg_stop_file();
        let _ = fs::remove_file(&stop);
        // a "tidy-up" that holds the wallet for 60 s but ends as soon as it is asked to stop
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let bg = std::thread::spawn(move || {
            let _g = lock_wallet(false);
            held_tx.send(()).unwrap();
            let t = Instant::now();
            while !bg_stop_file().exists() && t.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        held_rx.recv().unwrap();
        let t = Instant::now();
        let g = lock_wallet(true);
        assert!(t.elapsed() < Duration::from_secs(5), "the payment waited {:?}", t.elapsed());
        assert!(!stop.exists(), "the stop request is cleared once the payment has the wallet");
        // a refresh that comes later waits for the payment, not the other way round
        drop(g);
        bg.join().unwrap();
        assert!(!waiting_for_background());
    }

    #[test]
    fn reads_the_merge_counter_line() {
        let m = parse_merge("PROGRESS|120|1000|880|540|60|2").unwrap();
        assert_eq!((m.done, m.total, m.left, m.eta_secs, m.elapsed, m.round), (120, 1000, 880, Some(540), 60, 2));
        // the time is not known before the first round has been timed
        assert_eq!(parse_merge("PROGRESS|0|1000|1000|-1|0|0").unwrap().eta_secs, None);
        assert!(parse_merge("round 2: sending 20 transactions").is_none());
        assert!(parse_merge("PROGRESS|1|2").is_none());
    }
}

/// Run a wallet command. The password goes through the environment, never the command line.
pub fn wallet(env: &Env, keystore: &Path, password: &str, args: &[&str]) -> Result<String, String> {
    wallet_with(env, keystore, password, args, false)
}

/// Same, but for work that must stay out of the way: all cores but one for proving, and it does not
/// touch the progress shown for the payment the user started.
pub fn wallet_quiet(env: &Env, keystore: &Path, password: &str, args: &[&str]) -> Result<String, String> {
    wallet_with(env, keystore, password, args, true)
}

fn wallet_with(env: &Env, keystore: &Path, password: &str, args: &[&str], background: bool) -> Result<String, String> {
    // The time shown to the user runs from the click, also while the payment waits for the wallet.
    if !background {
        *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), String::new()));
        *MERGE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    let urgent = !background && !matches!(args.first(), Some(&"balance") | Some(&"address") | Some(&"account-id"));
    let _one = lock_wallet(urgent);
    if !background {
        *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), String::new()));
    }
    if matches!(args.first(), Some(&"new") | Some(&"import")) {
        protect(env);
    }
    let mut c = quiet(env.program("veylon-wallet"));
    let online = !matches!(args.first(), Some(&"new") | Some(&"import") | Some(&"address") | Some(&"account-id") | Some(&"export-seed"));
    let rpc = if online { wallet_rpc(env).0 } else { env.rpc.clone() };
    c.args(["--network", &env.network, "--rpc", &rpc]).arg("--wallet").arg(keystore).args(args);
    if !password.is_empty() {
        c.env("VEYLON_WALLET_PASS", password);
    }
    // there is nobody to answer a prompt behind a window
    c.env("VEYLON_WALLET_NOPROMPT", "1");
    // a pruned node keeps only the last blocks and cannot find old funds: the wallet then reads the
    // old blocks from a node with the full history (known doors, then the bootstrap seeds)
    c.env("VEYLON_HISTORY_RPC", env.seeds().join(","));
    c.env("VEYLON_DOORS_FILE", env.data.join("discovered-doors.json"));
    if background {
        c.env("VEYLON_STOP_FILE", bg_stop_file());
        // all cores but one: quiet tidying must not freeze the computer, but it must not crawl either
        // (one thread made 150 merges take 20 minutes)
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
        c.env("VEYLON_PROVE_THREADS", cores.saturating_sub(1).clamp(1, 16).to_string());
    }
    // The output is read line by line while the program runs, so that a long payment (merging many
    // small coins takes many rounds) can show how far it is.
    let mut child = match c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => {
            if !background {
                *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            return Err(format!("cannot run veylon-wallet: {e}"));
        }
    };
    if background {
        BG_PID.store(child.id(), std::sync::atomic::Ordering::Relaxed);
    }
    let reader = |r: Option<Box<dyn std::io::Read + Send>>, live: bool| {
        std::thread::spawn(move || {
            let mut text = String::new();
            if let Some(r) = r {
                for line in std::io::BufRead::split(std::io::BufReader::new(r), b'\n').map_while(Result::ok) {
                    let line = strip_ansi(&String::from_utf8_lossy(&line)).trim_end().to_string();
                    if live {
                        if let Some(m) = parse_merge(line.trim()) {
                            *MERGE.lock().unwrap_or_else(|e| e.into_inner()) = Some(m);
                        }
                    }
                    if live && !line.trim().is_empty() && !line.trim().starts_with("PROGRESS|") {
                        if let Some(p) = PROGRESS.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                            p.1 = line.trim().to_string();
                        }
                    }
                    text.push_str(&line);
                    text.push('\n');
                }
            }
            text
        })
    };
    let out_t = reader(child.stdout.take().map(|r| Box::new(r) as Box<dyn std::io::Read + Send>), !background);
    let err_t = reader(child.stderr.take().map(|r| Box::new(r) as Box<dyn std::io::Read + Send>), false);
    let status = child.wait().map_err(|e| format!("cannot run veylon-wallet: {e}"));
    if background {
        BG_PID.store(0, std::sync::atomic::Ordering::Relaxed);
    }
    let (so, se) = (out_t.join().unwrap_or_default(), err_t.join().unwrap_or_default());
    if !background {
        *PROGRESS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *MERGE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    let text = format!("{so}{se}");
    if status?.success() {
        Ok(text)
    } else {
        Err(text.trim().to_string())
    }
}

/// Start time and last line of the wallet program that runs now (a payment that merges many coins
/// prints "plan: ..." and "round N: ..." lines).
static PROGRESS: std::sync::Mutex<Option<(Instant, String)>> = std::sync::Mutex::new(None);

/// Live merge counter from the wallet line `PROGRESS|done|total|left|eta_s|elapsed_s|round`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MergeProgress {
    pub done: u64,
    pub total: u64,
    pub left: u64,
    /// seconds still needed, None until the first round has been timed
    pub eta_secs: Option<u64>,
    pub elapsed: u64,
    pub round: u64,
}

static MERGE: std::sync::Mutex<Option<MergeProgress>> = std::sync::Mutex::new(None);

pub fn parse_merge(line: &str) -> Option<MergeProgress> {
    let p: Vec<&str> = line.strip_prefix("PROGRESS|")?.split('|').collect();
    if p.len() < 6 {
        return None;
    }
    let n = |i: usize| p[i].trim().parse::<i64>().ok();
    Some(MergeProgress { done: n(0)?.max(0) as u64, total: n(1)?.max(0) as u64, left: n(2)?.max(0) as u64, eta_secs: n(3).filter(|v| *v >= 0).map(|v| v as u64), elapsed: n(4)?.max(0) as u64, round: n(5)?.max(0) as u64 })
}

/// The merge counter of the running payment, if it merges small coins.
pub fn merge_progress() -> Option<MergeProgress> {
    *MERGE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Seconds since the running wallet program started, and its last line.
pub fn wallet_progress() -> Option<(u64, String)> {
    PROGRESS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(t, l)| (t.elapsed().as_secs(), l.clone()))
}

/// Value of a "label : value" line in wallet output.
pub fn field(text: &str, label: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim() == label).then(|| v.trim().to_string())
    })
}

/// The wallet to open: the one the user opened last, else a restored or own wallet, and only
/// then the key the node made by itself.
pub fn default_wallet(env: &Env) -> PathBuf {
    pick_wallet(&env.load_settings().wallet_file, &env.folder(), &env.data)
}

fn pick_wallet(chosen: &str, own_dir: &Path, data: &Path) -> PathBuf {
    let chosen = Path::new(chosen.trim());
    if chosen.is_file() {
        return chosen.to_path_buf();
    }
    // Up to 3.0.40 a restored wallet was saved beside the others and forgotten at the next start.
    let restored = [own_dir, data]
        .iter()
        .flat_map(|d| fs::read_dir(d).into_iter().flatten().flatten())
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let rest = name.strip_prefix("restored-wallet")?.strip_suffix(".json")?;
            let n: u32 = if rest.is_empty() { 1 } else { rest.strip_prefix('-')?.parse().ok()? };
            Some((n, e.path()))
        })
        .max();
    if let Some((_, p)) = restored {
        return p;
    }
    let own = own_dir.join("wallet.json");
    let node = data.join("wallet.key");
    if !own.exists() && node.exists() {
        node
    } else {
        own
    }
}

/// The key the node made by itself. It is never taken for the user's own wallet.
pub fn is_node_key(file: &str) -> bool {
    file.trim().ends_with("wallet.key")
}

/// The new payout address after the user's wallet `new` was opened, if rewards should move to it.
/// They move unless the user set some other address. `own` is the wallet opened before.
pub fn follow_payout(payout: &str, own: &str, node: &str, new: &str) -> Option<String> {
    let p = payout.trim();
    let free = p.is_empty() || p == node || p == own;
    (free && !new.is_empty() && new != node && p != new).then(|| new.to_string())
}

/// Remember the user's own wallet for the next start and let the rewards follow it, unless
/// another address was typed. True when the rewards moved to it.
pub fn adopt_wallet(env: &Env, s: &mut Settings, file: &str, addr: &str) -> bool {
    let file = file.trim();
    if addr.is_empty() || is_node_key(file) || (s.wallet_file == file && s.own_address == addr) || !Path::new(file).is_file() {
        return false;
    }
    let node = env.node_address().unwrap_or_default();
    let moved = follow_payout(&s.address, &s.own_address, &node, addr);
    s.wallet_file = file.to_string();
    s.own_address = addr.to_string();
    match moved {
        Some(a) => {
            s.address = a;
            true
        }
        None => false,
    }
}

/// A complete address of this network, not a short name and not half of a paste.
pub fn full_address(env: &Env, a: &str) -> bool {
    a.starts_with(env.address_prefix()) && a.len() >= 100 && a.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Where the started miner really pays: it keeps the address it was started with.
pub fn miner_pays(env: &Env) -> Option<String> {
    let v: Value = serde_json::from_str(&fs::read_to_string(env.logs().join("miner.json")).ok()?).ok()?;
    Some(v.get("address")?.as_str()?.to_string())
}

/// True when the running miner should be started again: it keeps the address it was started
/// with. Also true for a miner left running to an automatic key that nobody chose.
pub fn miner_outdated(env: &Env, s: &Settings) -> bool {
    let Some(now) = miner_pays(env) else { return false };
    match payout_address(env, s) {
        Some(a) => full_address(env, &a) && a != now,
        None => env.node_address().as_deref() == Some(now.as_str()),
    }
}

pub fn wallet_address(env: &Env, keystore: &Path, password: &str) -> Result<String, String> {
    let tmp = std::env::temp_dir().join(format!("veylon-addr-{}.txt", std::process::id()));
    wallet(env, keystore, password, &["address", "--out", &tmp.to_string_lossy()])?;
    let a = fs::read_to_string(&tmp).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&tmp);
    Ok(a.trim().to_string())
}

/// A short name (vey1@...). The wallet program checks it against the chain before paying.
pub fn is_name(to: &str) -> bool {
    let t = to.trim().to_ascii_lowercase();
    t.strip_prefix("vey1@").is_some_and(|n| (4..=32).contains(&n.len()) && n.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// Who a name pays right now: (safety code, full address). The owner's signatures are checked.
pub fn check_name(env: &Env, keystore: &Path, name: &str) -> Result<(String, String), String> {
    let text = wallet(env, keystore, "", &["handle-show", "--name", name.trim()])?;
    if text.contains("(switched off)") {
        return Err("The owner turned this name off. Do not pay it.".into());
    }
    let code = field(&text, "compare this code with the recipient");
    let address = field(&text, "pays");
    code.zip(address).ok_or_else(|| "The name could not be checked.".into())
}

pub fn send(env: &Env, keystore: &Path, password: &str, to: &str, amount: &str) -> Result<String, String> {
    let to = to.trim();
    if !is_name(to) && (!to.starts_with(env.address_prefix()) || to.len() < 100) {
        return Err(format!("The recipient must be a full {}... address or a short name such as vey1@klomba4821.", env.address_prefix()));
    }
    if !amount.trim().parse::<f64>().map(|v| v > 0.0 && v.is_finite()).unwrap_or(false) {
        return Err("Enter an amount larger than 0.".into());
    }
    let tmp = std::env::temp_dir().join(format!("veylon-to-{}.txt", std::process::id()));
    fs::write(&tmp, to).map_err(|e| e.to_string())?;
    let r = wallet(env, keystore, password, &["send", "--to", &format!("@{}", tmp.to_string_lossy()), "--amount", amount.trim()]);
    let _ = fs::remove_file(&tmp);
    r
}

// ---------------------------------------------------------------- install

const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

fn shortcut_names() -> [(Edition, &'static str); 4] {
    [(Edition::Suite, "suite"), (Edition::Node, "node"), (Edition::Miner, "miner"), (Edition::Wallet, "wallet")]
}

/// One-click install for the current user: copy the package, write the official icon, and add shortcuts.
pub fn install() -> Result<PathBuf, String> {
    let src = exe_dir();
    let dst = install_dir();
    fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
    let _ = fs::write(dst.join("veylon-icon.png"), APP_ICON_PNG);
    let same = fs::canonicalize(&src).ok() == fs::canonicalize(&dst).ok();
    if !same {
        for e in fs::read_dir(&src).map_err(|e| e.to_string())?.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let wanted = (name.to_lowercase().starts_with("veylon") && !name.contains(".old-")) || name == "README.txt" || name.eq_ignore_ascii_case("WebView2Loader.dll");
            if e.path().is_file() && wanted {
                fs::copy(e.path(), dst.join(&name)).map_err(|er| format!("cannot copy {name}: {er}. Stop the node and miner first."))?;
            }
        }
    }
    let mut created = false;
    for (ed, _) in shortcut_names() {
        let app = dst.join(exe_name(&ed.app_file()));
        if app.exists() {
            make_shortcut(ed, &app, &dst)?;
            created = true;
        }
    }
    if !created {
        let fallback = dst.join(exe_name("veylon-app"));
        if fallback.exists() {
            make_shortcut(Edition::Suite, &fallback, &dst)?;
        }
    }
    Ok(dst)
}

#[cfg(windows)]
fn make_shortcut(ed: Edition, target: &Path, dir: &Path) -> Result<(), String> {
    let q = |p: &Path| p.to_string_lossy().replace('\'', "''");
    // VEYLON_SHORTCUT_DIR (tests only) puts the shortcut into one chosen folder instead of the real Desktop and Start menu
    let places = if std::env::var_os("VEYLON_SHORTCUT_DIR").is_some() { "$env:VEYLON_SHORTCUT_DIR".to_string() } else { "[Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('Programs')".to_string() };
    let script = format!(
        "$w=New-Object -ComObject WScript.Shell; foreach($d in @({places})){{ $l=$w.CreateShortcut((Join-Path $d '{}.lnk')); $l.TargetPath='{}'; $l.WorkingDirectory='{}'; $l.Arguments=''; $l.IconLocation='{},0'; $l.Save() }}",
        ed.title(),
        q(target),
        q(dir),
        q(target)
    );
    let ok = quiet("powershell.exe").args(["-NoProfile", "-Command", &script]).status().map_err(|e| e.to_string())?.success();
    ok.then_some(()).ok_or_else(|| "could not create the shortcut".into())
}

#[cfg(not(windows))]
fn make_shortcut(ed: Edition, target: &Path, dir: &Path) -> Result<(), String> {
    let icon_path = dir.join("veylon-icon.png");
    let _ = fs::write(&icon_path, APP_ICON_PNG);
    let hicolor = home().join(".local/share/icons/hicolor/256x256/apps");
    if fs::create_dir_all(&hicolor).is_ok() {
        let _ = fs::write(hicolor.join("veylon.png"), APP_ICON_PNG);
    }
    let apps = home().join(".local/share/applications");
    fs::create_dir_all(&apps).map_err(|e| e.to_string())?;
    let entry = format!(
        "[Desktop Entry]\nType=Application\nName={}\nComment=Veylon Post-Quantum SuperApp\nExec=\"{}\"\nIcon={}\nTerminal=false\nCategories=Network;Finance;\nStartupWMClass={}\n",
        ed.title(),
        target.display(),
        icon_path.display(),
        ed.slug()
    );
    let desktop_file = apps.join(format!("{}.desktop", ed.slug()));
    fs::write(&desktop_file, &entry).map_err(|e| e.to_string())?;
    let user_desktop = home().join("Desktop");
    if user_desktop.is_dir() {
        let desk_link = user_desktop.join(format!("{}.desktop", ed.slug()));
        if fs::write(&desk_link, &entry).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&desk_link, fs::Permissions::from_mode(0o755));
            }
        }
    }
    Ok(())
}

/// Start the node (and the miner, if chosen) when the user signs in.
pub fn set_autostart(on: bool) -> Result<(), String> {
    let console = install_dir().join(exe_name("veylon-console"));
    if on && !console.exists() {
        return Err("Install the app first (Install button).".into());
    }
    if cfg!(windows) {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let mut c = quiet("reg.exe");
        if on {
            c.args(["add", key, "/v", "Veylon", "/t", "REG_SZ", "/f", "/d", &format!("\"{}\" background", console.display())]);
        } else {
            c.args(["delete", key, "/v", "Veylon", "/f"]);
        }
        let _ = c.output().map_err(|e| e.to_string())?;
    } else {
        let dir = home().join(".config/autostart");
        let file = dir.join("veylon.desktop");
        if on {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            fs::write(file, format!("[Desktop Entry]\nType=Application\nName=Veylon background\nExec=\"{}\" background\nTerminal=false\n", console.display())).map_err(|e| e.to_string())?;
        } else {
            let _ = fs::remove_file(file);
        }
    }
    Ok(())
}

pub fn autostart_enabled() -> bool {
    if cfg!(windows) {
        quiet("reg.exe").args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "Veylon"]).output().map(|o| o.status.success()).unwrap_or(false)
    } else {
        home().join(".config/autostart/veylon.desktop").exists()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pool_summary_refuses_a_non_http_address_without_touching_the_network() {
        assert!(pool_summary("ftp://x", "", false).contains("http"));
        assert!(pool_summary("pool.example.org", "", true).contains("http"));
    }

    use super::*;

    #[test]
    fn edition_from_file_name() {
        assert_eq!(Edition::from_name("Veylon-Node-Miner"), Edition::Suite);
        assert_eq!(Edition::from_name("Veylon-Node"), Edition::Node);
        assert_eq!(Edition::from_name("veylon-miner"), Edition::Miner);
        assert_eq!(Edition::from_name("Veylon-Wallet"), Edition::Wallet);
        for e in [Edition::Suite, Edition::Node, Edition::Miner, Edition::Wallet] {
            assert_eq!(Edition::from_name(&e.app_file()), e);
            for core in ["veylon-node", "veylon-miner", "veylon-wallet"] {
                assert!(!e.app_file().eq_ignore_ascii_case(core));
            }
        }
    }

    #[test]
    fn mined_blocks_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("veylon-mined-{}", std::process::id()));
        let env = Env { data: dir.join("mainnet"), rpc: String::new(), network: "mainnet".into(), bin: dir.clone() };
        fs::create_dir_all(env.logs()).unwrap();
        let _ = fs::remove_file(mined_file(&env));
        assert_eq!(mined_before(&env), Mined::default());
        fs::write(env.log_file("miner"), "[x] speed 195 H/s   found 9   accepted 8   lost 1   earned 26.5 VEY\n").unwrap();
        keep_mined(&env);
        assert_eq!(mined_before(&env), Mined { blocks: 8, lost: 1, earned: 26.5 });
        fs::write(env.log_file("miner"), "[x] speed 195 H/s   found 0   accepted 0   lost 0   earned 0 VEY\n").unwrap();
        keep_mined(&env);
        assert_eq!(mined_before(&env).blocks, 8, "a run without a block changes nothing");
        fs::write(env.log_file("miner"), "[x] speed 195 H/s   found 2   accepted 2   lost 0   earned 6.5 VEY\n").unwrap();
        keep_mined(&env);
        assert_eq!(mined_before(&env), Mined { blocks: 10, lost: 1, earned: 33.0 });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn warns_only_when_rewards_go_to_another_wallet() {
        let (a, b) = (format!("vey1{}", "a".repeat(200)), format!("vey1{}", "b".repeat(200)));
        assert!(pays_elsewhere(Some(&a), &b));
        assert!(!pays_elsewhere(Some(&a), &a));
        assert!(!pays_elsewhere(Some(&a), ""), "no wallet open yet: nothing to compare");
        assert!(!pays_elsewhere(None, &b));
    }

    #[test]
    fn a_restored_wallet_is_opened_again_and_never_replaced_by_the_node_key() {
        let dir = std::env::temp_dir().join(format!("veylon-pick-{}", std::process::id()));
        let (own, data) = (dir.join("mainnet"), dir.join("mainnet").join("data"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&data).unwrap();
        assert_eq!(pick_wallet("", &own, &data), own.join("wallet.json"), "nothing there: the create or restore card");
        fs::write(data.join("wallet.key"), "k").unwrap();
        assert_eq!(pick_wallet("", &own, &data), data.join("wallet.key"), "an old automatic key stays reachable");
        fs::write(data.join("restored-wallet.json"), "r").unwrap();
        assert_eq!(pick_wallet("", &own, &data), data.join("restored-wallet.json"), "restored up to 3.0.40");
        fs::write(data.join("restored-wallet-2.json"), "r").unwrap();
        assert_eq!(pick_wallet("", &own, &data), data.join("restored-wallet-2.json"), "the newest restore");
        fs::write(own.join("wallet.json"), "w").unwrap();
        let chosen = own.join("wallet.json").display().to_string();
        assert_eq!(pick_wallet(&chosen, &own, &data), own.join("wallet.json"), "the one opened last wins");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rewards_follow_the_users_wallet_but_not_over_an_address_they_typed() {
        let (node, a, b, typed) = ("node", "a", "b", "typed");
        assert_eq!(follow_payout("", "", node, a).as_deref(), Some(a), "first wallet");
        assert_eq!(follow_payout(node, "", node, a).as_deref(), Some(a), "was on the automatic key");
        assert_eq!(follow_payout(a, a, node, b).as_deref(), Some(b), "was on the wallet used before");
        assert_eq!(follow_payout(typed, a, node, b), None, "the user's own choice stays");
        assert_eq!(follow_payout(a, a, node, node), None, "never moves to the automatic key");
        assert_eq!(follow_payout(a, a, node, a), None);
    }

    #[test]
    fn an_automatic_key_is_not_mined_to_without_a_yes() {
        let dir = std::env::temp_dir().join(format!("veylon-consent-{}", std::process::id()));
        let env = Env { data: dir.join("mainnet"), rpc: String::new(), network: "mainnet".into(), bin: dir.clone() };
        fs::create_dir_all(&env.data).unwrap();
        fs::write(env.data.join("wallet.addr"), "vey1node").unwrap();
        let mut s = Settings::default();
        assert_eq!(payout_address(&env, &s), None);
        s.node_key_ok = true;
        assert_eq!(payout_address(&env, &s).as_deref(), Some("vey1node"));
        s.address = "vey1mine".into();
        assert_eq!(payout_address(&env, &s).as_deref(), Some("vey1mine"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pool_shares_are_not_counted_as_blocks() {
        let m = miner_stats("[x] speed 12.5 H/s   shares accepted 40  rejected 0   blocks 1\n");
        assert_eq!((m.hashrate, m.found, m.accepted, m.lost), (12.5, 0, 0, 0));
    }

    #[test]
    fn a_running_miner_is_started_again_after_the_user_chooses() {
        let dir = std::env::temp_dir().join(format!("veylon-outdated-{}", std::process::id()));
        let env = Env { data: dir.join("mainnet"), rpc: String::new(), network: "mainnet".into(), bin: dir.clone() };
        fs::create_dir_all(env.logs()).unwrap();
        let (auto, mine) = (format!("vey1{}", "a".repeat(100)), format!("vey1{}", "b".repeat(100)));
        fs::write(env.data.join("wallet.addr"), &auto).unwrap();
        let mut s = Settings::default();
        // nothing running
        assert!(!miner_outdated(&env, &s));
        // a miner left running to the automatic key that nobody chose
        fs::write(env.logs().join("miner.json"), format!("{{\"address\":\"{auto}\"}}")).unwrap();
        assert!(miner_outdated(&env, &s));
        s.node_key_ok = true;
        assert!(!miner_outdated(&env, &s));
        // the user's wallet is opened: the rewards move and the miner must follow
        let file = dir.join("wallet.json");
        fs::write(&file, "{}").unwrap();
        assert!(adopt_wallet(&env, &mut s, &file.to_string_lossy(), &mine));
        assert_eq!((s.address.as_str(), s.own_address.as_str()), (mine.as_str(), mine.as_str()));
        assert!(miner_outdated(&env, &s));
        // the automatic key is never taken for the user's own wallet
        assert!(!adopt_wallet(&env, &mut s, &env.data.join("wallet.key").to_string_lossy(), &auto));
        // half of a typed address does not restart anything
        s.address = "vey1ab".into();
        assert!(!miner_outdated(&env, &s));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_miner_log() {
        let m = miner_stats("[x] building 2048 MiB dataset for epoch a\n");
        assert!(m.building_dataset);
        let m = miner_stats("[x] building 64 MiB dataset\n[x] new job: height 1\n[x] speed 3700 H/s   found 2   accepted 1\n");
        assert!(!m.building_dataset);
        assert_eq!((m.hashrate, m.found, m.accepted), (3700.0, 2, 1));
    }

    #[test]
    fn reads_peer_invites() {
        let ws = "wss://node.example.org/p2p/ws";
        for t in [ws, "https://node.example.org/", "veylon://peer/wss://node.example.org/p2p/ws", "veylon://peer/https://node.example.org"] {
            assert_eq!(parse_peer(t).unwrap(), ws, "{t}");
        }
        assert_eq!(parse_peer("203.0.113.5:9545").unwrap(), "pq://203.0.113.5:9545");
        assert_eq!(parse_peer("https://node.example.org/testnet").unwrap(), "wss://node.example.org/testnet/p2p/ws");
        assert_eq!(parse_peer(&peer_invite(ws)).unwrap(), ws);
        for t in ["", "hello", "ftp://x.org", "wss://a\"]\nrpc_listen = \"0.0.0.0:1", "https://x.org/other", "veylon://peer/"] {
            assert!(parse_peer(t).is_err(), "{t}");
        }
    }

    #[test]
    fn adds_bootnode_once() {
        for config in ["a = 1\nbootnodes = []\n", "bootnodes = [\n    \"wss://[::1]:1/p2p/ws\",\n]\n"] {
            let new = with_bootnode(config, "pq://h:1").unwrap().unwrap();
            assert!(new.contains("bootnodes = [\n    \"pq://h:1\","), "{new}");
            assert!(with_bootnode(&new, "pq://h:1").unwrap().is_none());
        }
    }

    #[test]
    fn reads_wallet_fields() {
        assert_eq!(field("shielded spendable : 4,999.99 VEY\n", "shielded spendable").unwrap(), "4,999.99 VEY");
    }
}

#[cfg(test)]
mod piece_tests {
    use super::*;

    #[test]
    fn pieces_are_counted_per_period() {
        let dir = std::env::temp_dir().join(format!("veylon-pieces-{}", std::process::id()));
        for (period, files) in [("a", vec!["meta.json", "shard-0.bin", "shard-1.bin"]), ("b", vec!["meta.json"]), ("c", vec!["shard-5.bin"])] {
            fs::create_dir_all(dir.join(period)).unwrap();
            for f in files {
                fs::write(dir.join(period).join(f), b"1234").unwrap();
            }
        }
        assert_eq!(count_pieces(&dir), Pieces { periods: 2, pieces: 3, bytes: 12 });
        assert_eq!(count_pieces(&dir.join("missing")), Pieces::default());
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod carried_tests {
    use super::*;

    #[test]
    fn the_test_network_is_carried_by_the_mainnet_node() {
        let test = Env::for_network(TESTNET);
        let main = Env::for_network(MAINNET);
        assert!(test.carried() && !main.carried());
        assert_eq!(test.rpc, "127.0.0.1:19545");
        assert_eq!(test.host().data, main.data);
        // one node program, but the test view keeps its own settings, wallet and history
        assert_eq!(test.pid_file("node"), main.pid_file("node"));
        assert_ne!(test.pid_file("miner"), main.pid_file("miner"));
        assert_ne!(test.folder(), main.folder());
        assert_eq!(test.folder(), veylon_home().join("testnet"));
    }
}


fn default_true() -> bool {
    true
}

#[cfg(test)]
mod background_mode_tests {
    use super::*;

    #[test]
    fn settings_persist_background_node_mode_and_backcompat() {
        let mut s = Settings::default();
        assert!(s.keep_running);
        assert!(s.keep_node_running_in_background);
        assert!(s.minimize_to_tray);

        s.keep_node_running_in_background = false;
        s.minimize_to_tray = false;
        let json = serde_json::to_string(&s).expect("serialize settings");
        let back: Settings = serde_json::from_str(&json).expect("deserialize settings");
        assert!(!back.keep_node_running_in_background);
        assert!(!back.minimize_to_tray);

        // Older config JSON without the new fields defaults them cleanly to true
        let legacy: Settings = serde_json::from_str(r#"{"keep_running":true}"#).expect("legacy json");
        assert!(legacy.keep_node_running_in_background);
        assert!(legacy.minimize_to_tray);
    }
}
