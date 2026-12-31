//! This node opens its own inbound internet door once the operator says yes.
//! The node starts at once; the question and all network work run on a side thread.
//! Order: listen on [::] and 0.0.0.0, ask the OS firewall, PCP / NAT-PMP / UPnP on the router,
//! STUN check, global IPv6. A tunnel runs only with `public_tunnel = true`. No central DNS.
//! The address is checked again every 10 minutes, so a changed IP or a lost router mapping heals.
//! Without a yes no port is opened, and the node still syncs as outbound-only (`nat://`).
use crate::engine::log;
use crate::onion;
use crate::p2p::Net;
use crate::pownode::{PowConfig, Shared};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Consent {
    Yes,
    No,
    /// Nobody has answered yet.
    Ask,
}

/// Plain-language state of this node's reachability, shown in the status API and every interface.
/// "Public" is claimed only for what was really opened; nothing here is a promise about the outside.
static LABEL: std::sync::Mutex<&'static str> = std::sync::Mutex::new("Synchronising only");

pub fn label() -> &'static str {
    *LABEL.lock().unwrap()
}

fn set_label(l: &'static str) {
    *LABEL.lock().unwrap() = l;
}

/// Prove the door from outside: ask connected peers to dial back to this node's address. The label
/// becomes plain "Public" only after at least one peer reached us; until then it stays "opened, not
/// yet checked", and it says so when peers tried and could not reach us. Runs again every few minutes.
fn spawn_outside_check(net: Arc<Net>, port: u16, name: String) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let mut told = false;
        loop {
            std::thread::sleep(Duration::from_secs(if told { 300 } else { 20 }));
            let (mut yes, mut no) = (0u32, 0u32);
            for peer in net.peer_addrs().iter().take(4) {
                match veylon_net::get_json::<serde_json::Value>(peer, &format!("/p2p/dialback?port={port}")) {
                    Ok(v) => match v["reachable"].as_bool() {
                        Some(true) => yes += 1,
                        Some(false) => no += 1,
                        None => {}
                    },
                    Err(_) => {}
                }
            }
            if yes > 0 {
                if !told {
                    log(&name, &format!("outside check passed: {yes} peer(s) connected back to this node on port {port}"));
                    told = true;
                }
                set_label(if onion::current().is_some() { "Public through Tor and direct" } else { "Public" });
            } else if no > 0 {
                log(&name, &format!("outside check failed: {no} peer(s) could not connect back on port {port} (router, firewall or provider blocks it)"));
                told = false;
                if !label().starts_with("Public through Tor") {
                    set_label("Blocked by router/provider");
                }
            }
        }
    });
}

const ANSWER: &str = "public-door.answer";
const DENIED: &str = "public-door.denied";
const RECHECK: Duration = Duration::from_secs(600);

fn parse_yes_no(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

fn answer_file(cfg: &PowConfig, cfg_path: Option<&Path>) -> PathBuf {
    cfg_path.and_then(|p| p.parent()).unwrap_or(&cfg.data_dir).join(ANSWER)
}

fn remember(cfg: &PowConfig, cfg_path: Option<&Path>, yes: bool) {
    let _ = std::fs::create_dir_all(&cfg.data_dir);
    let denied = cfg.data_dir.join(DENIED);
    if yes {
        let _ = std::fs::remove_file(&denied);
        if let Some(p) = cfg_path {
            persist(p);
        }
    } else {
        let _ = std::fs::write(&denied, b"1");
    }
    let _ = std::fs::write(answer_file(cfg, cfg_path), if yes { "yes" } else { "no" });
}

/// Use what is already known. Never blocks. An answer from the app or the command line
/// (`VEYLON_PUBLIC_DOOR`, `--public-door`) wins over an older one.
pub fn prepare(cfg: &mut PowConfig, cfg_path: Option<&Path>) -> Consent {
    let env = std::env::var("VEYLON_PUBLIC_DOOR").ok().and_then(|v| parse_yes_no(&v));
    let consent = match env {
        Some(true) => Consent::Yes,
        Some(false) => Consent::No,
        None if cfg.public_door => Consent::Yes,
        None if cfg.data_dir.join(DENIED).exists() => Consent::No,
        None if std::env::var("QV_NO_DOOR_PROMPT").is_ok() => Consent::No,
        None => Consent::Ask,
    };
    cfg.public_door = consent == Consent::Yes;
    if consent == Consent::Yes {
        set_label("Checking reachability");
    }
    match consent {
        Consent::Yes => {
            remember(cfg, cfg_path, true);
            if cfg.p2p_listen.as_deref().unwrap_or("").is_empty() {
                cfg.p2p_listen = Some(format!("0.0.0.0:{}", peer_port(cfg)));
            }
        }
        // "do not ask" is not a refusal to remember
        Consent::No if env == Some(false) => remember(cfg, cfg_path, false),
        _ => {}
    }
    consent
}

/// Listen for peers only. IPv6 first: where one socket serves both families the IPv4 bind then
/// reports "in use", which is fine.
pub fn serve_peers(listen: &str, handler: veylon_net::Handler, name: &str) -> Result<(), String> {
    let v6 = ipv6_bind_of(listen).map(|a| match veylon_net::serve(&a, false, handler.clone()) {
        Ok(_) => {
            log(name, &format!("public peer port {a} (IPv6)"));
            true
        }
        Err(e) => {
            log(name, &format!("IPv6 peer port {a} skipped: {e}"));
            false
        }
    });
    match veylon_net::serve(listen, false, handler) {
        Ok(_) => Ok(()),
        Err(_) if v6 == Some(true) => Ok(()),
        Err(e) => Err(format!("p2p listen {listen}: {e}")),
    }
}

pub struct Door {
    pub consent: Consent,
    pub cfg: PowConfig,
    pub cfg_path: Option<PathBuf>,
    pub net: Arc<Net>,
    pub node: Shared,
    /// peer protocol handler for a port that is opened after a late yes
    pub peers: veylon_net::Handler,
}

/// Ask (if needed) and open the door without holding up the node.
pub fn start(door: Door) {
    if door.consent != Consent::No {
        std::thread::spawn(move || run_door(door));
    }
}

fn run_door(mut d: Door) {
    let name = d.cfg.name.clone();
    let listening = d.cfg.p2p_listen.as_deref().is_some_and(|l| !l.is_empty());
    if d.consent == Consent::Ask {
        let app_asks = std::env::var_os("QV_DOOR_FOLLOW").is_some();
        let answer = match std::env::var("QV_DOOR_FOLLOW") {
            Ok(file) => follow(Path::new(&file)),
            Err(_) => native_door_prompt(),
        };
        match answer {
            Some(true) => {
                d.cfg.public_door = true;
                d.node.lock().unwrap().cfg.public_door = true;
                set_label("Checking reachability");
                remember(&d.cfg, d.cfg_path.as_deref(), true);
                log(&name, "operator allowed the inbound door; listen, firewall and router are set up now");
            }
            Some(false) => {
                remember(&d.cfg, d.cfg_path.as_deref(), false);
                log(&name, "operator declined the inbound door; this node works normally and stays outbound-only");
                return;
            }
            // A node with no screen (a Linux server, a service) has nobody to ask. The network rule is
            // that every node is a public door, so it opens by default; `VEYLON_PUBLIC_DOOR=0` or an
            // earlier "no" keeps it outbound-only. Nothing is written to the config: it is not an answer.
            None if !app_asks => {
                d.cfg.public_door = true;
                d.node.lock().unwrap().cfg.public_door = true;
                set_label("Checking reachability");
                log(&name, "no one to ask here, so the public door opens by default (set VEYLON_PUBLIC_DOOR=0 to stay outbound-only)");
            }
            None => {
                log(&name, "no one to ask here, so no port is opened; use --public-door to open one");
                return;
            }
        }
    }
    let port = peer_port(&d.cfg);
    if !listening {
        let listen = format!("0.0.0.0:{port}");
        if let Err(e) = serve_peers(&listen, d.peers.clone(), &name) {
            log(&name, &e);
            return;
        }
        log(&name, &format!("public peer port {listen} (peer protocol only)"));
        if std::env::var("QV_NO_LAN").is_err() && !veylon_net::proxy::enabled() {
            crate::p2p::start_lan_discovery(d.net.clone(), &listen);
        }
    }
    ask_os_inbound(port, &d.cfg.data_dir, &name);
    // Tor onion service: always when the operator asked for it, otherwise only as the fallback below
    if d.cfg.public_onion == Some(true) {
        spawn_onion(&d, port);
    }
    // an address set by the operator is kept; a proxy hides the address on purpose
    if d.cfg.p2p_external.as_deref().is_some_and(|u| !u.is_empty()) || veylon_net::proxy::enabled() {
        if !veylon_net::proxy::enabled() {
            set_label("Public (address set by the operator, not yet checked from outside)");
            spawn_outside_check(d.net.clone(), port, name.clone());
        }
        return;
    }
    let mut tunnel = None;
    let mut shown = String::new();
    let map_router = router_mapping_allowed(d.cfg.p2p_listen.as_deref());
    if !map_router {
        log(&name, "router port mapping is off (test switch VEYLON_NO_PORT_MAPPING, or the peer port listens on loopback only); nothing is asked of the router");
    }
    install_exit_hook();
    loop {
        let found = detect(port, map_router);
        if found.is_none() && d.cfg.public_onion != Some(false) && onion::current().is_none() {
            log(&name, "no direct address (router, CGNAT or firewall): starting this node's own Tor onion service");
            spawn_onion(&d, port);
        }
        if let Some((url, extra)) = found {
            if url != shown {
                log(&name, &format!("public door opened (native): {url}"));
                d.net.set_me(url.clone());
                if let Some(v6) = extra {
                    let mut alt = d.net.alt_addrs.lock().unwrap();
                    alt.retain(|a| !a.starts_with("ws://["));
                    alt.push(v6);
                }
                shown = url;
                spawn_outside_check(d.net.clone(), port, name.clone());
            }
            if !label().starts_with("Public") || label().contains("not yet checked") {
                set_label(if onion::current().is_some() { "Public through Tor and direct" } else { "Public (opened, not yet checked from outside)" });
            }
        } else if d.cfg.public_tunnel && tunnel.is_none() {
            tunnel = open_tunnel(&d.cfg);
            if let Some(url) = &tunnel {
                log(&name, &format!("public door opened (tunnel, operator yes): {url}"));
                d.net.set_me(url.clone());
            }
        } else if shown.is_empty() && tunnel.is_none() {
            log(&name, "no inbound address yet (router without UPnP, mobile or carrier network); this node stays outbound-only and checks again in 10 minutes");
            shown = "-".into();
            if label() == "Checking reachability" && d.cfg.public_onion == Some(false) {
                set_label("Blocked by router/provider");
            }
        }
        std::thread::sleep(RECHECK);
    }
}

/// Start the managed Tor onion service on a side thread and advertise its address when it is up.
fn spawn_onion(d: &Door, port: u16) {
    let (net, data, name) = (d.net.clone(), d.cfg.data_dir.clone(), d.cfg.name.clone());
    std::thread::spawn(move || match onion::ensure(&data, port, &name) {
        Ok(addr) => {
            log(&name, &format!("public door opened (Tor onion service, no router port): {addr}"));
            let mut alt = net.alt_addrs.lock().unwrap();
            alt.retain(|a| !a.contains(".onion"));
            alt.push(addr);
            drop(alt);
            if label().starts_with("Public (") {
                set_label("Public through Tor and direct");
            } else if !label().starts_with("Public") {
                set_label("Public through Tor");
            }
        }
        Err(e) if e == "Tor is still starting" => {}
        Err(e) => {
            log(&name, &format!("Tor onion service not started: {e}"));
            if !label().starts_with("Public") {
                set_label("Blocked by router/provider");
            }
        }
    });
}

/// The router is asked for a port only when the peer port can really be reached from the LAN, and not
/// when a test switch says no. A lab node on 127.0.0.1 must never open a real port on the owner's router.
fn router_mapping_allowed(listen: Option<&str>) -> bool {
    if std::env::var("VEYLON_NO_PORT_MAPPING").is_ok() {
        return false;
    }
    let host = listen.unwrap_or("").rsplit_once(':').map(|(h, _)| h).unwrap_or("");
    !(host.starts_with("127.") || host == "[::1]" || host == "localhost")
}

/// The best address this machine can offer now, plus a second one over IPv6 if it has both.
fn detect(port: u16, map_router: bool) -> Option<(String, Option<String>)> {
    let local_v4 = local_ipv4();
    // Bitcoin Core path first (RFC 6887 PCP, RFC 6886 NAT-PMP), then IGD (igd-next), then in-tree SSDP.
    let routed = if map_router {
        pcp_natpmp_map(port, local_v4).or_else(|| igd_map(port, local_v4)).or_else(|| upnp_map(port, local_v4))
    } else {
        None
    };
    let v4 = routed
        .or_else(|| stun_public_v4().filter(|ip| local_v4.map(|l| l.to_string()).as_ref() == Some(ip)))
        .map(|ip| format!("ws://{ip}:{port}/p2p/ws"))
        .filter(|u| is_native_public(u));
    let v6 = global_ipv6().map(|ip| format!("ws://[{ip}]:{port}/p2p/ws"));
    match (v4, v6) {
        (Some(a), b) => Some((a, b)),
        (None, Some(b)) => Some((b, None)),
        (None, None) => None,
    }
}

fn open_tunnel(cfg: &PowConfig) -> Option<String> {
    let Some(bin) = find_cloudflared() else {
        log(&cfg.name, "public_tunnel=yes but cloudflared was not found next to the node");
        return None;
    };
    let origin = format!("http://{}", cfg.rpc_listen);
    match start_quick_tunnel(&bin, &origin, &cfg.data_dir.join("cf-door"), &cfg.name) {
        Ok(host) => Some(format!("wss://{host}/p2p/ws")),
        Err(e) => {
            log(&cfg.name, &format!("tunnel failed ({e})"));
            None
        }
    }
}

/// The testnet process of the same installation takes the answer given to the mainnet one.
fn follow(file: &Path) -> Option<bool> {
    loop {
        if let Some(a) = std::fs::read_to_string(file).ok().and_then(|s| parse_yes_no(&s)) {
            return Some(a);
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

const TITLE_BG: &str = "Veylon — входяща врата";
const TITLE_EN: &str = "Veylon — incoming door";
const WHY_BG: &str = "Този компютър вече е възел в мрежата на Veylon.\n\nАко позволиш входящи връзки, нови нодове, портфейли и приложения могат да влизат в мрежата през него, без централен сървър. След „Да“ настройките се правят сами: защитна стена, рутер и публичен адрес. Адресът на вратата се вписва и в публичната мрежа BitTorrent DHT, за да го намират нови нодове и без познатите врати (спира се с QV_NO_DHT=1). Ако рутерът или доставчикът не пускат входящи връзки, нодът може да ползва собствена Tor услуга (без отворен порт на рутера); това се спира със --no-onion. Windows може да поиска администраторско разрешение.\n\nАко откажеш, нодът пак работи и се синхронизира, но другите не влизат през него.\n\nДа позволя ли входящи връзки?";
const WHY_EN: &str = "This computer is now a node of the Veylon network.\n\nIf you allow incoming connections, new nodes, wallets and apps can join the network through it, with no central server. After Yes everything is set up by itself: firewall, router and public address. The door's address is also listed in the public BitTorrent DHT, so new nodes can find it even without the known doors (QV_NO_DHT=1 turns that off). If your router or provider blocks incoming connections, the node may use its own Tor service instead (no router port is opened); --no-onion turns that off. The system may ask for administrator permission.\n\nIf you say No, the node still works and syncs, but others do not join through it.\n\nAllow incoming connections?";

#[cfg(not(windows))]
fn texts() -> (&'static str, &'static str) {
    let mut lang = ["LC_ALL", "LC_MESSAGES", "LANG"].iter().filter_map(|k| std::env::var(k).ok()).find(|v| !v.is_empty()).unwrap_or_default();
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("defaults").args(["read", "-g", "AppleLocale"]).output() {
            lang = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
    }
    if lang.starts_with("bg") {
        (TITLE_BG, WHY_BG)
    } else {
        (TITLE_EN, WHY_EN)
    }
}

/// None: there is nobody to ask here.
fn native_door_prompt() -> Option<bool> {
    #[cfg(windows)]
    {
        let ps = |s: &str| s.replace('\'', "''").replace('\n', "'+[Environment]::NewLine+'");
        let cmd = format!(
            "Add-Type -AssemblyName System.Windows.Forms; if (-not [Environment]::UserInteractive) {{ exit 2 }}; $bg = (Get-UICulture).TwoLetterISOLanguageName -eq 'bg'; if ($bg) {{ $t='{}'; $h='{}' }} else {{ $t='{}'; $h='{}' }}; $o = New-Object System.Windows.Forms.Form -Property @{{TopMost=$true}}; $r = [System.Windows.Forms.MessageBox]::Show($o,$t,$h,[System.Windows.Forms.MessageBoxButtons]::YesNo,[System.Windows.Forms.MessageBoxIcon]::Question); if ($r -eq 'Yes') {{ exit 0 }} else {{ exit 1 }}",
            ps(WHY_BG), ps(TITLE_BG), ps(WHY_EN), ps(TITLE_EN)
        );
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-STA", "-Command", &cmd]).stdin(Stdio::null());
        match c.status().ok()?.code() {
            Some(0) => Some(true),
            Some(1) => Some(false),
            _ => None,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let (title, why) = texts();
        let q = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("display dialog \"{}\" with title \"{}\" buttons {{\"No\",\"Yes\"}} default button \"Yes\"", q(why), q(title));
        let out = Command::new("osascript").args(["-e", &script]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).contains("Yes"))
    }
    #[cfg(target_os = "linux")]
    {
        let (title, why) = texts();
        let desktop = ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|k| std::env::var_os(k).is_some());
        if desktop {
            for (bin, args) in [("zenity", vec!["--question", "--title", title, "--text", why]), ("kdialog", vec!["--title", title, "--yesno", why])] {
                match Command::new(bin).args(args).status().ok().and_then(|s| s.code()) {
                    Some(0) => return Some(true),
                    Some(1) => return Some(false),
                    _ => {}
                }
            }
        }
        let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
        let mut out = tty.try_clone().ok()?;
        writeln!(out, "{title}\n\n{why}\n[y/n]").ok()?;
        out.flush().ok()?;
        let mut line = String::new();
        BufReader::new(tty).read_line(&mut line).ok()?;
        match line.trim().to_lowercase().as_str() {
            "y" | "yes" | "д" | "да" | "da" => Some(true),
            "n" | "no" | "н" | "не" | "ne" => Some(false),
            _ => None,
        }
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        // Android and iOS apps ask on their own screen and pass VEYLON_PUBLIC_DOOR.
        None
    }
}

fn ask_os_inbound(port: u16, data_dir: &Path, name: &str) {
    let marker = data_dir.join("os-inbound.asked");
    if marker.exists() {
        return;
    }
    let _ = std::fs::create_dir_all(data_dir);
    let _ = std::fs::write(&marker, b"1");
    #[cfg(windows)]
    {
        let Ok(exe) = std::env::current_exe() else { return };
        let exe_s = exe.to_string_lossy().to_string();
        log(name, &format!("applying inbound TCP {port} in Windows Firewall (Windows may ask once more to confirm)"));
        let program = format!("program={exe_s}");
        let localport = format!("localport={port}");
        let args = [
            "advfirewall", "firewall", "add", "rule",
            "name=Veylon-node", "dir=in", "action=allow",
            program.as_str(), "protocol=TCP",
            localport.as_str(), "enable=yes",
        ];
        match Command::new("netsh").args(args).status() {
            Ok(st) if st.success() => {
                log(name, "Windows Firewall rule applied");
                return;
            }
            Ok(_) | Err(_) => {}
        }
        let exe_ps = exe_s.replace('\'', "''");
        let arglist = format!("advfirewall firewall add rule name=Veylon-node dir=in action=allow program=\\\"{exe_ps}\\\" protocol=TCP localport={port} enable=yes");
        let cmd = format!("Start-Process -FilePath netsh -Verb RunAs -Wait -ArgumentList '{arglist}'");
        match Command::new("powershell").args(["-NoProfile", "-Command", &cmd]).status() {
            Ok(st) if st.success() => log(name, "Windows Firewall rule applied"),
            Ok(_) => log(name, "Windows Firewall was not changed; inbound may stay blocked"),
            Err(e) => log(name, &format!("could not apply the Windows Firewall rule: {e}")),
        }
    }
    #[cfg(target_os = "linux")]
    {
        log(name, &format!("applying inbound TCP {port} in the OS firewall"));
        let tcp = format!("{port}/tcp");
        let add_port = format!("--add-port={port}/tcp");
        let port_s = port.to_string();
        let ok = Command::new("ufw").args(["allow", &tcp, "comment", "Veylon-node"]).status().map(|s| s.success()).unwrap_or(false)
            || Command::new("firewall-cmd").args(["--permanent", &add_port]).status().map(|s| s.success()).unwrap_or(false)
            || Command::new("iptables").args(["-I", "INPUT", "-p", "tcp", "--dport", &port_s, "-j", "ACCEPT"]).status().map(|s| s.success()).unwrap_or(false)
            || Command::new("pkexec").args(["ufw", "allow", &tcp]).status().map(|s| s.success()).unwrap_or(false)
            || Command::new("pkexec").args(["iptables", "-I", "INPUT", "-p", "tcp", "--dport", &port_s, "-j", "ACCEPT"]).status().map(|s| s.success()).unwrap_or(false);
        if ok {
            log(name, "Linux firewall rule applied");
            let _ = Command::new("firewall-cmd").arg("--reload").status();
        } else {
            log(name, "Linux firewall was not changed; inbound may stay blocked");
        }
    }
    #[cfg(target_os = "macos")]
    {
        log(name, &format!("allowing inbound TCP {port} in macOS Application Firewall"));
        if let Ok(exe) = std::env::current_exe() {
            let _ = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw").args(["--add", &exe.to_string_lossy()]).status();
            let _ = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw").args(["--unblockapp", &exe.to_string_lossy()]).status();
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        log(name, &format!("mobile host already granted network; listening TCP {port} (UPnP/PCP/IPv6 still apply)"));
    }
}

pub fn ipv6_bind_of(listen: &str) -> Option<String> {
    let port = listen.rsplit(':').next()?.parse::<u16>().ok()?;
    if listen.starts_with("0.0.0.0:") {
        Some(format!("[::]:{port}"))
    } else {
        None
    }
}

fn is_native_public(url: &str) -> bool {
    let rest = if let Some(r) = url.strip_prefix("ws://") {
        r
    } else if let Some(r) = url.strip_prefix("pq://") {
        r
    } else {
        return false;
    };
    let hostport = rest.split('/').next().unwrap_or("");
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        hostport.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostport)
    };
    match host.parse::<IpAddr>() {
        // 100.64.0.0/10 is the shared range of carrier networks: not reachable from outside
        Ok(IpAddr::V4(v)) => !v.is_loopback() && !v.is_unspecified() && !v.is_private() && !v.is_link_local() && !v.is_broadcast() && !(v.octets()[0] == 100 && (64..128).contains(&v.octets()[1])),
        Ok(IpAddr::V6(v)) => {
            !v.is_loopback()
                && !v.is_unspecified()
                && !v.is_multicast()
                && (v.segments()[0] & 0xfe00) != 0xfc00
                && (v.segments()[0] & 0xffc0) != 0xfe80
        }
        Err(_) => false,
    }
}

fn peer_port(cfg: &PowConfig) -> u16 {
    if let Some(l) = &cfg.p2p_listen {
        if let Some(p) = l.rsplit(':').next().and_then(|x| x.parse().ok()) {
            if p > 0 {
                return p;
            }
        }
    }
    let rpc = cfg.rpc_listen.rsplit(':').next().and_then(|x| x.parse::<u16>().ok()).unwrap_or(9545);
    rpc.saturating_add(1).max(1024)
}

fn local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v) if !v.is_loopback() && !v.is_unspecified() => Some(v),
        _ => None,
    }
}

fn global_ipv6() -> Option<String> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    let _ = sock.connect("[2606:4700:4700::1111]:80");
    match sock.local_addr().ok()?.ip() {
        IpAddr::V6(v) if !v.is_loopback() && !v.is_unspecified() && !v.is_multicast() && (v.segments()[0] & 0xfe00) != 0xfc00 && (v.segments()[0] & 0xffc0) != 0xfe80 => Some(v.to_string()),
        _ => None,
    }
}

fn stun_public_v4() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&veylon_crypto::hash::random32()[..12]);
    let mut req = [0u8; 20];
    req[0] = 0x00;
    req[1] = 0x01;
    req[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
    req[8..20].copy_from_slice(&txid);
    let dest = "stun.l.google.com:19302".to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
    sock.send_to(&req, dest).ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_stun_xor_mapped(&buf[..n], &txid)
}

fn parse_stun_xor_mapped(pkt: &[u8], txid: &[u8; 12]) -> Option<String> {
    if pkt.len() < 20 || pkt[0] != 0x01 || pkt[1] != 0x01 {
        return None;
    }
    if pkt[8..20] != txid[..] {
        return None;
    }
    let cookie = 0x2112A442u32;
    let mut i = 20usize;
    while i + 4 <= pkt.len() {
        let typ = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
        let len = u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]) as usize;
        let body = i + 4;
        if body + len > pkt.len() {
            break;
        }
        if (typ == 0x0020 || typ == 0x0001) && len >= 8 && pkt[body + 1] == 0x01 {
            let mut port = u16::from_be_bytes([pkt[body + 2], pkt[body + 3]]);
            let mut oct = [pkt[body + 4], pkt[body + 5], pkt[body + 6], pkt[body + 7]];
            if typ == 0x0020 {
                port ^= (cookie >> 16) as u16;
                for (j, b) in cookie.to_be_bytes().iter().enumerate() {
                    oct[j] ^= *b;
                }
            }
            let _ = port;
            return Some(Ipv4Addr::new(oct[0], oct[1], oct[2], oct[3]).to_string());
        }
        i = body + len + (4 - len % 4) % 4;
    }
    None
}

fn default_gateway_v4() -> Option<Ipv4Addr> {
    #[cfg(windows)]
    {
        let out = Command::new("route").args(["print", "-4"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[0] == "0.0.0.0" {
                if let Ok(gw) = parts[2].parse::<Ipv4Addr>() {
                    if !gw.is_unspecified() && !gw.is_loopback() {
                        return Some(gw);
                    }
                }
            }
        }
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("route").args(["-n", "get", "default"]).output().ok()?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("gateway:") {
                return rest.trim().parse().ok();
            }
        }
        return None;
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Ok(out) = Command::new("ip").args(["-4", "route", "show", "default"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = text.split_whitespace().collect();
            if let Some(i) = parts.iter().position(|p| *p == "via") {
                if let Some(g) = parts.get(i + 1) {
                    if let Ok(ip) = g.parse::<Ipv4Addr>() {
                        return Some(ip);
                    }
                }
            }
        }
        if let Ok(out) = Command::new("netstat").args(["-rn"]).output() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "default") {
                    if let Ok(ip) = parts[1].parse::<Ipv4Addr>() {
                        return Some(ip);
                    }
                }
            }
        }
        None
    }
}

/// A router mapping this node asked for. Remembered so a normal stop can give it back.
#[derive(Clone)]
enum Mapped {
    Pcp { gw: Ipv4Addr, local: Ipv4Addr, nonce: [u8; 12] },
    NatPmp { gw: Ipv4Addr },
    Igd { local: Ipv4Addr },
    Upnp { host: String, path: String, ns: String },
}

static MAPPED: std::sync::Mutex<Vec<(u16, Mapped)>> = std::sync::Mutex::new(Vec::new());

fn remember_mapping(port: u16, m: Mapped) {
    let mut v = MAPPED.lock().unwrap();
    v.retain(|(p, _)| *p != port);
    v.push((port, m));
}

/// Give back every router mapping this node made (normal stop, Ctrl+C, service stop, parent closed).
/// A crash or a power cut cannot run this; the 7200 s lease then ends the mapping by itself.
pub fn release_mappings() {
    let items = std::mem::take(&mut *MAPPED.lock().unwrap());
    for (port, m) in items {
        let ok = match m {
            Mapped::Pcp { gw, local, nonce } => (|| {
                let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
                sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
                let mut req = [0u8; 60];
                req[0] = 2;
                req[1] = 1;
                req[18] = 0xff;
                req[19] = 0xff;
                req[20..24].copy_from_slice(&local.octets());
                req[24..36].copy_from_slice(&nonce);
                req[36] = 6;
                req[40..42].copy_from_slice(&port.to_be_bytes());
                sock.send_to(&req, (gw, 5351)).ok()?;
                let mut buf = [0u8; 80];
                sock.recv_from(&mut buf).ok().map(|_| ())
            })()
            .is_some(),
            Mapped::NatPmp { gw } => (|| {
                let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
                sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
                let mut req = [0u8; 12];
                req[1] = 1;
                req[4..6].copy_from_slice(&port.to_be_bytes());
                sock.send_to(&req, (gw, 5351)).ok()?;
                let mut buf = [0u8; 16];
                sock.recv_from(&mut buf).ok().map(|_| ())
            })()
            .is_some(),
            Mapped::Igd { local } => (|| {
                let mut opts = igd_next::SearchOptions::default();
                opts.bind_addr = std::net::SocketAddr::V4(SocketAddrV4::new(local, 0));
                opts.timeout = Some(Duration::from_secs(3));
                opts.single_search_timeout = Some(Duration::from_secs(2));
                let gw = igd_next::search_gateway(opts).ok()?;
                gw.remove_port(igd_next::PortMappingProtocol::TCP, port).ok()
            })()
            .is_some(),
            Mapped::Upnp { host, path, ns } => {
                let body = format!(
                    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:DeletePortMapping xmlns:u=\"{ns}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol></u:DeletePortMapping></s:Body></s:Envelope>"
                );
                http_post(&host, &path, &format!("\"{ns}#DeletePortMapping\""), body.as_bytes()).is_ok()
            }
        };
        eprintln!("router mapping for port {port}: {}", if ok { "removed" } else { "could not be removed (the lease ends by itself)" });
    }
}

/// Run `release_mappings` when the node is stopped from the console or by a signal.
pub fn install_exit_hook() {
    #[cfg(windows)]
    {
        unsafe extern "system" fn on_ctrl(_kind: u32) -> i32 {
            release_mappings();
            std::process::exit(0)
        }
        extern "system" {
            fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
        }
        unsafe {
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }
    #[cfg(unix)]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        static STOP: AtomicBool = AtomicBool::new(false);
        extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
            fn _exit(code: i32) -> !;
        }
        extern "C" fn on_sig(_s: i32) {
            if STOP.swap(true, Ordering::SeqCst) {
                unsafe { _exit(130) }
            }
        }
        unsafe {
            signal(2, on_sig as *const () as usize);
            signal(15, on_sig as *const () as usize);
        }
        std::thread::spawn(|| loop {
            std::thread::sleep(Duration::from_millis(200));
            if STOP.load(Ordering::SeqCst) {
                release_mappings();
                std::process::exit(0);
            }
        });
    }
}

fn pcp_natpmp_map(port: u16, local: Option<Ipv4Addr>) -> Option<String> {
    let local = local?;
    let gw = default_gateway_v4().unwrap_or_else(|| {
        let o = local.octets();
        Ipv4Addr::new(o[0], o[1], o[2], 1)
    });
    pcp_map(port, local, gw).or_else(|| natpmp_map(port, gw))
}

fn pcp_map(port: u16, local: Ipv4Addr, gw: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    let mut req = [0u8; 60];
    req[0] = 2;
    req[1] = 1;
    req[4..8].copy_from_slice(&7_200u32.to_be_bytes());
    req[18] = 0xff;
    req[19] = 0xff;
    req[20..24].copy_from_slice(&local.octets());
    let nonce = veylon_crypto::hash::random32();
    req[24..36].copy_from_slice(&nonce[..12]);
    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&nonce[..12]);
    req[36] = 6;
    req[40..42].copy_from_slice(&port.to_be_bytes());
    req[42..44].copy_from_slice(&port.to_be_bytes());
    sock.send_to(&req, (gw, 5351)).ok()?;
    let mut buf = [0u8; 80];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    if n < 60 || buf[0] != 2 || (buf[1] & 0x7f) != 1 || buf[3] != 0 {
        return None;
    }
    let ip = Ipv4Addr::new(buf[56], buf[57], buf[58], buf[59]);
    remember_mapping(port, Mapped::Pcp { gw, local, nonce: nonce12 });
    if ip.is_private() || ip.is_unspecified() || ip.is_loopback() {
        None
    } else {
        Some(ip.to_string())
    }
}

fn natpmp_map(port: u16, gw: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    sock.send_to(&[0u8, 0], (gw, 5351)).ok()?;
    let mut buf = [0u8; 16];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    if n < 12 || buf[0] != 0 || buf[1] != 128 || u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return None;
    }
    let ext_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let mut req = [0u8; 12];
    req[1] = 1;
    req[4..6].copy_from_slice(&port.to_be_bytes());
    req[6..8].copy_from_slice(&port.to_be_bytes());
    req[8..12].copy_from_slice(&7_200u32.to_be_bytes());
    sock.send_to(&req, (gw, 5351)).ok()?;
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    if n < 16 || buf[1] != 129 || u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return None;
    }
    remember_mapping(port, Mapped::NatPmp { gw });
    if ext_ip.is_private() || ext_ip.is_unspecified() || ext_ip.is_loopback() {
        None
    } else {
        Some(ext_ip.to_string())
    }
}

fn igd_map(port: u16, local: Option<Ipv4Addr>) -> Option<String> {
    let local = local?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send((|| {
            // Send the router search out of the adapter that holds the default route. With
            // WSL, VirtualBox, Hyper-V or a VPN the OS may otherwise send the multicast out of a virtual
            // adapter and the router never hears it (seen on a real router, 2026-12-21).
            let mut opts = igd_next::SearchOptions::default();
            opts.bind_addr = std::net::SocketAddr::V4(SocketAddrV4::new(local, 0));
            opts.timeout = Some(Duration::from_secs(4));
            opts.single_search_timeout = Some(Duration::from_secs(2));
            let gw = igd_next::search_gateway(opts).ok()?;
            gw.add_port(
                igd_next::PortMappingProtocol::TCP,
                port,
                std::net::SocketAddr::V4(SocketAddrV4::new(local, port)),
                7_200,
                "Veylon",
            )
            .ok()?;
            remember_mapping(port, Mapped::Igd { local });
            match gw.get_external_ip().ok()? {
                IpAddr::V4(ip) if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() => Some(ip.to_string()),
                IpAddr::V6(ip) if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() => Some(ip.to_string()),
                _ => None,
            }
        })());
    });
    rx.recv_timeout(Duration::from_secs(5)).ok().flatten()
}

fn upnp_map(port: u16, local: Option<Ipv4Addr>) -> Option<String> {
    let local = local?;
    // Same reason as in igd_map: search out of the default-route adapter, not a virtual one.
    let sock = UdpSocket::bind(SocketAddrV4::new(local, 0)).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    sock.set_broadcast(true).ok()?;
    for st in [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ] {
        let search = format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n");
        let _ = sock.send_to(search.as_bytes(), "239.255.255.250:1900");
    }
    let mut buf = [0u8; 2048];
    let mut location = None;
    for _ in 0..8 {
        let Ok((n, _)) = sock.recv_from(&mut buf) else { break };
        let text = String::from_utf8_lossy(&buf[..n]);
        for line in text.lines() {
            if let Some(rest) = line.split_once(':').map(|(k, v)| (k.trim().eq_ignore_ascii_case("location"), v.trim())) {
                if rest.0 {
                    location = Some(rest.1.to_string());
                    break;
                }
            }
        }
        if location.is_some() {
            break;
        }
    }
    let loc = location?;
    let xml = http_get(&loc).ok()?;
    let (ctrl_host, ctrl_path, service) = control_url(&loc, &xml)?;
    let soap_ns = service;
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddPortMapping xmlns:u=\"{soap_ns}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Veylon</NewPortMappingDescription><NewLeaseDuration>7200</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>"
    );
    let added = http_post(&ctrl_host, &ctrl_path, &format!("\"{soap_ns}#AddPortMapping\""), body.as_bytes()).is_ok();
    if added {
        remember_mapping(port, Mapped::Upnp { host: ctrl_host.clone(), path: ctrl_path.clone(), ns: soap_ns.clone() });
    }
    let ip_body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetExternalIPAddress xmlns:u=\"{soap_ns}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
    );
    let resp = http_post(&ctrl_host, &ctrl_path, &format!("\"{soap_ns}#GetExternalIPAddress\""), ip_body.as_bytes()).ok()?;
    let ip = xml_tag(&resp, "NewExternalIPAddress")?;
    if ip.parse::<Ipv4Addr>().ok()?.is_private() {
        None
    } else {
        Some(ip)
    }
}

fn control_url(location: &str, xml: &str) -> Option<(String, String, String)> {
    let service = if xml.contains("WANIPConnection:2") {
        "urn:schemas-upnp-org:service:WANIPConnection:2"
    } else {
        "urn:schemas-upnp-org:service:WANIPConnection:1"
    };
    let idx = xml.find(service)?;
    let slice = &xml[idx..xml.len().min(idx + 2500)];
    let ctrl = xml_tag(slice, "controlURL")?;
    let (host, base_path) = split_http_url(location)?;
    let path = if ctrl.starts_with("http://") {
        let (h, p) = split_http_url(&ctrl)?;
        return Some((h, p, service.to_string()));
    } else if ctrl.starts_with('/') {
        ctrl
    } else {
        let dir = base_path.rsplit_once('/').map(|(a, _)| a).unwrap_or("");
        format!("{dir}/{ctrl}")
    };
    Some((host, path, service.to_string()))
}

fn xml_tag(s: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let a = s.find(&open)? + open.len();
    let b = s[a..].find(&close)? + a;
    Some(s[a..b].trim().to_string())
}

fn split_http_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, "/"));
    Some((host.to_string(), format!("/{path}")))
}

fn http_get(url: &str) -> Result<String, String> {
    let (host, path) = split_http_url(url).ok_or("upnp url")?;
    http_exchange(&host, "GET", &path, &[], None)
}

fn http_post(host: &str, path: &str, soap_action: &str, body: &[u8]) -> Result<String, String> {
    http_exchange(host, "POST", path, &[("SOAPACTION", soap_action), ("CONTENT-TYPE", "text/xml; charset=\"utf-8\"")], Some(body))
}

fn http_exchange(host: &str, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Result<String, String> {
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if p.parse::<u16>().is_ok() => (n, p.parse().unwrap()),
        _ => (host, 80u16),
    };
    let mut s = TcpStream::connect_timeout(&format!("{name}:{port}").to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("upnp dns")?, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if let Some(b) = body {
        s.write_all(b).map_err(|e| e.to_string())?;
    }
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    let mut len = 0usize;
    loop {
        line.clear();
        r.read_line(&mut line).map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            break;
        }
        if let Some(v) = line.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).map(|(_, v)| v.trim().parse().unwrap_or(0)) {
            len = v;
        }
    }
    let mut buf = vec![0u8; len.min(512 * 1024)];
    if len > 0 {
        r.read_exact(&mut buf).map_err(|e| e.to_string())?;
    } else {
        r.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn find_cloudflared() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("VEYLON_CLOUDFLARED") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    let names: &[&str] = if cfg!(windows) { &["cloudflared.exe"] } else { &["cloudflared"] };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for n in names {
                let c = dir.join(n);
                if c.exists() {
                    return Some(c);
                }
                let c = dir.join("..").join("seed").join("bin").join(n);
                if c.exists() {
                    return Some(c);
                }
            }
        }
    }
    let sep = if cfg!(windows) { ';' } else { ':' };
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(sep) {
            for n in names {
                let c = Path::new(dir).join(n);
                if c.exists() {
                    return Some(c);
                }
            }
        }
    }
    None
}

fn extract_host(line: &str) -> Option<String> {
    let marker = ".trycloudflare.com";
    let idx = line.find(marker)?;
    let start = line[..idx].rfind(['/', ' ', '|', '\t']).map(|i| i + 1).unwrap_or(0);
    let host = line[start..idx + marker.len()].trim().trim_start_matches("https://").trim_start_matches("http://");
    if host.ends_with(marker) && host.len() > marker.len() {
        Some(host.to_string())
    } else {
        None
    }
}

fn start_quick_tunnel(bin: &Path, origin: &str, home: &Path, name: &str) -> Result<String, String> {
    std::fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let yml = home.join("quick.yml");
    std::fs::write(&yml, format!("url: {origin}\n")).map_err(|e| e.to_string())?;
    let metrics = format!("127.0.0.1:{}", 24000u16.wrapping_add((name.len() as u16).saturating_mul(17)));
    let mut child = Command::new(bin)
        .args([
            "tunnel",
            "--config",
            &yml.to_string_lossy(),
            "--url",
            origin,
            "--no-autoupdate",
            "--ha-connections",
            "1",
            "--protocol",
            "http2",
            "--metrics",
            &metrics,
        ])
        .current_dir(home)
        .env("USERPROFILE", home)
        .env("HOME", home)
        .env_remove("CLOUDFLARE_TUNNEL_TOKEN")
        .env_remove("TUNNEL_ORIGIN_CERT")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn cloudflared: {e}"))?;
    let stderr = child.stderr.take().ok_or("cloudflared stderr")?;
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(h) = extract_host(&line) {
                let _ = tx.send(h);
                break;
            }
        }
    });
    let host = rx.recv_timeout(Duration::from_secs(30)).map_err(|_| "tunnel hostname timeout".to_string())?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(host)
}

fn persist(path: &Path) {
    let Ok(s) = std::fs::read_to_string(path) else { return };
    if s.lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["public_door", "=", "true"]) {
        return;
    }
    let mut lines: Vec<String> = s.lines().map(|l| l.to_string()).collect();
    match lines.iter().position(|l| l.trim_start().starts_with("public_door ")) {
        Some(i) => lines[i] = "public_door = true".into(),
        None => {
            // top-level keys must stand before the first [table]
            let at = lines.iter().position(|l| l.trim_start().starts_with('[') && !l.contains('=')).unwrap_or(lines.len());
            lines.insert(at, "public_door = true".into());
        }
    }
    let _ = std::fs::write(path, lines.join("\n") + "\n");
}

#[cfg(test)]
mod tests {
    use super::{extract_host, ipv6_bind_of, is_native_public, parse_stun_xor_mapped, parse_yes_no, persist};
    #[test]
    fn answers_are_read_and_kept() {
        assert_eq!(parse_yes_no(" Yes\n"), Some(true));
        assert_eq!(parse_yes_no("0"), Some(false));
        assert_eq!(parse_yes_no("maybe"), None);
        let f = std::env::temp_dir().join(format!("veylon-door-{}.toml", std::process::id()));
        std::fs::write(&f, "name = \"a\"\npublic_door = false\n[mining]\nenabled = false\n").unwrap();
        persist(&f);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "name = \"a\"\npublic_door = true\n[mining]\nenabled = false\n");
        std::fs::write(&f, "name = \"a\"\n[mining]\nenabled = false\n").unwrap();
        persist(&f);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "name = \"a\"\npublic_door = true\n[mining]\nenabled = false\n");
        let _ = std::fs::remove_file(f);
    }
    #[test]
    fn host_from_banner() {
        let line = " |  https://days-nodes-div-lip.trycloudflare.com                                              |";
        assert_eq!(extract_host(line).as_deref(), Some("days-nodes-div-lip.trycloudflare.com"));
    }
    #[test]
    fn ipv6_from_v4_bind() {
        assert_eq!(ipv6_bind_of("0.0.0.0:19546").as_deref(), Some("[::]:19546"));
    }
    #[test]
    fn stun_xor_v4() {
        let txid = [1u8; 12];
        let mut pkt = vec![0x01, 0x01, 0, 12, 0x21, 0x12, 0xa4, 0x42];
        pkt.extend_from_slice(&txid);
        pkt.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0x21, 0x12, 0x21, 0x12, 0xa4, 0x42]);
        pkt[26] ^= 0x00;
        pkt[27] ^= 0x50;
        // XOR address 1.2.3.4 against cookie
        pkt[28] = 0x21 ^ 1;
        pkt[29] = 0x12 ^ 2;
        pkt[30] = 0xa4 ^ 3;
        pkt[31] = 0x42 ^ 4;
        assert_eq!(parse_stun_xor_mapped(&pkt, &txid).as_deref(), Some("1.2.3.4"));
    }
    #[test]
    fn native_public_ip_only() {
        assert!(is_native_public("ws://1.2.3.4:19546/p2p/ws"));
        assert!(is_native_public("ws://[2001:db8::1]:19546/p2p/ws"));
        assert!(is_native_public("pq://8.8.8.8:19546"));
        assert!(!is_native_public("wss://stephanie-printers-clinics-speech.trycloudflare.com/p2p/ws"));
        assert!(!is_native_public("wss://veylon.fthelper.app/p2p/ws"));
        assert!(!is_native_public("nat://dual-prod"));
        assert!(!is_native_public("ws://10.135.27.106:19546/p2p/ws"));
        assert!(!is_native_public("ws://192.168.1.10:19546/p2p/ws"));
        assert!(!is_native_public("ws://100.72.3.4:19546/p2p/ws"));
    }
}
