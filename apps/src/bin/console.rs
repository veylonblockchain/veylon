//! Coloured console edition: interactive menu or single commands (for servers).

use crossterm::style::{Color, Stylize};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;
use veylon_desktop::*;

fn say(color: Color, text: impl std::fmt::Display) {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        println!("{}", text.to_string().with(color));
    } else {
        println!("{text}");
    }
    let _ = std::io::stdout().flush();
}
fn ok(t: impl std::fmt::Display) {
    say(Color::Green, t)
}
fn warn(t: impl std::fmt::Display) {
    say(Color::Yellow, t)
}
fn bad(t: impl std::fmt::Display) {
    say(Color::Red, t)
}
fn info(t: impl std::fmt::Display) {
    say(Color::Cyan, t)
}

fn ask_gate_if_needed(s: &mut Settings, env: &Env) {
    if s.become_gate.is_some() || !std::io::stdin().is_terminal() {
        return;
    }
    info("Make this node a public gate so it helps the network?");
    info("If yes: the node tries to open one port by itself (router, then firewall) and checks from outside that it works.");
    info("Behind a strict router or office firewall it can still be public through another node (relay) or through Tor.");
    info("Nothing else is opened. The wallet and admin ports are never exposed. You can change this later.");
    info("If no: it only syncs. No port is opened and no Tor onion service is created.");
    loop {
        match ask("Yes or no / Да или не: ").as_deref() {
            Some("y") | Some("yes") | Some("да") | Some("da") => {
                s.become_gate = Some(true);
                break;
            }
            Some("n") | Some("no") | Some("не") | Some("ne") => {
                s.become_gate = Some(false);
                break;
            }
            Some(_) => warn("Please answer yes or no."),
            None => {
                s.become_gate = Some(false);
                break;
            }
        }
    }
    env.save_settings(s);
}

fn ask(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).ok()? == 0 {
        return None;
    }
    Some(line.trim().to_string())
}

/// Read a password without showing it.
fn ask_secret(prompt: &str) -> String {
    use crossterm::event::{read, Event, KeyCode, KeyEventKind, KeyModifiers};
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    if crossterm::terminal::enable_raw_mode().is_err() {
        return String::new();
    }
    let mut s = String::new();
    while let Ok(ev) = read() {
        if let Event::Key(k) = ev {
            if k.kind != KeyEventKind::Press {
                continue;
            }
            match k.code {
                KeyCode::Enter => break,
                KeyCode::Backspace => {
                    s.pop();
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    s.clear();
                    break;
                }
                KeyCode::Char(c) => s.push(c),
                _ => {}
            }
        }
    }
    let _ = crossterm::terminal::disable_raw_mode();
    println!();
    s
}

fn status_line(env: &Env) {
    let time = {
        let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        format!("{:02}:{:02}:{:02}Z", s / 3600 % 24, s / 60 % 60, s % 60)
    };
    let disk = human(dir_size(&env.data.join("data")));
    match node_status(env) {
        None => bad(format!("{time}  [STOPPED]  node is not running  ·  chain on disk {disk}")),
        Some(st) if veylon_desktop::loading(&st).is_some() => warn(format!("{time}  [LOADING]  reading the stored chain: {}%  ·  chain on disk {disk}", veylon_desktop::loading(&st).unwrap_or(0))),
        Some(st) => {
            let (h, peers) = (st["height"].as_u64().unwrap_or(0), st["peers"].as_u64().unwrap_or(0));
            let net = network_height(env);
            if synced(env, &st, net) {
                ok(format!("{time}  [SYNCED]   block {h}  ·  {peers} peers  ·  chain on disk {disk}"));
            } else {
                let n = net.unwrap_or(h).max(h).max(1);
                warn(format!("{time}  [SYNCING]  block {h}/{n} ({:.1}%)  ·  {peers} peers  ·  chain on disk {disk}", h as f64 * 100.0 / n as f64));
            }
        }
    }
    if let Some(w) = node_status(env).and_then(|st| veylon_desktop::health_warning(&st, env.load_settings().bulgarian)) {
        warn(format!("{time}  [NETWORK]  {w}"));
    }
    if running_pid(env, "miner").is_some() {
        let m = miner_stats(&tail(&env.log_file("miner"), 16_000));
        if m.building_dataset {
            warn(format!("{time}  [MINER]    preparing mining memory..."));
        } else {
            say(Color::Magenta, format!("{time}  [MINER]    {:.0} H/s  ·  blocks in the chain {}  ·  lost {}  ·  earned {:.2} VEY", m.hashrate, m.accepted, m.lost, m.earned));
        }
        if let Some(a) = miner_pays(env) {
            println!("          rewards go to {}...{}", a.get(..16).unwrap_or(&a), a.get(a.len().saturating_sub(6)..).unwrap_or(""));
        }
        if let Some(r) = m.rejected {
            bad(format!("          {r}"));
        }
    }
}

const CHOOSE: &str = "Mining waits: choose where the rewards go. Use 'wallet new', 'wallet restore' or 'address vey1...'.";

/// The miner keeps the address it was started with: start it again after a change.
fn repay(env: &Env) {
    let s = env.load_settings();
    if running_pid(env, "miner").is_some() && miner_outdated(env, &s) {
        stop(env, "miner");
        match start_miner(env, &s) {
            Ok(()) => ok("miner restarted with the new address"),
            Err(e) => bad(e),
        }
    }
}

/// The wallet made or restored here is opened from now on, and mining pays to it unless
/// another address was typed.
fn use_wallet(env: &Env, file: &std::path::Path, password: &str) {
    let Ok(address) = wallet_address(env, file, password) else { return };
    let mut s = env.load_settings();
    let moved = adopt_wallet(env, &mut s, &file.to_string_lossy(), &address);
    env.save_settings(&s);
    if moved {
        info("Mining rewards now go to this wallet.");
    } else if payout_address(env, &s).as_deref() != Some(address.as_str()) {
        warn("Mining rewards still go to the address you gave before. To change it: address <your address>");
    }
    repay(env);
}

/// Start the miner after the node has caught up.
fn mine_when_synced(env: &Env, s: &Settings) -> Result<(), String> {
    // Nothing chosen: the node still runs, the miner does not.
    if payout_address(env, s).is_none() {
        if s.pool.trim().is_empty() && s.storage != Storage::Light {
            start_node_with(env, s)?;
        }
        return Err(CHOOSE.into());
    }
    if s.pool.trim().is_empty() {
        if s.storage == Storage::Light {
            return Err("A light node cannot mine. Use 'storage pruned' or a pool.".into());
        }
        start_node_with(env, s)?;
        let mut waited = 0u32;
        loop {
            if let Some(st) = node_status(env) {
                if synced(env, &st, network_height(env)) {
                    break;
                }
                warn(format!("waiting for the node to catch up (block {})...", st["height"]));
            } else if waited > 90 && running_pid(env, "node").is_none() {
                return Err(format!("the node did not start, see {}", env.host().log_file("node").display()));
            }
            waited += 3;
            std::thread::sleep(Duration::from_secs(3));
        }
    }
    start_miner(env, s)
}

fn run_forever(env: &Env, mine: bool) {
    info("Running. Press Ctrl+C to leave; the node and miner keep running. Use 'stop' to end them.");
    loop {
        // read again every time: the address may be chosen while this runs
        let s = &env.load_settings();
        if mine && running_pid(env, "miner").is_some() && miner_outdated(env, s) {
            stop(env, "miner");
        }
        if veylon_desktop::update_running() {
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }
        restart_if_updated();
        if s.pool.trim().is_empty() || !mine {
            if let Err(e) = start_node_with(env, s) {
                bad(e);
            }
        }
        if mine && running_pid(env, "miner").is_none() {
            match mine_when_synced(env, s) {
                Ok(()) => ok("miner started"),
                Err(e) => bad(e),
            }
        }
        status_line(env);
        std::thread::sleep(Duration::from_secs(10));
    }
}

fn wallet_password(file: &std::path::Path) -> String {
    if file.extension().is_some_and(|e| e == "key") {
        return String::new();
    }
    match std::env::var("VEYLON_WALLET_PASS") {
        Ok(p) => p,
        Err(_) => ask_secret("Wallet password: "),
    }
}

fn wallet_cmd(env: &Env, args: &[String]) {
    let file = std::env::var_os("VEYLON_WALLET").map(PathBuf::from).unwrap_or_else(|| default_wallet(env));
    let what = args.first().map(String::as_str).unwrap_or("balance");
    info(format!("Wallet file: {}", file.display()));
    let r = match what {
        "new" => {
            let file = env.folder().join("wallet.json");
            if file.exists() {
                return bad(format!("{} already exists, nothing was changed.", file.display()));
            }
            let _ = file.parent().map(std::fs::create_dir_all);
            let p = ask_secret("New password (at least 8 characters): ");
            if p != ask_secret("Repeat password: ") || p.len() < 8 {
                return bad("Passwords differ or are too short.");
            }
            warn("Write down the recovery key shown below. It is shown only once.");
            let made = wallet(env, &file, &p, &["new", "--show-seed"]);
            if made.is_ok() {
                use_wallet(env, &file, &p);
            }
            made
        }
        "restore" => {
            let dir = env.folder();
            let _ = std::fs::create_dir_all(&dir);
            // never write over a wallet that is already there
            let file = ["wallet.json".to_string(), "restored-wallet.json".to_string()]
                .into_iter()
                .chain((2..).map(|n| format!("restored-wallet-{n}.json")))
                .map(|n| dir.join(n))
                .find(|p| !p.exists())
                .expect("a free file name");
            let seed = ask_secret("Recovery key (64 characters): ").trim().to_string();
            if seed.len() < 64 {
                return bad("That is not a whole recovery key.");
            }
            let p = ask_secret("New password (at least 8 characters): ");
            if p != ask_secret("Repeat password: ") || p.len() < 8 {
                return bad("Passwords differ or are too short.");
            }
            let tmp = secret_file(env, "seed");
            let _ = std::fs::write(&tmp, &seed);
            let made = wallet(env, &file, &p, &["import", "--seed-file", &tmp.to_string_lossy()]);
            let _ = std::fs::remove_file(&tmp);
            if made.is_ok() {
                info(format!("Restored to {}", file.display()));
                use_wallet(env, &file, &p);
            }
            made
        }
        "address" => wallet_address(env, &file, &wallet_password(&file)),
        "balance" => wallet(env, &file, &wallet_password(&file), &["balance"]),
        "send" => {
            let (Some(to), Some(amount)) = (args.get(1), args.get(2)) else {
                return bad("Use: wallet send <address or @file> <amount>");
            };
            let to = match to.strip_prefix('@') {
                Some(f) => std::fs::read_to_string(f).unwrap_or_default().trim().to_string(),
                None => to.clone(),
            };
            let p = wallet_password(&file);
            // a name is resolved first, shown with its safety code, and paid to exactly that address
            let to = if veylon_desktop::is_name(&to) {
                match veylon_desktop::check_name(env, &file, &to) {
                    Ok((code, address)) => {
                        warn(format!("{to}: safety code {code}. Compare it with the recipient before a first payment."));
                        warn(format!("Send {amount} VEY to {to}? This cannot be undone."));
                        address
                    }
                    Err(e) => return bad(e),
                }
            } else {
                warn(format!("Send {amount} VEY to {}... ? This cannot be undone.", to.chars().take(24).collect::<String>()));
                to
            };
            if ask("Type YES to send: ").as_deref() != Some("YES") {
                return warn("Cancelled, nothing was sent.");
            }
            send(env, &file, &p, &to, amount)
        }
        // Short names work on every network (on mainnet after miners vote them in).
        // On the test network every command of the wallet program can be used.
        _ if !env.mainnet() || what.starts_with("handle") => {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            let p = if what == "help" || what == "status" { String::new() } else { wallet_password(&file) };
            wallet(env, &file, &p, &a)
        }
        _ => Err("wallet commands: new, restore, address, balance, send, handle, handle-claim, handle-show (more on the test network)".into()),
    };
    match r {
        Ok(t) => ok(t),
        Err(e) => bad(e),
    }
}

/// At start and restart: install a newer signed version, if there is one.
fn auto_update(env: &Env, s: &Settings) {
    if s.auto_update {
        update_now(env);
    }
}

/// Keep a running installation up to date. Ends when the user stops everything or turns updates off.
fn update_watch(env: &Env) {
    let beat = veylon_desktop::watch_beat(env);
    let every = Duration::from_secs(veylon_desktop::update_interval());
    let mut next = std::time::Instant::now() + every.min(Duration::from_secs(300));
    let _ = std::fs::write(&beat, APP_VERSION);
    loop {
        std::thread::sleep(Duration::from_secs(5));
        // `stop` removes the file
        if !beat.is_file() || !env.load_settings().auto_update {
            break;
        }
        let _ = std::fs::write(&beat, APP_VERSION);
        if std::time::Instant::now() < next {
            continue;
        }
        next = std::time::Instant::now() + every;
        update_now(env);
        if let Some(v) = veylon_desktop::newer_installed() {
            // continue as the new program
            ok(format!("updater restarts as {v}"));
            let _ = std::fs::remove_file(&beat);
            veylon_desktop::spawn_watch(env);
            return;
        }
    }
    let _ = std::fs::remove_file(&beat);
}

/// Once per version: tell what was wrong and what was fixed.
fn show_whats_new(env: &Env, s: &mut Settings) {
    if s.seen_notes == APP_VERSION {
        return;
    }
    let (title, items) = veylon_desktop::whats_new(s.bulgarian);
    info(format!("{APP_VERSION}: {title}"));
    for i in items {
        println!("  - {i}");
    }
    s.seen_notes = APP_VERSION.into();
    env.save_settings(s);
}

/// The programs on disk were updated while this one kept running: hand over to the new one.
fn restart_if_updated() {
    let Some(v) = veylon_desktop::newer_installed() else { return };
    ok(format!("version {v} is installed, restarting"));
    let Ok(exe) = std::env::current_exe() else { return };
    // Linux names a replaced running file "name.old-PID" or "name (deleted)"
    let exe = exe.with_file_name(veylon_desktop::exe_name("veylon-console"));
    let mut c = std::process::Command::new(exe);
    c.args(std::env::args_os().skip(1));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = c.exec();
        bad(format!("could not restart: {e}"));
    }
    #[cfg(windows)]
    {
        if c.spawn().is_ok() {
            std::process::exit(0);
        }
    }
}

/// True if there was something to say (installed or failed).
fn update_now(env: &Env) -> bool {
    let r = match check_update() {
        Ok(Some(u)) => {
            info(format!("installing version {}...", u.version));
            apply_update(env, &u).and_then(|a| {
                let a = a.ok_or_else(|| format!("version {} exists, but this folder has no Veylon program set that the updater can replace", u.version))?;
                if a.miner_was_running {
                    match mine_when_synced(env, &env.load_settings()) {
                        Ok(()) => ok("mining resumed"),
                        Err(e) => bad(e),
                    }
                }
                Ok(Some(u.version.clone()))
            })
        }
        Ok(None) => return false,
        Err(e) => Err(e),
    };
    match r {
        Ok(Some(v)) => ok(format!("updated to {v} (signature and SHA-256 verified)")),
        Ok(None) => return false,
        Err(e) => warn(format!("update skipped: {e}")),
    }
    true
}

/// Install a system service so the node runs without anyone signed in.
fn service(env: &Env, s: &Settings, mine: bool) {
    let exe = std::env::current_exe().unwrap_or_default();
    let verb = if mine { "run --mine" } else { "run" };
    if cfg!(windows) {
        let task = format!("\"{}\" {verb}", exe.display());
        let done = quiet("schtasks.exe").args(["/Create", "/F", "/SC", "ONLOGON", "/TN", "Veylon", "/TR", &task]).output();
        match done {
            Ok(o) if o.status.success() => ok("Scheduled task 'Veylon' created (starts at sign-in). Remove: schtasks /Delete /TN Veylon"),
            _ => bad("Could not create the task. Run this window as administrator."),
        }
        return;
    }
    let _ = s;
    let user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let unit = format!(
        "[Unit]\nDescription=Veylon node\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nUser={user}\nEnvironment=HOME={}\nEnvironment=VEYLON_DATA={}\nEnvironment=VEYLON_NETWORK={}\nEnvironment=VEYLON_RPC={}\nExecStart=\"{}\" {verb}\nRestart=always\nRestartSec=10\n\n[Install]\nWantedBy=multi-user.target\n",
        std::env::var("HOME").unwrap_or_default(),
        env.data.display(),
        env.network,
        env.rpc,
        exe.display()
    );
    match std::fs::write("/etc/systemd/system/veylon.service", &unit) {
        Ok(()) => {
            let _ = quiet("systemctl").arg("daemon-reload").status();
            let _ = quiet("systemctl").args(["enable", "--now", "veylon"]).status();
            ok("Service installed and started. Logs: journalctl -u veylon -f   Stop: sudo systemctl disable --now veylon");
        }
        Err(e) => bad(format!("Cannot write the service file ({e}). Run with sudo.")),
    }
}

fn help() {
    info("Veylon console");
    println!("  status [--watch]          node, sync, disk and miner");
    println!("  node start | stop         background node");
    println!("  miner start | stop        background miner (waits for sync first)");
    println!("  run [--mine]              stay in front, restart if something stops (servers)");
    println!("  background                start node (and miner if chosen) and return");
    println!("  stop                      stop node and miner");
    println!("  peer add <link|address>   connect through a node somebody shared with you");
    println!("  peer list                 public nodes that answer right now");
    println!("  peer invite               show a link others can use to join");
    println!("  storage pruned|light|full how much blockchain to keep");
    println!("  address [vey1...|vey1@name|old-key]  where mining rewards go");
    println!("  threads <n>               mining threads");
    println!("  pool status               is the pool live, workers, blocks, what you are owed\n  pool <url|off> [key]      pool mining (key only for a private pool; weak machines: also set memory light)");
    println!("  wallet new|restore|address|balance|send <to> <amount>|handle|handle-claim");
    println!("  network mainnet|testnet   change network (stops node and miner first)");
    println!("  --testnet <command>       run one command on the test network");
    println!("  wallet <any command>      test network only: tokens, names, HTLC, EVM... ('wallet help')");
    println!("  autostart on|off          start when you sign in");
    println!("  update [on|off]           install a newer signed version (automatic at start)");
    println!("  service [--mine]          install a system service (servers)");
    println!("  install                   one-click install for this user");
    println!("  uninstall [--yes]         remove the programs (wallet and chain data stay)");
}

fn command(env: &Env, args: &[String]) -> bool {
    let mut s = env.load_settings();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let report = |r: Result<(), String>, good: &str| match r {
        Ok(()) => ok(good),
        Err(e) => bad(e),
    };
    match a.as_slice() {
        ["status"] => {
            show_whats_new(env, &mut s);
            status_line(env)
        }
        ["update-watch"] => update_watch(env),
        ["version"] => println!("veylon-apps {APP_VERSION}"),
        ["update"] => {
            if !update_now(env) {
                ok(format!("no newer version (this is {APP_VERSION})"));
            }
        }
        ["update", v @ ("on" | "off")] => {
            s.auto_update = *v == "on";
            env.save_settings(&s);
            ok(format!("automatic updates: {v}"));
        }
        ["status", "--watch"] => loop {
            status_line(env);
            std::thread::sleep(Duration::from_secs(5));
        },
        ["node", "start"] => {
            ask_gate_if_needed(&mut s, env);
            report(start_node_with(env, &s), "node started in the background")
        }
        ["node", "stop"] => {
            stop(env, "node");
            ok("node stopped");
        }
        ["peer", "add", link] => match add_peer(env, link) {
            Ok((a, true)) => ok(format!("added {a} (restart the node to use it)")),
            Ok((a, false)) => ok(format!("{a} is already in the list")),
            Err(e) => bad(e),
        },
        ["peer", "list"] => {
            let nodes = active_nodes(env);
            if nodes.is_empty() {
                bad("no public node answered");
            }
            for (host, height) in nodes {
                println!("{host}  height {height}  {}", peer_invite(&format!("wss://{host}/p2p/ws")));
            }
        }
        ["peer", "invite"] => match invite_address(env) {
            Some((a, own)) => {
                info(if own { "invite to your node:" } else { "your node takes no incoming connections; invite to a public node:" });
                println!("{}", peer_invite(&a));
            }
            None => bad("no public node known on this network"),
        },
        ["miner", "start"] => {
            ask_gate_if_needed(&mut s, env);
            report(mine_when_synced(env, &s), "miner started in the background")
        }
        ["miner", "stop"] => {
            stop(env, "miner");
            ok("miner stopped");
        }
        ["run"] => {
            auto_update(env, &s);
            show_whats_new(env, &mut s);
            ask_gate_if_needed(&mut s, env);
            veylon_desktop::spawn_watch(env);
            run_forever(env, false)
        }
        ["run", "--mine"] => {
            auto_update(env, &s);
            show_whats_new(env, &mut s);
            ask_gate_if_needed(&mut s, env);
            veylon_desktop::spawn_watch(env);
            run_forever(env, true)
        }
        ["background"] => {
            auto_update(env, &s);
            show_whats_new(env, &mut s);
            veylon_desktop::spawn_watch(env);
            ask_gate_if_needed(&mut s, env);
            if s.autostart_mine {
                report(mine_when_synced(env, &s), "node and miner started");
            } else {
                ask_gate_if_needed(&mut s, env);
                report(start_node_with(env, &s), "node started");
            }
        }
        ["stop"] => {
            let _ = std::fs::remove_file(veylon_desktop::watch_beat(env));
            stop(env, "miner");
            stop(env, "node");
            ok("node and miner stopped");
        }
        ["storage", v] => {
            s.storage = match *v {
                "full" => Storage::Full,
                "light" => Storage::Light,
                "pruned" => Storage::Pruned,
                _ => {
                    bad("use: pruned, light or full");
                    return true;
                }
            };
            env.save_settings(&s);
            ok(format!("storage: {v} (restart the node to apply)"));
        }
        ["address"] => match payout_address(env, &s) {
            Some(a) => info(format!("Mining rewards go to {a}")),
            None => warn(CHOOSE),
        },
        ["address", "old-key"] => match env.node_address() {
            Some(_) => {
                s.address.clear();
                s.node_key_ok = true;
                env.save_settings(&s);
                warn("Rewards go to the key an older version made by itself (no password). Keep its file.");
                repay(env);
            }
            None => bad("there is no such key on this computer"),
        },
        ["address", v] => {
            if veylon_desktop::is_name(v) {
                // a short name is checked on the chain and stored as the full address it pays now
                match veylon_desktop::check_name(env, &default_wallet(env), v) {
                    Ok((code, address)) => {
                        warn(format!("{v}: safety code {code}."));
                        s.address = address;
                    }
                    Err(e) => {
                        bad(e);
                        return true;
                    }
                }
            } else {
                s.address = v.to_string();
            }
            env.save_settings(&s);
            ok("payout address saved");
            repay(env);
        }
        ["threads", v] => match v.parse::<u32>() {
            Ok(n) if n >= 1 => {
                s.threads = n.min(cores());
                env.save_settings(&s);
                ok(format!("threads: {}", s.threads));
            }
            _ => bad("give a number of 1 or more"),
        },
        ["network"] => info(format!("network: {}", env.network)),
        ["network", v] => {
            let target = match *v {
                "mainnet" | "main" => MAINNET,
                "testnet" | "test" | "testnet-v2" | "testnet-v3" => TESTNET,
                _ => {
                    bad("use: mainnet or testnet");
                    return true;
                }
            };
            if target != env.network {
                stop(env, "miner");
                // the two public networks share one node, which keeps running
                if Env::for_network(target).host().data != env.host().data {
                    stop(env, "node");
                }
            }
            report(save_network(target), &format!("network: {target} (its own wallet, data and settings)"));
        }
        ["pool", "status"] => {
            if s.pool.trim().is_empty() {
                bad("no pool saved: use  pool <url> [key]");
            } else {
                ok(pool_summary(&s.pool, &s.address, s.bulgarian));
            }
        }
        ["pool", v, rest @ ..] => {
            s.pool = if *v == "off" { String::new() } else { v.to_string() };
            // A private pool needs the key from the owner's invite; the public pool needs none.
            s.pool_key = if *v == "off" { String::new() } else { rest.first().map(|k| k.to_string()).unwrap_or_default() };
            env.save_settings(&s);
            ok(if s.pool_key.is_empty() { "pool saved" } else { "private pool saved (the key is kept in your settings)" });
        }
        ["wallet", rest @ ..] => wallet_cmd(env, &rest.iter().map(|x| x.to_string()).collect::<Vec<_>>()),
        ["autostart", v] => report(set_autostart(*v == "on"), "autostart updated"),
        ["service"] => service(env, &s, false),
        ["service", "--mine"] => service(env, &s, true),
        ["install"] => match install() {
            Ok(p) => ok(format!("installed to {}", p.display())),
            Err(e) => bad(e),
        },
        ["uninstall"] | ["uninstall", "--yes"] => {
            let yes = a.contains(&"--yes");
            let mut go = yes;
            if !yes {
                println!("Remove the Veylon programs from this computer?");
                println!("Your wallet and the blockchain data stay (folder {}). Type yes to continue:", env.data.display());
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                go = matches!(line.trim().to_lowercase().as_str(), "yes" | "y" | "da" | "да");
            }
            if go {
                match veylon_desktop::uninstall() {
                    Ok(d) => ok(format!("Veylon was removed ({} is deleted in a moment). Wallet and chain data are kept.", d.display())),
                    Err(e) => bad(e),
                }
            } else {
                ok("nothing was changed");
            }
        }
        ["help"] | ["--help"] | ["-h"] => help(),
        _ => return false,
    }
    true
}

fn menu(mut env: Env) {
    say(Color::Magenta, "\n  V E Y L O N   console\n");
    loop {
        if !env.mainnet() {
            warn("  TEST NETWORK: these coins have no value  (wallet help = all test commands)");
        }
        status_line(&env);
        println!();
        info("  1) start node      2) stop node      3) start mining    4) stop mining");
        info("  5) wallet balance  6) my address     7) send VEY        8) new wallet");
        info("  9) settings help   i) install        r) refresh         0) exit");
        info("  a) restore wallet");
        info(if env.mainnet() { "  t) switch to TEST network" } else { "  t) switch to MAIN network   w) test wallet command" });
        let Some(c) = ask("> ") else { return };
        let cmd: Vec<String> = match c.as_str() {
            "1" => vec!["node".into(), "start".into()],
            "2" => vec!["node".into(), "stop".into()],
            "3" => vec!["miner".into(), "start".into()],
            "4" => vec!["miner".into(), "stop".into()],
            "5" => vec!["wallet".into(), "balance".into()],
            "6" => vec!["wallet".into(), "address".into()],
            "7" => vec!["wallet".into(), "send".into(), ask("Recipient (or @file): ").unwrap_or_default(), ask("Amount: ").unwrap_or_default()],
            "8" => vec!["wallet".into(), "new".into()],
            "a" => vec!["wallet".into(), "restore".into()],
            "9" => vec!["help".into()],
            "i" => vec!["install".into()],
            "t" => {
                command(&env, &["network".into(), if env.mainnet() { "testnet".into() } else { "mainnet".into() }]);
                env = Env::detect();
                continue;
            }
            "w" if !env.mainnet() => {
                let line = ask("veylon-wallet ").unwrap_or_default();
                std::iter::once("wallet".to_string()).chain(line.split_whitespace().map(str::to_string)).collect()
            }
            "0" | "q" => {
                warn("The node and miner keep running in the background.");
                return;
            }
            _ => continue,
        };
        command(&env, &cmd);
    }
}

fn main() {
    #[cfg(windows)]
    let _ = crossterm::ansi_support::supports_ansi();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // --testnet / --mainnet choose the network for this run only.
    let once = match args.first().map(String::as_str) {
        Some("--testnet") => Some(TESTNET),
        Some("--mainnet") => Some(MAINNET),
        _ => None,
    };
    let env = match once {
        Some(n) => {
            args.remove(0);
            Env::for_network(n)
        }
        None => Env::detect(),
    };
    if args.is_empty() {
        menu(env);
    } else if !command(&env, &args) {
        help();
        std::process::exit(2);
    }
}
