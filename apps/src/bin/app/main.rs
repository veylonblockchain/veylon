#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod balance;
mod explore;
mod holo;
mod pages;
mod shortcut;
mod ui;
mod veilos;
mod veilos_embed;
mod wallet;
mod wizard;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use ui::*;
use veylon_desktop::*;

#[derive(Clone, Default)]
pub struct Snapshot {
    pub status: Option<serde_json::Value>,
    /// Holographic pieces in this node's folder.
    pub pieces: Pieces,
    pub holo_configured: Option<bool>,
    /// The local node's /api/peers answer (peers and entry points).
    pub network: Option<serde_json::Value>,
    /// Read-only status from a public node.
    pub public: Option<serde_json::Value>,
    pub net_height: Option<u64>,
    pub node_ours: bool,
    pub miner_on: bool,
    pub miner: MinerStats,
    /// Blocks found in earlier runs (kept across updates and restarts).
    pub mined_before: Mined,
    pub data_bytes: u64,
    pub free_disk: Option<u64>,
    pub free_ram: u64,
    pub block_bytes: Option<u64>,
    pub node_log: String,
    pub miner_log: String,
    pub blocks_per_sec: f64,
    pub my_rates: Vec<f64>,
    pub net_rates: Vec<f64>,
}

pub fn net_rate(v: &serde_json::Value) -> f64 {
    v["network_hashrate"]["cpu"].as_f64().unwrap_or(0.0) + v["network_hashrate"]["gpu"].as_f64().unwrap_or(0.0)
}

fn push_sample(v: &mut Vec<f64>, x: f64) {
    v.push(x);
    if v.len() > 240 {
        v.remove(0);
    }
}

/// Polls everything off the UI thread so the window never freezes.
fn monitor(env: Env, shared: Arc<Mutex<Snapshot>>, ctx: egui::Context, done: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut n = 0u64;
        let mut snap = Snapshot::default();
        let mut prev: Option<(Instant, u64)> = None;
        while !done.load(Ordering::Relaxed) {
            snap.status = node_status(&env);
            snap.network = snap.status.as_ref().and_then(|_| veylon_desktop::get_json(&format!("http://{}", env.rpc), "/api/peers", 2));
            snap.node_ours = running_pid(&env, "node").is_some();
            if n % 16 == 0 {
                snap.pieces = veylon_desktop::holo_pieces(&env);
            }
            snap.holo_configured = veylon_desktop::holo_configured(&env);
            snap.miner_on = running_pid(&env, "miner").is_some();
            snap.miner_log = tail(&env.log_file("miner"), 16_000);
            snap.miner = miner_stats(&snap.miner_log);
            snap.mined_before = veylon_desktop::mined_before(&env);
            snap.node_log = tail(&env.log_file("node"), 8_000);
            snap.free_disk = free_disk(&env.data);
            snap.free_ram = free_ram();
            if let Some(h) = snap.status.as_ref().and_then(|s| s["height"].as_u64()) {
                match prev {
                    Some((t, old)) if t.elapsed() >= Duration::from_secs(5) => {
                        snap.blocks_per_sec = h.saturating_sub(old) as f64 / t.elapsed().as_secs_f64();
                        prev = Some((Instant::now(), h));
                    }
                    None => prev = Some((Instant::now(), h)),
                    _ => {}
                }
            }
            if snap.miner_on && n % 3 == 0 {
                push_sample(&mut snap.my_rates, snap.miner.hashrate);
            }
            // Show the local picture first; the public node can take a few seconds.
            *shared.lock().unwrap() = snap.clone();
            ctx.request_repaint();
            if n % 8 == 0 {
                snap.public = public_status(&env).or(snap.public.take());
                snap.net_height = snap.public.as_ref().and_then(|p| p["height"].as_u64());
                snap.data_bytes = dir_size(&env.data.join("data"));
                snap.block_bytes = average_block_bytes(&env).or(snap.block_bytes);
                if let Some(p) = snap.status.as_ref().or(snap.public.as_ref()) {
                    push_sample(&mut snap.net_rates, net_rate(p));
                }
                *shared.lock().unwrap() = snap.clone();
                ctx.request_repaint();
            }
            n += 1;
            std::thread::sleep(Duration::from_millis(1500));
        }
    });
}

/// Encrypting an existing chain can take a while, so it must not block the window.
fn protect_in_background(env: &Env) {
    let env = env.clone();
    std::thread::spawn(move || protect(&env));
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tab {
    Wallet,
    Network,
    VeilOs,
    Tools,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NetworkSection {
    Overview,
    Node,
    Miner,
    Explorer,
}

pub struct App {
    pub env: Env,
    pub edition: Edition,
    pub s: Settings,
    saved: String,
    pub tab: Tab,
    pub net_section: NetworkSection,
    shared: Arc<Mutex<Snapshot>>,
    /// Tells the background poller of the previous network to end.
    monitor_stop: Arc<AtomicBool>,
    pub ask_switch: Option<&'static str>,
    pub error: Option<String>,
    pub info: Option<String>,
    /// Waiting for the node to catch up before the miner starts.
    pub want_mine: bool,
    pub starting_node: Option<Receiver<Result<(), String>>>,
    /// Last pool summary line, its pending answer, and when it was asked for.
    pub pool_info: String,
    pub pool_rx: Option<Receiver<String>>,
    pub pool_at: Option<Instant>,
    pub autostart: bool,
    ask_close: bool,
    closing: bool,
    pub wallet: wallet::WalletUi,
    pub explorer: explore::ExplorerUi,
    pub veilos: veilos::VeilOsUi,
    pub create: explore::CreateUi,
    pub update: pages::UpdateUi,
    update_seen: std::time::Instant,
    pub peer_link: String,
    pub holo_test: holo::RebuildTest,
    pub show_invite_qr: bool,
    pub invite_qr: Option<(String, egui::TextureHandle)>,
    /// Step of the first-run assistant; None when it is finished.
    pub wizard: Option<u8>,
    logo: egui::TextureHandle,
}

impl App {
    pub fn t(&self, en: &'static str, bg: &'static str) -> &'static str {
        if self.s.bulgarian {
            bg
        } else {
            en
        }
    }

    pub fn start_node_async(&mut self) {
        if self.starting_node.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let (env, storage, gate) = (self.env.clone(), self.s.storage, self.s.become_gate);
        std::thread::spawn(move || {
            let _ = tx.send(start_node_gate(&env, storage, gate));
        });
        self.starting_node = Some(rx);
    }

    pub fn start_mining(&mut self) {
        self.error = None;
        if self.s.pool.trim().is_empty() {
            if self.s.storage == Storage::Light {
                self.error = Some(self.t("A light node cannot mine. Choose Pruned or Full storage on the Node page, or join a pool.", "Лек нод не може да копае. Избери „Орязан“ или „Пълен“ в страницата Нод, или се включи в пул.").into());
                return;
            }
            self.start_node_async();
        }
        self.want_mine = true;
    }

    pub fn stop_mining(&mut self) {
        self.want_mine = false;
        stop(&self.env, "miner");
    }

    /// Start the miner once the node is ready and caught up.
    fn drive(&mut self, snap: &Snapshot) {
        if let Some(rx) = &self.starting_node {
            if let Ok(r) = rx.try_recv() {
                self.starting_node = None;
                if let Err(e) = r {
                    self.error = Some(e);
                    self.want_mine = false;
                }
            }
        }
        // The miner keeps the address it was started with: a new choice needs a new start.
        if snap.miner_on && miner_outdated(&self.env, &self.s) {
            stop(&self.env, "miner");
            self.want_mine = true;
        }
        if !self.want_mine {
            return;
        }
        let pool = !self.s.pool.trim().is_empty();
        let ready = pool || snap.status.as_ref().is_some_and(|st| synced(&self.env, st, snap.net_height));
        if ready {
            self.want_mine = false;
            if let Err(e) = start_miner(&self.env, &self.s) {
                self.error = Some(e);
            }
        }
    }

    pub fn logo(&self, ui: &mut egui::Ui, size: f32) {
        ui.add(egui::Image::new((self.logo.id(), egui::vec2(size, size))));
    }

    /// Change between the real and the test network. Each keeps its own data.
    pub fn switch_network(&mut self, ctx: &egui::Context, network: &'static str) {
        self.stop_mining();
        // the two public networks share one node, which keeps running
        if Env::for_network(network).host().data != self.env.host().data {
            stop(&self.env, "node");
        }
        if let Err(e) = save_network(network) {
            self.error = Some(e);
            return;
        }
        let keep = self.s.clone();
        self.env = Env::for_network(network);
        self.s = self.env.load_settings();
        self.s.bulgarian = keep.bulgarian;
        self.s.keep_running = keep.keep_running;
        self.s.light = keep.light;
        self.saved.clear();
        self.monitor_stop.store(true, Ordering::Relaxed);
        self.monitor_stop = Arc::new(AtomicBool::new(false));
        self.shared = Arc::new(Mutex::new(Snapshot::default()));
        monitor(self.env.clone(), self.shared.clone(), ctx.clone(), self.monitor_stop.clone());
        protect_in_background(&self.env);
        self.wallet = wallet::WalletUi::new(&self.env);
        self.explorer = Default::default();
        self.create = Default::default();
        self.starting_node = None;
        self.error = None;
        self.info = None;
    }

    fn banner(&self, ui: &mut egui::Ui, snap: &Snapshot) {
        let (color, msg) = match &snap.status {
            None if self.starting_node.is_some() => (warn(), self.t("Starting the node...", "Стартиране на нода...").to_string()),
            None if snap.node_ours => (warn(), self.t("Your node is starting: it checks the chain and does not answer yet.", "Твоят нод тръгва: проверява веригата и още не отговаря.").to_string()),
            None => match &snap.public {
                Some(p) => (cyan(), format!("{} {}", self.t("Your node is off. Reading from a public node, block", "Твоят нод е спрян. Чета от публичен нод, блок"), p["height"])),
                None => (warn(), self.t("Your node is off. No public node has answered yet.", "Твоят нод е спрян. Още няма отговор от публичен нод.").to_string()),
            },
            Some(st) => {
                let (h, peers) = (st["height"].as_u64().unwrap_or(0), st["peers"].as_u64().unwrap_or(0));
                if let Some(percent) = veylon_desktop::loading(st) {
                    (warn(), format!("{} {percent}%", self.t("Your node is loading the stored chain:", "Твоят нод зарежда запазената верига:")))
                } else if peers == 0 && self.env.mainnet() {
                    (warn(), self.t("Looking for other nodes...", "Търся други нодове...").to_string())
                } else if !synced(&self.env, st, snap.net_height) {
                    (warn(), format!("{} {h} / {}", self.t("Downloading blockchain", "Свалям блокчейна"), snap.net_height.unwrap_or(h)))
                } else {
                    (good(), format!("{} · {} {h} · {peers} {}", self.t("Connected and up to date", "Свързан и синхронизиран"), self.t("block", "блок"), self.t("peers", "връзки")))
                }
            }
        };
        // the node's own view (isolated, stale, behind, forked) is more precise than the guess above
        let (color, msg) = match snap.status.as_ref().and_then(|st| health_warning(st, self.s.bulgarian)) {
            Some(w) => (warn(), w),
            None => (color, msg),
        };
        egui::Frame::new().fill(color.gamma_multiply(0.14)).stroke(Stroke::new(1.0_f32, color)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(14, 9)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 5.0, color);
                ui.add(egui::Label::new(RichText::new(msg).strong().color(color)).wrap());
            });
        });
    }

    fn nav(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        ui.horizontal(|ui| {
            self.logo(ui, 40.0);
            ui.vertical(|ui| {
                ui.label(RichText::new("VEYLON").size(18.0).strong());
                ui.label(RichText::new("SuperApp").size(11.0).color(cyan()));
            });
        });
        ui.add_space(8.0);
        ui.label(RichText::new(self.t("Network", "Мрежа")).size(11.0).color(muted()));
        ui.horizontal(|ui| {
            let options = [(MAINNET, self.t("Main", "Основна"), cyan()), (TESTNET, self.t("Test", "Тестова"), warn())];
            for (network, name, color) in options {
                let on = self.env.network == network;
                let b = egui::Button::new(RichText::new(name).size(13.0).strong().color(if on { bg() } else { muted() }))
                    .fill(if on { color } else { card_bg() })
                    .corner_radius(CornerRadius::same(8))
                    .min_size(egui::vec2(76.0, 28.0));
                if ui.add_enabled(self.starting_node.is_none() && self.wallet.busy.is_none(), b).clicked() && !on {
                    self.ask_switch = Some(network);
                }
            }
        });
        ui.add_space(8.0);
        self.holo_nav_badge(ui, snap);
        ui.add_space(8.0);
        let tabs = [
            (Tab::Wallet, self.t("Wallet", "Портфейл"), true),
            (Tab::Network, self.t("Network", "Мрежа"), true),
            (Tab::VeilOs, "VeilOS", true),
            (Tab::Tools, self.t("Tools", "Инструменти"), true),
            (Tab::Settings, self.t("Settings", "Настройки"), true),
        ];
        for (tab, name, visible) in tabs {
            if !visible {
                continue;
            }
            let on = self.tab == tab;
            let b = egui::Button::new(RichText::new(name).size(15.0).color(if on { Color32::WHITE } else { muted() }))
                .fill(if on { VIOLET } else { Color32::TRANSPARENT })
                .corner_radius(CornerRadius::same(8))
                .min_size(egui::vec2(162.0, 36.0));
            if ui.add(b).clicked() {
                self.tab = tab;
            }
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"))).size(11.0).color(muted()));
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.s.bulgarian, false, "EN");
                ui.selectable_value(&mut self.s.bulgarian, true, "BG");
            });
        });
    }

    fn messages(&mut self, ui: &mut egui::Ui) {
        for (slot, color) in [(&mut self.error, bad()), (&mut self.info, good())] {
            if let Some(m) = slot.clone() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(m).color(color));
                    if ui.small_button("x").clicked() {
                        *slot = None;
                    }
                });
            }
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context, snap: &Snapshot) {
        if let Some(network) = self.ask_switch {
            // Nothing is running: no need to ask.
            if !snap.node_ours && !snap.miner_on {
                self.ask_switch = None;
                self.switch_network(ctx, network);
            } else {
                dialog(self.t("Change network", "Смяна на мрежата")).show(ctx, |ui| {
                    ui.label(self.t("The node and miner will be stopped first.", "Нодът и копачът първо ще бъдат спрени."));
                    ui.horizontal(|ui| {
                        if button(ui, self.t("Stop and change", "Спри и смени"), true, true) {
                            self.ask_switch = None;
                            self.switch_network(ctx, network);
                        }
                        if button(ui, self.t("Cancel", "Отказ"), false, true) {
                            self.ask_switch = None;
                        }
                    });
                });
            }
        }
        self.confirm_dialog(ctx);
        if self.ask_close {
            dialog(self.t("Close Veylon", "Затваряне на Veylon")).show(ctx, |ui| {
                ui.label(self.t("The node or miner is still running.", "Нодът или копачът още работят."));
                ui.horizontal(|ui| {
                    if button(ui, self.t("Keep in background", "Остави на заден фон"), true, true) {
                        self.closing = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if button(ui, self.t("Stop and close", "Спри и затвори"), false, true) {
                        stop(&self.env, "miner");
                        stop(&self.env, "node");
                        self.closing = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
        }
    }
}

pub fn dialog(title: &str) -> egui::Window<'_> {
    egui::Window::new(title).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // On Windows the first window can stay blank until the mouse moves over it. Ask for
        // a few quick repaints and bring the window to the front once so it shows at once.
        static FRAMES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = FRAMES.fetch_add(1, Ordering::Relaxed);
        if n < 30 {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        if n == 2 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if self.update_screen(ctx) {
            return;
        }
        let snap = self.shared.lock().unwrap().clone();
        self.follow_update(&snap);
        self.drive(&snap);
        self.poll_wallet();
        self.adopt_wallet();
        self.background_merge();

        if ctx.input(|i| i.viewport().close_requested()) && !self.closing && (snap.node_ours || snap.miner_on) {
            if self.s.keep_running {
                self.closing = true;
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.ask_close = true;
            }
        }
        let light = self.s.light;

        if let Some(step) = self.wizard {
            egui::CentralPanel::default().frame(egui::Frame::new().fill(bg()).inner_margin(Margin::same(24))).show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(10.0, 10.0);
                    self.messages(ui);
                    self.wizard_page(ui, step, &snap);
                });
            });
        } else {
            egui::SidePanel::left("nav").exact_width(190.0).resizable(false).frame(egui::Frame::new().fill(side()).inner_margin(Margin::same(14))).show(ctx, |ui| self.nav(ui, &snap));
            egui::CentralPanel::default().frame(egui::Frame::new().fill(bg()).inner_margin(Margin::same(18))).show(ctx, |ui| {
                egui::ScrollArea::vertical().id_salt(self.tab as u8).auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(10.0, 10.0);
                    ui.label(RichText::new(self.edition.title()).size(22.0).strong());
                    if !self.env.mainnet() {
                        ui.label(RichText::new(self.t("TEST NETWORK: these coins have no value", "ТЕСТОВА МРЕЖА: монетите тук нямат стойност")).strong().color(warn()));
                    }
                    self.banner(ui, &snap);
                    self.whats_new_card(ui);
                    self.messages(ui);
                    match self.tab {
                        Tab::Wallet => self.wallet_tab(ui, &snap),
                        Tab::Network => self.network_tab(ui, &snap),
                        Tab::VeilOs => self.veilos_tab(ui, &snap),
                        Tab::Tools => self.tools_tab(ui),
                        Tab::Settings => self.settings_tab(ui),
                    }
                });
            });
        }
        self.dialogs(ctx, &snap);
        if light != self.s.light {
            apply_theme(ctx, self.s.light);
        }

        let now = serde_json::to_string(&self.s).unwrap_or_default();
        // The settings file also marks that the first-run assistant was finished.
        if now != self.saved && self.wizard.is_none() {
            self.env.save_settings(&self.s);
            self.saved = now;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

fn run(renderer: eframe::Renderer, edition: Edition) -> eframe::Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/icon.png")).unwrap_or_default();
    let options = eframe::NativeOptions {
        renderer,
        viewport: egui::ViewportBuilder::default().with_inner_size([1040.0, 740.0]).with_min_inner_size([760.0, 520.0]).with_active(true).with_title(edition.title()).with_app_id(edition.slug()).with_icon(icon.clone()),
        ..Default::default()
    };
    eframe::run_native(
        edition.title(),
        options,
        Box::new(move |cc| {
            cc.egui_ctx.request_repaint();
            let env = Env::detect();
            let s = env.load_settings();
            apply_theme(&cc.egui_ctx, s.light);
            let image = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
            let logo = cc.egui_ctx.load_texture("logo", image, egui::TextureOptions::LINEAR);
            let shared = Arc::new(Mutex::new(Snapshot::default()));
            let monitor_stop = Arc::new(AtomicBool::new(false));
            monitor(env.clone(), shared.clone(), cc.egui_ctx.clone(), monitor_stop.clone());
            protect_in_background(&env);
            let args_vec: Vec<String> = std::env::args().collect();
            let cli_tab = args_vec.iter().position(|a| a == "--tab").and_then(|i| args_vec.get(i + 1)).map(|s| s.as_str());
            let (tab, net_section) = match cli_tab {
                Some("wallet") => (Tab::Wallet, NetworkSection::Overview),
                Some("network") => (Tab::Network, NetworkSection::Overview),
                Some("node") => (Tab::Network, NetworkSection::Node),
                Some("miner") => (Tab::Network, NetworkSection::Miner),
                Some("explorer") => (Tab::Network, NetworkSection::Explorer),
                Some("veilos") => (Tab::VeilOs, NetworkSection::Overview),
                Some("tools") => (Tab::Tools, NetworkSection::Overview),
                Some("settings") => (Tab::Settings, NetworkSection::Overview),
                _ => match edition {
                    Edition::Miner => (Tab::Network, NetworkSection::Miner),
                    Edition::Wallet => (Tab::Wallet, NetworkSection::Overview),
                    _ => (Tab::Network, NetworkSection::Overview),
                },
            };
            let skip_wizard = args_vec.iter().any(|a| a == "--skip-wizard");
            let update = if s.auto_update && !skip_wizard { pages::start_update(env.clone(), cc.egui_ctx.clone()) } else { Default::default() };
            let want_mine = args_vec.iter().any(|a| a == "--resume-mining");
            Ok(Box::new(App {
                wizard: (!env.has_settings() && !skip_wizard).then_some(0),
                net_section,
                wallet: wallet::WalletUi::new(&env),
                saved: serde_json::to_string(&s).unwrap_or_default(),
                env,
                edition,
                s,
                tab,
                shared,
                monitor_stop,
                logo,
                update_seen: std::time::Instant::now(),
                error: None,
                info: None,
                want_mine,
                starting_node: None,
                pool_info: String::new(),
                pool_rx: None,
                pool_at: None,
                autostart: autostart_enabled(),
                ask_close: false,
                closing: false,
                ask_switch: None,
                explorer: Default::default(),
                veilos: Default::default(),
                create: Default::default(),
                update,
                peer_link: String::new(),
                holo_test: Default::default(),
                show_invite_qr: false,
                invite_qr: None,
            }))
        }),
    )
}

fn main() {
    if let Some(testnet) = veilos_embed::requested_mode() {
        if let Err(err) = veilos_embed::run_window(testnet) {
            let _ = std::fs::write(std::env::temp_dir().join("veylon-veilos-error.txt"), err);
        }
        return;
    }
    let args: Vec<String> = std::env::args().collect();
    if shortcut::handle_args(&args) {
        return;
    }
    if shortcut::auto_install(&args) {
        return;
    }
    shortcut::first_start(&args);
    let name = std::env::current_exe().ok().and_then(|p| p.file_stem().map(|s| s.to_string_lossy().to_string())).unwrap_or_default();
    let edition = args.iter().position(|a| a == "--edition").and_then(|i| args.get(i + 1)).map(|e| Edition::from_name(e)).unwrap_or_else(|| Edition::from_name(&name));
    // OpenGL is the lightest; fall back to DirectX / Vulkan on PCs without it.
    // On Windows the OpenGL window stayed blank white on first start (9 of 9 local starts); DirectX/Vulkan painted every time (0 of 5 blank).
    // So Windows starts with wgpu and falls back to OpenGL; VEYLON_RENDERER=glow or =wgpu overrides the choice.
    let wgpu_first = match std::env::var("VEYLON_RENDERER") {
        Ok(v) if v.eq_ignore_ascii_case("wgpu") => true,
        Ok(v) if v.eq_ignore_ascii_case("glow") => false,
        _ => cfg!(windows),
    };
    let (first, second) = if wgpu_first { (eframe::Renderer::Wgpu, eframe::Renderer::Glow) } else { (eframe::Renderer::Glow, eframe::Renderer::Wgpu) };
    if run(first, edition).is_err() {
        if let Err(e) = run(second, edition) {
            let msg = format!("The window could not open on this computer: {e}\nUse the console version (veylon-console) instead.");
            let _ = std::fs::write(std::env::temp_dir().join("veylon-gui-error.txt"), &msg);
            eprintln!("{msg}");
        }
    }
}
