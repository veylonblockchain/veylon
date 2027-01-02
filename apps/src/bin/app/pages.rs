//! Dashboard, miner, node and settings pages.

use crate::ui::*;
use crate::wallet::WalletPanel;
use crate::{net_rate, App, NetworkSection, Snapshot, Tab};
use eframe::egui::{self, RichText};
use std::sync::mpsc::{channel, Receiver};
use veylon_desktop::*;

pub enum UpdateMsg {
    Installing(String),
    Done(Result<Option<Applied>, String>),
    UpToDate(Result<(), String>),
}

#[derive(Default)]
pub struct UpdateUi {
    busy: Option<Receiver<UpdateMsg>>,
    installing: Option<String>,
    message: Option<(bool, String)>,
    /// Where this program was started from (an update renames the running file).
    exe: std::path::PathBuf,
}

/// Check for a newer signed version in the background and install it.
pub fn start_update(env: Env, ctx: egui::Context) -> UpdateUi {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let send = |m| {
            let _ = tx.send(m);
            ctx.request_repaint();
        };
        match check_update() {
            Ok(Some(u)) => {
                send(UpdateMsg::Installing(u.version.clone()));
                send(UpdateMsg::Done(apply_update(&env, &u)));
            }
            Ok(None) => send(UpdateMsg::UpToDate(Ok(()))),
            Err(e) => send(UpdateMsg::UpToDate(Err(e))),
        }
    });
    UpdateUi { busy: Some(rx), exe: std::env::current_exe().unwrap_or_default(), ..Default::default() }
}

/// (connected, not answering, known) from the node's /api/peers answer.
fn node_counts(net: &serde_json::Value) -> (u64, u64, u64) {
    let peers = net["peers"].as_array().map(Vec::as_slice).unwrap_or_default();
    let up = peers.iter().filter(|p| p["up"].as_bool() == Some(true)).count() as u64;
    let down = peers.len() as u64 - up;
    let known = net["known_addresses"].as_u64().or_else(|| net["discovery"]["address_book"]["total"].as_u64()).unwrap_or(0);
    (up, down, known.max(up + down))
}

fn count(v: Option<&serde_json::Value>, key: &str) -> String {
    v.and_then(|s| s[key].as_u64()).map(|x| x.to_string()).unwrap_or_else(|| "-".into())
}

fn coins(v: Option<&serde_json::Value>, key: &str) -> String {
    v.and_then(|s| s[key].as_u64()).map(vey).unwrap_or_else(|| "-".into())
}

fn fmt_disk_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = b as f64;
    if f >= GB {
        format!("{:.2} GB", f / GB)
    } else if f >= MB {
        format!("{:.1} MB", f / MB)
    } else if f >= KB {
        format!("{:.0} KB", f / KB)
    } else {
        format!("{b} B")
    }
}

impl App {
    /// Honest status of what is and is not ready.
    pub fn status_note(&self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.label(RichText::new(self.t("What is not ready yet", "Какво още не е готово")).strong().color(warn()));
            hint(ui, self.t(
                "No external audit of shielded payments, EVM or HTLC (time-locked swaps). Bridge deposits are not open. Staking is only a scaffold. Not every action is private.",
                "Няма външен одит на скритите плащания, EVM и HTLC (заключени размени). Депозитите през мостове не са отворени. Стейкингът е само заготовка. Не всяко действие е скрито.",
            ));
        });
    }

    /// Shows live blockchain size and required disk space across Light, Pruned, and Full Archive modes.
    pub fn disk_size_card(&self, ui: &mut egui::Ui, snap: &Snapshot) {
        let st = snap.status.as_ref().or(snap.public.as_ref());
        let height = st.and_then(|s| s["height"].as_u64()).unwrap_or(38_000);
        let light_b = st.and_then(|s| s["estimated_light_bytes"].as_u64()).unwrap_or(2 * 1024 * 1024);
        let pruned_b = st
            .and_then(|s| s["estimated_pruned_bytes"].as_u64())
            .unwrap_or_else(|| height.saturating_mul(580).saturating_add(3 * 1024 * 1024));
        let archive_b = st
            .and_then(|s| s["estimated_archive_bytes"].as_u64())
            .unwrap_or_else(|| height.saturating_mul(2_600).saturating_add(4 * 1024 * 1024));
        let local_b = if snap.data_bytes > 0 {
            snap.data_bytes
        } else {
            st.and_then(|s| s["chain_disk_bytes"].as_u64()).unwrap_or(0)
        };
        card(ui, |ui| {
            title(ui, self.t("Blockchain size & disk space", "Размер на блокчейна и нужно място"));
            hint(
                ui,
                self.t(
                    "Live storage footprint at current chain height so you always know how much disk space Veylon uses.",
                    "Реален размер на блокчейна при текущата височина, за да знаеш точно колко място заема Veylon.",
                ),
            );
            ui.columns(4, |c| {
                stat(&mut c[0], self.t("Light (Wallet/Phone)", "Лек (Портфейл/Телефон)"), &fmt_disk_bytes(light_b), cyan());
                stat(&mut c[1], self.t("Pruned (Recommended)", "Орязан (Препоръчан)"), &fmt_disk_bytes(pruned_b), good());
                stat(&mut c[2], self.t("Full Archive", "Пълен архив"), &fmt_disk_bytes(archive_b), warn());
                let local_str = if local_b > 0 { fmt_disk_bytes(local_b) } else { self.t("Not synced", "Не е свален").into() };
                stat(&mut c[3], self.t("This computer", "На този компютър"), &local_str, VIOLET);
            });
            if let Some(free) = snap.free_disk {
                ui.label(
                    RichText::new(format!(
                        "{}: {}  ·  {}: {}",
                        self.t("Free disk space", "Свободно място на диска"),
                        fmt_disk_bytes(free),
                        self.t("Height", "Височина"),
                        height
                    ))
                    .size(12.0)
                    .color(muted()),
                );
            }
        });
    }

    /// Unified Network tab combining Overview & Disk Size, Node & Public Door, Miner, and Explorer.
    pub fn network_tab(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        ui.horizontal_wrapped(|ui| {
            let sections = [
                (NetworkSection::Overview, self.t("Overview & Size", "Общ преглед и размер")),
                (NetworkSection::Node, self.t("Node & Door", "Нод и Врата")),
                (NetworkSection::Miner, self.t("Miner", "Копаене")),
                (NetworkSection::Explorer, self.t("Explorer", "Експлорър")),
            ];
            for (sec, label) in sections {
                let on = self.net_section == sec;
                let b = egui::Button::new(RichText::new(label).size(13.5).strong().color(if on { egui::Color32::WHITE } else { muted() }))
                    .fill(if on { VIOLET } else { card_bg() })
                    .corner_radius(egui::CornerRadius::same(8))
                    .min_size(egui::vec2(110.0, 30.0));
                if ui.add(b).clicked() {
                    self.net_section = sec;
                }
            }
        });
        ui.add_space(4.0);
        match self.net_section {
            NetworkSection::Overview => {
                self.disk_size_card(ui, snap);
                self.dashboard(ui, snap);
            }
            NetworkSection::Node => {
                self.disk_size_card(ui, snap);
                self.node_tab(ui, snap);
            }
            NetworkSection::Miner => self.miner_tab(ui, snap),
            NetworkSection::Explorer => self.explorer_tab(ui),
        }
    }

    pub fn dashboard(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let own = snap.status.as_ref().filter(|st| synced(&self.env, st, snap.net_height));
        let st = own.or(snap.public.as_ref()).or(snap.status.as_ref());
        let rate = st.map(net_rate).map(|r| format!("{r:.0} H/s")).unwrap_or_else(|| "-".into());
        let tip = st.and_then(|s| s["tip"].as_str()).map(|t| format!("{}...", &t[..t.len().min(16)])).unwrap_or_else(|| "-".into());
        if matches!(self.edition, Edition::Suite | Edition::Wallet) {
            self.balance_hero(ui, snap);
        }
        self.holo_summary(ui, snap);
        ui.columns(3, |c| {
            stat(&mut c[0], self.t("Block height", "Блок №"), &count(st, "height"), cyan());
            stat(&mut c[1], self.t("Latest block id (tip)", "Последен блок (tip)"), &tip, text());
            stat(&mut c[2], self.t("Network mining speed", "Скорост на мрежата"), &rate, violet());
        });
        ui.columns(3, |c| {
            stat(&mut c[0], self.t("Connections (peers)", "Връзки"), &count(st, "peers"), text());
            stat(&mut c[1], self.t("Waiting transactions", "Чакащи транзакции"), &count(st, "mempool"), text());
            stat(&mut c[2], self.t("Next block reward", "Следваща награда"), &coins(st, "next_subsidy"), good());
        });
        ui.columns(3, |c| {
            stat(&mut c[0], self.t("Mined so far", "Изкопани досега"), &coins(st, "mined_total"), text());
            stat(&mut c[1], self.t("Burned", "Изгорени"), &coins(st, "total_burned"), warn());
            stat(&mut c[2], self.t("Maximum ever", "Максимум завинаги"), "1,000,000,000 VEY", text());
        });
        card(ui, |ui| {
            title(ui, self.t("Network mining speed since you opened the app", "Скорост на мрежата, откакто отвори приложението"));
            chart(ui, &snap.net_rates, "H/s", self.t("Collecting data...", "Събирам данни..."));
        });
        if matches!(self.edition, Edition::Suite | Edition::Miner) {
            self.miner_buttons(ui, snap);
        }
        if self.edition != Edition::Wallet {
            self.node_buttons(ui, snap);
        }
        self.status_note(ui);
    }

    pub fn miner_buttons(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        ui.horizontal_wrapped(|ui| {
            let ready = self.payout_ready();
            if button(ui, self.t("Start mining", "Пусни копаене"), true, ready && !snap.miner_on && !self.want_mine) {
                self.start_mining();
            }
            if button(ui, self.t("Stop mining", "Спри копаене"), false, snap.miner_on || self.want_mine) {
                self.stop_mining();
            }
            let (msg, color) = if self.want_mine {
                (self.t("Waiting for the node to catch up...", "Чакам нода да се синхронизира..."), warn())
            } else if snap.miner_on && snap.miner.building_dataset {
                (self.t("Preparing mining memory (1-2 minutes)...", "Подготвям паметта (1-2 минути)..."), warn())
            } else if snap.miner_on {
                (self.t("Mining", "Копае"), good())
            } else {
                (self.t("Not mining", "Не копае"), muted())
            };
            ui.label(RichText::new(msg).strong().color(color));
        });
    }

    /// A full address to pay the rewards to has been chosen.
    pub fn payout_ready(&self) -> bool {
        payout_address(&self.env, &self.s).is_some_and(|a| full_address(&self.env, &a))
    }

    /// Where the mining rewards go, and the choice while there is none. The program never
    /// creates a wallet by itself.
    pub fn rewards_card(&mut self, ui: &mut egui::Ui, in_wizard: bool) {
        let cut = |a: &str| format!("{}…{}", a.get(..12).unwrap_or(a), a.get(a.len().saturating_sub(6)..).unwrap_or(""));
        let payout = payout_address(&self.env, &self.s);
        let auto = self.env.node_address();
        card(ui, |ui| {
            title(ui, self.t("Where the rewards go", "Къде отиват наградите"));
            match payout.as_deref() {
                Some(a) if full_address(&self.env, a) => {
                    let is_auto = auto.as_deref() == Some(a);
                    let whose = if is_auto {
                        self.t("automatic key of this computer", "автоматичен ключ на този компютър")
                    } else if a == self.s.own_address || a == self.wallet.address {
                        self.t("your wallet", "твоят портфейл")
                    } else {
                        self.t("an address you gave", "адрес, който си задал")
                    };
                    ui.label(RichText::new(format!("{}  ({whose})", cut(a))).strong());
                    if is_auto {
                        ui.add(egui::Label::new(RichText::new(self.t("An older version made this key by itself. It has no password. Keep its file: it may hold coins. Create or restore your own wallet and the rewards move to it.", "Този ключ е направен автоматично от по-стара версия и е без парола. Пази файла му, в него може да има монети. Създай или възстанови свой портфейл и наградите минават към него.")).color(warn())).wrap());
                        ui.add(egui::Label::new(RichText::new(self.env.data.join("wallet.key").display().to_string()).small().monospace()).wrap());
                    }
                    if pays_elsewhere(Some(a), &self.wallet.address) {
                        let (p, w) = (cut(a), cut(&self.wallet.address));
                        let m = if self.s.bulgarian {
                            format!("Наградите отиват на друг адрес ({p}), не в отворения портфейл ({w}). Тук няма да се виждат.")
                        } else {
                            format!("Rewards go to another address ({p}), not to the open wallet ({w}). They will not show here.")
                        };
                        ui.add(egui::Label::new(RichText::new(m).color(warn())).wrap());
                        if button(ui, self.t("Mine to the open wallet", "Копай към отворения портфейл"), true, true) {
                            self.s.address = self.wallet.address.clone();
                        }
                    }
                }
                Some(_) => {
                    ui.label(RichText::new(self.t("This is not a full address yet. Paste the whole address.", "Това още не е цял адрес. Постави целия.")).color(warn()));
                }
                None => {
                    ui.add(egui::Label::new(RichText::new(self.t("Nothing is chosen. Veylon does not create a wallet by itself, and mining waits for your choice.", "Нищо не е избрано. Veylon не създава портфейл сам и копаенето чака твоя избор.")).color(warn())).wrap());
                    let file = std::path::Path::new(self.wallet.file.trim());
                    if file.is_file() && !is_node_key(&self.wallet.file) && self.wallet.address.is_empty() {
                        hint(ui, self.t("You have a wallet here: open it on the Wallet page with its password and the rewards go to it.", "Тук има портфейл: отвори го в „Портфейл“ с паролата и наградите отиват в него."));
                    }
                    if self.edition == Edition::Suite && !in_wizard {
                        ui.horizontal_wrapped(|ui| {
                            if button(ui, self.t("Create a wallet", "Създай портфейл"), true, true) {
                                self.tab = Tab::Wallet;
                                self.wallet.panel = WalletPanel::Create;
                            }
                            if button(ui, self.t("Restore my wallet", "Възстанови моя портфейл"), true, true) {
                                self.tab = Tab::Wallet;
                                self.wallet.panel = WalletPanel::Restore;
                            }
                        });
                    } else if self.edition == Edition::Suite {
                        hint(ui, self.t("Go Back to the wallet step to create or restore one, or paste your address.", "Върни се на стъпката за портфейл, за да създадеш или възстановиш, или постави адреса си."));
                    } else {
                        hint(ui, self.t("Paste the address of your own wallet (from Veylon Wallet on your phone or computer).", "Постави адреса на своя портфейл (от Veylon Wallet на телефона или компютъра)."));
                    }
                    if auto.is_some() {
                        hint(ui, self.t("An older version made a key on this computer by itself. It is not used unless you say so.", "По-стара версия е направила автоматичен ключ на този компютър. Не се ползва без твое съгласие."));
                        if button(ui, self.t("Use the automatic key", "Ползвай автоматичния ключ"), false, true) {
                            self.s.node_key_ok = true;
                        }
                    }
                }
            }
            if in_wizard && payout.as_deref().is_none_or(|a| a != self.s.own_address) {
                let prefix = format!("{}...", self.env.address_prefix());
                input(ui, &mut self.s.address, &prefix, f32::INFINITY);
            }
        });
    }

    pub fn miner_tab(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let on = snap.miner_on;
        let before = snap.mined_before;
        let total = Mined { blocks: before.blocks + snap.miner.accepted, lost: before.lost + snap.miner.lost, earned: before.earned + snap.miner.earned };
        ui.columns(3, |c| {
            stat(&mut c[0], self.t("Your speed", "Твоята скорост"), &if on { format!("{:.0} H/s", snap.miner.hashrate) } else { "-".into() }, cyan());
            stat(&mut c[1], self.t("Your blocks in the chain", "Твои блокове в мрежата"), &total.blocks.to_string(), good());
            stat(&mut c[2], self.t("Free memory", "Свободна памет"), &human(snap.free_ram), if snap.free_ram < FULL_MINE_BYTES { warn() } else { text() });
        });
        if total.earned > 0.0 {
            hint(ui, &format!("{}: {:.2} VEY", self.t("Earned by mining on this computer", "Спечелени от копаене на този компютър"), total.earned));
        }
        if total.lost > 0 {
            hint(ui, &format!("{}: {}", self.t("Found but beaten by another block (no reward)", "Намерени, но изпреварени от друг блок (без награда)"), total.lost));
        }
        card(ui, |ui| {
            title(ui, self.t("Your mining speed", "Скорост на копаене"));
            chart(ui, &snap.my_rates, "H/s", self.t("Start mining to see the chart", "Пусни копаене, за да видиш графиката"));
        });
        self.miner_buttons(ui, snap);
        self.rewards_card(ui, false);
        card(ui, |ui| {
            ui.label(self.t("Payout address or short name vey1@...", "Адрес или кратко име vey1@... за наградите"));
            let prefix = format!("{}... / vey1@name", self.env.address_prefix());
            ui.add_enabled_ui(!on, |ui| input(ui, &mut self.s.address, &prefix, f32::INFINITY));
            let typed = self.s.address.trim().to_string();
            if !on && is_name(&typed) {
                // the name is checked on the chain and replaced by the full address it pays now
                if button(ui, self.t("Use this name", "Използвай това име"), true, self.wallet.busy.is_none()) {
                    self.wallet.payout_note = None;
                    self.run_wallet(move |e, f, _| {
                        let f = if f.as_os_str().is_empty() { default_wallet(&e) } else { f };
                        let r = check_name(&e, &f, &typed);
                        crate::wallet::Msg::Payout(typed, r)
                    });
                }
            }
            if let Some((ok, m)) = &self.wallet.payout_note {
                ui.add(egui::Label::new(RichText::new(m).color(if *ok { good() } else { bad() })).wrap());
            }
            ui.label(self.t("Pool address (empty = solo: the whole reward is yours when you find a block)", "Адрес на пул (празно = сам: цялата награда е твоя, когато намериш блок)"));
            ui.add_enabled_ui(!on, |ui| input(ui, &mut self.s.pool, "https://pool.example.org", f32::INFINITY));
            ui.label(RichText::new(self.t("A weak computer or laptop should use a pool: you get many small payments instead of one rare big one. A pool does not create more coins, so your average income is the same as mining alone. Open the Pools page on the Veylon website to see the public pool and to create a private pool for friends.", "Слаб компютър или лаптоп е добре да използва пул: получаваш много малки плащания вместо едно рядко голямо. Пулът не създава повече монети, така че средният ти доход е същият като при самостоятелно копаене. На сайта на Veylon, страница Pools, виждаш публичния пул и можеш да създадеш частен пул за приятели.")).small().weak());
            if !self.s.pool.trim().is_empty() {
                // Ask the pool about itself every 20 s, on a worker thread, so the page never waits for the network.
                if let Some(rx) = &self.pool_rx {
                    if let Ok(line) = rx.try_recv() {
                        self.pool_info = line;
                        self.pool_rx = None;
                    }
                }
                let due = self.pool_at.map_or(true, |t| t.elapsed().as_secs() >= 20);
                if self.pool_rx.is_none() && due {
                    let (tx, rx) = channel();
                    let (url, addr, bg) = (self.s.pool.clone(), self.s.address.clone(), self.s.bulgarian);
                    std::thread::spawn(move || {
                        let _ = tx.send(veylon_desktop::pool_summary(&url, &addr, bg));
                    });
                    self.pool_rx = Some(rx);
                    self.pool_at = Some(std::time::Instant::now());
                }
                if !self.pool_info.is_empty() {
                    ui.add(egui::Label::new(RichText::new(&self.pool_info).small().color(good())).wrap());
                }
                ui.ctx().request_repaint_after(std::time::Duration::from_secs(5));
            }
            if !self.s.pool.trim().is_empty() {
                ui.label(self.t("Private pool key (only if the pool owner gave you one)", "Ключ за частен пул (само ако собственикът ти е дал)"));
                ui.add_enabled_ui(!on, |ui| password(ui, &mut self.s.pool_key, "", f32::INFINITY));
            }
            ui.add_enabled_ui(!on, |ui| {
                let l = self.t("processor threads", "процесорни нишки");
                ui.add(egui::Slider::new(&mut self.s.threads, 1..=cores()).text(l));
                let l = self.t("% CPU load per thread", "% натоварване на нишка");
                ui.add(egui::Slider::new(&mut self.s.cpu_percent, 10..=100).text(l));
                ui.horizontal_wrapped(|ui| {
                    ui.label(self.t("Memory:", "Памет:"));
                    let (a, f, l) = (self.t("Automatic", "Автоматично"), self.t("Fast (needs 2.6 GB free)", "Бърз (иска 2,6 GB)"), self.t("Light (much slower)", "Лек (много по-бавен)"));
                    ui.radio_value(&mut self.s.mine_mem, MineMem::Auto, a);
                    ui.radio_value(&mut self.s.mine_mem, MineMem::Fast, f);
                    ui.radio_value(&mut self.s.mine_mem, MineMem::Light, l);
                });
            });
        });
        if let Some(r) = &snap.miner.rejected {
            ui.label(RichText::new(r).color(bad()));
        }
        log_view(ui, "miner-log", &snap.miner_log, self.t("Miner messages appear here.", "Тук се виждат съобщенията на копача."));
    }

    pub fn node_buttons(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        ui.horizontal_wrapped(|ui| {
            let on = snap.status.is_some() || snap.node_ours;
            if button(ui, self.t("Start node", "Пусни нода"), true, !on && self.starting_node.is_none()) {
                self.error = None;
                self.start_node_async();
            }
            if button(ui, self.t("Stop node", "Спри нода"), false, snap.node_ours) {
                self.stop_mining();
                stop(&self.env, "node");
            }
            if on && !snap.node_ours {
                hint(ui, self.t("Running as a service or from another program.", "Върви като услуга или от друга програма."));
            }
        });
    }

    /// Download progress and disk use.
    fn chain_card(&self, ui: &mut egui::Ui, snap: &Snapshot) {
        card(ui, |ui| {
            title(ui, self.t("Blockchain on this computer", "Блокчейн на този компютър"));
            let h = snap.status.as_ref().and_then(|s| s["height"].as_u64()).unwrap_or(0);
            let net = snap.net_height.unwrap_or(h).max(h);
            // A brand new chain (block 0 everywhere) counts as fully downloaded.
            let frac = if snap.status.is_none() {
                0.0
            } else if net == 0 {
                1.0
            } else {
                h as f32 / net as f32
            };
            let mut label = if snap.status.is_none() && snap.node_ours { self.t("Node is starting", "Нодът тръгва").to_string() } else if snap.status.is_none() { self.t("Node is off", "Нодът е спрян").to_string() } else { format!("{:.1}%  ({h} / {net} {})", frac * 100.0, self.t("blocks", "блока")) };
            let reading = snap.status.as_ref().and_then(veylon_desktop::loading);
            if let Some(percent) = reading {
                label = format!("{} {percent}%", self.t("Loading the stored chain", "Зареждане на запазената верига"));
            }
            if snap.status.is_some() && reading.is_none() && h < net && snap.blocks_per_sec > 0.0 {
                label += &format!("  ~{} {}", (((net - h) as f64 / snap.blocks_per_sec) / 60.0).ceil(), self.t("min left", "мин остават"));
            }
            ui.add(egui::ProgressBar::new(frac).fill(VIOLET).text(label));
            let used = if snap.data_bytes == 0 { self.t("nothing yet", "още нищо").to_string() } else { human(snap.data_bytes) };
            ui.label(format!("{}: {used}", self.t("Space used now", "Заето сега")));
            let per_block = snap.block_bytes.unwrap_or(3_100);
            let day = per_block * 8_640;
            let mode = match self.s.storage {
                Storage::Full => format!("{}: ~{} {}, ~{} {}", self.t("Full chain grows", "Пълната верига расте"), human(day), self.t("per day", "на ден"), human(day * 365), self.t("per year", "на година")),
                Storage::Pruned => format!("{}: ~{}", self.t("Pruned keeps the last 2048 blocks plus headers, about", "Орязан пази последните 2048 блока и заглавките, около"), human(per_block * 2048)),
                Storage::Light => self.t("Light keeps only block headers, no full download", "Лек пази само заглавките, без пълно сваляне").to_string(),
            };
            hint(ui, &mode);
            if let Some(f) = snap.free_disk {
                ui.label(RichText::new(format!("{}: {}", self.t("Free disk space", "Свободно на диска"), human(f))).color(if f < 5_000_000_000 { warn() } else { muted() }));
            }
        });
    }

    pub fn storage_options(&mut self, ui: &mut egui::Ui) {
        let opts = [
            (Storage::Pruned, self.t("Pruned (recommended): small, can mine", "Орязан (препоръчан): малък, може да копае")),
            (Storage::Light, self.t("Light: smallest, no full download, cannot mine", "Лек: най-малък, без пълно сваляне, не копае")),
            (Storage::Full, self.t("Full archive: keeps everything", "Пълен архив: пази всичко")),
        ];
        for (v, label) in opts {
            ui.radio_value(&mut self.s.storage, v, label);
        }
    }

    pub fn node_tab(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        self.node_buttons(ui, snap);
        ui.columns(3, |c| {
            let st = snap.status.as_ref();
            stat(&mut c[0], self.t("Your node's block", "Блок на твоя нод"), &count(st, "height"), cyan());
            stat(&mut c[1], self.t("Connections (peers)", "Връзки"), &count(st, "peers"), text());
            stat(&mut c[2], self.t("Node engine (inside the app)", "Ядро на нода (вътре в приложението)"), st.and_then(|s| s["version"].as_str()).unwrap_or("-"), text());
        });
        self.chain_card(ui, snap);
        let running = snap.node_ours || snap.status.is_some();
        card(ui, |ui| {
            title(ui, self.t("How much blockchain to keep", "Колко от веригата да се пази"));
            ui.add_enabled_ui(!running, |ui| self.storage_options(ui));
            if running {
                hint(ui, self.t("Stop the node to change this.", "Спри нода, за да смениш."));
            }
        });
        card(ui, |ui| {
            title(ui, self.t("Public door: may others join the network through this node?", "Публична врата: могат ли други да влизат в мрежата през този нод?"));
            ui.add_enabled_ui(!running, |ui| {
                ui.horizontal(|ui| {
                    let (yes, no) = (self.t("Yes", "Да"), self.t("No", "Не"));
                    ui.radio_value(&mut self.s.become_gate, Some(true), yes);
                    ui.radio_value(&mut self.s.become_gate, Some(false), no);
                });
            });
            hint(ui, if running {
                self.t("Stop the node to change this.", "Спри нода, за да смениш.")
            } else {
                self.t("With Yes the node sets up the firewall and the router by itself. Some mobile and company networks still block incoming connections.", "При „Да“ нодът сам настройва защитната стена и рутера. Някои мобилни и фирмени мрежи все пак спират входящите връзки.")
            });
        });
        self.holo_card(ui, snap);
        self.invite_card(ui);
        self.network_card(ui, snap);
        log_view(ui, "node-log", &snap.node_log, self.t("Node messages appear here.", "Тук се виждат съобщенията на нода."));
    }

    /// Counts only: the page never lists node names or addresses.
    fn network_card(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let Some(net) = snap.network.as_ref() else { return };
        let (up, down, known) = node_counts(net);
        card(ui, |ui| {
            title(ui, self.t("Nodes in the network", "Нодове в мрежата"));
            ui.columns(3, |c| {
                stat(&mut c[0], self.t("Connected", "Свързани"), &up.to_string(), good());
                stat(&mut c[1], self.t("Not answering", "Не отговарят"), &down.to_string(), if down > 0 { warn() } else { text() });
                stat(&mut c[2], self.t("Known", "Познати"), &known.to_string(), cyan());
            });
            if net["discovery"]["public"].as_bool() == Some(false) {
                hint(ui, self.t("Other nodes cannot call this computer directly: it has no public address. It still works as a node.", "Другите нодове не могат да се свържат направо с този компютър: той няма публичен адрес. Пак работи като нод."));
            }
        });
    }

    fn invite_card(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            title(ui, self.t("Invite to the network", "Покана за мрежата"));
            hint(ui, self.t(
                "All nodes are equal doors: a node can join through any other one, so the network survives even if all known doors fall. Paste a link you received, or share yours.",
                "Всички нодове са равни врати: нодът може да влезе през всеки друг, така мрежата оцелява дори ако всички познати врати паднат. Постави получена покана или сподели своя.",
            ));
            ui.horizontal(|ui| {
                let h = self.t("veylon://node/... or a node address", "veylon://node/... или адрес на нод");
                input(ui, &mut self.peer_link, h, 380.0);
                if button(ui, self.t("Add", "Добави"), false, !self.peer_link.trim().is_empty()) {
                    match add_peer(&self.env, &self.peer_link) {
                        Ok(_) => {
                            self.peer_link.clear();
                            self.info = Some(self.t("Saved. Restart the node to connect through it.", "Записано. Рестартирай нода, за да се свърже през него.").into());
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            });
            if let Some((address, own)) = invite_address(&self.env) {
                let link = peer_invite(&address);
                hint(ui, if own {
                    self.t("Invite to your node:", "Покана към твоя нод:")
                } else {
                    self.t("Your node takes no incoming connections, so this invite points to a public node.", "Твоят нод не приема входящи връзки, затова поканата сочи към публичен нод.")
                });
                ui.horizontal(|ui| {
                    if button(ui, self.t("Copy link", "Копирай"), false, true) {
                        ui.ctx().copy_text(link.clone());
                    }
                    let l = self.t("Show QR code", "Покажи QR код");
                    ui.checkbox(&mut self.show_invite_qr, l);
                });
                if self.show_invite_qr {
                    if self.invite_qr.as_ref().is_none_or(|(l, _)| *l != link) {
                        self.invite_qr = qr_image(&link).map(|i| (link.clone(), ui.ctx().load_texture("invite-qr", i, Default::default())));
                    }
                    if let Some((_, t)) = &self.invite_qr {
                        ui.image((t.id(), t.size_vec2()));
                    }
                }
            }
        });
    }

    /// The two network messages of the updater, in the chosen language.
    fn plain(&self, e: String) -> String {
        if e == NO_INTERNET {
            self.t(NO_INTERNET, "Няма връзка с интернет. Провери я и опитай пак.").into()
        } else if e == NO_ANSWER {
            self.t(NO_ANSWER, "Сървърът за обновления не отговаря. Провери връзката с интернет и опитай пак.").into()
        } else {
            e
        }
    }

    /// While checking or installing only this screen is shown, so a restart
    /// can never interrupt something the user is doing. True if it was drawn.
    pub fn update_screen(&mut self, ctx: &egui::Context) -> bool {
        while let Some(m) = self.update.busy.as_ref().and_then(|rx| rx.try_recv().ok()) {
            match m {
                UpdateMsg::Installing(v) => self.update.installing = Some(v),
                UpdateMsg::UpToDate(r) => {
                    self.update.busy = None;
                    self.update.message = Some(match r {
                        Ok(()) => (true, format!("{} {APP_VERSION}", self.t("You have the newest version:", "Имаш най-новата версия:"))),
                        Err(e) => (false, self.plain(e)),
                    });
                }
                UpdateMsg::Done(r) => {
                    self.update.busy = None;
                    self.update.installing = None;
                    match r {
                        Ok(Some(a)) => {
                            let mut again = std::process::Command::new(&self.update.exe);
                            again.args(std::env::args_os().skip(1).filter(|a| a != "--resume-mining"));
                            if a.miner_was_running {
                                again.arg("--resume-mining");
                            }
                            match again.spawn() {
                                Ok(_) => std::process::exit(0),
                                Err(e) => self.error = Some(format!("{} {e}", self.t("Updated. Close and open the app again.", "Обновено. Затвори и отвори приложението."))),
                            }
                        }
                        Ok(None) => {
                            // a newer version exists but this folder has no program the updater knows how to replace
                            let m = self.t(
                                "A newer version exists, but this folder has no Veylon program that can be updated here. Download it from the website.",
                                "Има по-нова версия, но в тази папка няма програма на Veylon, която може да се обнови тук. Свали я от сайта.",
                            );
                            self.update.message = Some((false, m.to_string()));
                        }
                        Err(e) => self.error = Some(self.plain(e)),
                    }
                }
            }
        }
        if self.update.busy.is_none() {
            return false;
        }
        if ctx.input(|i| i.viewport().close_requested()) && self.update.installing.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        let text = match &self.update.installing {
            Some(v) => format!("{} {v}...", self.t("Installing the new version", "Инсталирам новата версия")),
            None => self.t("Checking for updates...", "Проверявам за нова версия...").to_string(),
        };
        egui::CentralPanel::default().frame(egui::Frame::new().fill(bg())).show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() / 3.0);
                self.logo(ui, 72.0);
                ui.add_space(12.0);
                ui.label(RichText::new(text).size(18.0));
                ui.add_space(8.0);
                ui.spinner();
            });
        });
        ctx.request_repaint_after(std::time::Duration::from_millis(200));
        true
    }

    /// A background update replaced the programs: reopen as the new version, unless the wallet is in use.
    pub fn follow_update(&mut self, snap: &Snapshot) {
        if self.update_seen.elapsed().as_secs() < update_interval().min(600) || self.tab == Tab::Wallet || self.wizard.is_some() {
            return;
        }
        self.update_seen = std::time::Instant::now();
        if newer_installed().is_none() {
            return;
        }
        // this file may have been renamed by the update; the new one has the original name
        let exe = if self.update.exe.as_os_str().is_empty() { std::env::current_exe().unwrap_or_default() } else { self.update.exe.clone() };
        let name = exe.file_name().map(|n| n.to_string_lossy().split(".old-").next().unwrap_or_default().to_string()).unwrap_or_default();
        let mut again = std::process::Command::new(exe.with_file_name(name));
        again.args(std::env::args_os().skip(1).filter(|a| a != "--resume-mining"));
        if snap.miner_on {
            again.arg("--resume-mining");
        }
        if again.spawn().is_ok() {
            std::process::exit(0);
        }
    }

    /// Shown once after an update: what was wrong and what was fixed.
    pub(crate) fn whats_new_card(&mut self, ui: &mut egui::Ui) {
        if self.s.seen_notes == APP_VERSION {
            return;
        }
        let (head, items) = whats_new(self.s.bulgarian);
        card(ui, |ui| {
            title(ui, &format!("{APP_VERSION}: {head}"));
            for i in items {
                ui.label(format!("• {i}"));
            }
            if button(ui, self.t("Got it", "Разбрах"), false, true) {
                self.s.seen_notes = APP_VERSION.into();
            }
        });
    }

    fn update_card(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            title(ui, self.t("Updates", "Обновления"));
            ui.label(format!("{} {APP_VERSION}", self.t("Version", "Версия")));
            let auto = self.t("Install new versions automatically", "Инсталирай новите версии автоматично");
            ui.checkbox(&mut self.s.auto_update, auto);
            let merge = self.t("Merge small coins in the background (about 0.0001 VEY per merge)", "Сливай дребните монети на заден план (около 0.0001 VEY на сливане)");
            ui.checkbox(&mut self.s.auto_merge, merge);
            hint(ui, self.t("Mining gives one small coin per block, and one payment can spend only 4 coins. Merging them while you wait makes sending everything instant. Only wallets with a password.", "Копаенето дава по една дребна монета на блок, а едно плащане може да хване само 4 монети. Сливането отнапред прави изпращането на всичко мигновено. Само за портфейли с парола."));
            hint(ui, self.t("Only versions signed with the Veylon update key are installed. If anything fails, the current version stays.", "Инсталират се само версии, подписани с ключа за обновления на Veylon. При проблем остава сегашната."));
            if button(ui, self.t("Check now", "Провери сега"), false, self.update.busy.is_none()) {
                self.update = start_update(self.env.clone(), ui.ctx().clone());
            }
            if let Some((ok, m)) = &self.update.message {
                ui.add(egui::Label::new(RichText::new(m).color(if *ok { good() } else { bad() })).wrap());
            }
        });
    }

    pub fn settings_tab(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            title(ui, self.t("Language and colours", "Език и цветове"));
            ui.horizontal(|ui| {
                ui.radio_value(&mut self.s.bulgarian, false, "English");
                ui.radio_value(&mut self.s.bulgarian, true, "Български");
            });
            ui.horizontal(|ui| {
                let (d, l) = (self.t("Dark", "Тъмна тема"), self.t("Light", "Светла тема"));
                ui.radio_value(&mut self.s.light, false, d);
                ui.radio_value(&mut self.s.light, true, l);
            });
        });
        card(ui, |ui| {
            title(ui, self.t("Background and startup", "Фонов режим и стартиране"));
            let keep = self.t("Keep node and miner running when I close this window", "Нодът и копачът да продължат, когато затворя прозореца");
            if ui.checkbox(&mut self.s.keep_running, keep).changed() {
                self.s.keep_node_running_in_background = self.s.keep_running;
            }
            let tray = self.t("Background node mode (minimize to tray instead of exiting)", "Фонов режим на нода (минимизиране вместо спиране)");
            if ui.checkbox(&mut self.s.minimize_to_tray, tray).changed() && self.s.minimize_to_tray {
                self.s.keep_running = true;
                self.s.keep_node_running_in_background = true;
            }
            let auto = self.t("Start in the background when I sign in to this computer", "Да тръгва на заден фон, когато вляза в компютъра");
            if ui.checkbox(&mut self.autostart, auto).changed() {
                if let Err(e) = set_autostart(self.autostart) {
                    self.error = Some(e);
                    self.autostart = false;
                }
            }
            if matches!(self.edition, Edition::Suite | Edition::Miner) {
                let mine = self.t("...and start mining too", "...и да започва да копае");
                ui.checkbox(&mut self.s.autostart_mine, mine);
            }
            hint(ui, self.t("Servers without a screen: run veylon-console service", "Сървъри без екран: пусни veylon-console service"));
        });
        card(ui, |ui| {
            title(ui, self.t("Security", "Сигурност"));
            if is_encrypted(&self.env.data) {
                ui.label(RichText::new(self.t("Data on this computer is encrypted by Windows (EFS).", "Данните на този компютър са криптирани от Windows (EFS).")).color(good()));
                hint(ui, self.t("Only your Windows account can read them. If Windows is reinstalled or an administrator resets your password, they cannot be opened: keep the recovery key on paper.", "Чете ги само твоят Windows акаунт. При преинсталиране или принудителна смяна на паролата от администратор не се отварят: пази ключа за възстановяване на хартия."));
            } else {
                ui.label(RichText::new(self.t("The data folder is not encrypted by the system.", "Папката с данни не е криптирана от системата.")).color(warn()));
                hint(ui, self.t("Turn on disk encryption: BitLocker (Windows Pro) or LUKS (Linux).", "Включи криптиране на диска: BitLocker (Windows Pro) или LUKS (Linux)."));
            }
            hint(ui, self.t("The wallet file is always encrypted with your password. The blockchain itself is public by design and is checked with signatures.", "Файлът на портфейла винаги е криптиран с паролата ти. Самият блокчейн е публичен по замисъл и се проверява с подписи."));
            hint(ui, self.t(
                "Your recovery key is shown only once, when the wallet is made. The app never saves or logs it. The password stays in memory only. Keep a paper copy of the key and copy your wallet file.",
                "Ключът за възстановяване се показва само веднъж. Приложението не го записва никъде. Паролата стои само в паметта. Запази ключа на хартия и копирай файла на портфейла.",
            ));
            if matches!(self.edition, Edition::Suite | Edition::Wallet) && button(ui, self.t("Open wallet", "Към портфейла"), false, true) {
                self.tab = Tab::Wallet;
            }
        });
        self.update_card(ui);
        card(ui, |ui| {
            title(ui, self.t("Install on this computer", "Инсталирай на този компютър"));
            hint(ui, &install_dir().display().to_string());
            if button(ui, self.t("Install (one click)", "Инсталирай (с един клик)"), true, true) {
                match install() {
                    Ok(_) => self.info = Some(self.t("Installed. Shortcuts are on the desktop and in the menu.", "Инсталирано. Има икони на работния плот и в менюто.").into()),
                    Err(e) => self.error = Some(e),
                }
            }
            hint(ui, &format!("{}: {}", self.t("Data folder", "Папка с данни"), self.env.data.display()));
        });
        self.status_note(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::node_counts;
    use serde_json::json;

    #[test]
    fn nodes_are_counted_not_listed() {
        let net = json!({"known_addresses": 5, "peers": [{"up": true}, {"up": true}, {"up": false}]});
        assert_eq!(node_counts(&net), (2, 1, 5));
        // Never fewer known nodes than the ones in the list.
        assert_eq!(node_counts(&json!({"peers": [{"up": true}]})), (1, 0, 1));
        assert_eq!(node_counts(&json!({})), (0, 0, 0));
    }
}
