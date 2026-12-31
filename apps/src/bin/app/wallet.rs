//! Wallet page: balance, receive (with QR), send, unshield, history, create/restore.

use crate::ui::*;
use crate::{dialog, App, Snapshot};
use eframe::egui::{self, RichText};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use veylon_desktop::{self as core, default_wallet, short, synced, wallet, wallet_address, Edition, Env};

pub enum Msg {
    /// (wallet file, password, (balance output, address))
    Unlocked(String, String, Result<(String, String), String>),
    /// (history label, history detail, wallet output)
    Done(String, String, Result<String, String>),
    Created(Result<(String, Option<String>), String>),
    /// (name, amount, memo, (safety code, address))
    Name(String, String, String, Result<(String, String), String>),
    /// A short name typed as the mining payout: (name, (safety code, address))
    Payout(String, Result<(String, String), String>),
}

/// Something that changes the chain and therefore needs a second click.
pub struct Confirm {
    pub what: String,
    pub detail: String,
    pub lines: Vec<String>,
    pub args: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum WalletPanel {
    #[default]
    None,
    Create,
    Restore,
    Switch,
}

#[derive(Default)]
pub struct WalletUi {
    /// What happened to the short name typed as the mining payout.
    pub payout_note: Option<(bool, String)>,
    pub file: String,
    pub panel: WalletPanel,
    new_label: String,
    show_advanced_path: bool,
    pub password: String,
    password2: String,
    pub address: String,
    pub bal: crate::balance::Balance,
    to: String,
    amount: String,
    memo: String,
    /// Label typed for "Save recipient".
    book_label: String,
    /// Recipient of the payment that is being confirmed or sent.
    paying: String,
    /// A payment is on its way: show the coins animation.
    sending: bool,
    /// Short "Sent!" animation after a successful payment.
    sent_flash: Option<std::time::Instant>,
    unshield: String,
    treasury_amount: String,
    unshield_to: String,
    seed_in: String,
    pub created: String,
    pub message: Option<(bool, String)>,
    pub output: String,
    pub confirm: Option<Confirm>,
    show_qr: bool,
    qr: Option<egui::TextureHandle>,
    pub busy: Option<Receiver<Msg>>,
}

impl WalletUi {
    pub fn new(env: &Env) -> WalletUi {
        WalletUi { file: default_wallet(env).display().to_string(), ..Default::default() }
    }
}

/// Public account of the Genesis Treasury on mainnet (it has no vey1 address; the wallet pays it directly).
const TREASURY_MAINNET: &str = "813943c93f1c7ffc67aee2ed0d2e2e4d7d724f977f1e4eb5bb5c44db74dc3853";

fn valid_amount(a: &str) -> bool {
    let a = a.trim();
    !a.is_empty() && a.chars().all(|c| c.is_ascii_digit() || c == '.') && a.parse::<f64>().is_ok_and(|v| v > 0.0)
}

fn sanitize_wallet_slug(label: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in label.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if (c == ' ' || c == '-' || c == '_') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() { fallback.to_string() } else { trimmed }
}

/// Picks a non-colliding `.json` filename in `dir` so users never have to edit raw paths.
pub fn next_available_wallet_path(dir: &std::path::Path, label: &str, default_stem: &str) -> PathBuf {
    let stem = sanitize_wallet_slug(label, default_stem);
    let first = dir.join(format!("{stem}.json"));
    if !first.exists() {
        return first;
    }
    for n in 2..1000u32 {
        let candidate = dir.join(format!("{stem}-{n}.json"));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{stem}-new.json"))
}

fn is_system_json(name: &str) -> bool {
    matches!(
        name,
        "genesis.json"
            | "settings.json"
            | "history.json"
            | "discovered-doors.json"
            | "veilos-registry.json"
            | "peers.json"
            | "storage-status.json"
            | "network.json"
            | "bootnodes.json"
            | "seedlist-mainnet.json"
            | "ai-review.json"
    )
}

/// Lists all wallet files (`.json` / `.key`) in the wallet data directory for 1-click switching.
pub fn discover_wallet_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else { continue };
            let lower = name.to_ascii_lowercase();
            let is_wallet = lower.ends_with(".key") || (lower.ends_with(".json") && !is_system_json(&lower));
            if is_wallet {
                let key = path.to_string_lossy().to_string();
                if seen.insert(key) {
                    found.push(path);
                }
            }
        }
    }
    found.sort();
    found
}

impl App {
    pub fn run_wallet(&mut self, job: impl FnOnce(Env, PathBuf, String) -> Msg + Send + 'static) {
        let (tx, rx) = channel();
        let (env, file, pass) = (self.env.clone(), PathBuf::from(self.wallet.file.trim()), self.wallet.password.clone());
        std::thread::spawn(move || {
            let _ = tx.send(job(env, file, pass));
        });
        self.wallet.busy = Some(rx);
        self.wallet.message = None;
    }

    /// A wallet command whose output is shown. `what` empty = read only, not noted in the history.
    pub fn run_action(&mut self, what: String, detail: String, args: Vec<String>) {
        self.wallet.output.clear();
        self.wallet.sending = what == "send";
        self.run_wallet(move |e, f, p| {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            let r = wallet(&e, &f, &p, &a);
            if r.is_ok() && !what.is_empty() {
                core::add_history(&e, &what, &detail);
            }
            Msg::Done(what, detail, r)
        });
    }

    /// The user's wallet that is open now is remembered for the next start, and the mining
    /// rewards follow it unless another address was typed.
    pub fn adopt_wallet(&mut self) {
        if core::adopt_wallet(&self.env, &mut self.s, &self.wallet.file, &self.wallet.address) {
            self.wallet.message = Some((true, self.t("Mining rewards now go to this wallet.", "Наградите от копаене вече отиват в този портфейл.").to_string()));
        }
    }

    pub fn poll_wallet(&mut self) {
        let Some(rx) = &self.wallet.busy else { return };
        let Ok(msg) = rx.try_recv() else { return };
        self.wallet.busy = None;
        self.wallet.sending = false;
        match msg {
            Msg::Unlocked(file, pass, Ok((out, address))) => {
                self.wallet.address = address;
                self.wallet.qr = None;
                self.wallet.bal.unlock(file, pass);
                self.wallet.bal.show(&out);
            }
            Msg::Done(what, _, Ok(t)) => {
                self.wallet.bal.stale();
                if what == "send" {
                    self.wallet.sent_flash = Some(std::time::Instant::now());
                    let to = self.wallet.paying.clone();
                    self.remember_recipient(&to);
                }
                if !what.is_empty() {
                    let last = t.trim().lines().last().unwrap_or("").to_string();
                    self.wallet.message = Some((true, format!("{}\n{last}", self.t("Sent to the network:", "Изпратено към мрежата:"))));
                    self.wallet.amount.clear();
                    self.wallet.unshield.clear();
                }
                self.wallet.output = t;
            }
            Msg::Created(Ok((t, addr))) => {
                self.wallet.bal.unlock(self.wallet.file.clone(), self.wallet.password.clone());
                if let Some(a) = addr {
                    self.wallet.address = a;
                    self.wallet.qr = None;
                }
                self.wallet.created = t;
                self.wallet.password2.clear();
            }
            Msg::Name(name, amount, memo, Ok((code, address))) => {
                let lines = vec![
                    format!("{}: {amount} VEY", self.t("Amount", "Сума")),
                    format!("{}: {name}", self.t("To", "До")),
                    format!("{}: {code}", self.t("Safety code", "Код за сверяване")),
                    self.t("Before a first payment, ask the recipient to read you this code.", "Преди първо плащане помоли получателя да ти прочете кода.").to_string(),
                    format!("{}: 0.0001 VEY", self.t("Network fee", "Такса")),
                ];
                self.confirm_send(format!("{amount} VEY -> {name}"), lines, address, amount, memo);
            }
            Msg::Name(_, _, _, Err(e)) => self.wallet.message = Some((false, e)),
            Msg::Payout(name, Ok((code, address))) => {
                self.s.address = address;
                self.env.save_settings(&self.s);
                let m = format!("{name}: {} {code}. {}", self.t("safety code", "код за сверяване"), self.t("Rewards go to this address.", "Наградите отиват на този адрес."));
                self.wallet.payout_note = Some((true, m));
            }
            Msg::Payout(_, Err(e)) => self.wallet.payout_note = Some((false, e)),
            Msg::Done(_, _, Err(e)) | Msg::Unlocked(_, _, Err(e)) | Msg::Created(Err(e)) => self.wallet.message = Some((false, e)),
        }
    }

    /// While a payment runs (merging many small coins takes many rounds) say so, with the last line
    /// of the wallet program, so that a waiting window is not mistaken for a stuck one.
    fn wallet_working(&self, ui: &mut egui::Ui) {
        if self.wallet.busy.is_none() {
            return;
        }
        let (secs, line) = veylon_desktop::wallet_progress().unwrap_or((0, String::new()));
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new());
                title(ui, self.t("Working, please do not close the app", "Работя, не затваряй приложението"));
            });
            let merging = veylon_desktop::merge_progress().is_some() || line.starts_with("plan:") || line.starts_with("round ");
            if veylon_desktop::waiting_for_background() {
                hint(ui, self.t(
                    "Stopping the quiet coin tidy-up first, this takes a few seconds. Your payment starts right after. Nothing is lost.",
                    "Първо спирам тихото сливане на дребни монети, това отнема няколко секунди. Плащането ти тръгва веднага след това. Нищо не се губи.",
                ));
            } else if merging {
                hint(ui, self.t(
                    "A payment of many small coins first merges them in rounds, and each round waits for the network to confirm. This can take many minutes. Nothing is lost if you wait.",
                    "Плащане от много дребни монети първо ги слива на кръгове, а всеки кръг чака мрежата да потвърди. Може да отнеме много минути. Нищо не се губи, ако изчакаш.",
                ));
            } else {
                hint(ui, self.t(
                    "Making the private proof of your payment on this computer. It usually takes under a minute. Nothing is lost if you wait.",
                    "Правя личното доказателство за плащането ти на този компютър. Обикновено отнема под минута. Нищо не се губи, ако изчакаш.",
                ));
            }
            if let Some(m) = veylon_desktop::merge_progress() {
                let frac = if m.total == 0 { 0.0 } else { (m.done as f32 / m.total as f32).clamp(0.0, 1.0) };
                ui.add(egui::ProgressBar::new(frac).show_percentage());
                let eta = match m.eta_secs {
                    None => self.t("time: calculating after the first round", "време: смята се след първия кръг").to_string(),
                    Some(s) if s < 90 => format!("{} {} {}", self.t("about", "остава около"), s, self.t("s left", "сек")),
                    Some(s) => format!("{} {} {}", self.t("about", "остава около"), (s + 30) / 60, self.t("min left", "мин")),
                };
                ui.label(RichText::new(format!(
                    "{} {} {} {} · {} {} · {}",
                    self.t("Merged", "Сляти"),
                    m.done,
                    self.t("of", "от"),
                    m.total,
                    self.t("left", "остават"),
                    m.left,
                    eta
                )).strong());
            } else if !line.is_empty() {
                ui.add(egui::Label::new(RichText::new(&line).monospace()).wrap());
            }
            hint(ui, &format!("{} {}:{:02}", self.t("Running for", "Работи вече"), secs / 60, secs % 60));
        });
        ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
    }

    pub fn wallet_message(&self, ui: &mut egui::Ui) {
        if let Some((ok, m)) = &self.wallet.message {
            ui.add(egui::Label::new(RichText::new(m).color(if *ok { good() } else { bad() })).wrap());
        }
    }

    /// Remember who was paid last (five newest, short name or address).
    fn remember_recipient(&mut self, to: &str) {
        let to = to.trim().to_string();
        if to.is_empty() {
            return;
        }
        self.s.recent_to.retain(|x| x != &to);
        self.s.recent_to.insert(0, to);
        self.s.recent_to.truncate(5);
        self.env.save_settings(&self.s);
    }

    /// Address book above the recipient box: saved contacts, last recipients, "save this recipient".
    fn book_ui(&mut self, ui: &mut egui::Ui, idle: bool) {
        let prefix = self.env.address_prefix();
        let usable = |a: &str| core::is_name(a) || a.starts_with(prefix);
        let contacts: Vec<(String, String)> = self.s.contacts.iter().filter(|(_, a)| usable(a)).cloned().collect();
        let recent: Vec<String> = self.s.recent_to.iter().filter(|a| usable(a) && !contacts.iter().any(|(_, c)| c == *a)).cloned().collect();
        let (mut pick, mut remove, mut copy) = (None::<String>, None::<String>, None::<String>);
        if !contacts.is_empty() {
            ui.label(RichText::new(self.t("Contacts", "Контакти")).size(12.0).color(muted()));
            ui.horizontal_wrapped(|ui| {
                for (label, a) in &contacts {
                    if button(ui, label, false, idle) {
                        pick = Some(a.clone());
                    }
                    if ui.small_button("x").on_hover_text(self.t("Remove from contacts", "Махни от контактите")).clicked() {
                        remove = Some(a.clone());
                    }
                }
            });
        }
        if !recent.is_empty() {
            ui.label(RichText::new(self.t("Recent recipients", "Последни получатели")).size(12.0).color(muted()));
            ui.horizontal_wrapped(|ui| {
                for a in &recent {
                    if button(ui, &short(a), false, idle) {
                        pick = Some(a.clone());
                    }
                    if ui.small_button("+").on_hover_text(self.t("Put it in the box, then give it a name and press Save recipient", "Сложи го в полето, дай му име и натисни Запази получателя")).clicked() {
                        copy = Some(a.clone());
                    }
                }
            });
        }
        let (name_hint, save_text) = (self.t("Name for this contact (like Anna)", "Име на контакта (например Ани)"), self.t("Save recipient", "Запази получателя"));
        ui.horizontal(|ui| {
            input(ui, &mut self.wallet.book_label, name_hint, 220.0);
            let to = self.wallet.to.trim().to_string();
            let valid = core::is_name(&to) || (to.starts_with(prefix) && to.len() > 100 && to.chars().all(|c| c.is_ascii_alphanumeric()));
            if button(ui, save_text, false, !self.wallet.book_label.trim().is_empty() && valid) {
                let label: String = self.wallet.book_label.trim().chars().take(24).collect();
                self.s.contacts.retain(|(l, a)| a != &to && !l.eq_ignore_ascii_case(&label));
                self.s.contacts.push((label, to));
                self.s.contacts.sort_by_key(|(l, _)| l.to_lowercase());
                self.s.contacts.truncate(40);
                self.wallet.book_label.clear();
                self.env.save_settings(&self.s);
            }
        });
        if let Some(a) = pick {
            self.wallet.to = a;
        }
        if let Some(a) = copy {
            self.wallet.to = a;
        }
        if let Some(a) = remove {
            self.s.contacts.retain(|(_, c)| c != &a);
            self.env.save_settings(&self.s);
        }
    }

    fn confirm_send(&mut self, detail: String, lines: Vec<String>, to: String, amount: String, memo: String) {
        // "MAX" = everything that can be spent: the wallet merges small coins by itself, then sends all in one payment
        let mut args = if amount.eq_ignore_ascii_case("max") { vec!["send".to_string(), "--to".into(), to, "--max".into()] } else { vec!["send".to_string(), "--to".into(), to, "--amount".into(), amount] };
        if !memo.is_empty() {
            args.push(format!("--memo={memo}"));
        }
        self.wallet.confirm = Some(Confirm { what: "send".into(), detail, lines, args });
    }

    pub fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(c) = &self.wallet.confirm else { return };
        let (lines, mainnet) = (c.lines.clone(), self.env.mainnet());
        let mut answer = None;
        dialog(self.t("Please confirm", "Моля, потвърди")).show(ctx, |ui| {
            ui.set_max_width(460.0);
            for l in &lines {
                ui.add(egui::Label::new(l).wrap());
            }
            ui.label(RichText::new(self.t("This cannot be undone.", "Това не може да се върне.")).strong().color(warn()));
            if mainnet {
                ui.label(RichText::new(self.t("Main network: these are real coins.", "Основна мрежа: това са истински монети.")).color(warn()));
            }
            ui.horizontal(|ui| {
                if button(ui, self.t("Confirm", "Потвърждавам"), true, true) {
                    answer = Some(true);
                }
                if button(ui, self.t("Cancel", "Отказ"), false, true) {
                    answer = Some(false);
                }
            });
        });
        if let Some(yes) = answer {
            if let Some(c) = self.wallet.confirm.take() {
                if yes {
                    self.run_action(c.what, c.detail, c.args);
                }
            }
        }
    }

    fn wallet_dir(&self) -> PathBuf {
        let cur = PathBuf::from(self.wallet.file.trim());
        cur.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| {
                default_wallet(&self.env)
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| self.env.data.clone())
            })
    }

    fn switch_to_wallet_file(&mut self, path: PathBuf) {
        self.wallet.file = path.display().to_string();
        self.wallet.password.clear();
        self.wallet.password2.clear();
        self.wallet.address.clear();
        self.wallet.qr = None;
        self.wallet.bal = crate::balance::Balance::default();
        self.wallet.message = Some((
            true,
            format!(
                "{} {}",
                self.t("Switched wallet to:", "Сменен портфейл към:"),
                path.file_name().and_then(|s| s.to_str()).unwrap_or("wallet.json")
            ),
        ));
    }

    /// Always-visible top action bar: + New Wallet, Restore Wallet, Switch Wallet.
    pub fn wallet_actions_bar(&mut self, ui: &mut egui::Ui) {
        let idle = self.wallet.busy.is_none();
        card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let new_on = self.wallet.panel == WalletPanel::Create;
                if button(ui, self.t("+ New Wallet", "+ Нов портфейл"), new_on, idle) {
                    self.wallet.panel = if new_on { WalletPanel::None } else { WalletPanel::Create };
                    self.wallet.password.clear();
                    self.wallet.password2.clear();
                    self.wallet.new_label.clear();
                }
                let res_on = self.wallet.panel == WalletPanel::Restore;
                if button(ui, self.t("Restore Wallet", "Възстанови портфейл"), res_on, idle) {
                    self.wallet.panel = if res_on { WalletPanel::None } else { WalletPanel::Restore };
                    self.wallet.password.clear();
                    self.wallet.password2.clear();
                    self.wallet.seed_in.clear();
                }
                let sw_on = self.wallet.panel == WalletPanel::Switch;
                if button(ui, self.t("Switch Wallet", "Смени портфейл"), sw_on, idle) {
                    self.wallet.panel = if sw_on { WalletPanel::None } else { WalletPanel::Switch };
                }
            });

            match self.wallet.panel {
                WalletPanel::None => {}
                WalletPanel::Create => {
                    ui.separator();
                    title(ui, self.t("Create a new wallet", "Създай нов портфейл"));
                    hint(ui, self.t("A new encrypted wallet file is created automatically in your Veylon folder.", "Нов криптиран портфейл се създава автоматично в твоята Veylon папка."));
                    let name_ph = self.t("Wallet name (optional, e.g. Main Wallet)", "Име на портфейла (по желание, напр. Main Wallet)");
                    input(ui, &mut self.wallet.new_label, name_ph, 320.0);
                    let (a, b) = (
                        self.t("Password (at least 8 characters)", "Парола (поне 8 знака)"),
                        self.t("Repeat password", "Повтори паролата"),
                    );
                    password(ui, &mut self.wallet.password, a, 320.0);
                    password(ui, &mut self.wallet.password2, b, 320.0);
                    let ok = idle && self.wallet.password.len() >= 8 && self.wallet.password == self.wallet.password2;
                    ui.horizontal(|ui| {
                        if button(ui, self.t("Create Wallet", "Създай портфейл"), true, ok) {
                            let dir = self.wallet_dir();
                            let dest = next_available_wallet_path(&dir, &self.wallet.new_label, "wallet");
                            self.wallet.file = dest.display().to_string();
                            self.wallet.address.clear();
                            self.wallet.qr = None;
                            self.wallet.bal = crate::balance::Balance::default();
                            self.wallet.panel = WalletPanel::None;
                            self.wallet.new_label.clear();
                            self.run_wallet(move |e, f, p| {
                                if let Some(d) = f.parent() {
                                    let _ = std::fs::create_dir_all(d);
                                }
                                let r = wallet(&e, &f, &p, &["new", "--show-seed"]);
                                Msg::Created(r.map(|t| {
                                    let a = wallet_address(&e, &f, &p).ok();
                                    (t, a)
                                }))
                            });
                        }
                        if button(ui, self.t("Cancel", "Отказ"), false, true) {
                            self.wallet.panel = WalletPanel::None;
                        }
                    });
                }
                WalletPanel::Restore => {
                    ui.separator();
                    title(ui, self.t("Restore wallet from recovery key", "Възстанови портфейл от ключ за възстановяване"));
                    hint(ui, self.t("Paste your 64-character recovery key and choose a new password. A fresh wallet file is saved and activated automatically.", "Постави 64-знаковия ключ за възстановяване и избери нова парола. Нов файл на портфейла се записва и активира автоматично."));
                    let (seed_ph, p1_ph, p2_ph) = (
                        self.t("Recovery key (64 characters)", "Ключ за възстановяване (64 знака)"),
                        self.t("New password (at least 8 characters)", "Нова парола (поне 8 знака)"),
                        self.t("Repeat password", "Повтори паролата"),
                    );
                    password(ui, &mut self.wallet.seed_in, seed_ph, f32::INFINITY);
                    password(ui, &mut self.wallet.password, p1_ph, 320.0);
                    password(ui, &mut self.wallet.password2, p2_ph, 320.0);
                    let seed_len = self.wallet.seed_in.trim().len();
                    let ok = idle
                        && seed_len >= 64
                        && self.wallet.password.len() >= 8
                        && self.wallet.password == self.wallet.password2;
                    ui.horizontal(|ui| {
                        if button(ui, self.t("Restore & Switch", "Възстанови и превключи"), true, ok) {
                            let seed = std::mem::take(&mut self.wallet.seed_in).trim().to_string();
                            let dir = self.wallet_dir();
                            let dest = next_available_wallet_path(&dir, "restored-wallet", "restored-wallet");
                            self.wallet.file = dest.display().to_string();
                            self.wallet.address.clear();
                            self.wallet.qr = None;
                            self.wallet.bal = crate::balance::Balance::default();
                            self.wallet.panel = WalletPanel::None;
                            self.run_wallet(move |e, f, p| {
                                if let Some(d) = f.parent() {
                                    let _ = std::fs::create_dir_all(d);
                                }
                                let tmp = core::secret_file(&e, "seed");
                                let _ = std::fs::write(&tmp, &seed);
                                let r = wallet(&e, &f, &p, &["import", "--seed-file", &tmp.to_string_lossy()]);
                                let _ = std::fs::remove_file(&tmp);
                                Msg::Created(r.map(|t| {
                                    let a = wallet_address(&e, &f, &p).ok();
                                    (t, a)
                                }))
                            });
                        }
                        if button(ui, self.t("Cancel", "Отказ"), false, true) {
                            self.wallet.panel = WalletPanel::None;
                        }
                    });
                }
                WalletPanel::Switch => {
                    ui.separator();
                    title(ui, self.t("Switch wallet", "Смени портфейл"));
                    let mut dirs = vec![self.wallet_dir()];
                    if !dirs.contains(&self.env.data) {
                        dirs.push(self.env.data.clone());
                    }
                    let files = discover_wallet_files(&dirs);
                    if files.is_empty() {
                        hint(ui, self.t("No wallet files found yet. Use + New Wallet or Restore Wallet.", "Все още няма намерени портфейли. Използвай + Нов портфейл или Възстанови портфейл."));
                    } else {
                        let current = self.wallet.file.trim().to_string();
                        let mut picked: Option<PathBuf> = None;
                        ui.horizontal_wrapped(|ui| {
                            for f in &files {
                                let fname = f.file_name().and_then(|s| s.to_str()).unwrap_or("wallet.json").to_string();
                                let is_cur = f.to_string_lossy() == current;
                                let label = if is_cur {
                                    format!("{} ({})", fname, self.t("active", "активен"))
                                } else {
                                    fname.to_string()
                                };
                                if button(ui, &label, is_cur, !is_cur) {
                                    picked = Some(f.clone());
                                }
                            }
                        });
                        if let Some(p) = picked {
                            self.switch_to_wallet_file(p);
                            self.wallet.panel = WalletPanel::None;
                        }
                    }
                }
            }
        });
    }

    /// Wallet file and password, shared by the Wallet and Create pages.
    pub fn keystore_card(&mut self, ui: &mut egui::Ui, ask_password: bool) {
        card(ui, |ui| {
            let active_name = std::path::Path::new(self.wallet.file.trim())
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("wallet.json")
                .to_string();
            ui.horizontal(|ui| {
                title(ui, &format!("{}: {}", self.t("Active wallet", "Активен портфейл"), active_name));
                let adv_label = if self.wallet.show_advanced_path {
                    self.t("Hide Advanced", "Скрий разширени")
                } else {
                    self.t("Advanced", "Разширени")
                };
                if ui.small_button(adv_label).clicked() {
                    self.wallet.show_advanced_path = !self.wallet.show_advanced_path;
                }
            });
            if self.wallet.show_advanced_path {
                hint(ui, self.t("Wallet file path (encrypted)", "Път до файла на портфейла (криптиран)"));
                let before = self.wallet.file.clone();
                input(ui, &mut self.wallet.file, "wallet.json", f32::INFINITY);
                if before != self.wallet.file {
                    // the address on screen belongs to the file that was open before
                    self.wallet.address.clear();
                    self.wallet.qr = None;
                    self.wallet.bal = crate::balance::Balance::default();
                }
            }
            if self.wallet.file.ends_with("wallet.key") {
                ui.label(RichText::new(self.t("An older version made this key by itself. It has no password. Keep the file: it may hold coins. Use + New Wallet or Restore Wallet for your own, and the rewards move to it.", "Този ключ е направен автоматично от по-стара версия и е без парола. Пази файла, в него може да има монети. С „+ Нов портфейл“ или „Възстанови портфейл“ правиш свой и наградите минават към него.")).color(warn()));
            } else if ask_password {
                let l = self.t("Password (at least 8 characters)", "Парола (поне 8 знака)");
                password(ui, &mut self.wallet.password, l, 320.0);
            }
        });
    }

    /// Create a new wallet or restore one from the recovery key.
    pub fn create_wallet_card(&mut self, ui: &mut egui::Ui) {
        let idle = self.wallet.busy.is_none();
        card(ui, |ui| {
            title(ui, self.t("Create a wallet, or restore one", "Създай портфейл или възстанови"));
            let (a, b, c) = (self.t("Password (at least 8 characters)", "Парола (поне 8 знака)"), self.t("Repeat the password", "Повтори паролата"), self.t("Recovery key to restore (64 characters). Empty = new wallet", "Ключ за възстановяване (64 знака). Празно = нов портфейл"));
            password(ui, &mut self.wallet.password, a, 320.0);
            password(ui, &mut self.wallet.password2, b, 320.0);
            password(ui, &mut self.wallet.seed_in, c, f32::INFINITY);
            let ok = idle && self.wallet.password.len() >= 8 && self.wallet.password == self.wallet.password2;
            if button(ui, self.t("Create / restore", "Създай / възстанови"), true, ok) {
                let seed = std::mem::take(&mut self.wallet.seed_in).trim().to_string();
                self.run_wallet(move |e, f, p| {
                    if let Some(d) = f.parent() {
                        let _ = std::fs::create_dir_all(d);
                    }
                    let r = if seed.is_empty() {
                        wallet(&e, &f, &p, &["new", "--show-seed"])
                    } else {
                        let tmp = core::secret_file(&e, "seed");
                        let _ = std::fs::write(&tmp, &seed);
                        let r = wallet(&e, &f, &p, &["import", "--seed-file", &tmp.to_string_lossy()]);
                        let _ = std::fs::remove_file(&tmp);
                        r
                    };
                    Msg::Created(r.map(|t| {
                        let a = wallet_address(&e, &f, &p).ok();
                        (t, a)
                    }))
                });
            }
            if !idle {
                ui.spinner();
            }
        });
    }

    pub fn seed_card(&mut self, ui: &mut egui::Ui) {
        if self.wallet.created.is_empty() {
            return;
        }
        card(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(self.t("Write the recovery key on paper now. It is shown only once. Anyone who has it can take your coins.", "Запиши ключа за възстановяване на хартия сега. Показва се само веднъж. Който го има, взема монетите.")).strong().color(warn())).wrap());
            // Show only the key itself; fall back to the full output if its line is not found.
            let key = self.wallet.created.lines().find(|l| l.starts_with("SEED")).and_then(|l| l.rsplit(": ").next());
            let shown = key.unwrap_or(&self.wallet.created).to_string();
            ui.add(egui::Label::new(RichText::new(shown).monospace().size(16.0)).wrap());
            if button(ui, self.t("I saved it", "Записах го"), true, true) {
                self.wallet.created.clear();
            }
        });
    }

    fn receive_card(&mut self, ui: &mut egui::Ui) {
        if self.wallet.address.is_empty() {
            return;
        }
        let mut use_it = false;
        let paid_here = core::payout_address(&self.env, &self.s).as_deref() == Some(self.wallet.address.as_str());
        card(ui, |ui| {
            title(ui, self.t("Receive", "Получаване"));
            hint(ui, self.t("Your address is very long. Always copy it whole.", "Адресът е много дълъг. Копирай го целия."));
            ui.label(RichText::new(short(&self.wallet.address)).monospace());
            ui.horizontal_wrapped(|ui| {
                if button(ui, self.t("Copy address", "Копирай адреса"), true, true) {
                    ui.ctx().copy_text(self.wallet.address.clone());
                    self.info = Some(self.t("Address copied.", "Адресът е копиран.").into());
                }
                let label = if self.wallet.show_qr { self.t("Hide QR code", "Скрий QR кода") } else { self.t("Show QR code", "Покажи QR код") };
                if button(ui, label, false, true) {
                    self.wallet.show_qr = !self.wallet.show_qr;
                }
                if matches!(self.edition, Edition::Suite | Edition::Miner) && !paid_here {
                    use_it = button(ui, self.t("Mine to this wallet", "Копай към този портфейл"), false, true);
                }
            });
            if self.wallet.show_qr {
                if self.wallet.qr.is_none() {
                    self.wallet.qr = qr_image(&self.wallet.address).map(|i| ui.ctx().load_texture("qr", i, egui::TextureOptions::NEAREST));
                }
                if let Some(q) = &self.wallet.qr {
                    ui.add(egui::Image::new((q.id(), q.size_vec2())));
                    hint(ui, self.t("This code is dense because the address is long. Scan it from close up.", "Кодът е гъст, защото адресът е дълъг. Сканирай отблизо."));
                }
            }
            if paid_here {
                ui.label(RichText::new(self.t("Mining rewards go to this wallet.", "Наградите от копаене отиват тук.")).color(good()));
            }
        });
        if use_it {
            self.s.address = self.wallet.address.clone();
        }
    }

    pub fn wallet_tab(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let idle = self.wallet.busy.is_none();
        let exists = std::path::Path::new(self.wallet.file.trim()).exists();
        self.wallet_actions_bar(ui);
        self.balance_hero(ui, snap);
        self.wallet_working(ui);
        self.wallet_message(ui);
        self.seed_card(ui);
        self.keystore_card(ui, false);
        let local = snap.status.as_ref().is_some_and(|st| synced(&self.env, st, snap.net_height));
        hint(ui, if local {
            self.t("Using your own node.", "Ползва твоя нод.")
        } else {
            self.t("Lite mode: asks a public node, nothing to download. Signing stays on this computer.", "Лек режим: пита публичен нод, без сваляне. Подписването става на този компютър.")
        });
        self.receive_card(ui);
        if !exists {
            self.create_wallet_card(ui);
            return;
        }
        if self.env.mainnet() {
            card(ui, |ui| {
                title(ui, self.t("Send to the Treasury", "Изпрати към Treasury"));
                hint(ui, self.t("The address is already filled in. Choose the amount (or MAX) and press the button.", "Адресът е вече зареден. Избери сума (или MAX) и натисни бутона."));
                let amount_hint = self.t("Amount in VEY", "Сума във VEY").to_string();
                ui.horizontal(|ui| {
                    input(ui, &mut self.wallet.treasury_amount, &amount_hint, 200.0);
                    if button(ui, "MAX", false, idle) {
                        self.wallet.treasury_amount = "MAX".into();
                    }
                });
                let amount = self.wallet.treasury_amount.trim().to_string();
                let ok = idle && (valid_amount(&amount) || amount.eq_ignore_ascii_case("max"));
                if button(ui, self.t("Send to the Treasury", "Изпрати към Treasury"), true, ok) {
                    let to = TREASURY_MAINNET.to_string();
                    let shown = if amount.eq_ignore_ascii_case("max") { self.t("everything spendable", "всичко налично").to_string() } else { format!("{amount} VEY") };
                    let lines = vec![
                        format!("{}: {shown}", self.t("Amount", "Сума")),
                        format!("{}: Genesis Treasury", self.t("To", "До")),
                        self.t("The amount of this payment becomes public. Small coins are merged automatically first.", "Сумата на това плащане става публична. Дребните монети се сливат първо автоматично.").to_string(),
                        format!("{}: 0.0001 VEY", self.t("Network fee", "Такса")),
                    ];
                    self.confirm_send(format!("{shown} -> Treasury"), lines, to, amount, String::new());
                }
            });
        }
        card(ui, |ui| {
            title(ui, self.t("Send privately (shielded)", "Изпрати скрито (shielded)"));
            let (a, b, c) = (self.t("Recipient address or short name (vey1@...)", "Адрес или кратко име на получателя (vey1@...)"), self.t("Amount in VEY", "Сума във VEY"), self.t("Note for the recipient (optional)", "Бележка до получателя (по желание)"));
            self.book_ui(ui, idle);
            input(ui, &mut self.wallet.to, a, f32::INFINITY);
            ui.horizontal(|ui| {
                input(ui, &mut self.wallet.amount, b, 200.0);
                if button(ui, "MAX", false, idle) {
                    self.wallet.amount = "MAX".into();
                }
            });
            input(ui, &mut self.wallet.memo, c, f32::INFINITY);
            let to = self.wallet.to.trim();
            let named = core::is_name(to);
            let full = to.starts_with(self.env.address_prefix()) && to.len() > 100 && to.chars().all(|c| c.is_ascii_alphanumeric());
            let account_id = to.len() == 64 && to.chars().all(|c| c.is_ascii_hexdigit());
            let ok = idle && (valid_amount(&self.wallet.amount) || self.wallet.amount.trim().eq_ignore_ascii_case("max")) && (named || full || account_id);
            if button(ui, self.t("Review and send", "Провери и изпрати"), true, ok) {
                let (to, amount, memo) = (self.wallet.to.trim().to_string(), self.wallet.amount.trim().to_string(), self.wallet.memo.trim().to_string());
                self.wallet.paying = to.clone();
                if named {
                    // check the name against the chain first; the confirmation shows its safety code
                    self.run_wallet(move |e, f, _| {
                        let r = core::check_name(&e, &f, &to);
                        Msg::Name(to, amount, memo, r)
                    });
                } else {
                    let detail = format!("{amount} VEY -> {}", short(&to));
                    let lines = vec![format!("{}: {amount} VEY", self.t("Amount", "Сума")), format!("{}: {}", self.t("To", "До"), short(&to)), format!("{}: 0.0001 VEY", self.t("Network fee", "Такса"))];
                    self.confirm_send(detail, lines, to, amount, memo);
                }
            }
            if self.wallet.sending {
                send_fx(ui, self.t("Sending your coins...", "Изпращам монетите..."), false);
            } else if let Some(at) = self.wallet.sent_flash {
                if at.elapsed().as_secs_f32() < 3.0 {
                    send_fx(ui, self.t("Sent!", "Изпратено!"), true);
                } else {
                    self.wallet.sent_flash = None;
                }
            }
        });
        card(ui, |ui| {
            title(ui, self.t("Your short name", "Твоето кратко име"));
            hint(ui, self.t("Free, one per wallet, public. On mainnet it works after miners vote it in.", "Безплатно, едно на портфейл, публично. В основната мрежа работи след гласуването на копачите."));
            ui.horizontal(|ui| {
                if button(ui, self.t("Show my name", "Покажи името ми"), false, idle) {
                    self.run_action(String::new(), String::new(), vec!["handle".into()]);
                }
                if button(ui, self.t("Get a free name", "Вземи безплатно име"), false, idle) {
                    self.wallet.confirm = Some(Confirm {
                        what: "name claim".into(),
                        detail: "short name".into(),
                        lines: vec![self.t("Claim the first free suggested name for this wallet. Anyone can see that the name pays your address.", "Заявява първото свободно предложено име за този портфейл. Всеки може да види, че името плаща на твоя адрес.").to_string()],
                        args: vec!["handle-claim".into(), "--wait".into()],
                    });
                }
            });
        });
        card(ui, |ui| {
            title(ui, self.t("Unshield: move to public, or pay a public account", "Unshield: прехвърли в публични или плати на сметка"));
            hint(ui, self.t("The amount becomes visible to everyone. Needed to buy .vey names.", "Сумата става видима за всички. Нужно е за .vey имена."));
            let (a, b) = (self.t("Amount in VEY", "Сума във VEY"), self.t("To account id or address (empty = my own)", "Към сметка или адрес (празно = моята)"));
            input(ui, &mut self.wallet.unshield, a, 200.0);
            input(ui, &mut self.wallet.unshield_to, b, f32::INFINITY);
            let to_ok = self.wallet.unshield_to.trim().chars().all(|c| c.is_ascii_alphanumeric());
            if button(ui, self.t("Review", "Провери"), false, idle && to_ok && valid_amount(&self.wallet.unshield)) {
                let (amount, to) = (self.wallet.unshield.trim().to_string(), self.wallet.unshield_to.trim().to_string());
                let mut args = vec!["unshield".to_string(), "--amount".into(), amount.clone()];
                if !to.is_empty() {
                    args.extend(["--to".into(), to.clone()]);
                }
                let dest = if to.is_empty() { self.t("my own public account", "моята публична сметка").to_string() } else { short(&to) };
                self.wallet.confirm = Some(Confirm {
                    what: "unshield".into(),
                    detail: format!("{amount} VEY -> {dest}"),
                    lines: vec![format!("Unshield {amount} VEY -> {dest}"), self.t("The amount becomes public.", "Сумата става публична.").into(), format!("{}: 0.0001 VEY", self.t("Network fee", "Такса"))],
                    args,
                });
            }
        });
        card(ui, |ui| {
            title(ui, self.t("History (sent from this app)", "История (изпратено от това приложение)"));
            let h = core::history(&self.env);
            if h.is_empty() {
                hint(ui, self.t("Nothing yet. Payments you receive show in the balance.", "Още няма. Получените плащания се виждат в баланса."));
            }
            for e in h.iter().take(15) {
                ui.label(RichText::new(format!("{}  ·  {}  ·  {}", self.since(e.time_ms), e.what, e.detail)).size(12.5));
            }
        });
    }
}


/// Small "coins fly from your wallet to the person" animation, drawn with the painter so it looks
/// the same on every desktop system. `done` = the payment was accepted: the person hops and gets a check mark.
fn send_fx(ui: &mut egui::Ui, text: &str, done: bool) {
    use egui::{pos2, vec2, Align2, Color32, FontId, Rect, Stroke};
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width().min(520.0), 76.0), egui::Sense::hover());
    let p = ui.painter_at(r);
    p.rect_filled(r, 14.0, Color32::from_rgba_unmultiplied(110, 100, 255, 28));
    let t = ui.input(|i| i.time) as f32;
    let wc = pos2(r.left() + 36.0, r.bottom() - 22.0);
    let pulse = if done { 1.0 } else { 1.0 + 0.07 * (t * 8.0).sin().abs() };
    p.rect_filled(Rect::from_center_size(wc, vec2(38.0, 28.0) * pulse), 7.0, Color32::from_rgb(122, 92, 255));
    p.rect_filled(Rect::from_center_size(wc + vec2(11.0, 2.0), vec2(14.0, 10.0)), 3.0, Color32::from_rgb(201, 191, 255));
    p.circle_filled(wc + vec2(13.0, 2.0), 2.0, Color32::from_rgb(91, 63, 214));
    let hop = if done { (t * 9.0).sin().abs() * 10.0 } else { 0.0 };
    let pc = pos2(r.right() - 36.0, r.bottom() - 8.0 - hop);
    let blue = Color32::from_rgb(76, 141, 255);
    p.rect_filled(Rect::from_min_max(pc + vec2(-16.0, -22.0), pc + vec2(16.0, 0.0)), egui::CornerRadius { nw: 16, ne: 16, sw: 2, se: 2 }, blue);
    p.circle_filled(pc + vec2(0.0, -32.0), 9.0, blue);
    p.circle_filled(pc + vec2(-3.5, -34.0), 1.4, Color32::WHITE);
    p.circle_filled(pc + vec2(3.5, -34.0), 1.4, Color32::WHITE);
    p.line_segment([pc + vec2(-4.0, -29.0), pc + vec2(0.0, -27.0)], Stroke::new(1.8_f32, Color32::WHITE));
    p.line_segment([pc + vec2(0.0, -27.0), pc + vec2(4.0, -29.0)], Stroke::new(1.8_f32, Color32::WHITE));
    if done {
        let c = pc + vec2(16.0, -48.0);
        p.circle_filled(c, 9.0, good());
        p.line_segment([c + vec2(-4.0, 0.0), c + vec2(-1.0, 3.5)], Stroke::new(2.0_f32, Color32::WHITE));
        p.line_segment([c + vec2(-1.0, 3.5), c + vec2(4.5, -3.0)], Stroke::new(2.0_f32, Color32::WHITE));
    } else {
        let (from, to) = (wc.x + 30.0, pc.x - 28.0);
        for k in 0..3 {
            let ph = (t / 1.5 + k as f32 / 3.0).fract();
            let x = from + (to - from) * ph;
            let y = r.bottom() - 30.0 - 24.0 * (std::f32::consts::PI * ph).sin();
            let a = (ph.min(1.0 - ph) * 8.0).min(1.0);
            let gold = Color32::from_rgba_unmultiplied(245, 179, 1, (255.0 * a) as u8);
            p.circle_filled(pos2(x, y), 9.0, gold);
            p.circle_stroke(pos2(x, y), 9.0, Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(185, 122, 0, (255.0 * a) as u8)));
            p.text(pos2(x, y), Align2::CENTER_CENTER, "V", FontId::proportional(11.0), Color32::from_rgba_unmultiplied(138, 90, 0, (255.0 * a) as u8));
        }
    }
    p.text(pos2(r.center().x, r.top() + 11.0), Align2::CENTER_CENTER, text, FontId::proportional(12.5), muted());
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(16));
}

#[cfg(test)]
mod wallet_ux_tests {
    use super::*;

    #[test]
    fn next_available_wallet_path_avoids_collisions_and_sanitizes() {
        let tmp = std::env::temp_dir().join(format!("veylon-wallet-ux-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let p1 = next_available_wallet_path(&tmp, "Main Wallet!", "wallet");
        assert_eq!(p1.file_name().unwrap(), "main-wallet.json");
        std::fs::write(&p1, "{}").unwrap();

        let p2 = next_available_wallet_path(&tmp, "Main Wallet!", "wallet");
        assert_eq!(p2.file_name().unwrap(), "main-wallet-2.json");

        let p3 = next_available_wallet_path(&tmp, "", "restored-wallet");
        assert_eq!(p3.file_name().unwrap(), "restored-wallet.json");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn discover_wallet_files_finds_wallets_and_skips_system_json() {
        let tmp = std::env::temp_dir().join(format!("veylon-wallet-disc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        std::fs::write(tmp.join("wallet.json"), "{}").unwrap();
        std::fs::write(tmp.join("wallet-2.json"), "{}").unwrap();
        std::fs::write(tmp.join("wallet.key"), "key").unwrap();
        std::fs::write(tmp.join("genesis.json"), "{}").unwrap();
        std::fs::write(tmp.join("settings.json"), "{}").unwrap();
        std::fs::write(tmp.join("notes.txt"), "hi").unwrap();

        let found = discover_wallet_files(&[tmp.clone()]);
        let names: Vec<String> = found
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(String::from))
            .collect();
        assert_eq!(names, vec!["wallet-2.json", "wallet.json", "wallet.key"]);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
