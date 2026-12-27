//! Explorer and Create pages.

use crate::ui::*;
use crate::wallet::Confirm;
use crate::App;
use eframe::egui::{self, RichText};
use std::sync::mpsc::{channel, Receiver};
use veylon_desktop::*;

enum Answer {
    Found(Result<Found, String>),
    Latest(Vec<serde_json::Value>),
    Nodes(Vec<(String, u64)>),
}

#[derive(Default)]
pub struct ExplorerUi {
    query: String,
    found: Option<Result<Found, String>>,
    latest: Vec<serde_json::Value>,
    loaded: bool,
    nodes: Option<Vec<(String, u64)>>,
    busy: Option<Receiver<Answer>>,
}

/// (name asked for, (price, burned))
type Price = (String, Result<(u64, u64, bool), String>);

#[derive(Default)]
pub struct CreateUi {
    vault_owner: String,
    vault_beneficiary: String,
    vault_days: String,
    vault_json: String,
    capsule_name: String,
    capsule_mb: String,
    symbol: String,
    name: String,
    supply: String,
    domain: String,
    price: Option<Price>,
    price_busy: Option<Receiver<Price>>,
    rollup: String,
    l2_height: String,
    root: String,
    bytecode: String,
    to: String,
    data: String,
    command: String,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

fn hex(s: &str) -> bool {
    let s = s.strip_prefix("0x").unwrap_or(s);
    s.chars().all(|c| c.is_ascii_hexdigit())
}

impl App {
    fn explorer_run(&mut self, job: impl FnOnce(Env) -> Answer + Send + 'static) {
        let (tx, rx) = channel();
        let env = self.env.clone();
        std::thread::spawn(move || {
            let _ = tx.send(job(env));
        });
        self.explorer.busy = Some(rx);
    }

    pub fn explorer_tab(&mut self, ui: &mut egui::Ui) {
        if let Some(Ok(a)) = self.explorer.busy.as_ref().map(|r| r.try_recv()) {
            self.explorer.busy = None;
            match a {
                Answer::Found(f) => self.explorer.found = Some(f),
                Answer::Latest(l) => self.explorer.latest = l,
                Answer::Nodes(n) => self.explorer.nodes = Some(n),
            }
        }
        if !self.explorer.loaded && self.explorer.busy.is_none() {
            self.explorer.loaded = true;
            self.explorer_run(|e| Answer::Latest(latest_blocks(&e)));
        }
        let idle = self.explorer.busy.is_none();
        let mut search = None;
        card(ui, |ui| {
            title(ui, self.t("Search the chain", "Търси във веригата"));
            ui.horizontal(|ui| {
                let h = self.t("Block number, hash, account, name.vey or token symbol", "Номер на блок, хеш, сметка, име.vey или символ");
                let width = (ui.available_width() - 150.0).max(200.0);
                let r = ui.add(egui::TextEdit::singleline(&mut self.explorer.query).hint_text(placeholder(h)).desired_width(width));
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (button(ui, self.t("Search", "Търси"), true, idle) || enter) && idle && !self.explorer.query.trim().is_empty() {
                    search = Some(self.explorer.query.clone());
                }
            });
            if !idle {
                ui.spinner();
            }
        });
        match &self.explorer.found {
            Some(Ok(f)) => {
                card(ui, |ui| {
                    title(ui, &f.title);
                    hint(ui, &f.explain);
                    egui::Grid::new("found").num_columns(2).spacing([18.0, 6.0]).show(ui, |ui| {
                        for (k, v) in &f.rows {
                            ui.label(RichText::new(k).color(muted()));
                            ui.add(egui::Label::new(RichText::new(v).monospace().size(12.0)).wrap());
                            ui.end_row();
                        }
                    });
                });
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(warn()));
            }
            None => {}
        }
        let mut refresh = false;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, self.t("Latest blocks", "Последни блокове"));
                refresh = ui.add_enabled(idle, egui::Button::new(self.t("Refresh", "Обнови"))).clicked();
            });
            for b in &self.explorer.latest {
                let n = b["height"].as_u64().unwrap_or(0);
                ui.horizontal(|ui| {
                    if ui.link(format!("#{n}")).clicked() && idle {
                        search = Some(n.to_string());
                    }
                    hint(ui, &format!("{}  ·  {} {}  ·  {} {}", self.since(b["timestamp_ms"].as_u64().unwrap_or(0)), b["tx_count"].as_u64().unwrap_or(0), self.t("tx", "транз."), self.t("reward", "награда"), vey(b["coinbase_total"].as_u64().unwrap_or(0))));
                });
            }
        });
        let mut check_nodes = false;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                title(ui, self.t("Active public nodes", "Активни публични нодове"));
                check_nodes = ui.add_enabled(idle, egui::Button::new(self.t("Check now", "Провери"))).clicked();
            });
            hint(ui, self.t("You can join through any of them: copy the invite and add it on the Node page.", "Можеш да влезеш през всеки от тях: копирай поканата и я добави в страницата Нод."));
            match &self.explorer.nodes {
                Some(nodes) if nodes.is_empty() => hint(ui, self.t("No public node answered just now.", "В момента никой публичен нод не отговори.")),
                Some(nodes) => {
                    for (host, height) in nodes {
                        ui.horizontal(|ui| {
                            ui.label(host);
                            hint(ui, &format!("#{height}"));
                            if ui.small_button(self.t("Copy invite", "Копирай поканата")).clicked() {
                                ui.ctx().copy_text(peer_invite(&format!("wss://{host}/p2p/ws")));
                            }
                        });
                    }
                }
                None => {}
            }
        });
        if check_nodes {
            self.explorer_run(|e| Answer::Nodes(active_nodes(&e)));
        }
        if let Some(q) = search {
            self.explorer.query = q.clone();
            self.explorer_run(move |e| Answer::Found(explore(&e, &q)));
        } else if refresh {
            self.explorer.loaded = false;
        }
    }

    fn name_card(&mut self, ui: &mut egui::Ui, ready: bool) {
        if let Some(Ok(p)) = self.create.price_busy.as_ref().map(|r| r.try_recv()) {
            self.create.price_busy = None;
            self.create.price = Some(p);
        }
        card(ui, |ui| {
            title(ui, self.t("A .vey name", ".vey име"));
            hint(ui, self.t("A short name for your account. Shorter names cost more. The whole price goes to the Genesis Treasury; nothing is burned. Paid from public coins (unshield first).", "Кратко име за сметката ти. По-кратките са по-скъпи. Цялата цена отива в Genesis Treasury, нищо не се изгаря. Плаща се от публичните монети (първо unshield)."));
            let typed = self.create.domain.trim().to_lowercase();
            ui.horizontal(|ui| {
                input(ui, &mut self.create.domain, "name.vey", 220.0);
                let ok = self.create.price_busy.is_none() && !typed.is_empty();
                if button(ui, self.t("Show price", "Виж цената"), false, ok) {
                    let (tx, rx) = channel();
                    let (env, name) = (self.env.clone(), typed.clone());
                    std::thread::spawn(move || {
                        let r = name_price(&env, &name);
                        let _ = tx.send((name, r));
                    });
                    self.create.price_busy = Some(rx);
                }
            });
            match &self.create.price {
                Some((n, Ok((price, burned, flex)))) if *n == typed => {
                    let name = format!("{}.vey", n.trim_end_matches(".vey"));
                    let (price, burned, flex) = (*price, *burned, *flex);
                    let span = if flex { self.t("for 1 year", "за 1 година") } else { self.t("for about 61 days", "за около 61 дни") };
                    if burned == 0 {
                        ui.label(format!("{name}: {} {span} · {}", vey(price), self.t("all to the Genesis Treasury, nothing burned", "всичко в Genesis Treasury, нищо не се изгаря")));
                    } else {
                        ui.label(format!("{name}: {} {span} · {}: {}", vey(price), self.t("burned", "изгарят се"), vey(burned)));
                    }
                    ui.label(format!("{}: 0.0001 VEY · {}: {}", self.t("Network fee", "Такса на мрежата"), self.t("Total", "Общо"), vey(price + 100_000)));
                    if flex {
                        hint(ui, self.t("The web wallet also offers any period from 1 day to forever.", "В уеб портфейла можеш да избереш и друг срок, от 1 ден до завинаги."));
                    }
                    if button(ui, self.t("Register", "Регистрирай"), true, ready) {
                        self.wallet.confirm = Some(Confirm {
                            what: "name".into(),
                            detail: format!("{name} ({})", vey(price)),
                            lines: vec![format!("{}: {name} {span}", self.t("Register", "Регистрация на")), format!("{}: {}", self.t("Price", "Цена"), vey(price)), format!("{}: {}", self.t("Of which burned", "От тях изгорени"), vey(burned)), format!("{}: 0.0001 VEY", self.t("Network fee", "Такса")), format!("{}: {}", self.t("Total", "Общо"), vey(price + 100_000))],
                            args: if flex { vec!["domain-register".into(), "--name".into(), name, "--days".into(), "365".into()] } else { vec!["domain-register".into(), "--name".into(), name] },
                        });
                    }
                }
                Some((n, Err(e))) if *n == typed => {
                    ui.label(RichText::new(e).color(warn()));
                }
                _ => {}
            }
        });
    }

    pub fn tools_tab(&mut self, ui: &mut egui::Ui) {
        if self.create.vault_days.is_empty() {
            self.create.vault_days = "180".into();
        }
        if self.create.capsule_name.is_empty() {
            self.create.capsule_name = "welcome.vey".into();
        }
        if self.create.capsule_mb.is_empty() {
            self.create.capsule_mb = "4".into();
        }
        card(ui, |ui| {
            title(ui, self.t("Quantum Vault (Dead-Man's Switch)", "Квантов сейф (Dead-Man's Switch)"));
            hint(
                ui,
                self.t(
                    "Build a canonical ML-DSA-65 + SLH-DSA inheritance & timelock intent JSON. If the primary key is inactive for the chosen days, the backup beneficiary can claim.",
                    "Създай каноничен ML-DSA-65 + SLH-DSA JSON за наследяване с таймер. При неактивност за избраните дни резервният получател може да активира сейфа.",
                ),
            );
            ui.horizontal_wrapped(|ui| {
                ui.label(self.t("Owner address", "Собственик"));
                input(ui, &mut self.create.vault_owner, "vey1...", 280.0);
                ui.label(self.t("Beneficiary", "Наследник"));
                input(ui, &mut self.create.vault_beneficiary, "vey1...", 280.0);
                ui.label(self.t("Inactivity (days)", "Неактивност (дни)"));
                input(ui, &mut self.create.vault_days, "180", 72.0);
            });
            ui.horizontal(|ui| {
                if button(ui, self.t("Build Vault Intent JSON", "Генерирай Vault JSON"), true, true) {
                    let days: u64 = self.create.vault_days.trim().parse().unwrap_or(180).clamp(1, 3650);
                    let owner = if self.create.vault_owner.trim().is_empty() { "vey1-owner-primary" } else { self.create.vault_owner.trim() };
                    let ben = if self.create.vault_beneficiary.trim().is_empty() { "vey1-beneficiary-backup" } else { self.create.vault_beneficiary.trim() };
                    let intent = serde_json::json!({
                        "schema": "veylon.vault.intent.v1",
                        "network": self.env.network,
                        "primary_scheme": "ML-DSA-65",
                        "recovery_scheme": "SLH-DSA-SHA2-128s",
                        "owner": owner,
                        "beneficiary": ben,
                        "inactivity_days": days,
                        "inactivity_blocks_est": days * 2_880,
                    });
                    self.create.vault_json = serde_json::to_string_pretty(&intent).unwrap_or_default();
                }
                if !self.create.vault_json.is_empty() && button(ui, self.t("Copy JSON", "Копирай JSON"), false, true) {
                    ui.ctx().copy_text(self.create.vault_json.clone());
                    self.info = Some(self.t("Copied Vault intent JSON.", "Vault JSON е копиран.").into());
                }
            });
            if !self.create.vault_json.is_empty() {
                ui.add(egui::Label::new(RichText::new(&self.create.vault_json).monospace().size(11.5)).wrap());
            }
        });

        card(ui, |ui| {
            title(ui, self.t("Holographic Capsules (1 KB L1 Root)", "Холографски капсули (1 KB L1 корен)"));
            hint(
                ui,
                self.t(
                    "Any site or file is split into 256 KiB BLAKE3-verified shards with 1.5x erasure coding, anchored by a tiny ~1 KB L1 Capsule root.",
                    "Всеки сайт или файл се разделя на 256 KiB BLAKE3 фрагменти с 1.5x резервираност и се записва с ~1 KB L1 корен.",
                ),
            );
            ui.horizontal_wrapped(|ui| {
                ui.label(self.t("Capsule .vey name", ".vey име"));
                input(ui, &mut self.create.capsule_name, "welcome.vey", 200.0);
                ui.label(self.t("Payload size (MB)", "Размер (MB)"));
                input(ui, &mut self.create.capsule_mb, "4", 72.0);
            });
            let clean = self.create.capsule_name.trim().to_lowercase().replace(".vey", "");
            let clean = if clean.is_empty() { "welcome".to_string() } else { clean };
            let mb: f64 = self.create.capsule_mb.trim().parse::<f64>().unwrap_or(4.0).clamp(0.1, 10_000.0);
            let data_shards = ((mb * 1024.0) / 256.0).ceil() as u64;
            let parity_shards = ((data_shards as f64) * 0.5).ceil().max(1.0) as u64;
            ui.label(
                RichText::new(format!(
                    "{}.vey  →  HoloGate ({}.vey)  ·  L1 Root: ~1 KB  ·  {} data + {} parity shards (256 KiB BLAKE3)",
                    clean, clean, data_shards, parity_shards
                ))
                .color(cyan())
                .size(12.5),
            );
        });
        self.keystore_card(ui, true);
        let exists = std::path::Path::new(self.wallet.file.trim()).exists();
        let ready = self.wallet.busy.is_none() && exists;
        if !exists {
            ui.label(RichText::new(self.t("Make a wallet first, on the Wallet page.", "Първо направи портфейл в страницата Портфейл.")).color(warn()));
        }
        if self.wallet.busy.is_some() {
            ui.spinner();
        }
        self.wallet_message(ui);
        let mainnet = self.env.mainnet();
        card(ui, |ui| {
            title(ui, self.t("A token (VRC-1, fixed supply)", "Токен (VRC-1, фиксиран брой)"));
            let fee = if mainnet { "0.1 VEY" } else { "1 VEY" };
            hint(ui, &format!("{} {fee} + 0.0001 VEY. {}", self.t("Your own coin on Veylon. Costs", "Твоя монета върху Veylon. Струва"), self.t("The number can never grow. A token has no value by itself.", "Броят не може да расте. Самият токен няма стойност.")));
            ui.horizontal_wrapped(|ui| {
                let (s, n, t) = (self.t("Symbol", "Символ"), self.t("Name", "Име"), self.t("Total supply", "Общ брой"));
                input(ui, &mut self.create.symbol, s, 90.0);
                input(ui, &mut self.create.name, n, 180.0);
                input(ui, &mut self.create.supply, t, 140.0);
                let supply = self.create.supply.trim();
                let symbol = self.create.symbol.trim();
                let ok = ready && !symbol.is_empty() && symbol.chars().all(|c| c.is_ascii_alphanumeric()) && !self.create.name.trim().is_empty() && digits(supply) && supply.len() <= 12;
                if button(ui, self.t("Review", "Провери"), true, ok) {
                    let (sym, name, supply) = (symbol.to_string(), self.create.name.trim().to_string(), supply.to_string());
                    self.wallet.confirm = Some(Confirm {
                        what: "token".into(),
                        detail: format!("{sym} x {supply}"),
                        lines: vec![format!("Token {sym} ({name}), {supply}"), format!("{}: {fee} + 0.0001 VEY", self.t("Fee", "Такса"))],
                        // The wallet counts in the smallest units (6 decimals).
                        args: vec!["token-create".into(), "--symbol".into(), sym, format!("--name={name}"), "--supply".into(), format!("{supply}000000")],
                    });
                }
            });
        });
        self.name_card(ui, ready);
        card(ui, |ui| {
            title(ui, self.t("Anchor an L2 / L3 chain", "Закотви L2 / L3 верига"));
            hint(ui, self.t("A second-layer chain does its work outside and writes a short fingerprint (state root) here, so nobody can quietly rewrite it.", "Верига от втори слой работи отвън и записва тук кратък отпечатък (state root), така че никой да не може тихо да я пренапише."));
            ui.label(RichText::new("L3 app  ->  L2 chain  ->  state root  ->  Veylon L1 block").monospace().color(cyan()));
            if mainnet {
                hint(ui, self.t("Available on the test network only.", "Достъпно само в тестовата мрежа."));
                return;
            }
            ui.horizontal_wrapped(|ui| {
                input(ui, &mut self.create.rollup, "rollup id", 100.0);
                input(ui, &mut self.create.l2_height, "L2 height", 100.0);
                input(ui, &mut self.create.root, "state root (64 hex)", 320.0);
            });
            let root = self.create.root.trim();
            let ok = ready && digits(self.create.rollup.trim()) && digits(self.create.l2_height.trim()) && root.len() == 64 && hex(root);
            if button(ui, self.t("Review", "Провери"), false, ok) {
                let (id, h, root) = (self.create.rollup.trim().to_string(), self.create.l2_height.trim().to_string(), root.to_string());
                self.wallet.confirm = Some(Confirm {
                    what: "l2-commit".into(),
                    detail: format!("rollup {id} @ {h}"),
                    lines: vec![format!("Rollup {id}, L2 height {h}"), short(&root)],
                    args: vec!["l2-commit".into(), "--rollup-id".into(), id, "--l2-height".into(), h, "--state-root".into(), root],
                });
            }
        });
        card(ui, |ui| {
            title(ui, self.t("Smart contracts (EVM)", "Смарт договори (EVM)"));
            ui.label(RichText::new(self.t("Not audited. For experiments only.", "Без одит. Само за опити.")).color(warn()));
            if mainnet {
                hint(ui, self.t("Available on the test network only.", "Достъпно само в тестовата мрежа."));
                return;
            }
            input(ui, &mut self.create.bytecode, "bytecode (hex)", f32::INFINITY);
            let code = self.create.bytecode.trim();
            if button(ui, self.t("Deploy", "Публикувай"), false, ready && !code.is_empty() && hex(code)) {
                let code = code.to_string();
                self.wallet.confirm = Some(Confirm { what: "evm-deploy".into(), detail: short(&code), lines: vec![self.t("Publish this contract on the test network", "Публикуване на договора в тестовата мрежа").into()], args: vec!["evm-deploy".into(), "--bytecode".into(), code] });
            }
            ui.horizontal_wrapped(|ui| {
                input(ui, &mut self.create.to, "contract 0x...", 260.0);
                input(ui, &mut self.create.data, "call data (hex)", 260.0);
                let (to, data) = (self.create.to.trim(), self.create.data.trim());
                if button(ui, self.t("Call", "Извикай"), false, ready && !to.is_empty() && hex(to) && hex(data)) {
                    let (to, data) = (to.to_string(), data.to_string());
                    self.wallet.confirm = Some(Confirm { what: "evm-call".into(), detail: short(&to), lines: vec![format!("EVM call: {to}")], args: vec!["evm-call".into(), "--to".into(), to, "--data".into(), data] });
                }
            });
        });
        if !mainnet {
            let mut run = None;
            card(ui, |ui| {
                title(ui, self.t("Developer: any wallet command (test network)", "За програмисти: всяка команда (тестова мрежа)"));
                hint(ui, self.t("balance, account-id, tokens, htlc-create, bridge-deposit ... Type help to see all. Commands run at once, without a second question.", "balance, account-id, tokens, htlc-create, bridge-deposit ... Напиши help за списък. Командите се изпълняват веднага, без втори въпрос."));
                ui.horizontal_wrapped(|ui| {
                    input(ui, &mut self.create.command, "balance", 420.0);
                    let words: Vec<String> = self.create.command.split_whitespace().map(str::to_string).collect();
                    // The network of this page cannot be overridden from the box.
                    let ok = !words.is_empty() && !words.iter().any(|w| w.starts_with("--network") || w.starts_with("--rpc") || w.starts_with("--wallet"));
                    if button(ui, self.t("Run", "Изпълни"), false, self.wallet.busy.is_none() && ok) {
                        run = Some(words);
                    }
                });
            });
            if let Some(a) = run {
                self.run_action(String::new(), String::new(), a);
            }
        }
        if !self.wallet.output.is_empty() {
            card(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(&self.wallet.output).monospace().size(12.0)).wrap());
            });
        }
    }
}

impl App {
    /// "How long ago" in the chosen language.
    pub fn since(&self, ms: u64) -> String {
        let english = ago(ms);
        if self.t("en", "bg") == "en" {
            return english;
        }
        let mut words = english.split(' ');
        let (n, unit) = (words.next().unwrap_or("0"), words.next().unwrap_or(""));
        let unit = match unit {
            "seconds" => "сек",
            "minutes" => "мин",
            "hours" => "ч",
            _ => "дни",
        };
        format!("преди {n} {unit}")
    }
}
