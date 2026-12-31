//! First-run assistant: language and network, wallet, node type, mining.

use crate::ui::*;
use crate::{App, NetworkSection, Snapshot, Tab};
use eframe::egui::{self, RichText};
use veylon_desktop::*;

impl App {
    pub fn wizard_page(&mut self, ui: &mut egui::Ui, step: u8, snap: &Snapshot) {
        let has_wallet_step = matches!(self.edition, Edition::Suite | Edition::Wallet);
        let has_node_step = self.edition != Edition::Wallet;
        let has_mine_step = matches!(self.edition, Edition::Suite | Edition::Miner);
        let steps: Vec<u8> = [(0, true), (1, has_wallet_step), (2, has_node_step), (3, has_mine_step)].iter().filter(|x| x.1).map(|x| x.0).collect();
        let at = steps.iter().position(|s| *s == step).unwrap_or(0);
        ui.horizontal(|ui| {
            self.logo(ui, 56.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(self.t("Welcome to Veylon", "Добре дошъл във Veylon")).size(24.0).strong());
                hint(ui, &format!("{} {} / {}", self.t("Step", "Стъпка"), at + 1, steps.len()));
            });
        });
        let mut ready = true;
        match step {
            0 => {
                card(ui, |ui| {
                    title(ui, self.t("Language", "Език"));
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut self.s.bulgarian, false, "English");
                        ui.radio_value(&mut self.s.bulgarian, true, "Български");
                    });
                });
                card(ui, |ui| {
                    title(ui, self.t("Network", "Мрежа"));
                    let mut net = if self.env.mainnet() { MAINNET } else { TESTNET };
                    ui.radio_value(&mut net, MAINNET, self.t("Main network: real coins", "Основна мрежа: истински монети"));
                    ui.radio_value(&mut net, TESTNET, self.t("Test network: for trying things, coins have no value", "Тестова мрежа: за проби, монетите нямат стойност"));
                    if net != self.env.network {
                        self.ask_switch = Some(net);
                    }
                });
                self.status_note(ui);
            }
            1 => {
                self.wallet_message(ui);
                if self.wallet.file.ends_with("wallet.key") {
                    self.wallet.file = self.env.folder().join("wallet.json").display().to_string();
                }
                if !self.wallet.created.is_empty() {
                    ready = false;
                    self.seed_card(ui);
                } else if std::path::Path::new(&self.wallet.file).exists() && self.wallet.busy.is_none() {
                    card(ui, |ui| {
                        ui.label(RichText::new(self.t("You already have a wallet on this computer.", "Вече имаш портфейл на този компютър.")).color(good()));
                    });
                } else {
                    ready = self.wallet.busy.is_none();
                    self.create_wallet_card(ui);
                    hint(ui, self.t("You can also skip this and do it later on the Wallet page.", "Можеш да прескочиш и да го направиш по-късно от Портфейл."));
                }
            }
            2 => {
                card(ui, |ui| {
                    title(ui, self.t("What kind of node?", "Какъв нод?"));
                    hint(ui, self.t("A node is your own copy of the network. Pruned is right for almost everyone.", "Нодът е твое копие на мрежата. Орязаният е подходящ за почти всички."));
                    self.storage_options(ui);
                    if let Some(f) = snap.free_disk {
                        hint(ui, &format!("{}: {}", self.t("Free disk space", "Свободно на диска"), human(f)));
                    }
                });
                card(ui, |ui| {
                    title(ui, self.t("Make this node a public gate so it helps the network?", "Да направя ли този нод публична врата, за да помага на мрежата?"));
                    hint(ui, self.t("If yes, the node sets up the firewall and the router by itself (your system may ask for administrator permission). If no, it still syncs and is not an entry for others.", "Ако да: нодът сам настройва защитната стена и рутера (системата може да поиска администраторско разрешение). Ако не: пак се синхронизира, просто не е врата за другите."));
                    ui.horizontal(|ui| {
                        let (yes, no) = (self.t("Yes", "Да"), self.t("No", "Не"));
                        ui.radio_value(&mut self.s.become_gate, Some(true), yes);
                        ui.radio_value(&mut self.s.become_gate, Some(false), no);
                    });
                    if self.s.become_gate.is_none() {
                        ready = false;
                    }
                });
            }
            _ => {
                card(ui, |ui| {
                    title(ui, self.t("Start mining now?", "Да пусна ли копаенето сега?"));
                    hint(ui, self.t("Mining uses the processor and about 2.6 GB of memory. You can stop it any time.", "Копаенето натоварва процесора и ползва около 2,6 GB памет. Можеш да го спреш по всяко време."));
                    let l = self.t("processor threads", "процесорни нишки");
                    ui.add(egui::Slider::new(&mut self.s.threads, 1..=cores()).text(l));
                });
                self.rewards_card(ui, true);
            }
        }
        let last = at + 1 == steps.len();
        let mut finish = None;
        ui.horizontal(|ui| {
            if at > 0 && button(ui, self.t("Back", "Назад"), false, ready) {
                self.wizard = Some(steps[at - 1]);
            }
            if last && step == 3 {
                let ready = self.s.storage != Storage::Light && self.payout_ready();
                if button(ui, self.t("Start mining", "Пусни копаене"), true, ready) {
                    finish = Some(true);
                }
                if button(ui, self.t("Not now", "Не сега"), false, true) {
                    finish = Some(false);
                }
            } else if button(ui, if last { self.t("Finish", "Готово") } else { self.t("Next", "Напред") }, true, ready) {
                if last {
                    finish = Some(false);
                } else {
                    self.wizard = Some(steps[at + 1]);
                }
            }
        });
        if let Some(mine) = finish {
            self.wizard = None;
            self.wallet.message = None;
            self.env.save_settings(&self.s);
            if mine {
                self.tab = Tab::Network; self.net_section = NetworkSection::Miner;
                self.start_mining();
            }
        }
    }
}
