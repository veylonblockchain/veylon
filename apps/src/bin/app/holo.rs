//! Holographic storage: the badge, the plain explanation and the controls.
//! The badge says "active" only when storage is on and the node answers.

use crate::ui::*;
use crate::{App, NetworkSection, Snapshot, Tab};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::sync::mpsc::Receiver;
use std::time::Duration;
use veylon_desktop::*;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    /// The running node keeps pieces.
    Active,
    /// Turned on; the node process runs but does not answer yet.
    Starting,
    /// Turned on; the node is off.
    Waiting,
    /// Turned on, but a light node has no full blocks to keep.
    Light,
    Off,
}

pub fn state(snap: &Snapshot, light: bool) -> State {
    if snap.holo_configured != Some(true) {
        State::Off
    } else if light {
        State::Light
    } else if snap.status.is_some() {
        State::Active
    } else if snap.node_ours {
        State::Starting
    } else {
        State::Waiting
    }
}

/// The "rebuild from the others" test: running, then its report.
#[derive(Default)]
pub struct RebuildTest {
    running: Option<Receiver<Result<serde_json::Value, String>>>,
    result: Option<Result<(u64, u64), String>>,
}

impl RebuildTest {
    fn poll(&mut self) {
        let Some(answer) = self.running.as_ref().and_then(|rx| rx.try_recv().ok()) else { return };
        self.running = None;
        self.result = Some(answer.and_then(|r| match (r["epochs_ok"].as_u64(), r["epochs_failed"].as_u64()) {
            (Some(ok), Some(failed)) => Ok((ok, failed)),
            _ => Err(r["error"].as_str().unwrap_or("no report").to_string()),
        }));
    }
}

/// A pill with a dot; the dot of an active node breathes gently.
fn pill(ui: &mut egui::Ui, label: &str, color: Color32, breathe: bool) -> egui::Response {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.14))
        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.75)))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
                if breathe {
                    let t = ui.input(|i| i.time) as f32;
                    let glow = 0.5 + 0.5 * (t * 2.0).sin();
                    ui.painter().circle_filled(r.center(), 4.0 + 2.5 * glow, color.gamma_multiply(0.25 * (1.0 - glow) + 0.08));
                    ui.ctx().request_repaint_after(Duration::from_millis(80));
                }
                ui.painter().circle_filled(r.center(), 3.5, color);
                ui.add(egui::Label::new(RichText::new(label).size(11.5).strong().color(color)).selectable(false));
            });
        })
        .response
}

/// Six pieces of one history period, any four lit: that is enough to rebuild it.
fn pieces(ui: &mut egui::Ui, on: bool) {
    const SETS: [[usize; 4]; 5] = [[0, 1, 2, 3], [2, 3, 4, 5], [0, 1, 4, 5], [0, 2, 3, 5], [1, 2, 4, 5]];
    let (r, _) = ui.allocate_exact_size(egui::vec2(ui.available_width().min(300.0), 46.0), egui::Sense::hover());
    let lit = if on { SETS[(ui.input(|i| i.time) / 1.6) as usize % SETS.len()] } else { SETS[0] };
    if on {
        ui.ctx().request_repaint_after(Duration::from_millis(400));
    }
    let step = r.width() / 6.0;
    let radius = (step * 0.42).min(21.0);
    let p = ui.painter();
    for i in 0..6 {
        let c = egui::pos2(r.left() + step * (i as f32 + 0.5), r.center().y);
        let points: Vec<_> = (0..6)
            .map(|k| {
                let a = std::f32::consts::FRAC_PI_3 * k as f32 - std::f32::consts::FRAC_PI_2;
                egui::pos2(c.x + radius * a.cos(), c.y + radius * a.sin())
            })
            .collect();
        let color = if !on { muted() } else if i % 2 == 0 { violet() } else { cyan() };
        let used = lit.contains(&i);
        let fill = if used { color.gamma_multiply(if on { 0.55 } else { 0.18 }) } else { Color32::TRANSPARENT };
        p.add(egui::Shape::convex_polygon(points, fill, Stroke::new(1.5_f32, color.gamma_multiply(if used { 1.0 } else { 0.4 }))));
        p.text(c, egui::Align2::CENTER_CENTER, (i + 1).to_string(), egui::FontId::proportional(12.0), if used { text() } else { muted() });
    }
}

impl App {
    fn holo_state(&self, snap: &Snapshot) -> State {
        state(snap, self.s.storage == Storage::Light)
    }

    fn holo_label(&self, s: State) -> (&'static str, Color32) {
        match s {
            State::Active => (self.t("HOLOGRAPHY ACTIVE", "ХОЛОГРАФИЯ: АКТИВНА"), good()),
            State::Starting => (self.t("HOLOGRAPHY STARTING", "ХОЛОГРАФИЯ: ТРЪГВА"), cyan()),
            State::Waiting => (self.t("HOLOGRAPHY ON, NODE OFF", "ВКЛЮЧЕНА, НОДЪТ СПИ"), warn()),
            State::Light => (self.t("LIGHT NODE: NO PIECES", "ЛЕК НОД: БЕЗ ПАРЧЕТА"), warn()),
            State::Off => (self.t("HOLOGRAPHY OFF", "ХОЛОГРАФИЯ: ИЗКЛЮЧЕНА"), bad()),
        }
    }

    /// The indicator in the sidebar, visible on every page. A click opens the details.
    pub fn holo_nav_badge(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        if self.edition == Edition::Wallet {
            return;
        }
        let s = self.holo_state(snap);
        let (label, color) = self.holo_label(s);
        let open = pill(ui, label, color, s == State::Active)
            .interact(egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(self.t("Holographic storage: what it does", "Холографско съхранение: какво прави"));
        if open.clicked() {
            self.tab = Tab::Network; self.net_section = NetworkSection::Node;
        }
    }

    /// What this computer keeps right now, or what it loses by not keeping it.
    fn holo_here(&self, ui: &mut egui::Ui, snap: &Snapshot, s: State) {
        let line = |ui: &mut egui::Ui, text_: String, color: Color32| {
            ui.add(egui::Label::new(RichText::new(text_).color(color)).wrap());
        };
        match s {
            State::Active => {
                let Pieces { periods, pieces, bytes } = snap.pieces;
                if pieces == 0 {
                    line(ui, self.t("Active. No finished history period to keep yet; this fills up by itself.", "Активна. Още няма готов период от историята за пазене; пълни се сама.").into(), good());
                } else {
                    line(ui, format!(
                        "{} {pieces} {} {periods} {} ({}).",
                        self.t("This computer keeps", "Този компютър пази"),
                        self.t("pieces from", "парчета от"),
                        self.t("periods of history", "периода от историята"),
                        human(bytes),
                    ), good());
                }
            }
            State::Starting => line(ui, self.t("The node is starting and checking the chain. The pieces appear when it answers.", "Нодът тръгва и проверява веригата. Парчетата се виждат, щом отговори.").into(), cyan()),
            State::Waiting => line(ui, self.t("Turned on. Start the node and it keeps pieces by itself.", "Включено е. Пусни нода и той сам пази парчета.").into(), warn()),
            State::Light => line(ui, self.t("A light node keeps only block headers, so it cannot keep pieces. Choose Pruned or Full storage below.", "Лекият нод пази само заглавки и не може да пази парчета. Избери „Орязан“ или „Пълен“ по-долу.").into(), warn()),
            State::Off => {
                line(ui, self.t("If it stays off:", "Ако остане изключено:").into(), bad());
                for text_ in [
                    self.t("• this computer does not help to keep the old history of the network;", "• този компютър не помага да се опази старата история на мрежата;"),
                    self.t("• if few people keep it and they disappear, a new node has nowhere to check it from;", "• ако малко хора я пазят и изчезнат, нов нод няма откъде да я провери;"),
                    self.t("• your coins, payments and mining do not change.", "• монетите, плащанията и копаенето ти не се променят."),
                ] {
                    ui.add(egui::Label::new(text_).wrap());
                }
            }
        }
    }

    fn holo_toggle(&mut self, ui: &mut egui::Ui, snap: &Snapshot, primary: bool) {
        let running = snap.node_ours || snap.status.is_some();
        let on = snap.holo_configured == Some(true);
        let label = if on { self.t("Turn holography off", "Изключи холографията") } else { self.t("Turn holography on", "Включи холографията") };
        if button(ui, label, primary && !on, !running) {
            match set_holo(&self.env, !on) {
                Ok(()) => ui.ctx().data_mut(|d| d.remove::<String>(egui::Id::new("holo-error"))),
                Err(e) => ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new("holo-error"), e)),
            }
        }
    }

    fn holo_head(&self, ui: &mut egui::Ui, s: State) {
        ui.horizontal_wrapped(|ui| {
            title(ui, self.t("Holographic storage", "Холографско съхранение"));
            let (label, color) = self.holo_label(s);
            pill(ui, label, color, s == State::Active);
        });
        ui.add(egui::Label::new(self.t(
            "The history of the network is cut into 6 coded pieces. Any 4 of them rebuild all of it.",
            "Историята на мрежата се реже на 6 кодирани парчета. Всеки 4 от тях я сглобяват цялата.",
        )).wrap());
        pieces(ui, s != State::Off);
    }

    fn holo_frame<R>(ui: &mut egui::Ui, on: bool, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
        let accent = if on { violet() } else { bad() };
        egui::Frame::new()
            .fill(card_bg())
            .stroke(Stroke::new(1.5_f32, accent.gamma_multiply(0.8)))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                add(ui)
            })
            .inner
    }

    /// Short card on the Dashboard.
    pub fn holo_summary(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        if self.edition == Edition::Wallet {
            card(ui, |ui| {
                title(ui, self.t("Holographic storage", "Холографско съхранение"));
                hint(ui, self.t(
                    "Nodes keep the history of the network in coded pieces: any 4 of 6 rebuild it. This wallet keeps no pieces itself. To keep them on this computer, install the full Veylon app.",
                    "Нодовете пазят историята на мрежата на кодирани парчета: всеки 4 от 6 я сглобяват. Самият портфейл не пази парчета. За да ги пази този компютър, инсталирай пълното приложение Veylon.",
                ));
            });
            return;
        }
        let s = self.holo_state(snap);
        Self::holo_frame(ui, s != State::Off, |ui| {
            self.holo_head(ui, s);
            self.holo_here(ui, snap, s);
            ui.horizontal_wrapped(|ui| {
                if s == State::Off {
                    self.holo_toggle(ui, snap, true);
                }
                if button(ui, self.t("Details", "Подробности"), false, true) {
                    self.tab = Tab::Network; self.net_section = NetworkSection::Node;
                }
            });
            if s == State::Off && (snap.node_ours || snap.status.is_some()) {
                hint(ui, self.t("Stop the node to change this.", "Спри нода, за да смениш."));
            }
        });
    }

    /// Full card on the Node page.
    pub fn holo_card(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let running = snap.node_ours || snap.status.is_some();
        let s = self.holo_state(snap);
        Self::holo_frame(ui, s != State::Off, |ui| {
            self.holo_head(ui, s);
            self.holo_here(ui, snap, s);
            ui.add_space(4.0);
            ui.label(RichText::new(self.t("What it does", "Какво прави")).strong());
            for text_ in [
                self.t("• the network survives even if all known doors fall, as long as the pieces are with enough people;", "• мрежата оцелява дори ако всички познати врати паднат, стига парчетата да са при достатъчно хора;"),
                self.t("• a changed piece fails its check and is rejected;", "• подменено парче не минава проверката и се отхвърля;"),
                self.t("• 2 of the 6 pieces can be lost and nothing is missing.", "• 2 от 6 парчета може да се изгубят и пак нищо не липсва."),
            ] {
                ui.add(egui::Label::new(text_).wrap());
            }
            hint(ui, self.t(
                "Cost: up to 2 GB of disk and a little internet traffic. It is not a backup of your wallet: keep your recovery words.",
                "Цена: до 2 GB диск и малко интернет трафик. Не е резервно копие на портфейла: пази думите за възстановяване.",
            ));
            hint(ui, self.t(
                "Holographic Witnesses H-4/6 work today. H-16/48 (for files and sites) is not built yet. Few nodes keep pieces so far.",
                "Holographic Witnesses H-4/6 работи днес. H-16/48 (за файлове и сайтове) още не е построен. Засега малко нодове пазят парчета.",
            ));
            self.holo_test.poll();
            match &self.holo_test.result {
                Some(Ok((ok, failed))) => {
                    ui.label(format!("{}: {ok} {}, {failed} {}", self.t("Rebuild test", "Проба за сглобяване"), self.t("periods rebuilt", "периода сглобени"), self.t("failed", "неуспешни")));
                }
                Some(Err(e)) => hint(ui, &format!("{}: {e}", self.t("The rebuild test did not finish", "Пробата за сглобяване не завърши"))),
                None => {}
            }
            let testing = self.holo_test.running.is_some();
            ui.horizontal_wrapped(|ui| {
                self.holo_toggle(ui, snap, true);
                let label = if testing { self.t("Testing...", "Пробвам...") } else { self.t("Test rebuild from others", "Пробвай сглобяване от другите") };
                if s == State::Active && button(ui, label, false, running && !testing) {
                    self.holo_test.result = None;
                    self.holo_test.running = Some(holo_restore(&self.env));
                }
            });
            if s == State::Active {
                hint(ui, self.t("The test downloads pieces from your peers and uses internet traffic. It does not change your chain.", "Пробата сваля парчета от другите нодове и ползва интернет трафик. Не променя веригата ти."));
            }
            if running {
                hint(ui, self.t("Stop the node to turn it on or off.", "Спри нода, за да включиш или изключиш."));
            }
            if let Some(e) = ui.ctx().data(|d| d.get_temp::<String>(egui::Id::new("holo-error"))) {
                hint(ui, &e);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn active_only_with_a_running_node() {
        let mut snap = Snapshot { holo_configured: Some(true), ..Default::default() };
        assert_eq!(state(&snap, false), State::Waiting);
        snap.node_ours = true;
        assert_eq!(state(&snap, false), State::Starting);
        snap.status = Some(json!({"height": 1}));
        assert_eq!(state(&snap, false), State::Active);
        assert_eq!(state(&snap, true), State::Light);
        snap.holo_configured = Some(false);
        assert_eq!(state(&snap, false), State::Off);
        assert_eq!(state(&Snapshot { holo_configured: None, ..Default::default() }, false), State::Off);
    }
}
