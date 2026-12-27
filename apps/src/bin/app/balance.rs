//! The wallet amount, large and first: on the Wallet and Dashboard pages.
//! It refreshes by itself once the password has opened the wallet. Nothing is written to disk.

use crate::ui::*;
use crate::{wallet::Msg, App, Snapshot, Tab};
use eframe::egui::{self, pos2, vec2, Color32, CornerRadius, FontId, Rect, RichText, Shape, Stroke, StrokeKind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};
use veylon_desktop::{split_vey, wallet, wallet_address, wallet_quiet, Funds};

const EVERY: Duration = Duration::from_secs(60);
/// A new block asks sooner.
const NEW_BLOCK: Duration = Duration::from_secs(20);
const COUNT: f32 = 0.9;
const GAIN_SHOWN: Duration = Duration::from_secs(8);
/// The light band crosses the card for SWEEP seconds out of every PERIOD seconds.
const SWEEP: f64 = 1.6;
const PERIOD: f64 = 9.0;

type Answer = Result<(String, Option<String>), String>;

#[derive(Default)]
pub struct Balance {
    funds: Option<Funds>,
    /// (wallet file, password) that last opened the wallet. Kept in memory only.
    opened: Option<(String, String)>,
    running: Option<Receiver<Answer>>,
    tried: Option<Instant>,
    updated: Option<Instant>,
    failed: bool,
    /// Why the last reading failed, when the reason is one the user can act on.
    reason: Option<String>,
    height: u64,
    from: u64,
    changed: Option<Instant>,
    gain: Option<(u64, Instant)>,
    /// The most this session has owned (spendable and waiting), so change coming back from a
    /// payment is not shown as money received.
    peak: u64,
    /// Quiet merging of small coins that runs now: the answer is the output of `balance` afterwards.
    merging: Option<Receiver<Option<String>>>,
    merge_tried: Option<Instant>,
    /// Keeps going until the coins are few, so that it does not start and stop around the limit.
    merge_going: bool,
}

/// Start tidying in the background when the wallet holds this many separate coins ...
const MERGE_FROM: u64 = 48;
/// ... and stop at about this many (a ladder of ~32 coins pays any amount fast and keeps the
/// number of merges, fees and work small; same goal as the web wallet).
const MERGE_TO: usize = 32;
/// Pause before the background tidying starts again (nothing to do, or it was stopped).
const MERGE_EVERY: Duration = Duration::from_secs(45);
/// Pause between two rounds while tidying is going: the next one starts at once.
const MERGE_NEXT: Duration = Duration::from_secs(3);
/// Merge transactions in one background round (two blocks' worth, ~770 coins with 16 per payment).
const MERGE_ROUND: &str = "48";

impl Balance {
    pub fn unlock(&mut self, file: String, password: String) {
        if self.opened.as_ref() != Some(&(file.clone(), password.clone())) {
            *self = Balance { opened: Some((file, password)), ..Default::default() };
        }
    }

    /// New output of `veylon-wallet balance`.
    pub fn show(&mut self, output: &str) {
        let Some(f) = Funds::parse(output) else {
            self.failed = true;
            return;
        };
        let old = self.funds.map(|o| o.total()).unwrap_or(0);
        if self.funds.is_none() || old != f.total() {
            self.from = self.current();
            self.changed = Some(Instant::now());
        }
        if self.funds.is_some() && f.total() > self.peak {
            self.gain = Some((f.total() - self.peak, Instant::now()));
        }
        self.peak = self.peak.max(f.total().saturating_add(f.pending));
        self.funds = Some(f);
        self.updated = Some(Instant::now());
        self.tried = self.updated;
        self.failed = false;
        self.reason = None;
    }

    /// Something was just sent: ask again soon.
    pub fn stale(&mut self) {
        self.tried = None;
    }

    /// The number on screen while it counts up or down to the new amount.
    fn current(&self) -> u64 {
        let to = self.funds.map(|f| f.total()).unwrap_or(0);
        let Some(at) = self.changed else { return to };
        let t = (at.elapsed().as_secs_f32() / COUNT).min(1.0);
        if t >= 1.0 {
            return to;
        }
        let ease = 1.0 - (1.0 - t as f64).powi(3);
        (self.from as f64 + (to as f64 - self.from as f64) * ease) as u64
    }

    /// Number of separate coins at the last reading (0 = not known).
    pub fn notes(&self) -> u64 {
        self.funds.map(|f| f.notes).unwrap_or(0)
    }

    pub fn merging_now(&self) -> bool {
        self.merging.is_some()
    }

    fn counting(&self) -> bool {
        self.changed.is_some_and(|a| a.elapsed().as_secs_f32() < COUNT)
    }
}

/// The node's own mining wallet has no password; any other file opens with the password that worked.
fn needs_password(file: &str) -> bool {
    !file.trim().ends_with("wallet.key")
}

impl App {
    fn wallet_opened(&self) -> bool {
        let file = self.wallet.file.trim();
        Path::new(file).exists() && (!needs_password(file) || self.wallet.bal.opened.as_ref().is_some_and(|(f, p)| *f == self.wallet.file && *p == self.wallet.password))
    }

    /// Called every frame: collect the answer and start the next quiet refresh when it is due.
    pub fn refresh_balance(&mut self, snap: &Snapshot) {
        if let Some(rx) = &self.wallet.bal.running {
            match rx.try_recv() {
                Ok(Ok((out, address))) => {
                    self.wallet.bal.running = None;
                    if let Some(a) = address {
                        self.wallet.address = a;
                    }
                    self.wallet.bal.show(&out);
                }
                Ok(Err(e)) => {
                    self.wallet.bal.running = None;
                    self.wallet.bal.failed = true;
                    self.wallet.bal.reason = e.contains("HISTORY-MISSING").then_some(e);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.wallet.bal.running = None;
                    self.wallet.bal.failed = true;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
            }
        }
        if !matches!(self.tab, Tab::Wallet | Tab::Network) || self.wallet.busy.is_some() || !self.wallet_opened() {
            return;
        }
        let height = snap.status.as_ref().or(snap.public.as_ref()).and_then(|s| s["height"].as_u64()).unwrap_or(0);
        let bal = &self.wallet.bal;
        let due = bal.tried.is_none_or(|t| t.elapsed() >= EVERY || (height > bal.height && t.elapsed() >= NEW_BLOCK));
        if !due {
            return;
        }
        let (env, file, pass) = (self.env.clone(), PathBuf::from(self.wallet.file.trim()), self.wallet.password.clone());
        let want_address = self.wallet.address.is_empty();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let pass = if needs_password(&file.to_string_lossy()) { pass } else { String::new() };
            let r = wallet(&env, &file, &pass, &["balance"]).map(|out| (out, want_address.then(|| wallet_address(&env, &file, &pass).ok()).flatten()));
            let _ = tx.send(r);
        });
        self.wallet.bal.running = Some(rx);
        self.wallet.bal.tried = Some(Instant::now());
        self.wallet.bal.height = height;
    }

    /// Called every frame, on every page: while nobody is paying, merge the small coins of a
    /// password wallet in the background, one round at a time with one thread, so that a later
    /// "send everything" is instant. Fee: about 0.0001 VEY per merge (4 coins into 1).
    pub fn background_merge(&mut self) {
        if let Some(rx) = &self.wallet.bal.merging {
            match rx.try_recv() {
                Ok(out) => {
                    self.wallet.bal.merging = None;
                    if let Some(o) = out {
                        self.wallet.bal.show(&o);
                    } else {
                        self.wallet.bal.merge_going = false;
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(_) => {
                    self.wallet.bal.merging = None;
                    self.wallet.bal.merge_going = false;
                }
            }
        }
        let bal = &self.wallet.bal;
        let Some(f) = bal.funds else { return };
        let quiet_time = bal.merge_tried.is_none_or(|t| t.elapsed() >= if bal.merge_going { MERGE_NEXT } else { MERGE_EVERY });
        let wanted = f.notes >= MERGE_FROM || (bal.merge_going && f.notes as usize > MERGE_TO + 4);
        if !self.s.auto_merge || !needs_password(&self.wallet.file) || self.wallet.busy.is_some() || !self.wallet_opened() || bal.running.is_some() || f.pending > 0 || !wanted || !quiet_time {
            if !wanted {
                self.wallet.bal.merge_going = false;
            }
            return;
        }
        let (env, file, pass) = (self.env.clone(), PathBuf::from(self.wallet.file.trim()), self.wallet.password.clone());
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let keep = MERGE_TO.to_string();
            let done = wallet_quiet(&env, &file, &pass, &["consolidate", "--per-round", MERGE_ROUND, "--keep", &keep, "--rounds", "1"]);
            // a payment of the user may be waiting: it goes first, the next refresh shows the new amount
            let out = if done.is_ok() && !veylon_desktop::waiting_for_background() { wallet(&env, &file, &pass, &["balance"]).ok() } else { None };
            let _ = tx.send(out);
        });
        self.wallet.bal.merging = Some(rx);
        self.wallet.bal.merge_tried = Some(Instant::now());
        self.wallet.bal.merge_going = true;
    }

    fn open_wallet_now(&mut self) {
        let (file, pass) = (self.wallet.file.clone(), self.wallet.password.clone());
        self.run_wallet(move |e, f, p| {
            let r = wallet(&e, &f, &p, &["balance"]).and_then(|out| wallet_address(&e, &f, &p).map(|a| (out, a)));
            Msg::Unlocked(file, pass, r)
        });
    }

    /// The large card with the amount. Locked: asks for the password right there.
    pub fn balance_hero(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        self.refresh_balance(snap);
        let exists = Path::new(self.wallet.file.trim()).exists();
        let opened = self.wallet_opened();
        let behind = ui.painter().add(Shape::Noop);
        let rect = egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(22, 18))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if opened {
                    self.amount(ui);
                } else {
                    self.locked(ui, exists);
                }
            })
            .response
            .rect;
        let time = ui.input(|i| i.time);
        ui.painter().set(behind, backdrop(rect, time));
        // Smooth only while something moves; otherwise wake up for the next sweep.
        let phase = time % PERIOD;
        let next = if self.wallet.bal.counting() || phase < SWEEP { Duration::from_millis(33) } else { Duration::from_secs_f64(PERIOD - phase) };
        ui.ctx().request_repaint_after(next);
        ui.add_space(4.0);
    }

    fn heading(&self) -> String {
        let mut s = self.t("Your balance", "Сумата в портфейла").to_string();
        if !self.env.mainnet() {
            s.push_str(self.t(" · test coins, no value", " · тестови монети, без стойност"));
        }
        s
    }

    fn locked(&mut self, ui: &mut egui::Ui, exists: bool) {
        ui.label(RichText::new(self.heading()).size(13.0).color(muted()));
        ui.label(RichText::new("•••••• VEY").size(38.0).strong().color(muted()));
        if !exists {
            ui.label(RichText::new(self.t("You do not have a wallet yet.", "Още нямаш портфейл.")).color(muted()));
            if self.tab != Tab::Wallet && button(ui, self.t("Create a wallet", "Създай портфейл"), true, true) {
                self.tab = Tab::Wallet;
            }
            return;
        }
        let idle = self.wallet.busy.is_none();
        ui.horizontal_wrapped(|ui| {
            let hint = self.t("Wallet password", "Парола на портфейла");
            let field = ui.add(egui::TextEdit::singleline(&mut self.wallet.password).password(true).hint_text(placeholder(hint)).desired_width(240.0).margin(egui::Margin::symmetric(8, 8)));
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let ok = idle && !self.wallet.password.is_empty();
            if button(ui, self.t("Show my balance", "Покажи сумата"), true, ok) || (enter && ok) {
                self.open_wallet_now();
            }
            if !idle {
                ui.spinner();
            }
        });
    }

    fn amount(&mut self, ui: &mut egui::Ui) {
        let hidden = self.s.hide_balance;
        ui.horizontal(|ui| {
            ui.label(RichText::new(self.heading()).size(13.0).color(muted()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if needs_password(&self.wallet.file) && ui.small_button(self.t("Lock", "Заключи")).clicked() {
                    self.wallet.password.clear();
                    self.wallet.address.clear();
                    self.wallet.bal = Balance::default();
                }
                let eye = if hidden { self.t("Show", "Покажи") } else { self.t("Hide", "Скрий") };
                if ui.small_button(eye).clicked() {
                    self.s.hide_balance = !hidden;
                }
            });
        });
        let Some(funds) = self.wallet.bal.funds else {
            ui.horizontal(|ui| {
                ui.spinner();
                let m = if self.wallet.bal.failed {
                    self.t("No node answered yet. Trying again.", "Още няма отговор от нод. Опитвам пак.")
                } else {
                    self.t("Reading your balance...", "Чета сумата...")
                };
                ui.label(RichText::new(m).size(20.0).color(muted()));
            });
            return;
        };
        let (whole, frac) = split_vey(self.wallet.bal.current());
        let (whole, frac) = if hidden { ("••••••".to_string(), String::new()) } else { (whole, frac) };
        // Long amounts and narrow windows get smaller digits instead of a cut number.
        let size = (ui.available_width() / ((whole.len() + 7) as f32 * 0.6)).clamp(26.0, 50.0);
        let mut job = egui::text::LayoutJob::default();
        let part = |size: f32, color: Color32| egui::TextFormat { font_id: FontId::proportional(size), color, valign: egui::Align::BOTTOM, ..Default::default() };
        job.append(&whole, 0.0, part(size, text()));
        job.append(&frac, 0.0, part(size * 0.5, muted()));
        job.append("VEY", 10.0, part(size * 0.5, cyan()));
        let shown = ui.add(egui::Label::new(job).wrap().sense(egui::Sense::click()));
        if !hidden && shown.on_hover_text(self.t("Click to copy", "Натисни, за да копираш")).clicked() {
            let (w, f) = split_vey(funds.total());
            ui.ctx().copy_text(format!("{w}{f}"));
        }
        ui.horizontal_wrapped(|ui| {
            let n = |v: u64| {
                if hidden {
                    "••••".to_string()
                } else {
                    let (w, f) = split_vey(v);
                    format!("{w}{f}")
                }
            };
            ui.label(RichText::new(format!("{} {}", self.t("Private (hidden)", "Скрити (никой не вижда сумата)"), n(funds.spendable))).size(13.0).color(good()))
                .on_hover_text(self.t("Hidden coins: nobody can see the amount or who holds them. Normal sending uses these.", "Скрити монети: никой не вижда сумата и кой ги държи. Обикновеното изпращане използва тях."));
            ui.label(RichText::new(format!("·  {} {}", self.t("Public (visible)", "Публични (видими)"), n(funds.public))).size(13.0).color(cyan()))
                .on_hover_text(self.t("Open coins: anyone can see them on the explorer. Tokens, names and pools are paid from these; normal sending uses the private coins.", "Открити монети: всеки ги вижда в браузъра на веригата. От тях се плащат токени, имена и пулове; обикновеното изпращане ползва скритите монети."));
            if funds.pending > 0 {
                ui.label(RichText::new(format!("·  {} {}", self.t("Waiting to confirm", "Чакат потвърждение"), n(funds.pending))).size(13.0).color(warn()));
            }
            if self.wallet.bal.merging_now() {
                ui.label(RichText::new(format!("·  {} ({} {})", self.t("Tidying small coins in the background", "Събирам дребните монети на заден план"), funds.notes, self.t("coins", "монети"))).size(13.0).color(muted()));
            }
            if funds.instant > 0 || funds.per_payment > 0 {
                let m = if hidden { "••••".to_string() } else { n(funds.instant) };
                let tidy = if funds.notes as usize <= MERGE_TO + 4 { self.t("tidy", "подредено") } else { self.t("not tidy yet", "още не е подредено") };
                ui.label(RichText::new(format!("·  {} {} ({})  ·  {} {m} VEY", self.t("Coins", "Монети"), funds.notes, tidy, self.t("Instant send up to", "Мигновено до"))).size(13.0).color(if funds.notes as usize <= MERGE_TO + 4 { good() } else { warn() }))
                    .on_hover_text(self.t("Your money is kept as separate coins. One payment can spend up to 16 of them (4 on old networks): this is the most you can send at once without waiting for coins to be merged. The app merges small coins by itself in the background.", "Парите ти са на отделни монети. Едно плащане може да хване до 16 от тях (4 в стари мрежи): това е най-много, което можеш да пратиш веднага, без да чакаш сливане. Приложението слива дребните монети само, на заден план."));
            }
            if let Some((v, at)) = self.wallet.bal.gain {
                let left = GAIN_SHOWN.saturating_sub(at.elapsed()).as_secs_f32();
                if left > 0.0 && !hidden {
                    ui.label(RichText::new(format!("+{} VEY", n(v))).size(14.0).strong().color(good().gamma_multiply((left / 2.0).min(1.0))));
                }
            }
        });
        let note = if self.wallet.bal.failed {
            Some(self.t("Could not refresh, showing the last known amount.", "Не успях да обновя, показвам последната сума.").to_string())
        } else {
            self.wallet.bal.updated.map(|at| {
                let s = at.elapsed().as_secs();
                if s < 15 {
                    self.t("Updated just now", "Обновено току-що").to_string()
                } else {
                    format!("{} {s} {}", self.t("Updated", "Обновено преди"), self.t("s ago", "сек"))
                }
            })
        };
        if let Some(m) = note {
            ui.label(RichText::new(m).size(11.0).color(muted()));
        }
        if self.wallet.bal.reason.is_some() {
            ui.label(
                RichText::new(self.t(
                    "This node keeps only recent blocks, so it cannot find older funds of a restored wallet, and no full-history node answered. Your funds are safe. Try again in a minute, or stop the node, choose \"Full archive\" (Network, Node, How much blockchain to keep) and start it again.",
                    "Този нод пази само последните блокове и не може да намери по-старите средства на възстановен портфейл, а нод с пълна история не отговори. Средствата ти са в безопасност. Опитай пак след минута или спри нода, избери \"Пълен архив\" (Мрежа, Нод, Колко от веригата да се пази) и го пусни пак.",
                ))
                .size(12.0)
                .color(warn()),
            );
        }
    }
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t.clamp(0.0, 1.0)) as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// Gradient card with a soft breathing edge and, now and then, a faint band of light.
fn backdrop(r: Rect, time: f64) -> Shape {
    let (left, right) = if is_light() {
        (Color32::from_rgb(236, 230, 255), Color32::from_rgb(214, 244, 250))
    } else {
        (Color32::from_rgb(48, 24, 104), Color32::from_rgb(12, 52, 82))
    };
    let radius = 16.0_f32;
    let mut shapes = Vec::new();
    let breathe = (0.5 + 0.5 * (time * 0.9).sin()) as f32;
    for (grow, alpha) in [(2.0_f32, 0.22_f32), (4.0, 0.11), (6.0, 0.05)] {
        let c = violet().gamma_multiply(alpha * (0.6 + 0.4 * breathe));
        shapes.push(Shape::rect_stroke(r.expand(grow), CornerRadius::same((radius + grow) as u8), Stroke::new(2.0_f32, c), StrokeKind::Middle));
    }
    // Rounded rectangle as a fan of triangles, so each corner can carry its own colour.
    let mut fill = egui::Mesh::default();
    let colour = |p: egui::Pos2| mix(left, right, ((p.x - r.left()) / r.width() + (p.y - r.top()) / r.height()) / 2.0);
    fill.colored_vertex(r.center(), colour(r.center()));
    let corners = [(r.right() - radius, r.top() + radius, -90.0_f32), (r.right() - radius, r.bottom() - radius, 0.0), (r.left() + radius, r.bottom() - radius, 90.0), (r.left() + radius, r.top() + radius, 180.0)];
    for (cx, cy, start) in corners {
        for i in 0..=8 {
            let a = (start + i as f32 * 90.0 / 8.0).to_radians();
            let p = pos2(cx + radius * a.cos(), cy + radius * a.sin());
            fill.colored_vertex(p, colour(p));
        }
    }
    let n = fill.vertices.len() as u32 - 1;
    for i in 0..n {
        fill.add_triangle(0, 1 + i, 1 + (i + 1) % n);
    }
    shapes.push(Shape::mesh(fill));
    shapes.push(Shape::rect_stroke(r, CornerRadius::same(radius as u8), Stroke::new(1.0_f32, violet().gamma_multiply(0.7)), StrokeKind::Inside));
    let phase = time % PERIOD;
    if phase < SWEEP {
        let (w, slant) = (90.0_f32, 40.0_f32);
        let inner = r.shrink2(vec2(radius, 1.0));
        let x = inner.left() - w + (inner.width() + w * 2.0) * (phase / SWEEP) as f32;
        let peak = if is_light() { Color32::from_white_alpha(120) } else { Color32::from_white_alpha(16) };
        let mut band = egui::Mesh::default();
        for (dx, c) in [(-w / 2.0, Color32::TRANSPARENT), (0.0, peak), (w / 2.0, Color32::TRANSPARENT)] {
            // keep the band inside the card
            let clamp = |v: f32| v.clamp(inner.left(), inner.right());
            band.colored_vertex(pos2(clamp(x + dx + slant / 2.0), inner.top()), c);
            band.colored_vertex(pos2(clamp(x + dx - slant / 2.0), inner.bottom()), c);
        }
        for k in [0u32, 2] {
            band.add_triangle(k, k + 1, k + 2);
            band.add_triangle(k + 1, k + 3, k + 2);
        }
        shapes.push(Shape::mesh(band));
    }
    Shape::Vec(shapes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_small_coins_start_a_merge_and_few_do_not() {
        let mut b = Balance::default();
        b.show("shielded spendable : 5 VEY\nshielded pending   : 0 VEY\nunspent notes      : 1000\ntransparent balance: 0 VEY\n");
        assert_eq!(b.notes(), 1000);
        assert!(b.notes() >= MERGE_FROM);
        b.show("shielded spendable : 5 VEY\nshielded pending   : 0 VEY\nunspent notes      : 3\ntransparent balance: 0 VEY\n");
        assert!(b.notes() < MERGE_FROM);
    }

    fn out(spendable: &str, public: &str) -> String {
        format!("shielded spendable : {spendable} VEY\nshielded pending   : 0 VEY\ntransparent balance: {public} VEY (x)\n")
    }

    #[test]
    fn gain_is_shown_only_after_the_first_reading() {
        let mut b = Balance::default();
        b.show(&out("10", "0"));
        assert!(b.gain.is_none());
        b.show(&out("10", "5"));
        assert_eq!(b.gain.map(|g| g.0), Some(5_000_000_000));
        b.show("error");
        assert!(b.failed && b.funds.is_some());
    }

    #[test]
    fn change_coming_back_from_a_payment_is_not_a_gain() {
        let mut b = Balance::default();
        b.show(&out("10", "0"));
        b.show("shielded spendable : 0 VEY\nshielded pending   : 10 VEY\ntransparent balance: 0 VEY (x)\n");
        b.show(&out("9", "0"));
        assert!(b.gain.is_none());
        b.show(&out("12", "0"));
        assert_eq!(b.gain.map(|g| g.0), Some(2_000_000_000));
    }

    #[test]
    fn another_password_or_file_forgets_the_amount() {
        let mut b = Balance::default();
        b.unlock("a.json".into(), "one".into());
        b.show(&out("1", "0"));
        b.unlock("a.json".into(), "one".into());
        assert!(b.funds.is_some());
        b.unlock("b.json".into(), "one".into());
        assert!(b.funds.is_none());
    }
}
