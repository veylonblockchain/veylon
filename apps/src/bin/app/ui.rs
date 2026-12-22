//! Brand colours and the small widgets every page uses.

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::sync::atomic::{AtomicBool, Ordering};

static LIGHT: AtomicBool = AtomicBool::new(false);

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}
fn pick(dark: Color32, light: Color32) -> Color32 {
    if LIGHT.load(Ordering::Relaxed) {
        light
    } else {
        dark
    }
}

pub const VIOLET: Color32 = rgb(124, 58, 237);
pub fn bg() -> Color32 {
    pick(rgb(11, 6, 24), rgb(245, 243, 255))
}
pub fn side() -> Color32 {
    pick(rgb(18, 10, 46), rgb(234, 230, 252))
}
pub fn card_bg() -> Color32 {
    pick(rgb(24, 15, 56), rgb(255, 255, 255))
}
pub fn line() -> Color32 {
    pick(rgb(54, 38, 104), rgb(214, 205, 244))
}
pub fn text() -> Color32 {
    pick(rgb(245, 243, 255), rgb(27, 18, 55))
}
pub fn muted() -> Color32 {
    pick(rgb(172, 162, 206), rgb(98, 88, 128))
}
pub fn violet() -> Color32 {
    pick(rgb(139, 92, 246), rgb(109, 40, 217))
}
pub fn cyan() -> Color32 {
    pick(rgb(34, 211, 238), rgb(14, 116, 144))
}
pub fn good() -> Color32 {
    pick(rgb(52, 211, 153), rgb(4, 120, 87))
}
pub fn warn() -> Color32 {
    pick(rgb(251, 191, 36), rgb(161, 98, 7))
}
pub fn bad() -> Color32 {
    pick(rgb(248, 113, 113), rgb(185, 28, 28))
}

pub fn is_light() -> bool {
    LIGHT.load(Ordering::Relaxed)
}

pub fn apply_theme(ctx: &egui::Context, light: bool) {
    LIGHT.store(light, Ordering::Relaxed);
    ctx.set_theme(if light { egui::Theme::Light } else { egui::Theme::Dark });
    let mut v = if light { egui::Visuals::light() } else { egui::Visuals::dark() };
    v.panel_fill = bg();
    v.window_fill = card_bg();
    v.extreme_bg_color = pick(rgb(7, 3, 17), rgb(250, 249, 255));
    v.selection.bg_fill = violet().gamma_multiply(0.7);
    v.selection.stroke.color = Color32::WHITE;
    v.override_text_color = Some(text());
    v.hyperlink_color = cyan();
    ctx.set_visuals(v);
}

pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(card_bg())
        .stroke(Stroke::new(1.0_f32, line()))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn title(ui: &mut egui::Ui, s: &str) {
    ui.label(RichText::new(s).size(16.0).strong());
}

pub fn hint(ui: &mut egui::Ui, s: &str) {
    ui.add(egui::Label::new(RichText::new(s).size(12.5).color(muted())).wrap());
}

pub fn stat(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    card(ui, |ui| {
        ui.add(egui::Label::new(RichText::new(label).size(12.0).color(muted())).truncate());
        ui.add(egui::Label::new(RichText::new(value).size(19.0).strong().color(color)).truncate()).on_hover_text(value);
    });
}

pub fn button(ui: &mut egui::Ui, label: &str, primary: bool, enabled: bool) -> bool {
    let b = egui::Button::new(RichText::new(label).size(14.0).strong().color(if primary { Color32::WHITE } else { text() }))
        .fill(if primary { VIOLET } else { card_bg() })
        .stroke(Stroke::new(1.0_f32, if primary { violet() } else { cyan() }))
        .corner_radius(CornerRadius::same(8))
        .min_size(egui::vec2(130.0, 36.0));
    // Size the slot first so the label sits in the middle in every layout.
    let text_width = ui.fonts(|f| f.layout_no_wrap(label.to_string(), egui::FontId::proportional(14.0), Color32::WHITE).size().x);
    let width = (text_width + 2.0 * ui.spacing().button_padding.x + 10.0).max(130.0);
    let layout = egui::Layout::centered_and_justified(egui::Direction::LeftToRight);
    ui.allocate_ui_with_layout(egui::vec2(width, 36.0), layout, |ui| ui.add_enabled(enabled, b).clicked()).inner
}

pub fn input(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) {
    ui.add(egui::TextEdit::singleline(value).hint_text(placeholder(hint)).desired_width(width).margin(Margin::symmetric(8, 6)));
}

pub fn password(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) {
    ui.add(egui::TextEdit::singleline(value).password(true).hint_text(placeholder(hint)).desired_width(width).margin(Margin::symmetric(8, 6)));
}

/// Placeholder text in a field, dim so it is not mistaken for a typed value.
pub fn placeholder(s: &str) -> RichText {
    RichText::new(s).color(muted().gamma_multiply(0.7))
}

/// A simple line chart of the recent samples.
pub fn chart(ui: &mut egui::Ui, samples: &[f64], unit: &str, empty: &str) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 90.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(r, CornerRadius::same(8), bg());
    let max = samples.iter().cloned().fold(0.0, f64::max);
    if samples.len() < 2 || max <= 0.0 {
        p.text(r.center(), egui::Align2::CENTER_CENTER, empty, egui::FontId::proportional(12.5), muted());
        return;
    }
    let inner = r.shrink(8.0);
    let step = inner.width() / (samples.len() - 1) as f32;
    let pts: Vec<_> = samples.iter().enumerate().map(|(i, v)| egui::pos2(inner.left() + i as f32 * step, inner.bottom() - (*v / max) as f32 * (inner.height() - 14.0))).collect();
    p.add(egui::Shape::line(pts, Stroke::new(2.0_f32, cyan())));
    p.text(inner.left_top(), egui::Align2::LEFT_TOP, format!("max {max:.0} {unit}"), egui::FontId::proportional(11.0), muted());
}

pub fn log_view(ui: &mut egui::Ui, id: &str, body: &str, empty: &str) {
    card(ui, |ui| {
        egui::ScrollArea::vertical().id_salt(id).max_height(220.0).stick_to_bottom(true).auto_shrink([false, true]).show(ui, |ui| {
            if body.trim().is_empty() {
                ui.label(RichText::new(empty).color(muted()));
            }
            for l in body.lines().rev().take(60).collect::<Vec<_>>().into_iter().rev() {
                let c = if l.contains("BLOCK FOUND") || l.contains("connected") {
                    good()
                } else if l.contains("error") || l.contains("rejected") || l.contains("failed") {
                    bad()
                } else if l.contains("speed") || l.contains("height") {
                    cyan()
                } else {
                    muted()
                };
                ui.add(egui::Label::new(RichText::new(l).monospace().size(12.0).color(c)).truncate());
            }
        });
    });
}

/// QR code with a white quiet zone, so phone cameras can read it.
pub fn qr_image(data: &str) -> Option<egui::ColorImage> {
    let qr = qrcodegen::QrCode::encode_text(data, qrcodegen::QrCodeEcc::Low).ok()?;
    let n = qr.size() + 8;
    let scale = 3;
    let side = (n * scale) as usize;
    let mut img = egui::ColorImage::new([side, side], Color32::WHITE);
    for y in 0..side {
        for x in 0..side {
            if qr.get_module(x as i32 / scale - 4, y as i32 / scale - 4) {
                img.pixels[y * side + x] = Color32::BLACK;
            }
        }
    }
    Some(img)
}
