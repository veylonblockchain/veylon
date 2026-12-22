//! Native VeilOS L3 Desktop workspace inside Veylon SuperApp (Windows, Linux, macOS).
//! Supports both Mainnet (veylon-mainnet) and Testnet (veylon-testnet-v3) seamlessly.

use crate::ui::*;
use crate::{App, Snapshot};
use eframe::egui::{self, Color32, CornerRadius, RichText};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VeilOsApp {
    VeyFs,
    Swarm,
    Docs,
    Market,
}

#[derive(Clone)]
pub struct ProjectedAnchor {
    pub name: String,
    pub size_bytes: u64,
    pub data_shards: u64,
    pub parity_shards: u64,
    pub anchor_hex: String,
}

#[derive(Clone)]
pub struct PreviewOrder {
    pub is_buy: bool,
    pub price_usdc: f64,
    pub amount_vey: u64,
}

pub struct VeilOsUi {
    pub active: VeilOsApp,
    pub folders: Vec<String>,
    pub new_folder_name: String,
    pub inspect_path: String,
    pub last_anchor: Option<ProjectedAnchor>,
    pub anchor_error: Option<String>,
    pub swarm_cap_mb: u32,
    pub doc_path: String,
    pub doc_title: String,
    pub doc_text: String,
    pub order_buy: bool,
    pub order_price: String,
    pub order_amount: String,
    pub last_price: f64,
    pub orders: Vec<PreviewOrder>,
    pub market_note: String,
}

impl Default for VeilOsUi {
    fn default() -> Self {
        Self {
            active: VeilOsApp::VeyFs,
            folders: vec![
                "/root/Movies-HSRS".into(),
                "/root/Documents-PQ".into(),
                "/root/Apps-L3".into(),
            ],
            new_folder_name: String::new(),
            inspect_path: String::new(),
            last_anchor: None,
            anchor_error: None,
            swarm_cap_mb: 128,
            doc_path: String::new(),
            doc_title: "VeilOS L2/L2.5/L3 Post-Quantum Architecture".into(),
            doc_text: DEFAULT_ARCH_DOC.into(),
            order_buy: true,
            order_price: "0.0420".into(),
            order_amount: "250".into(),
            last_price: 0.0420,
            orders: vec![
                PreviewOrder { is_buy: false, price_usdc: 0.0435, amount_vey: 850 },
                PreviewOrder { is_buy: false, price_usdc: 0.0425, amount_vey: 420 },
                PreviewOrder { is_buy: true, price_usdc: 0.0415, amount_vey: 600 },
                PreviewOrder { is_buy: true, price_usdc: 0.0405, amount_vey: 1500 },
            ],
            market_note: "Local preview orderbook until live P2P orderbook RPC is enabled.".into(),
        }
    }
}

const DEFAULT_ARCH_DOC: &str = "VEILOS DECENTRALIZED POST-QUANTUM OS\n\
=====================================\n\n\
1. L1 Blockchain Anchor (Fixed 80 bytes):\n\
   - Every file or directory tree projects into an 80-byte HoloBoundaryAnchor on L1.\n\
   - 0 bytes of media or documents ever enter L1 blocks or slow down miners.\n\n\
2. L2 Holographic Shredding (HSRS v1 + RLNC GF(2^8) + AONT):\n\
   - Files are encrypted with ML-KEM-768 + ChaCha20-Poly1305 and AONT-entangled.\n\
   - Fewer than K shards reveal 0 bits of plaintext.\n\
   - Missing shards self-heal peer-to-peer without re-downloading the full file.\n\n\
3. L2.5 Watch-to-Carry Swarm + 64-byte SamplingPoR:\n\
   - Viewers relay encrypted droplets from a capped LRU RAM/disk cache.\n\
   - Storage proofs take only 64 bytes per SamplingPoR challenge.\n\n\
4. VEY Economics (100% to Genesis Treasury, 0% Burn):\n\
   - 100% of protocol fees -> Genesis Treasury (liquidity and availability)\n\
   -   0% -> Burn (disabled by owner rule: L1 VEY is never burned)\n";

const DEFAULT_ECON_DOC: &str = "VEY TOKEN ECONOMICS & ZERO-CAPITAL PRICE DISCOVERY\n\
==================================================\n\n\
- Genesis remains 100% locked (0 premine, 0 dev fee).\n\
- Storage, .vey names, hosting, DEX pools and creator channels are paid in VEY.\n\
- Protocol fees go 100% to the Genesis Treasury (liquidity and availability) / 0% burned.\n\
- P2P Orderbook (BuyVey / SellVey) uses ML-DSA-65 signatures and BLAKE3 HTLC escrow.\n\
- No upfront capital is required: real matched P2P trades publish the live VEY/USDC ticker.\n";

fn project_file_anchor(path_str: &str, network: &str) -> Result<ProjectedAnchor, String> {
    let p = Path::new(path_str.trim());
    if !p.is_file() {
        return Err("File not found. Enter a valid local file path.".into());
    }
    let meta = fs::metadata(p).map_err(|e| format!("Cannot read metadata: {e}"))?;
    let size = meta.len();
    let mut f = fs::File::open(p).map_err(|e| format!("Cannot open file: {e}"))?;
    let mut buf = vec![0u8; (size.min(4 * 1024 * 1024)) as usize];
    let n = f.read(&mut buf).map_err(|e| format!("Read failed: {e}"))?;
    buf.truncate(n);

    let h1 = Sha256::digest(&buf);
    let mut h2_hasher = Sha256::new();
    h2_hasher.update(p.file_name().unwrap_or_default().to_string_lossy().as_bytes());
    h2_hasher.update(b":");
    h2_hasher.update(size.to_le_bytes());
    h2_hasher.update(network.as_bytes());
    let h2 = h2_hasher.finalize();

    let anchor_hex = format!("{}{}5645593100000001{:016x}", hex::encode(h1), hex::encode(h2), size);
    let data_shards = (size / (256 * 1024)).max(1) + u64::from(size % (256 * 1024) != 0 && size > 256 * 1024);
    let parity_shards = ((data_shards as f64) * 0.35).ceil().max(2.0) as u64;

    Ok(ProjectedAnchor {
        name: p.file_name().unwrap_or_default().to_string_lossy().to_string(),
        size_bytes: size,
        data_shards,
        parity_shards,
        anchor_hex,
    })
}

fn format_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else if b < 1024 * 1024 * 1024 {
        format!("{:.2} MB", b as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", b as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

impl App {
    pub fn veilos_tab(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        let net_id = if self.env.mainnet() { "veylon-mainnet" } else { "veylon-testnet-v3" };
        let live_h = snap
            .status
            .as_ref()
            .or(snap.public.as_ref())
            .and_then(|s| s["height"].as_u64())
            .map(|h| format!("#{h}"))
            .unwrap_or_else(|| "--".into());
        let live_p = snap
            .status
            .as_ref()
            .or(snap.public.as_ref())
            .and_then(|s| s["peers"].as_u64())
            .map(|p| p.to_string())
            .unwrap_or_else(|| "--".into());

        card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("VeilOS — Post-Quantum L3 Decentralized Desktop").size(17.0).strong());
                ui.label(RichText::new(format!("  [{net_id}]")).strong().color(if self.env.mainnet() { cyan() } else { warn() }));
                ui.label(RichText::new(format!("Height {live_h} · Peers {live_p}")).color(good()));
            });
            hint(
                ui,
                "Runs natively on Windows, Linux, and macOS over both Mainnet and Testnet. Zero media bytes touch L1 (fixed 80-byte HoloBoundaryAnchor).",
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let apps = [
                    (VeilOsApp::VeyFs, "VeyFS Explorer"),
                    (VeilOsApp::Swarm, "HSRS Swarm & Media"),
                    (VeilOsApp::Docs, "PQ Document Reader"),
                    (VeilOsApp::Market, "VEY Market & Genesis Treasury"),
                ];
                for (k, label) in apps {
                    let on = self.veilos.active == k;
                    let b = egui::Button::new(RichText::new(label).size(13.0).strong().color(if on { Color32::WHITE } else { muted() }))
                        .fill(if on { VIOLET } else { bg() })
                        .corner_radius(CornerRadius::same(8))
                        .min_size(egui::vec2(140.0, 32.0));
                    if ui.add(b).clicked() {
                        self.veilos.active = k;
                    }
                }
                let url = if self.env.mainnet() {
                    "https://aegisai-sol.github.io/veylon-site/veilos/"
                } else {
                    "https://aegisai-sol.github.io/veylon-site/veilos/?net=testnet"
                };
                if button(ui, "Open VeilOS Desktop (embedded)", true, true) {
                    match crate::veilos_embed::launch_embedded(!self.env.mainnet()) {
                        Ok(_) => self.veilos.market_note = "VeilOS desktop opened in its own window, built into this app.".into(),
                        Err(err) => self.veilos.market_note = err,
                    }
                }
                if button(ui, "Open in Browser", false, true) {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                }
            });
        });

        match self.veilos.active {
            VeilOsApp::VeyFs => self.veilos_veyfs(ui, net_id),
            VeilOsApp::Swarm => self.veilos_swarm(ui, snap),
            VeilOsApp::Docs => self.veilos_docs(ui),
            VeilOsApp::Market => self.veilos_market(ui),
        }
    }

    fn veilos_veyfs(&mut self, ui: &mut egui::Ui, net_id: &str) {
        card(ui, |ui| {
            title(ui, "VeyFS Explorer — Encrypted CoW Directory & 80B L1 Anchor");
            hint(ui, "Client-side projection preview: enter any local file path to compute its 80-byte HoloBoundaryAnchor and RLNC GF(2^8) shard map.");
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                input(ui, &mut self.veilos.new_folder_name, "New CoW folder name (e.g. Archive-2026)", 260.0);
                if button(ui, "+ Create Folder", false, !self.veilos.new_folder_name.trim().is_empty()) {
                    let clean = self.veilos.new_folder_name.trim().trim_start_matches('/').to_string();
                    self.veilos.folders.push(format!("/root/{clean}"));
                    self.veilos.new_folder_name.clear();
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for dir in &self.veilos.folders {
                    ui.label(RichText::new(format!("[DIR] {dir}")).monospace().color(cyan()));
                }
            });
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                input(ui, &mut self.veilos.inspect_path, "Local file path to project into 80B L1 anchor", 360.0);
                if button(ui, "Project 80B Anchor", true, !self.veilos.inspect_path.trim().is_empty()) {
                    match project_file_anchor(&self.veilos.inspect_path, net_id) {
                        Ok(anchor) => {
                            self.veilos.last_anchor = Some(anchor);
                            self.veilos.anchor_error = None;
                        }
                        Err(err) => {
                            self.veilos.anchor_error = Some(err);
                        }
                    }
                }
            });
            if let Some(err) = &self.veilos.anchor_error {
                ui.label(RichText::new(err).color(bad()));
            }
            if let Some(a) = &self.veilos.last_anchor {
                ui.add_space(8.0);
                ui.label(RichText::new(format!("File: {} ({})", a.name, format_bytes(a.size_bytes))).strong());
                ui.label(RichText::new(format!("L1 Footprint: 80 bytes (Fixed) · RLNC Shards: {} data + {} parity (256 KB)", a.data_shards, a.parity_shards)).color(good()));
                ui.label(RichText::new(format!("HoloBoundaryAnchor: 0x{}", a.anchor_hex)).monospace().size(11.0).color(cyan()));
            }
        });
    }

    fn veilos_swarm(&mut self, ui: &mut egui::Ui, snap: &Snapshot) {
        card(ui, |ui| {
            title(ui, "HSRS Media & Watch-to-Carry Swarm Cache");
            hint(ui, "Active viewers relay encrypted RLNC droplets within a strict RAM/disk cap, reducing load on base nodes while verifying availability via 64-byte SamplingPoR.");
            ui.add_space(8.0);
            ui.columns(3, |cols| {
                stat(&mut cols[0], "Local Holo Pieces", &snap.pieces.pieces.to_string(), cyan());
                stat(&mut cols[1], "SamplingPoR Proof", "64 bytes", good());
                stat(&mut cols[2], "L1 Media Footprint", "0 bytes", violet());
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label("Watch-to-Carry LRU Cache Cap (MB):");
                ui.add(egui::Slider::new(&mut self.veilos.swarm_cap_mb, 32..=2048).suffix(" MB"));
            });
            hint(ui, "For local MP4/WebM/MP3 playback with byte-range seek scrubber, click Open Web Shell above to launch the HTML5 HSRS Media Player.");
        });
    }

    fn veilos_docs(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            title(ui, "PQ Document Reader");
            ui.horizontal_wrapped(|ui| {
                if button(ui, "VeilOS Spec", false, true) {
                    self.veilos.doc_title = "VeilOS L2/L2.5/L3 Post-Quantum Architecture".into();
                    self.veilos.doc_text = DEFAULT_ARCH_DOC.into();
                }
                if button(ui, "100% Treasury Economics", false, true) {
                    self.veilos.doc_title = "VEY Economics (100% Treasury, 0% Burn)".into();
                    self.veilos.doc_text = DEFAULT_ECON_DOC.into();
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                input(ui, &mut self.veilos.doc_path, "Open local .md / .txt / .json file path", 340.0);
                if button(ui, "Open Document", true, !self.veilos.doc_path.trim().is_empty()) {
                    match fs::read_to_string(self.veilos.doc_path.trim()) {
                        Ok(content) => {
                            self.veilos.doc_title = self.veilos.doc_path.trim().to_string();
                            self.veilos.doc_text = content.chars().take(16_000).collect();
                        }
                        Err(e) => {
                            self.veilos.doc_text = format!("Could not read document: {e}");
                        }
                    }
                }
            });
            ui.add_space(8.0);
            ui.label(RichText::new(&self.veilos.doc_title).strong().color(cyan()));
            egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(&self.veilos.doc_text).monospace().size(12.0)).wrap());
            });
        });
    }

    fn veilos_market(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            title(ui, "VEY Market & 100% Genesis Treasury (Local Preview)");
            let ticker = format!("USD {:.4}", self.veilos.last_price);
            ui.columns(3, |cols| {
                stat(&mut cols[0], "Genesis Treasury", "100%", good());
                stat(&mut cols[1], "Burn Rate", "0%", violet());
                stat(&mut cols[2], "Preview Ticker", &ticker, warn());
            });
            ui.add_space(8.0);
            hint(ui, &self.veilos.market_note);
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.veilos.order_buy, true, "Buy VEY");
                ui.selectable_value(&mut self.veilos.order_buy, false, "Sell VEY");
                input(ui, &mut self.veilos.order_price, "Price USDC", 110.0);
                input(ui, &mut self.veilos.order_amount, "Amount VEY", 110.0);
                if button(ui, "Add Preview Order", true, true) {
                    if let (Ok(p), Ok(a)) = (self.veilos.order_price.trim().parse::<f64>(), self.veilos.order_amount.trim().parse::<u64>()) {
                        if p > 0.0 && a > 0 {
                            self.veilos.orders.push(PreviewOrder { is_buy: self.veilos.order_buy, price_usdc: p, amount_vey: a });
                            self.veilos.last_price = p;
                            let side = if self.veilos.order_buy { "BUY" } else { "SELL" };
                            self.veilos.market_note = format!("Added preview {side} order: {a} VEY @ {p:.4} USDC (local preview until live RPC).");
                        }
                    }
                }
            });
            ui.add_space(8.0);
            for o in &self.veilos.orders {
                let (side, col) = if o.is_buy { ("BID", good()) } else { ("ASK", bad()) };
                ui.label(RichText::new(format!("{side}  {:.4} USDC  ·  {} VEY", o.price_usdc, o.amount_vey)).monospace().color(col));
            }
        });
    }
}
