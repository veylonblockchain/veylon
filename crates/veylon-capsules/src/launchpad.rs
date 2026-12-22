#![forbid(unsafe_code)]
//! L2 Veylon Launchpad (`VeyTokens`) Engine with 80-byte L1 Birth Certificate Anchor.
//!
//! Supports two transparent launch templates on L2 (zero L1 bloat, Locked Genesis untouched):
//! 1. **Fair Launch (Pump Mode)** — Constant-product virtual bonding curve (`x * y = k`),
//!    60-second anti-sniper 2% wallet cap, 1% protocol fee (60% active nodes / 40% public
//!    Protocol Treasury), automatic graduation at 1,000 VEY (2% Creator Graduation Bonus +
//!    98% VEY & 20% token reserve permanently locked in `OmniPayPool`).
//! 2. **Custom Token Studio (Utility / Pro Mode)** — Custom `total_supply` (`1..=1e15`),
//!    `decimals` (`0, 2, 6, 8, 9`), optional `mintable` (+ optional `max_supply` cap),
//!    optional `burnable`, and choice of `bonding_curve` or `direct` issuance.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub const DEFAULT_TOTAL_SUPPLY: f64 = 1_000_000_000.0;
pub const MIN_TOTAL_SUPPLY: f64 = 1.0;
pub const MAX_TOTAL_SUPPLY: f64 = 1_000_000_000_000_000.0;
pub const CURVE_ALLOCATION_RATIO: f64 = 0.80;
pub const LP_ALLOCATION_RATIO: f64 = 0.20;
pub const VIRTUAL_VEY_RESERVE_INIT: f64 = 500.0;
pub const GRADUATION_TARGET_VEY: f64 = 1_000.0;
pub const PROTOCOL_FEE_RATE: f64 = 0.01;
pub const NODE_REWARD_SHARE: f64 = 0.60;
pub const TREASURY_SHARE: f64 = 0.40;
pub const CREATOR_GRADUATION_BONUS_RATE: f64 = 0.02;
pub const ANTI_SNIPER_WINDOW_MS: u64 = 60_000;
pub const ANTI_SNIPER_MAX_WALLET_PCT: f64 = 0.02;
pub const ANCHOR_BYTES_LEN: usize = 80;
pub const ALLOWED_DECIMALS: [u8; 5] = [0, 2, 6, 8, 9];
pub const ALLOWED_CATEGORIES: [&str; 5] = ["Meme", "Community", "Utility", "Game", "AI Agent"];

const CTX_L1_ANCHOR: &str = "Veylon/Launchpad/VeyToken/L1Anchor/v1";
const MAX_HISTORY_POINTS: usize = 200;
const MAX_TRADES: usize = 200;
const MAX_SUPPLY_EVENTS: usize = 100;
const MAX_COMMENTS: usize = 200;
const MAX_COMMENT_LEN: usize = 280;

#[derive(Debug, Clone, PartialEq)]
pub enum LaunchpadError {
    InvalidInput(String),
    NotFound(String),
    Unauthorized(String),
    NotMintable,
    NotBurnable,
    MaxSupplyExceeded { attempted: f64, max_supply: f64 },
    InsufficientBalance { have: f64, need: f64 },
    NotBondingCurve,
    AlreadyGraduated,
    AntiSniperCapExceeded { max_tokens: f64, remaining_secs: u64 },
    CannotDeleteTradedToken,
}

impl fmt::Display for LaunchpadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "{m}"),
            Self::NotFound(id) => write!(f, "token not found: {id}"),
            Self::Unauthorized(m) => write!(f, "unauthorized: {m}"),
            Self::NotMintable => write!(f, "token has fixed supply (minting is permanently disabled)"),
            Self::NotBurnable => write!(f, "token burning is disabled for this asset"),
            Self::MaxSupplyExceeded { attempted, max_supply } => {
                write!(f, "mint exceeds max_supply ({attempted:.4} > {max_supply:.4})")
            }
            Self::InsufficientBalance { have, need } => {
                write!(f, "insufficient token balance (have {have:.4}, need {need:.4})")
            }
            Self::NotBondingCurve => {
                write!(f, "this token uses Direct Utility issuance and does not trade on the bonding curve")
            }
            Self::AlreadyGraduated => {
                write!(f, "token has already graduated to permanently locked OmniPayPool LP")
            }
            Self::AntiSniperCapExceeded { max_tokens, remaining_secs } => {
                write!(
                    f,
                    "60s Fair Launch anti-sniper cap: max 2% ({max_tokens:.2} tokens) per wallet ({remaining_secs}s remaining)"
                )
            }
            Self::CannotDeleteTradedToken => {
                write!(f, "traded tokens are immutable and can never be deleted")
            }
        }
    }
}

impl std::error::Error for LaunchpadError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    BondingCurve,
    Direct,
}

impl Default for LaunchMode {
    fn default() -> Self {
        Self::BondingCurve
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricePoint {
    pub ts_ms: u64,
    pub price_vey: f64,
    pub reserve_vey: f64,
    pub progress_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TradeRecord {
    pub id: String,
    pub side: String,
    pub trader: String,
    pub vey_amount: f64,
    pub token_amount: f64,
    pub fee_vey: f64,
    pub node_fee_vey: f64,
    pub treasury_fee_vey: f64,
    pub price_vey: f64,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupplyEvent {
    pub id: String,
    pub kind: String,
    pub actor: String,
    pub recipient: String,
    pub amount: f64,
    pub new_total_supply: f64,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentRecord {
    pub id: String,
    pub author: String,
    pub text: String,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTokenInput {
    pub name: String,
    pub ticker: String,
    pub category: String,
    pub description: String,
    pub creator: String,
    #[serde(default)]
    pub logo_blob_id: Option<String>,
    #[serde(default)]
    pub logo_emoji: Option<String>,
    #[serde(default)]
    pub total_supply: Option<f64>,
    #[serde(default)]
    pub decimals: Option<u8>,
    #[serde(default)]
    pub mintable: Option<bool>,
    #[serde(default)]
    pub max_supply: Option<f64>,
    #[serde(default)]
    pub burnable: Option<bool>,
    #[serde(default)]
    pub launch_mode: Option<LaunchMode>,
    #[serde(default)]
    pub initial_buy_vey: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchpadToken {
    pub id: String,
    pub name: String,
    pub ticker: String,
    pub vey_domain: String,
    pub category: String,
    pub description: String,
    pub creator: String,
    pub logo_blob_id: Option<String>,
    pub logo_emoji: String,
    pub created_at_ms: u64,
    pub anchor_hash: String,
    pub anchor_bytes_len: usize,
    pub launch_mode: LaunchMode,
    pub decimals: u8,
    pub initial_supply: f64,
    pub total_supply: f64,
    pub mintable: bool,
    pub max_supply: Option<f64>,
    pub burnable: bool,
    pub total_minted: f64,
    pub total_burned: f64,
    pub fair_launch_verified: bool,
    pub virtual_vey_reserve: f64,
    pub virtual_token_reserve: f64,
    pub k_constant: f64,
    pub real_vey_reserve: f64,
    pub curve_tokens_sold: f64,
    pub curve_tokens_max: f64,
    pub lp_tokens_reserved: f64,
    pub graduation_target_vey: f64,
    pub graduated: bool,
    pub lp_locked: bool,
    pub creator_graduation_bonus_vey: f64,
    pub locked_lp_vey: f64,
    pub graduated_at_ms: Option<u64>,
    pub current_price_vey: f64,
    pub market_cap_vey: f64,
    pub volume_vey: f64,
    pub total_fees_vey: f64,
    pub node_rewards_vey: f64,
    pub treasury_fees_vey: f64,
    pub trades_count: u64,
    pub holders: BTreeMap<String, f64>,
    pub price_history: Vec<PricePoint>,
    pub trades: Vec<TradeRecord>,
    pub supply_events: Vec<SupplyEvent>,
    pub comments: Vec<CommentRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSummary {
    pub id: String,
    pub name: String,
    pub ticker: String,
    pub vey_domain: String,
    pub category: String,
    pub description: String,
    pub creator: String,
    pub logo_blob_id: Option<String>,
    pub logo_emoji: String,
    pub created_at_ms: u64,
    pub anchor_hash: String,
    pub launch_mode: LaunchMode,
    pub decimals: u8,
    pub total_supply: f64,
    pub mintable: bool,
    pub max_supply: Option<f64>,
    pub burnable: bool,
    pub fair_launch_verified: bool,
    pub current_price_vey: f64,
    pub market_cap_vey: f64,
    pub real_vey_reserve: f64,
    pub graduation_target_vey: f64,
    pub progress_pct: f64,
    pub milestone: String,
    pub graduated: bool,
    pub lp_locked: bool,
    pub volume_vey: f64,
    pub trades_count: u64,
    pub holders_count: usize,
    pub comments_count: usize,
    pub anti_sniper_active: bool,
    pub anti_sniper_remaining_secs: u64,
    pub is_king: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityItem {
    pub kind: String,
    pub token_id: String,
    pub ticker: String,
    pub actor: String,
    pub vey_amount: f64,
    pub token_amount: f64,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TradeOutcome {
    pub trade: TradeRecord,
    pub graduated_now: bool,
    pub progress_pct: f64,
    pub milestone: String,
    pub new_price_vey: f64,
    pub new_market_cap_vey: f64,
    pub holder_balance: f64,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn compute_l1_birth_anchor_hex(
    id: &str,
    name: &str,
    ticker: &str,
    creator: &str,
    created_at_ms: u64,
    initial_supply: f64,
    decimals: u8,
    mintable: bool,
    burnable: bool,
    launch_mode: LaunchMode,
    max_supply: Option<f64>,
) -> String {
    let mut h = blake3::Hasher::new_derive_key(CTX_L1_ANCHOR);
    h.update(id.as_bytes());
    h.update(b"|");
    h.update(name.as_bytes());
    h.update(b"|");
    h.update(ticker.as_bytes());
    h.update(b"|");
    h.update(creator.as_bytes());
    h.update(&created_at_ms.to_le_bytes());
    h.update(&initial_supply.to_bits().to_le_bytes());
    h.update(&[decimals, u8::from(mintable), u8::from(burnable)]);
    h.update(match launch_mode {
        LaunchMode::BondingCurve => b"bonding_curve",
        LaunchMode::Direct => b"direct",
    });
    if let Some(cap) = max_supply {
        h.update(&cap.to_bits().to_le_bytes());
    }
    let mut anchor = [0u8; ANCHOR_BYTES_LEN];
    h.finalize_xof().fill(&mut anchor);
    hex_encode(&anchor)
}

pub fn is_valid_address(addr: &str) -> bool {
    let a = addr.trim();
    a.len() >= 6
        && a.len() <= 128
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'@' || b == b'.')
}

pub fn normalize_category(raw: &str) -> Result<String, LaunchpadError> {
    let t = raw.trim();
    for &c in &ALLOWED_CATEGORIES {
        if c.eq_ignore_ascii_case(t) {
            return Ok(c.to_string());
        }
    }
    Err(LaunchpadError::InvalidInput(format!(
        "category must be one of: {}",
        ALLOWED_CATEGORIES.join(", ")
    )))
}

fn default_emoji_for_category(cat: &str) -> &'static str {
    match cat {
        "Meme" => "🚀",
        "Community" => "🌐",
        "Utility" => "⚙️",
        "Game" => "🎮",
        "AI Agent" => "🤖",
        _ => "✨",
    }
}

impl LaunchpadToken {
    pub fn progress_pct(&self) -> f64 {
        if self.launch_mode == LaunchMode::Direct {
            return 0.0;
        }
        if self.graduated {
            return 100.0;
        }
        ((self.real_vey_reserve / self.graduation_target_vey) * 100.0).clamp(0.0, 100.0)
    }

    pub fn milestone(&self) -> &'static str {
        if self.launch_mode == LaunchMode::Direct {
            return "Direct Utility";
        }
        if self.graduated {
            return "Graduated";
        }
        let p = self.progress_pct();
        if p >= 50.0 {
            "Halfway"
        } else if p >= 25.0 {
            "Heating Up"
        } else if p >= 10.0 {
            "Seeded"
        } else {
            "New"
        }
    }

    pub fn anti_sniper_remaining_secs(&self, now_ms: u64) -> u64 {
        if self.launch_mode != LaunchMode::BondingCurve || self.graduated {
            return 0;
        }
        let end = self.created_at_ms.saturating_add(ANTI_SNIPER_WINDOW_MS);
        if now_ms >= end {
            0
        } else {
            ((end - now_ms) + 999) / 1000
        }
    }

    pub fn to_summary(&self, now_ms: u64, is_king: bool) -> TokenSummary {
        let rem = self.anti_sniper_remaining_secs(now_ms);
        TokenSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            ticker: self.ticker.clone(),
            vey_domain: self.vey_domain.clone(),
            category: self.category.clone(),
            description: self.description.clone(),
            creator: self.creator.clone(),
            logo_blob_id: self.logo_blob_id.clone(),
            logo_emoji: self.logo_emoji.clone(),
            created_at_ms: self.created_at_ms,
            anchor_hash: self.anchor_hash.clone(),
            launch_mode: self.launch_mode,
            decimals: self.decimals,
            total_supply: self.total_supply,
            mintable: self.mintable,
            max_supply: self.max_supply,
            burnable: self.burnable,
            fair_launch_verified: self.fair_launch_verified,
            current_price_vey: self.current_price_vey,
            market_cap_vey: self.market_cap_vey,
            real_vey_reserve: self.real_vey_reserve,
            graduation_target_vey: self.graduation_target_vey,
            progress_pct: self.progress_pct(),
            milestone: self.milestone().to_string(),
            graduated: self.graduated,
            lp_locked: self.lp_locked,
            volume_vey: self.volume_vey,
            trades_count: self.trades_count,
            holders_count: self.holders.len(),
            comments_count: self.comments.len(),
            anti_sniper_active: rem > 0,
            anti_sniper_remaining_secs: rem,
            is_king,
        }
    }

    pub fn create(
        id: String,
        input: CreateTokenInput,
        now_ms: u64,
    ) -> Result<Self, LaunchpadError> {
        let name = input.name.trim().to_string();
        if name.len() < 2 || name.len() > 48 {
            return Err(LaunchpadError::InvalidInput(
                "name must be between 2 and 48 characters".into(),
            ));
        }

        let ticker = input.ticker.trim().to_ascii_uppercase();
        if ticker.len() < 2
            || ticker.len() > 12
            || !ticker.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(LaunchpadError::InvalidInput(
                "ticker must be 2..=12 ASCII letters/digits".into(),
            ));
        }

        let category = normalize_category(&input.category)?;
        let description = input.description.trim().chars().take(400).collect::<String>();
        let creator = input.creator.trim().to_string();
        if !is_valid_address(&creator) {
            return Err(LaunchpadError::InvalidInput(
                "invalid creator address".into(),
            ));
        }

        let total_supply = input.total_supply.unwrap_or(DEFAULT_TOTAL_SUPPLY);
        if !total_supply.is_finite()
            || total_supply < MIN_TOTAL_SUPPLY
            || total_supply > MAX_TOTAL_SUPPLY
        {
            return Err(LaunchpadError::InvalidInput(format!(
                "total_supply must be between {MIN_TOTAL_SUPPLY} and {MAX_TOTAL_SUPPLY}"
            )));
        }

        let decimals = input.decimals.unwrap_or(6);
        if !ALLOWED_DECIMALS.contains(&decimals) {
            return Err(LaunchpadError::InvalidInput(
                "decimals must be one of 0, 2, 6, 8, 9".into(),
            ));
        }

        let mintable = input.mintable.unwrap_or(false);
        let burnable = input.burnable.unwrap_or(false);
        let max_supply = if mintable {
            if let Some(cap) = input.max_supply {
                if !cap.is_finite() || cap < total_supply || cap > MAX_TOTAL_SUPPLY {
                    return Err(LaunchpadError::InvalidInput(
                        "max_supply must be >= total_supply and <= 1e15".into(),
                    ));
                }
                Some(cap)
            } else {
                None
            }
        } else {
            None
        };

        let launch_mode = input.launch_mode.unwrap_or(LaunchMode::BondingCurve);
        let fair_launch_verified = launch_mode == LaunchMode::BondingCurve && !mintable;
        let vey_domain = format!("{}.vey", ticker.to_ascii_lowercase());
        let logo_emoji = input
            .logo_emoji
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(4).collect::<String>())
            .unwrap_or_else(|| default_emoji_for_category(&category).to_string());
        let logo_blob_id = input
            .logo_blob_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 128);

        let anchor_hash = compute_l1_birth_anchor_hex(
            &id,
            &name,
            &ticker,
            &creator,
            now_ms,
            total_supply,
            decimals,
            mintable,
            burnable,
            launch_mode,
            max_supply,
        );

        let mut holders = BTreeMap::new();
        let (
            virtual_vey_reserve,
            virtual_token_reserve,
            k_constant,
            curve_tokens_max,
            lp_tokens_reserved,
            current_price_vey,
            market_cap_vey,
        ) = match launch_mode {
            LaunchMode::BondingCurve => {
                let v0 = VIRTUAL_VEY_RESERVE_INIT;
                let t0 = total_supply;
                let k = v0 * t0;
                let price = v0 / t0;
                (
                    v0,
                    t0,
                    k,
                    total_supply * CURVE_ALLOCATION_RATIO,
                    total_supply * LP_ALLOCATION_RATIO,
                    price,
                    price * total_supply,
                )
            }
            LaunchMode::Direct => {
                holders.insert(creator.clone(), total_supply);
                (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
            }
        };

        let price_history = vec![PricePoint {
            ts_ms: now_ms,
            price_vey: current_price_vey,
            reserve_vey: 0.0,
            progress_pct: 0.0,
        }];

        let mut token = Self {
            id,
            name,
            ticker,
            vey_domain,
            category,
            description,
            creator: creator.clone(),
            logo_blob_id,
            logo_emoji,
            created_at_ms: now_ms,
            anchor_hash,
            anchor_bytes_len: ANCHOR_BYTES_LEN,
            launch_mode,
            decimals,
            initial_supply: total_supply,
            total_supply,
            mintable,
            max_supply,
            burnable,
            total_minted: 0.0,
            total_burned: 0.0,
            fair_launch_verified,
            virtual_vey_reserve,
            virtual_token_reserve,
            k_constant,
            real_vey_reserve: 0.0,
            curve_tokens_sold: 0.0,
            curve_tokens_max,
            lp_tokens_reserved,
            graduation_target_vey: GRADUATION_TARGET_VEY,
            graduated: false,
            lp_locked: false,
            creator_graduation_bonus_vey: 0.0,
            locked_lp_vey: 0.0,
            graduated_at_ms: None,
            current_price_vey,
            market_cap_vey,
            volume_vey: 0.0,
            total_fees_vey: 0.0,
            node_rewards_vey: 0.0,
            treasury_fees_vey: 0.0,
            trades_count: 0,
            holders,
            price_history,
            trades: Vec::new(),
            supply_events: Vec::new(),
            comments: Vec::new(),
        };

        if let Some(init_buy) = input.initial_buy_vey {
            if init_buy > 0.0 && launch_mode == LaunchMode::BondingCurve {
                token.buy(format!("tr_{now_ms}_init"), &creator, init_buy, now_ms)?;
            }
        }

        Ok(token)
    }

    pub fn buy(
        &mut self,
        trade_id: String,
        buyer: &str,
        vey_amount: f64,
        now_ms: u64,
    ) -> Result<TradeOutcome, LaunchpadError> {
        if self.launch_mode != LaunchMode::BondingCurve {
            return Err(LaunchpadError::NotBondingCurve);
        }
        if self.graduated {
            return Err(LaunchpadError::AlreadyGraduated);
        }
        let buyer = buyer.trim();
        if !is_valid_address(buyer) {
            return Err(LaunchpadError::InvalidInput("invalid buyer address".into()));
        }
        if !vey_amount.is_finite() || vey_amount <= 0.0 || vey_amount > 100_000.0 {
            return Err(LaunchpadError::InvalidInput(
                "vey_amount must be > 0 and <= 100,000 VEY".into(),
            ));
        }

        let fee_vey = vey_amount * PROTOCOL_FEE_RATE;
        let node_fee_vey = fee_vey * NODE_REWARD_SHARE;
        let treasury_fee_vey = fee_vey * TREASURY_SHARE;
        let vey_net = vey_amount - fee_vey;

        let new_v = self.virtual_vey_reserve + vey_net;
        let new_t = self.k_constant / new_v;
        let mut tokens_out = (self.virtual_token_reserve - new_t).max(0.0);
        let remaining_curve = (self.curve_tokens_max - self.curve_tokens_sold).max(0.0);
        if tokens_out > remaining_curve {
            tokens_out = remaining_curve;
        }
        if tokens_out <= 0.0 {
            return Err(LaunchpadError::AlreadyGraduated);
        }

        let anti_rem = self.anti_sniper_remaining_secs(now_ms);
        if anti_rem > 0 {
            let current_bal = self.holders.get(buyer).copied().unwrap_or(0.0);
            let max_tokens = self.total_supply * ANTI_SNIPER_MAX_WALLET_PCT;
            if current_bal + tokens_out > max_tokens + 1e-6 {
                return Err(LaunchpadError::AntiSniperCapExceeded {
                    max_tokens,
                    remaining_secs: anti_rem,
                });
            }
        }

        self.virtual_vey_reserve = new_v;
        self.virtual_token_reserve = (self.virtual_token_reserve - tokens_out).max(1e-9);
        self.real_vey_reserve += vey_net;
        self.curve_tokens_sold += tokens_out;
        self.volume_vey += vey_amount;
        self.total_fees_vey += fee_vey;
        self.node_rewards_vey += node_fee_vey;
        self.treasury_fees_vey += treasury_fee_vey;
        self.trades_count += 1;
        self.current_price_vey = self.virtual_vey_reserve / self.virtual_token_reserve;
        self.market_cap_vey = self.current_price_vey * self.total_supply;

        let entry = self.holders.entry(buyer.to_string()).or_insert(0.0);
        *entry += tokens_out;
        let holder_balance = *entry;

        let mut graduated_now = false;
        if self.real_vey_reserve >= self.graduation_target_vey - 1e-9
            || self.curve_tokens_sold >= self.curve_tokens_max - 1e-6
        {
            self.graduated = true;
            self.lp_locked = true;
            self.graduated_at_ms = Some(now_ms);
            self.creator_graduation_bonus_vey =
                self.real_vey_reserve * CREATOR_GRADUATION_BONUS_RATE;
            self.locked_lp_vey = self.real_vey_reserve - self.creator_graduation_bonus_vey;
            graduated_now = true;
        }

        let trade = TradeRecord {
            id: trade_id,
            side: "buy".to_string(),
            trader: buyer.to_string(),
            vey_amount,
            token_amount: tokens_out,
            fee_vey,
            node_fee_vey,
            treasury_fee_vey,
            price_vey: self.current_price_vey,
            ts_ms: now_ms,
        };
        self.trades.insert(0, trade.clone());
        self.trades.truncate(MAX_TRADES);

        self.price_history.push(PricePoint {
            ts_ms: now_ms,
            price_vey: self.current_price_vey,
            reserve_vey: self.real_vey_reserve,
            progress_pct: self.progress_pct(),
        });
        if self.price_history.len() > MAX_HISTORY_POINTS {
            let drain = self.price_history.len() - MAX_HISTORY_POINTS;
            self.price_history.drain(0..drain);
        }

        Ok(TradeOutcome {
            trade,
            graduated_now,
            progress_pct: self.progress_pct(),
            milestone: self.milestone().to_string(),
            new_price_vey: self.current_price_vey,
            new_market_cap_vey: self.market_cap_vey,
            holder_balance,
        })
    }

    pub fn sell(
        &mut self,
        trade_id: String,
        seller: &str,
        token_amount: f64,
        now_ms: u64,
    ) -> Result<TradeOutcome, LaunchpadError> {
        if self.launch_mode != LaunchMode::BondingCurve {
            return Err(LaunchpadError::NotBondingCurve);
        }
        if self.graduated {
            return Err(LaunchpadError::AlreadyGraduated);
        }
        let seller = seller.trim();
        if !is_valid_address(seller) {
            return Err(LaunchpadError::InvalidInput("invalid seller address".into()));
        }
        if !token_amount.is_finite() || token_amount <= 0.0 {
            return Err(LaunchpadError::InvalidInput(
                "token_amount must be > 0".into(),
            ));
        }

        let have = self.holders.get(seller).copied().unwrap_or(0.0);
        if token_amount > have + 1e-6 {
            return Err(LaunchpadError::InsufficientBalance {
                have,
                need: token_amount,
            });
        }
        let actual_sell = token_amount.min(have);

        let new_t = self.virtual_token_reserve + actual_sell;
        let new_v = self.k_constant / new_t;
        let vey_gross = (self.virtual_vey_reserve - new_v).clamp(0.0, self.real_vey_reserve);
        let fee_vey = vey_gross * PROTOCOL_FEE_RATE;
        let node_fee_vey = fee_vey * NODE_REWARD_SHARE;
        let treasury_fee_vey = fee_vey * TREASURY_SHARE;
        let vey_out = (vey_gross - fee_vey).max(0.0);

        self.virtual_token_reserve = new_t;
        self.virtual_vey_reserve = new_v;
        self.real_vey_reserve = (self.real_vey_reserve - vey_gross).max(0.0);
        self.curve_tokens_sold = (self.curve_tokens_sold - actual_sell).max(0.0);
        self.volume_vey += vey_gross;
        self.total_fees_vey += fee_vey;
        self.node_rewards_vey += node_fee_vey;
        self.treasury_fees_vey += treasury_fee_vey;
        self.trades_count += 1;
        self.current_price_vey = self.virtual_vey_reserve / self.virtual_token_reserve;
        self.market_cap_vey = self.current_price_vey * self.total_supply;

        let new_bal = (have - actual_sell).max(0.0);
        if new_bal <= 1e-9 {
            self.holders.remove(seller);
        } else {
            self.holders.insert(seller.to_string(), new_bal);
        }

        let trade = TradeRecord {
            id: trade_id,
            side: "sell".to_string(),
            trader: seller.to_string(),
            vey_amount: vey_out,
            token_amount: actual_sell,
            fee_vey,
            node_fee_vey,
            treasury_fee_vey,
            price_vey: self.current_price_vey,
            ts_ms: now_ms,
        };
        self.trades.insert(0, trade.clone());
        self.trades.truncate(MAX_TRADES);

        self.price_history.push(PricePoint {
            ts_ms: now_ms,
            price_vey: self.current_price_vey,
            reserve_vey: self.real_vey_reserve,
            progress_pct: self.progress_pct(),
        });
        if self.price_history.len() > MAX_HISTORY_POINTS {
            let drain = self.price_history.len() - MAX_HISTORY_POINTS;
            self.price_history.drain(0..drain);
        }

        Ok(TradeOutcome {
            trade,
            graduated_now: false,
            progress_pct: self.progress_pct(),
            milestone: self.milestone().to_string(),
            new_price_vey: self.current_price_vey,
            new_market_cap_vey: self.market_cap_vey,
            holder_balance: if new_bal <= 1e-9 { 0.0 } else { new_bal },
        })
    }

    pub fn mint(
        &mut self,
        event_id: String,
        caller: &str,
        to: &str,
        amount: f64,
        now_ms: u64,
    ) -> Result<SupplyEvent, LaunchpadError> {
        if !self.mintable {
            return Err(LaunchpadError::NotMintable);
        }
        if self.creator != caller.trim() {
            return Err(LaunchpadError::Unauthorized(
                "only the token creator may mint additional supply".into(),
            ));
        }
        let recipient = to.trim();
        if !is_valid_address(recipient) {
            return Err(LaunchpadError::InvalidInput("invalid recipient address".into()));
        }
        if !amount.is_finite() || amount <= 0.0 {
            return Err(LaunchpadError::InvalidInput("mint amount must be > 0".into()));
        }
        let attempted = self.total_supply + amount;
        if let Some(cap) = self.max_supply {
            if attempted > cap + 1e-9 {
                return Err(LaunchpadError::MaxSupplyExceeded {
                    attempted,
                    max_supply: cap,
                });
            }
        }
        if attempted > MAX_TOTAL_SUPPLY {
            return Err(LaunchpadError::MaxSupplyExceeded {
                attempted,
                max_supply: MAX_TOTAL_SUPPLY,
            });
        }

        self.total_supply = attempted;
        self.total_minted += amount;
        *self.holders.entry(recipient.to_string()).or_insert(0.0) += amount;
        self.market_cap_vey = self.current_price_vey * self.total_supply;

        let ev = SupplyEvent {
            id: event_id,
            kind: "mint".to_string(),
            actor: self.creator.clone(),
            recipient: recipient.to_string(),
            amount,
            new_total_supply: self.total_supply,
            ts_ms: now_ms,
        };
        self.supply_events.insert(0, ev.clone());
        self.supply_events.truncate(MAX_SUPPLY_EVENTS);
        Ok(ev)
    }

    pub fn burn(
        &mut self,
        event_id: String,
        holder: &str,
        amount: f64,
        now_ms: u64,
    ) -> Result<SupplyEvent, LaunchpadError> {
        if !self.burnable {
            return Err(LaunchpadError::NotBurnable);
        }
        let holder = holder.trim();
        if !is_valid_address(holder) {
            return Err(LaunchpadError::InvalidInput("invalid holder address".into()));
        }
        if !amount.is_finite() || amount <= 0.0 {
            return Err(LaunchpadError::InvalidInput("burn amount must be > 0".into()));
        }
        let have = self.holders.get(holder).copied().unwrap_or(0.0);
        if amount > have + 1e-6 {
            return Err(LaunchpadError::InsufficientBalance { have, need: amount });
        }
        let actual = amount.min(have);
        let remaining = (have - actual).max(0.0);
        if remaining <= 1e-9 {
            self.holders.remove(holder);
        } else {
            self.holders.insert(holder.to_string(), remaining);
        }

        self.total_supply = (self.total_supply - actual).max(0.0);
        self.total_burned += actual;
        self.market_cap_vey = self.current_price_vey * self.total_supply;

        let ev = SupplyEvent {
            id: event_id,
            kind: "burn".to_string(),
            actor: holder.to_string(),
            recipient: "0x0_burned".to_string(),
            amount: actual,
            new_total_supply: self.total_supply,
            ts_ms: now_ms,
        };
        self.supply_events.insert(0, ev.clone());
        self.supply_events.truncate(MAX_SUPPLY_EVENTS);
        Ok(ev)
    }

    pub fn add_comment(
        &mut self,
        comment_id: String,
        author: &str,
        text: &str,
        now_ms: u64,
    ) -> Result<CommentRecord, LaunchpadError> {
        let author = author.trim();
        if !is_valid_address(author) {
            return Err(LaunchpadError::InvalidInput("invalid author address".into()));
        }
        let clean: String = text
            .trim()
            .chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(MAX_COMMENT_LEN)
            .collect();
        if clean.is_empty() {
            return Err(LaunchpadError::InvalidInput(
                "comment text cannot be empty".into(),
            ));
        }
        let rec = CommentRecord {
            id: comment_id,
            author: author.to_string(),
            text: clean,
            ts_ms: now_ms,
        };
        self.comments.insert(0, rec.clone());
        self.comments.truncate(MAX_COMMENTS);
        Ok(rec)
    }
}

/// Identifies the current **King of the Veil** token ID: highest `progress_pct` among
/// non-graduated `BondingCurve` tokens that have real trading activity (`trades_count > 0`).
pub fn select_king_of_the_veil<'a>(
    tokens: impl IntoIterator<Item = &'a LaunchpadToken>,
) -> Option<String> {
    tokens
        .into_iter()
        .filter(|t| t.launch_mode == LaunchMode::BondingCurve && !t.graduated && t.trades_count > 0)
        .max_by(|a, b| {
            a.progress_pct()
                .partial_cmp(&b.progress_pct())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    a.volume_vey
                        .partial_cmp(&b.volume_vey)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
        })
        .map(|t| t.id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fair_input(creator: &str) -> CreateTokenInput {
        CreateTokenInput {
            name: "Quantum Cat".into(),
            ticker: "QCAT".into(),
            category: "Meme".into(),
            description: "Post-quantum fair launch meme token".into(),
            creator: creator.into(),
            logo_blob_id: None,
            logo_emoji: Some("🐱".into()),
            total_supply: None,
            decimals: None,
            mintable: Some(false),
            max_supply: None,
            burnable: Some(true),
            launch_mode: Some(LaunchMode::BondingCurve),
            initial_buy_vey: None,
        }
    }

    #[test]
    fn fair_launch_curve_math_and_60_40_fees() {
        let t0 = 1_700_000_000_000u64;
        let mut tok = LaunchpadToken::create("vtk_test1".into(), fair_input("vey1creator"), t0).unwrap();
        assert!(tok.fair_launch_verified);
        assert_eq!(tok.anchor_bytes_len, 80);
        assert_eq!(tok.anchor_hash.len(), 160);
        assert_eq!(tok.vey_domain, "qcat.vey");
        assert!((tok.total_supply - 1_000_000_000.0).abs() < 1e-6);

        // After 60s anti-sniper window, buy 100 VEY
        let out = tok.buy("tr1".into(), "vey1alice", 100.0, t0 + 61_000).unwrap();
        assert!((out.trade.fee_vey - 1.0).abs() < 1e-9);
        assert!((out.trade.node_fee_vey - 0.6).abs() < 1e-9);
        assert!((out.trade.treasury_fee_vey - 0.4).abs() < 1e-9);
        // V = 500 + 99 = 599; T = 5e11 / 599; tokens_out = 1e9 - T
        let expected_tokens = 1_000_000_000.0 - (500.0 * 1_000_000_000.0) / 599.0;
        assert!((out.trade.token_amount - expected_tokens).abs() < 1e-3);
        assert!((tok.real_vey_reserve - 99.0).abs() < 1e-9);
        assert_eq!(tok.milestone(), "New");

        // Sell half back and verify balance & fee accounting
        let sell_amt = out.trade.token_amount * 0.5;
        let s_out = tok.sell("tr2".into(), "vey1alice", sell_amt, t0 + 62_000).unwrap();
        assert!(s_out.trade.vey_amount > 0.0);
        assert!((s_out.holder_balance - sell_amt).abs() < 1e-3);

        // Over-selling rejected
        let err = tok.sell("tr3".into(), "vey1alice", sell_amt * 2.0, t0 + 63_000).unwrap_err();
        assert!(matches!(err, LaunchpadError::InsufficientBalance { .. }));
    }

    #[test]
    fn anti_sniper_60s_2pct_cap_enforced() {
        let t0 = 1_700_000_000_000u64;
        let mut tok = LaunchpadToken::create("vtk_sniper".into(), fair_input("vey1creator"), t0).unwrap();
        // Within 60s, buying 15 VEY yields > 2% of 1B (~28.8M tokens) -> rejected!
        let err = tok.buy("tr1".into(), "vey1bot", 15.0, t0 + 5_000).unwrap_err();
        assert!(matches!(err, LaunchpadError::AntiSniperCapExceeded { .. }));

        // Buying 5 VEY yields ~9.8M tokens (< 20M = 2%) -> succeeds!
        let ok = tok.buy("tr2".into(), "vey1human", 5.0, t0 + 5_000).unwrap();
        assert!(ok.trade.token_amount < 20_000_000.0);

        // After 60s, large buy succeeds!
        let ok2 = tok.buy("tr3".into(), "vey1human", 50.0, t0 + 61_000).unwrap();
        assert!(ok2.trade.token_amount > 20_000_000.0);
    }

    #[test]
    fn graduation_at_1000_vey_locks_lp_and_awards_2pct_bonus() {
        let t0 = 1_700_000_000_000u64;
        let mut tok = LaunchpadToken::create("vtk_grad".into(), fair_input("vey1creator"), t0).unwrap();
        // 1010.10102 VEY gross * 0.99 = 1000.0 VEY net -> graduates!
        let out = tok.buy("tr1".into(), "vey1whale", 1011.0, t0 + 65_000).unwrap();
        assert!(out.graduated_now);
        assert!(tok.graduated);
        assert!(tok.lp_locked);
        assert_eq!(tok.milestone(), "Graduated");
        assert!((tok.progress_pct() - 100.0).abs() < 1e-6);
        assert!((tok.creator_graduation_bonus_vey - tok.real_vey_reserve * 0.02).abs() < 1e-6);
        assert!((tok.locked_lp_vey - tok.real_vey_reserve * 0.98).abs() < 1e-6);

        // Further curve trades rejected after graduation
        let err = tok.buy("tr2".into(), "vey1late", 1.0, t0 + 70_000).unwrap_err();
        assert!(matches!(err, LaunchpadError::AlreadyGraduated));
    }

    #[test]
    fn custom_studio_direct_utility_mint_cap_and_burn() {
        let t0 = 1_700_000_000_000u64;
        let input = CreateTokenInput {
            name: "Veylon Gold".into(),
            ticker: "VGLD".into(),
            category: "Utility".into(),
            description: "Custom supply utility token with cap and burn".into(),
            creator: "vey1studio".into(),
            logo_blob_id: None,
            logo_emoji: Some("🪙".into()),
            total_supply: Some(21_000_000.0),
            decimals: Some(8),
            mintable: Some(true),
            max_supply: Some(25_000_000.0),
            burnable: Some(true),
            launch_mode: Some(LaunchMode::Direct),
            initial_buy_vey: None,
        };
        let mut tok = LaunchpadToken::create("vtk_vgld".into(), input, t0).unwrap();
        assert!(!tok.fair_launch_verified);
        assert_eq!(tok.decimals, 8);
        assert_eq!(tok.milestone(), "Direct Utility");
        assert_eq!(tok.holders.get("vey1studio").copied(), Some(21_000_000.0));

        // Direct token rejects bonding curve trades
        assert!(matches!(
            tok.buy("t1".into(), "vey1user", 10.0, t0 + 1000).unwrap_err(),
            LaunchpadError::NotBondingCurve
        ));

        // Non-creator cannot mint
        assert!(matches!(
            tok.mint("m1".into(), "vey1other", "vey1other", 1000.0, t0 + 1000).unwrap_err(),
            LaunchpadError::Unauthorized(_)
        ));

        // Creator mints within cap -> ok
        let m = tok.mint("m2".into(), "vey1studio", "vey1user", 2_000_000.0, t0 + 2000).unwrap();
        assert!((m.new_total_supply - 23_000_000.0).abs() < 1e-6);
        assert_eq!(tok.holders.get("vey1user").copied(), Some(2_000_000.0));

        // Minting past max_supply rejected
        assert!(matches!(
            tok.mint("m3".into(), "vey1studio", "vey1user", 3_000_000.0, t0 + 3000).unwrap_err(),
            LaunchpadError::MaxSupplyExceeded { .. }
        ));

        // Holder burns 500k -> supply drops
        let b = tok.burn("b1".into(), "vey1user", 500_000.0, t0 + 4000).unwrap();
        assert!((b.new_total_supply - 22_500_000.0).abs() < 1e-6);
        assert_eq!(tok.holders.get("vey1user").copied(), Some(1_500_000.0));

        // Fixed token rejects mint
        let mut fixed = LaunchpadToken::create("vtk_fix".into(), fair_input("vey1creator"), t0).unwrap();
        assert!(matches!(
            fixed.mint("m4".into(), "vey1creator", "vey1creator", 1.0, t0 + 1000).unwrap_err(),
            LaunchpadError::NotMintable
        ));
    }

    #[test]
    fn comments_and_king_of_the_veil_selection() {
        let t0 = 1_700_000_000_000u64;
        let mut a = LaunchpadToken::create("vtk_a".into(), fair_input("vey1creator"), t0).unwrap();
        let mut b = LaunchpadToken::create("vtk_b".into(), fair_input("vey1creator"), t0 + 1).unwrap();
        a.buy("t1".into(), "vey1user", 120.0, t0 + 61_000).unwrap();
        b.buy("t2".into(), "vey1user", 300.0, t0 + 61_000).unwrap();
        assert_eq!(a.milestone(), "Seeded");
        assert_eq!(b.milestone(), "Heating Up");
        assert_eq!(select_king_of_the_veil([&a, &b]).as_deref(), Some("vtk_b"));

        let c = b.add_comment("c1".into(), "vey1user", "Quantum fair launch!", t0 + 62_000).unwrap();
        assert_eq!(c.text, "Quantum fair launch!");
        assert_eq!(b.comments.len(), 1);
    }
}
