//! Build genesis.json from an allocation file (TOML) and verify total supply.
use crate::config::read_seed;
use veylon_crypto::keys::{Address, WalletKeys};
use veylon_types::*;
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
pub struct GenesisConfig {
    pub chain_id: String,
    #[serde(default)]
    pub genesis_time_ms: Option<u64>,
    #[serde(default)]
    pub params: Option<toml::Value>,
    pub reward_reserve_qvl: u64,
    pub validators: Vec<ValidatorCfg>,
    pub allocations: Vec<AllocationCfg>,
}

#[derive(Deserialize)]
pub struct ValidatorCfg {
    pub name: String,
    /// Validator seed file (the ML-DSA-65 consensus key is the wallet account key of this seed).
    #[serde(default)]
    pub key_file: Option<String>,
    /// Alternatively, the hex ML-DSA-65 public key.
    #[serde(default)]
    pub pubkey_hex: Option<String>,
    pub self_stake_qvl: u64,
    #[serde(default = "comm")]
    pub commission_bps: u64,
}
fn comm() -> u64 {
    1000
}

#[derive(Deserialize)]
pub struct AllocationCfg {
    pub category: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub address_file: Option<String>,
    pub amount_qvl: u64,
    /// If set, tokens are held in a vesting account (transparent, keyed by the address's
    /// account id) and released linearly; otherwise delivered as shielded genesis note(s).
    #[serde(default)]
    pub cliff_blocks: Option<u64>,
    #[serde(default)]
    pub duration_blocks: Option<u64>,
    /// Split a liquid allocation into N equal notes (useful for faucets).
    #[serde(default)]
    pub split: Option<u64>,
}

pub fn build(config_path: &Path) -> Result<Genesis, String> {
    let base = config_path.parent().unwrap_or(Path::new("."));
    let s = std::fs::read_to_string(config_path).map_err(|e| e.to_string())?;
    let cfg: GenesisConfig = toml::from_str(&s).map_err(|e| e.to_string())?;
    let mut params = Params::default();
    if let Some(p) = &cfg.params {
        // overlay provided keys on top of defaults
        let mut base_v = toml::Value::try_from(&params).map_err(|e| e.to_string())?;
        if let (Some(bt), Some(pt)) = (base_v.as_table_mut(), p.as_table()) {
            for (k, v) in pt {
                if !bt.contains_key(k) {
                    return Err(format!("unknown param '{k}'"));
                }
                bt.insert(k.clone(), v.clone());
            }
        }
        params = base_v.try_into().map_err(|e: toml::de::Error| e.to_string())?;
    }
    let mut validators = vec![];
    let mut summary: Vec<(String, u64)> = vec![("Staking rewards reserve".into(), cfg.reward_reserve_qvl * UNIT)];
    let mut val_total = 0;
    for v in &cfg.validators {
        let pk = match (&v.key_file, &v.pubkey_hex) {
            (Some(f), _) => WalletKeys::from_seed(read_seed(&base.join(f))?).account.public_key().to_vec(),
            (None, Some(h)) => hex::decode(h).map_err(|e| e.to_string())?,
            _ => return Err(format!("validator {}: need key_file or pubkey_hex", v.name)),
        };
        validators.push(GenesisValidator {
            name: v.name.clone(),
            account_id: veylon_crypto::keys::account_id(&pk),
            pk,
            self_stake: v.self_stake_qvl * UNIT,
            commission_bps: v.commission_bps,
        });
        val_total += v.self_stake_qvl * UNIT;
    }
    summary.push(("Genesis validators (bonded self-stake)".into(), val_total));
    let mut notes = vec![];
    let mut accounts = vec![];
    for a in &cfg.allocations {
        let addr_s = match (&a.address, &a.address_file) {
            (Some(s), _) => s.clone(),
            (None, Some(f)) => std::fs::read_to_string(base.join(f)).map_err(|e| format!("{f}: {e}"))?,
            _ => return Err(format!("allocation {}: need address or address_file", a.category)),
        };
        let addr = Address::decode(&addr_s)?;
        let amount = a.amount_qvl * UNIT;
        if a.duration_blocks.is_some() || a.cliff_blocks.is_some() {
            accounts.push(GenesisAccount {
                category: a.category.clone(),
                label: a.label.clone().unwrap_or_else(|| a.category.clone()),
                account_id: addr.account_id,
                available: 0,
                vesting: Some(Vesting {
                    total: amount,
                    start_height: 0,
                    cliff_blocks: a.cliff_blocks.unwrap_or(0),
                    duration_blocks: a.duration_blocks.unwrap_or(0),
                }),
            });
        } else {
            let n = a.split.unwrap_or(1).max(1);
            let each = amount / n;
            for i in 0..n {
                let v = if i == n - 1 { amount - each * (n - 1) } else { each };
                notes.push(veylon_wallet_core::make_genesis_note(&addr, v, &a.category, &cfg.chain_id, notes.len() as u64)?);
            }
        }
        summary.push((a.category.clone(), amount));
    }
    let g = Genesis {
        chain_id: cfg.chain_id.clone(),
        initial_protocol_version: 1,
        genesis_time_ms: cfg.genesis_time_ms.unwrap_or_else(now_ms),
        params,
        reward_reserve: cfg.reward_reserve_qvl * UNIT,
        validators,
        notes,
        accounts,
        allocation_summary: summary,
        pow: None,
    };
    g.verify_supply()?;
    Ok(g)
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}
