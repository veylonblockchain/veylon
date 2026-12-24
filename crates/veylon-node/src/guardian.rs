//! Bridge guardians (TESTNET): the signing half. A guardian process (tools/bridge/guardian.py)
//! watches the source chain, checks a deposit with its own eyes, and then asks this command to sign
//! the deposit message with the guardian's ML-DSA-65 key. The private key never leaves this file's
//! owner: it is read from a seed file and nothing but the signature is printed.
//!
//! Honest limit: a committee of guardians is set in the chain's genesis (`bridge_committees`).
//! MAINNET has none, so guardian signatures are useless there until a QIP adds a committee.
use clap::Subcommand;
use std::path::PathBuf;
use veylon_crypto::hash::{random32, to_hex};
use veylon_crypto::mldsa::SigningKey;
use veylon_types::{BridgeMessage, RelayerSig};

#[derive(Subcommand, Debug)]
pub enum GuardianCmd {
    /// Make a new guardian key (a 32-byte seed file) and print its public key (hex) for the genesis committee.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public key (hex) of a guardian key file.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign a deposit message (JSON of a BridgeMessage) for the chain CHAIN_ID; prints {"index":N,"sig":"hex"}.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        chain_id: String,
        /// this guardian's index in the genesis committee
        #[arg(long)]
        index: u16,
        #[arg(long)]
        message: PathBuf,
    },
}

pub fn run(cmd: GuardianCmd) -> Result<(), String> {
    match cmd {
        GuardianCmd::Keygen { out } => {
            if out.exists() {
                return Err(format!("{} exists: a guardian key is never overwritten", out.display()));
            }
            let seed = random32();
            std::fs::write(&out, to_hex(&seed)).map_err(|e| e.to_string())?;
            println!("{}", hex::encode(SigningKey::from_seed(&seed).public_key()));
        }
        GuardianCmd::Pubkey { key } => {
            let seed = crate::config::read_seed(&key)?;
            println!("{}", hex::encode(SigningKey::from_seed(&seed).public_key()));
        }
        GuardianCmd::Sign { key, chain_id, index, message } => {
            let seed = crate::config::read_seed(&key)?;
            let m: BridgeMessage = serde_json::from_str(&std::fs::read_to_string(&message).map_err(|e| e.to_string())?).map_err(|e| format!("--message: {e}"))?;
            let sig = SigningKey::from_seed(&seed).sign(&m.digest(&chain_id));
            println!("{}", serde_json::to_string(&RelayerSig { index, sig }).map_err(|e| e.to_string())?);
        }
    }
    Ok(())
}
