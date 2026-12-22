//! `veylon-node identity`: the node's permanent ML-DSA-65 key. It names the node and carries its
//! reputation. It holds no coins, and nothing here reads or writes a wallet key.

use crate::config::read_seed;
use crate::genesis_builder::now_ms;
use crate::trust::{recovery_commit, Notice, Revocation};
use clap::Subcommand;
use std::path::{Path, PathBuf};
use veylon_crypto::hash::{random32, to_hex};
use veylon_crypto::mldsa::SigningKey;

#[derive(Subcommand)]
pub enum IdentityCmd {
    /// Print the node address and whether a recovery key is registered
    Show,
    /// Create an offline recovery key; the node announces only its fingerprint
    RecoveryNew {
        #[arg(long)]
        out: PathBuf,
    },
    /// Replace the node key and keep the reputation (restart the node afterwards)
    Rotate {
        /// sign with the recovery key: use this when the old node key was stolen
        #[arg(long)]
        recovery: Option<PathBuf>,
        /// also send the notice to this node address, repeatable
        #[arg(long)]
        submit: Vec<String>,
    },
    /// Declare a node key finished, signed with the recovery key
    Revoke {
        #[arg(long)]
        recovery: PathBuf,
        /// public key to revoke (default: the key in this node folder)
        #[arg(long)]
        old_pk: Option<String>,
        #[arg(long)]
        submit: Vec<String>,
    },
    /// Copy the node key to a file (keep it private)
    Backup {
        #[arg(long)]
        out: PathBuf,
    },
    /// Put a backed-up node key into this node folder (stop the node first)
    Restore {
        #[arg(long)]
        from: PathBuf,
    },
}

fn write_secret(path: &Path, text: &str) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} exists; refusing to overwrite", path.display()));
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn key(path: &Path) -> Result<SigningKey, String> {
    Ok(SigningKey::from_seed(&read_seed(path)?))
}

fn address(k: &SigningKey) -> String {
    crate::seeds::node_link(&crate::seeds::node_address_id(&k.public_key()), None)
}

/// Keep the old key file under a new name; return nothing secret.
fn set_aside(path: &Path) -> Result<(), String> {
    if path.exists() {
        let old = path.with_file_name(format!("node_identity.key.old-{}", now_ms()));
        std::fs::rename(path, &old).map_err(|e| e.to_string())?;
        println!("previous key kept as {}", old.display());
    }
    Ok(())
}

fn publish(data: &Path, notice: &Revocation, submit: &[String]) -> Result<(), String> {
    let file = data.join("identity_revocations.json");
    let mut all: Vec<Revocation> = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    all.push(notice.clone());
    std::fs::write(&file, serde_json::to_vec_pretty(&all).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(&Notice { proof: None, revocation: Some(notice.clone()) }).map_err(|e| e.to_string())?;
    for url in submit {
        match veylon_net::request(url, "POST", "/p2p/trust/notice", Some(&body), std::time::Duration::from_secs(10)) {
            Ok((status, answer)) => println!("sent to {url}: {status} {}", String::from_utf8_lossy(&answer)),
            Err(e) => println!("could not reach {url}: {e}"),
        }
    }
    Ok(())
}

pub fn run(dir: Option<PathBuf>, cmd: IdentityCmd) -> Result<(), String> {
    let (cfg, _) = crate::pow_cli::load(dir)?;
    let data = cfg.data_dir.clone();
    let current = data.join("node_identity.key");
    let genesis = || -> Result<String, String> {
        let bytes = std::fs::read(&cfg.genesis).map_err(|e| format!("{}: {e}", cfg.genesis.display()))?;
        let g: veylon_types::Genesis = serde_json::from_slice(&bytes).map_err(|e| format!("genesis: {e}"))?;
        Ok(to_hex(&veylon_chain::PowChain::new(g)?.genesis_hash))
    };
    match cmd {
        IdentityCmd::Show => {
            println!("node address : {}", address(&key(&current)?));
            println!("recovery key : {}", if data.join("recovery.pub").exists() { "registered" } else { "none (see `identity recovery-new`)" });
        }
        IdentityCmd::RecoveryNew { out } => {
            let commit = data.join("recovery.pub");
            if commit.exists() {
                return Err("a recovery key is already registered; other nodes keep the first one they saw".into());
            }
            let seed = random32();
            write_secret(&out, &to_hex(&seed))?;
            std::fs::write(&commit, recovery_commit(&SigningKey::from_seed(&seed).public_key())).map_err(|e| e.to_string())?;
            println!("recovery key written to {}", out.display());
            println!("move it OFF this computer and keep it private; restart the node to announce its fingerprint");
        }
        IdentityCmd::Rotate { recovery, submit } => {
            let old = key(&current)?;
            let seed = random32();
            let new = SigningKey::from_seed(&seed);
            let notice = match &recovery {
                Some(r) => Revocation::by_recovery(&genesis()?, &hex::encode(old.public_key()), &key(r)?, Some(&new), now_ms()),
                None => Revocation::by_identity(&genesis()?, &old, Some(&new), now_ms()),
            };
            set_aside(&current)?;
            write_secret(&current, &to_hex(&seed))?;
            publish(&data, &notice, &submit)?;
            println!("new node address : {}", address(&new));
            println!("restart the node; the history of the old key moves to the new one");
        }
        IdentityCmd::Revoke { recovery, old_pk, submit } => {
            let old_pk = match old_pk {
                Some(p) => p,
                None => hex::encode(key(&current)?.public_key()),
            };
            let notice = Revocation::by_recovery(&genesis()?, &old_pk, &key(&recovery)?, None, now_ms());
            publish(&data, &notice, &submit)?;
            println!("revocation signed with the recovery key");
        }
        IdentityCmd::Backup { out } => {
            let seed = read_seed(&current)?;
            let body = serde_json::json!({"kind": "veylon-node-identity", "node": address(&SigningKey::from_seed(&seed)), "seed": to_hex(&seed)});
            write_secret(&out, &body.to_string())?;
            println!("node identity saved to {} (keep it private; it is not a wallet key)", out.display());
        }
        IdentityCmd::Restore { from } => {
            let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&from).map_err(|e| e.to_string())?).map_err(|e| format!("not a backup file: {e}"))?;
            if v["kind"] != "veylon-node-identity" {
                return Err("not a node identity backup".into());
            }
            let seed = veylon_crypto::hash::from_hex32(v["seed"].as_str().unwrap_or("")).map_err(|_| "damaged backup")?;
            let k = SigningKey::from_seed(&seed);
            if v["node"] != address(&k).as_str() {
                return Err("damaged backup: the key does not match the recorded address".into());
            }
            std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
            set_aside(&current)?;
            write_secret(&current, &to_hex(&seed))?;
            println!("restored {}", address(&k));
        }
    }
    Ok(())
}
