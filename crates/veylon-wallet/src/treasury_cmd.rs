//! `veylon-wallet treasury ...`: the Genesis Treasury from the command line (QIP-0028 and QIP-0029).
//! Proposals, votes and node identities are signed with this wallet's post-quantum account key.
//! `attest` is what a payment attestor runs after checking a payment with its provider.
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use veylon_crypto::hash::{from_hex32, hash, to_hex, H256};
use veylon_crypto::keys::Address;
use veylon_net::get_json;
use veylon_types::xchain::HashLock;
use veylon_types::*;
use veylon_wallet_core::Wallet;

#[derive(Subcommand)]
pub enum TreasuryCmd {
    /// Public treasury figures: balance, money in and out, proposals.
    Info,
    /// Ask the three circles to spend an exact amount to one account.
    ProposeSpend {
        #[arg(long)]
        to: String,
        /// VEY
        #[arg(long)]
        amount: String,
        #[arg(long)]
        title: String,
        /// the document that justifies it; only its hash goes on chain
        #[arg(long)]
        evidence_file: Option<PathBuf>,
        #[arg(long)]
        fee: Option<String>,
    },
    /// Ask the three circles to open card sales with named payment attestors.
    ProposeLane {
        /// repeat for each attestor (address or account id); none closes the lane
        #[arg(long)]
        attestor: Vec<String>,
        #[arg(long, default_value_t = 2)]
        quorum: u8,
        /// how many blocks the lane stays open
        #[arg(long)]
        blocks: u64,
        #[arg(long)]
        title: String,
        #[arg(long)]
        evidence_file: Option<PathBuf>,
        #[arg(long)]
        fee: Option<String>,
    },
    /// Vote on a proposal, as a holder or (with --node) as a node identity.
    Vote {
        #[arg(long)]
        id: u32,
        #[arg(long, conflicts_with = "reject")]
        approve: bool,
        #[arg(long)]
        reject: bool,
        #[arg(long)]
        node: bool,
        #[arg(long)]
        fee: Option<String>,
    },
    /// Node identity: join (locks a bond), leave, or run (answers every epoch's fragment check).
    Node {
        #[arg(value_parser = ["join", "leave", "run"])]
        action: String,
        #[arg(long)]
        fee: Option<String>,
    },
    /// Attestor: sign one confirmed payment. Writes a file; releases nothing by itself.
    Attest {
        #[arg(long)]
        buyer: String,
        #[arg(long)]
        cents: u64,
        /// "<provider>:<payment id>"
        #[arg(long)]
        payment: String,
        /// smallest amount of VEY the buyer accepts
        #[arg(long, default_value = "0")]
        min_vey: String,
        #[arg(long)]
        fee: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Send a release once enough attestors signed the same payment.
    Release { files: Vec<PathBuf> },
    /// Attestor: sign a pause (one is enough) or a restart (needs the quorum) of card sales.
    Freeze {
        #[arg(long)]
        unfreeze: bool,
        #[arg(long)]
        fee: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Send signed pause or restart files.
    SendFreeze { files: Vec<PathBuf> },
}

#[derive(Serialize, Deserialize)]
struct SignedRelease {
    buyer: String,
    currency: String,
    paid_cents: u64,
    receipt: String,
    min_vey: u64,
    fee: u64,
    attest: Attestation,
}

#[derive(Serialize, Deserialize)]
struct SignedFreeze {
    freeze: bool,
    seq: u64,
    fee: u64,
    attest: Attestation,
}

fn account_of(s: &str) -> Result<H256, String> {
    match Address::decode(s.trim()) {
        Ok(a) => Ok(a.account_id),
        Err(_) => from_hex32(s.trim()).map_err(|_| format!("'{s}' is neither an address nor an account id")),
    }
}

fn fee_of(fee: &Option<String>) -> Result<u64, String> {
    fee.as_deref().map(parse_qvl).transpose().map(|f| f.unwrap_or_else(|| Params::default().min_fee))
}

fn info(rpc: &str) -> Result<Value, String> {
    get_json(rpc, "/api/treasury")
}

fn height(rpc: &str) -> Result<u64, String> {
    get_json::<Value>(rpc, "/api/status")?["height"].as_u64().ok_or_else(|| "the node did not say its height".into())
}

fn nonce(rpc: &str, w: &Wallet) -> Result<u64, String> {
    let a: Value = get_json(rpc, &format!("/api/account/{}", to_hex(&w.current_account_id())))?;
    Ok(a["nonce"].as_u64().unwrap_or(0))
}

fn send(rpc: &str, w: &Wallet, tx: Tx) -> Result<(), String> {
    let tx = w.sign_account_tx(tx)?;
    let h = crate::submit(rpc, &tx)?;
    println!("{} submitted: {h}", tx.kind());
    crate::finish(rpc, &h, true)
}

fn evidence_of(path: &Option<PathBuf>, title: &str) -> Result<H256, String> {
    let bytes = match path {
        Some(p) => std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?,
        None => title.as_bytes().to_vec(),
    };
    Ok(hash("veylon.treasury.evidence.v1", &[&bytes]))
}

fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T, String> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))
}

fn write_json<T: Serialize>(p: &Path, v: &T) -> Result<(), String> {
    std::fs::write(p, serde_json::to_vec_pretty(v).map_err(|e| e.to_string())?).map_err(|e| format!("{}: {e}", p.display()))
}

/// Every epoch: fetch the fragment this identity was asked about and answer for it.
fn run_node(rpc: &str, w: &Wallet, fee: u64) -> Result<(), String> {
    let me = w.current_account_id();
    let mut answered = None;
    println!("answering fragment checks; Ctrl+C stops (the identity then ages out of the vote)");
    loop {
        let step = || -> Result<Option<u64>, String> {
            let i = info(rpc)?;
            let len = i["rules"]["epoch"].as_u64().ok_or("this chain has no node circle")?;
            let epoch = (height(rpc)? + 1) / len;
            if answered == Some(epoch) || i["snapshot"]["height"].as_u64().map(|h| h / len) != Some(epoch) {
                return Ok(None);
            }
            let f: Value = get_json(rpc, &format!("/api/treasury/fragment/{}", beat_fragment(&me, epoch)))?;
            let data = hex::decode(f["data"].as_str().ok_or("no fragment")?).map_err(|e| e.to_string())?;
            let answer = to_hex(&beat_answer(&me, &data));
            let tx = Tx::TreasuryNode { pk: w.account_pk()?, op: NodeOp::Beat { epoch, answer }, fee, nonce: nonce(rpc, w)?, sig: vec![] };
            send(rpc, w, tx)?;
            Ok(Some(epoch))
        };
        match step() {
            Ok(Some(epoch)) => answered = Some(epoch),
            Ok(None) => {}
            Err(e) => eprintln!("not answered yet: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

pub fn print_info(rpc: &str) -> Result<(), String> {
    println!("{}", serde_json::to_string_pretty(&info(rpc)?).map_err(|e| e.to_string())?);
    Ok(())
}

pub fn run(rpc: &str, w: &Wallet, cmd: TreasuryCmd) -> Result<(), String> {
    let chain = w.data.chain_id.clone();
    let pk = w.account_pk()?;
    match cmd {
        TreasuryCmd::Info => print_info(rpc),
        TreasuryCmd::ProposeSpend { to, amount, title, evidence_file, fee } => {
            let action = TreasuryAction::Spend { to: to_hex(&account_of(&to)?), amount: parse_qvl(&amount)? };
            let evidence = evidence_of(&evidence_file, &title)?;
            send(rpc, w, Tx::TreasuryPropose { pk, action, title, evidence, fee: fee_of(&fee)?, nonce: nonce(rpc, w)?, sig: vec![] })
        }
        TreasuryCmd::ProposeLane { attestor, quorum, blocks, title, evidence_file, fee } => {
            let attestors = attestor.iter().map(|a| account_of(a).map(|id| to_hex(&id))).collect::<Result<Vec<_>, _>>()?;
            let action = TreasuryAction::Lane { attestors, quorum, until: height(rpc)? + blocks };
            let evidence = evidence_of(&evidence_file, &title)?;
            send(rpc, w, Tx::TreasuryPropose { pk, action, title, evidence, fee: fee_of(&fee)?, nonce: nonce(rpc, w)?, sig: vec![] })
        }
        TreasuryCmd::Vote { id, approve, reject, node, fee } => {
            if approve == reject {
                return Err("say --approve or --reject".into());
            }
            send(rpc, w, Tx::TreasuryVote { pk, proposal: id, approve, node, fee: fee_of(&fee)?, nonce: nonce(rpc, w)?, sig: vec![] })
        }
        TreasuryCmd::Node { action, fee } => {
            let fee = fee_of(&fee)?;
            let op = match action.as_str() {
                "join" => NodeOp::Join,
                "leave" => NodeOp::Leave,
                _ => return run_node(rpc, w, fee),
            };
            send(rpc, w, Tx::TreasuryNode { pk, op, fee, nonce: nonce(rpc, w)?, sig: vec![] })
        }
        TreasuryCmd::Attest { buyer, cents, payment, min_vey, fee, out } => {
            if !payment.contains(':') {
                return Err("--payment is \"<provider>:<payment id>\"".into());
            }
            let buyer = account_of(&buyer)?;
            let receipt_bytes: H256 = HashLock::Sha256.digest(payment.as_bytes()).try_into().map_err(|_| "bad digest".to_string())?;
            let (min_vey, fee) = (parse_qvl(&min_vey)?, fee_of(&fee)?);
            let msg = release_msg(&chain, &buyer, "EUR", cents, &receipt_bytes, min_vey, fee);
            let attest = Attestation { pk, sig: w.account_signer()?.sign(&msg) };
            write_json(&out, &SignedRelease { buyer: to_hex(&buyer), currency: "EUR".into(), paid_cents: cents, receipt: to_hex(&receipt_bytes), min_vey, fee, attest })?;
            println!("signed: {}", out.display());
            Ok(())
        }
        TreasuryCmd::Release { files } => {
            let parts: Vec<SignedRelease> = files.iter().map(|p| read_json(p)).collect::<Result<_, _>>()?;
            let first = parts.first().ok_or("give at least one signed file")?;
            if parts.iter().any(|p| (&p.buyer, &p.currency, p.paid_cents, &p.receipt, p.min_vey, p.fee) != (&first.buyer, &first.currency, first.paid_cents, &first.receipt, first.min_vey, first.fee)) {
                return Err("the files are not about the same payment".into());
            }
            let tx = Tx::TreasuryRelease {
                buyer: from_hex32(&first.buyer).map_err(|e| e.to_string())?,
                currency: first.currency.clone(),
                paid_cents: first.paid_cents,
                receipt: from_hex32(&first.receipt).map_err(|e| e.to_string())?,
                min_vey: first.min_vey,
                fee: first.fee,
                attest: parts.iter().map(|p| p.attest.clone()).collect(),
            };
            let h = crate::submit(rpc, &tx)?;
            println!("treasury_release submitted: {h}");
            crate::finish(rpc, &h, true)
        }
        TreasuryCmd::Freeze { unfreeze, fee, out } => {
            let seq = info(rpc)?["card"]["freeze_seq"].as_u64().ok_or("no card lane on this chain")?;
            let (freeze, fee) = (!unfreeze, fee_of(&fee)?);
            let attest = Attestation { pk, sig: w.account_signer()?.sign(&freeze_msg(&chain, freeze, seq, fee)) };
            write_json(&out, &SignedFreeze { freeze, seq, fee, attest })?;
            println!("signed: {}", out.display());
            Ok(())
        }
        TreasuryCmd::SendFreeze { files } => {
            let parts: Vec<SignedFreeze> = files.iter().map(|p| read_json(p)).collect::<Result<_, _>>()?;
            let first = parts.first().ok_or("give at least one signed file")?;
            if parts.iter().any(|p| (p.freeze, p.seq, p.fee) != (first.freeze, first.seq, first.fee)) {
                return Err("the files are not about the same request".into());
            }
            let tx = Tx::TreasuryFreeze { freeze: first.freeze, seq: first.seq, fee: first.fee, attest: parts.iter().map(|p| p.attest.clone()).collect() };
            let h = crate::submit(rpc, &tx)?;
            println!("treasury_freeze submitted: {h}");
            crate::finish(rpc, &h, true)
        }
    }
}
