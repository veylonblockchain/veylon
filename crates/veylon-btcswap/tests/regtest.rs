//! The Bitcoin side against a real Bitcoin Core on a private test chain (regtest).
//! Run: BITCOIN_BIN=<folder with bitcoind> cargo test -p veylon-btcswap --release --test regtest -- --ignored --nocapture

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{Network, PublicKey, ScriptBuf, Transaction, Witness};
use serde_json::Value;
use veylon_btcswap::{BtcLock, Funding};

struct Core {
    bin: PathBuf,
    dir: PathBuf,
    port: u16,
    child: Child,
}

impl Core {
    fn start() -> Core {
        let bin = PathBuf::from(std::env::var("BITCOIN_BIN").expect("set BITCOIN_BIN"));
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("regtest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let port = 18_747;
        let child = Command::new(bin.join("bitcoind"))
            .args(["-regtest", "-server=1", "-listen=0", "-fallbackfee=0.0001", "-txindex=1"])
            .arg(format!("-datadir={}", dir.display()))
            .arg(format!("-rpcport={port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start bitcoind");
        let core = Core { bin, dir, port, child };
        // bitcoin-cli gives up at once when the login cookie is not written yet
        let cookie = core.dir.join("regtest").join(".cookie");
        for _ in 0..600 {
            if cookie.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        core.cli(&["createwallet", "w"]);
        core.mine(101);
        core
    }

    fn cli(&self, args: &[&str]) -> Value {
        let out = Command::new(self.bin.join("bitcoin-cli"))
            .args(["-regtest", "-rpcwait", "-rpcwaittimeout=60"])
            .arg(format!("-datadir={}", self.dir.display()))
            .arg(format!("-rpcport={}", self.port))
            .args(args)
            .output()
            .expect("run bitcoin-cli");
        assert!(out.status.success(), "bitcoin-cli {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    }

    fn address(&self) -> String {
        self.cli(&["getnewaddress"]).as_str().unwrap().to_string()
    }

    fn mine(&self, n: u32) {
        let to = self.address();
        self.cli(&["generatetoaddress", &n.to_string(), &to]);
    }

    fn height(&self) -> u32 {
        self.cli(&["getblockcount"]).as_u64().unwrap() as u32
    }

    /// Pay the swap address from the node's wallet, as any Bitcoin wallet would, and confirm it.
    fn fund(&self, lock: &BtcLock, sats: u64) -> Funding {
        let amount = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
        let txid = self.cli(&["sendtoaddress", &lock.address(Network::Regtest).to_string(), &amount]);
        self.mine(3);
        let raw = self.cli(&["getrawtransaction", txid.as_str().unwrap()]);
        let tx: Transaction = deserialize_hex(raw.as_str().unwrap()).unwrap();
        lock.find_funding(&tx, sats).unwrap()
    }

    /// `Ok(virtual size)` when the node would accept the transaction, else its reason.
    fn test_accept(&self, tx: &Transaction) -> Result<u64, String> {
        let r = self.cli(&["testmempoolaccept", &format!("[\"{}\"]", serialize_hex(tx))]);
        let r = &r[0];
        if r["allowed"].as_bool() == Some(true) {
            Ok(r["vsize"].as_u64().unwrap())
        } else {
            Err(r["reject-reason"].as_str().unwrap_or("?").to_string())
        }
    }

    fn send(&self, tx: &Transaction) {
        self.cli(&["sendrawtransaction", &serialize_hex(tx)]);
        self.mine(1);
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = Command::new(self.bin.join("bitcoin-cli"))
            .args(["-regtest"])
            .arg(format!("-datadir={}", self.dir.display()))
            .arg(format!("-rpcport={}", self.port))
            .arg("stop")
            .output();
        let _ = self.child.wait();
    }
}

fn key(n: u8) -> (SecretKey, PublicKey) {
    let sk = SecretKey::from_slice(&[n; 32]).unwrap();
    (sk, PublicKey::new(sk.public_key(&Secp256k1::new())))
}

#[test]
#[ignore = "needs a local Bitcoin Core"]
fn swap_lock_on_real_bitcoin_core() {
    let t = Instant::now();
    let core = Core::start();
    let (claim_sk, claim_pk) = key(1);
    let (refund_sk, refund_pk) = key(2);
    let (thief_sk, thief_pk) = key(3);
    let secret = [0x5a; 32];
    let hash = sha256::Hash::hash(&secret).to_byte_array();
    let to = ScriptBuf::new_p2wpkh(&claim_pk.wpubkey_hash().unwrap());
    let back = ScriptBuf::new_p2wpkh(&refund_pk.wpubkey_hash().unwrap());
    let sats = 100_000;
    let fee = 1_000;

    // 1. claim with the secret
    let lock = BtcLock::new(hash, claim_pk, refund_pk, core.height() + 144).unwrap();
    let funding = core.fund(&lock, sats);
    let claim = lock.claim(funding, &secret, &claim_sk, &to, fee).unwrap();

    // hostile: a wrong secret put into a signed claim
    let mut forged = claim.clone();
    let mut w: Vec<Vec<u8>> = forged.input[0].witness.to_vec();
    w[1] = vec![0x11; 32];
    forged.input[0].witness = Witness::from_slice(&w);
    let r = core.test_accept(&forged).unwrap_err();
    println!("wrong secret refused: {r}");

    // hostile: a stolen-key attempt (a third key signs the claim and the refund path)
    let thief_lock = BtcLock::new(hash, thief_pk, refund_pk, lock.timeout_height).unwrap();
    let mut stolen = thief_lock.claim(funding, &secret, &thief_sk, &to, fee).unwrap();
    let mut w: Vec<Vec<u8>> = stolen.input[0].witness.to_vec();
    w[3] = lock.script().into_bytes();
    stolen.input[0].witness = Witness::from_slice(&w);
    let r = core.test_accept(&stolen).unwrap_err();
    println!("another key refused: {r}");

    // hostile: refund before the timeout
    let early = lock.refund(funding, &refund_sk, &back, fee).unwrap();
    let r = core.test_accept(&early).unwrap_err();
    assert!(r.contains("non-final"), "{r}");
    println!("refund before timeout refused: {r}");

    let claim_vsize = core.test_accept(&claim).unwrap();
    core.send(&claim);
    let seen = core.cli(&["getrawtransaction", &claim.compute_txid().to_string()]);
    let seen: Transaction = deserialize_hex(seen.as_str().unwrap()).unwrap();
    assert_eq!(lock.secret_from(&seen, funding.outpoint), Some(secret));
    println!("claim accepted: {claim_vsize} vB, secret read back from the chain");

    // hostile: double spend after the claim, even after the timeout
    core.mine(150);
    let r = core.test_accept(&early).unwrap_err();
    println!("double spend refused: {r}");

    // 2. timeout: nobody uses the secret, the sender takes the coins back
    let lock = BtcLock::new(hash, claim_pk, refund_pk, core.height() + 20).unwrap();
    let funding = core.fund(&lock, sats);
    let refund = lock.refund(funding, &refund_sk, &back, fee).unwrap();
    // the last block before the timeout is still too early
    core.mine(lock.timeout_height - core.height() - 1);
    let r = core.test_accept(&refund).unwrap_err();
    assert!(r.contains("non-final"), "{r}");
    core.mine(1);
    let refund_vsize = core.test_accept(&refund).unwrap();
    core.send(&refund);
    println!("refund accepted from block {}: {refund_vsize} vB", lock.timeout_height);
    println!("total {:.1} s", t.elapsed().as_secs_f64());
}
