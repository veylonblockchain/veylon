//! BTC <-> VEY atomic swaps.
//!
//! Both chains lock coins under the same SHA-256 fingerprint of a 32-byte secret. The side that made the
//! secret locks first, for longer. Taking the second lock reveals the secret, which opens the first one.
//! If anything stops, each side takes its own coins back after its timeout. Nobody else holds anything.

pub mod engine;
pub mod keys;
pub mod msg;
pub mod spv;
pub mod timing;

/// The Bitcoin library this crate is built on, so that callers use the same version.
pub use bitcoin;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::opcodes::all::*;
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

/// Smallest lock accepted: below this the miner fee of the claim eats the coins.
pub const MIN_LOCK_SATS: u64 = 20_000;
/// Smallest output a claim or refund may leave.
pub const MIN_OUTPUT_SATS: u64 = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapError {
    Script(&'static str),
    Funding(&'static str),
    Fee,
    Secret,
    Key,
}

impl std::fmt::Display for SwapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwapError::Script(s) => write!(f, "swap script: {s}"),
            SwapError::Funding(s) => write!(f, "bitcoin lock: {s}"),
            SwapError::Fee => write!(f, "the fee is too high for this amount"),
            SwapError::Secret => write!(f, "the secret does not match the fingerprint"),
            SwapError::Key => write!(f, "the key does not belong to this side of the swap"),
        }
    }
}
impl std::error::Error for SwapError {}

/// The Bitcoin side of one swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtcLock {
    /// SHA-256 of the 32-byte secret (the same value as the Veylon lock).
    pub hash: [u8; 32],
    /// Who may take the coins with the secret.
    pub claim_key: PublicKey,
    /// Who gets them back after the timeout.
    pub refund_key: PublicKey,
    /// Bitcoin block height from which the refund is allowed.
    pub timeout_height: u32,
}

impl BtcLock {
    pub fn new(hash: [u8; 32], claim_key: PublicKey, refund_key: PublicKey, timeout_height: u32) -> Result<Self, SwapError> {
        if !claim_key.compressed || !refund_key.compressed {
            return Err(SwapError::Script("keys must be compressed"));
        }
        if claim_key == refund_key {
            return Err(SwapError::Script("both sides use the same key"));
        }
        // below 500,000,000 a lock time means a block height, not a date
        if timeout_height == 0 || timeout_height >= 500_000_000 {
            return Err(SwapError::Script("the timeout must be a block height"));
        }
        Ok(Self { hash, claim_key, refund_key, timeout_height })
    }

    /// The witness script:
    /// `IF SIZE 32 EQUALVERIFY SHA256 <hash> EQUALVERIFY <claim> ELSE <height> CLTV DROP <refund> ENDIF CHECKSIG`
    pub fn script(&self) -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_IF)
            .push_opcode(OP_SIZE)
            .push_int(32)
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_SHA256)
            .push_slice(self.hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_key(&self.claim_key)
            .push_opcode(OP_ELSE)
            .push_lock_time(LockTime::from_consensus(self.timeout_height))
            .push_opcode(OP_CLTV)
            .push_opcode(OP_DROP)
            .push_key(&self.refund_key)
            .push_opcode(OP_ENDIF)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    /// The address to pay from any Bitcoin wallet.
    pub fn address(&self, network: Network) -> Address {
        Address::p2wsh(&self.script(), network)
    }

    /// Find the output of `tx` that locks exactly `sats` for this swap.
    pub fn find_funding(&self, tx: &Transaction, sats: u64) -> Result<Funding, SwapError> {
        if sats < MIN_LOCK_SATS {
            return Err(SwapError::Funding("the amount is too small"));
        }
        let want = self.script().to_p2wsh();
        let mut found = tx.output.iter().enumerate().filter(|(_, o)| o.script_pubkey == want);
        let (vout, out) = found.next().ok_or(SwapError::Funding("no output pays this swap"))?;
        if out.value != Amount::from_sat(sats) {
            return Err(SwapError::Funding("the amount differs from the agreed amount"));
        }
        Ok(Funding { outpoint: OutPoint { txid: tx.compute_txid(), vout: vout as u32 }, sats })
    }

    /// Take the coins with the secret. Signed with the claim key.
    pub fn claim(&self, funding: Funding, secret: &[u8; 32], key: &SecretKey, to: &ScriptBuf, fee_sats: u64) -> Result<Transaction, SwapError> {
        if sha256::Hash::hash(secret).to_byte_array() != self.hash {
            return Err(SwapError::Secret);
        }
        self.check_key(key, &self.claim_key)?;
        let mut tx = spend_template(funding, to, fee_sats, LockTime::ZERO)?;
        let sig = self.sign(&tx, funding, key)?;
        let script = self.script();
        let mut w = Witness::new();
        w.push(sig);
        w.push(secret);
        w.push([1u8]);
        w.push(script.as_bytes());
        tx.input[0].witness = w;
        Ok(tx)
    }

    /// Take the coins back after the timeout. Signed with the refund key.
    pub fn refund(&self, funding: Funding, key: &SecretKey, to: &ScriptBuf, fee_sats: u64) -> Result<Transaction, SwapError> {
        self.check_key(key, &self.refund_key)?;
        let mut tx = spend_template(funding, to, fee_sats, LockTime::from_consensus(self.timeout_height))?;
        let sig = self.sign(&tx, funding, key)?;
        let script = self.script();
        let mut w = Witness::new();
        w.push(sig);
        w.push([0u8; 0]);
        w.push(script.as_bytes());
        tx.input[0].witness = w;
        Ok(tx)
    }

    /// The secret, read from a transaction that claimed this lock. `None` for a refund or another spend.
    pub fn secret_from(&self, spend: &Transaction, funding: OutPoint) -> Option<[u8; 32]> {
        let input = spend.input.iter().find(|i| i.previous_output == funding)?;
        let item = input.witness.nth(1)?;
        let secret: [u8; 32] = item.try_into().ok()?;
        (sha256::Hash::hash(&secret).to_byte_array() == self.hash).then_some(secret)
    }

    fn check_key(&self, key: &SecretKey, want: &PublicKey) -> Result<(), SwapError> {
        let secp = Secp256k1::signing_only();
        if key.public_key(&secp) == want.inner {
            Ok(())
        } else {
            Err(SwapError::Key)
        }
    }

    fn sign(&self, tx: &Transaction, funding: Funding, key: &SecretKey) -> Result<Vec<u8>, SwapError> {
        let secp = Secp256k1::signing_only();
        let hash = SighashCache::new(tx)
            .p2wsh_signature_hash(0, &self.script(), Amount::from_sat(funding.sats), EcdsaSighashType::All)
            .map_err(|_| SwapError::Script("cannot hash the transaction"))?;
        let sig = secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), key);
        Ok(bitcoin::ecdsa::Signature { signature: sig, sighash_type: EcdsaSighashType::All }.serialize().to_vec())
    }
}

/// The confirmed output that holds the locked coins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Funding {
    pub outpoint: OutPoint,
    pub sats: u64,
}

fn spend_template(funding: Funding, to: &ScriptBuf, fee_sats: u64, lock_time: LockTime) -> Result<Transaction, SwapError> {
    let value = funding.sats.checked_sub(fee_sats).filter(|v| *v >= MIN_OUTPUT_SATS).ok_or(SwapError::Fee)?;
    Ok(Transaction {
        version: Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: funding.outpoint,
            script_sig: ScriptBuf::new(),
            // not final, so the lock time is enforced; replaceable, so the fee can be raised
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(value), script_pubkey: to.clone() }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> (SecretKey, PublicKey) {
        let sk = SecretKey::from_slice(&[n; 32]).unwrap();
        (sk, PublicKey::new(sk.public_key(&Secp256k1::new())))
    }

    fn setup() -> (BtcLock, SecretKey, SecretKey, [u8; 32], Funding, ScriptBuf) {
        let secret = [7u8; 32];
        let (claim_sk, claim_pk) = key(1);
        let (refund_sk, refund_pk) = key(2);
        let lock = BtcLock::new(sha256::Hash::hash(&secret).to_byte_array(), claim_pk, refund_pk, 800_000).unwrap();
        let pay = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(50_000), script_pubkey: lock.script().to_p2wsh() }],
        };
        let funding = lock.find_funding(&pay, 50_000).unwrap();
        let to = ScriptBuf::new_p2wpkh(&claim_pk.wpubkey_hash().unwrap());
        (lock, claim_sk, refund_sk, secret, funding, to)
    }

    #[test]
    fn claim_reveals_the_secret() {
        let (lock, claim_sk, _, secret, funding, to) = setup();
        let tx = lock.claim(funding, &secret, &claim_sk, &to, 500).unwrap();
        assert_eq!(tx.output[0].value.to_sat(), 49_500);
        assert_eq!(lock.secret_from(&tx, funding.outpoint), Some(secret));
    }

    #[test]
    fn refund_reveals_nothing_and_waits_for_the_timeout() {
        let (lock, _, refund_sk, _, funding, to) = setup();
        let tx = lock.refund(funding, &refund_sk, &to, 500).unwrap();
        assert_eq!(tx.lock_time.to_consensus_u32(), 800_000);
        assert!(tx.input[0].sequence.enables_absolute_lock_time());
        assert_eq!(lock.secret_from(&tx, funding.outpoint), None);
    }

    #[test]
    fn hostile_inputs_are_refused() {
        let (lock, claim_sk, refund_sk, secret, funding, to) = setup();
        // wrong secret, wrong key for each path, fee that eats the coins
        assert_eq!(lock.claim(funding, &[8; 32], &claim_sk, &to, 500), Err(SwapError::Secret));
        assert_eq!(lock.claim(funding, &secret, &refund_sk, &to, 500), Err(SwapError::Key));
        assert_eq!(lock.refund(funding, &claim_sk, &to, 500), Err(SwapError::Key));
        assert_eq!(lock.claim(funding, &secret, &claim_sk, &to, 49_500), Err(SwapError::Fee));
        // a fake deposit: right script but smaller amount, or right amount to another script
        let mut pay = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(40_000), script_pubkey: lock.script().to_p2wsh() }],
        };
        assert!(lock.find_funding(&pay, 50_000).is_err());
        pay.output[0] = TxOut { value: Amount::from_sat(50_000), script_pubkey: to.clone() };
        assert!(lock.find_funding(&pay, 50_000).is_err());
    }

    #[test]
    fn one_key_for_both_sides_is_refused() {
        let (_, pk) = key(3);
        assert!(BtcLock::new([0; 32], pk, pk, 1000).is_err());
    }
}
