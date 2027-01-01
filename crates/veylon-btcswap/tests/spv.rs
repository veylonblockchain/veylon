//! The payment proof without a Bitcoin node: it must agree with the real Bitcoin chain and refuse
//! invented data. `data/mainnet-headers.json` holds real mainnet headers around a difficulty change.

use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{absolute::LockTime, Amount, BlockHash, CompactTarget, Network, PublicKey, Transaction, TxMerkleNode, TxOut, Txid};
use veylon_btcswap::spv::{Checkpoint, Headers, SpvError};
use veylon_btcswap::BtcLock;

#[derive(serde::Deserialize)]
struct Fixture {
    boundary: u32,
    checkpoint: Checkpoint,
    headers: Vec<String>,
    txid: String,
    tx_height: u32,
    merkle: Vec<String>,
    pos: u32,
}

impl Fixture {
    fn txid(&self) -> Txid {
        self.txid.parse().unwrap()
    }
    fn path(&self) -> Vec<TxMerkleNode> {
        self.merkle.iter().map(|h| h.parse().unwrap()).collect()
    }
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("data/mainnet-headers.json")).unwrap()
}

#[test]
fn real_mainnet_blocks_across_a_difficulty_change_are_accepted() {
    let f = fixture();
    let mut chain = Headers::new(Network::Bitcoin, &f.checkpoint).unwrap();
    let tip = chain.connect(f.checkpoint.height + 1, &f.headers).unwrap();
    assert_eq!(tip, f.boundary + 7);
    let before = chain.header(f.boundary - 1).unwrap().bits;
    let after = chain.header(f.boundary).unwrap().bits;
    assert_ne!(before, after, "the sample must include a real difficulty change");
    let conf = chain.confirmations(f.txid(), f.tx_height, &f.path(), f.pos).unwrap();
    assert_eq!(conf, tip - f.tx_height + 1);
    println!("mainnet: {} real headers accepted, difficulty changed at {}, payment proven with {conf} confirmations", f.headers.len(), f.boundary);
}

#[test]
fn invented_mainnet_data_is_refused() {
    let f = fixture();
    let fresh = || Headers::new(Network::Bitcoin, &f.checkpoint).unwrap();
    let from = f.checkpoint.height + 1;

    // a changed byte in a real header: the proof of work no longer holds
    let mut bad = f.headers.clone();
    let mut bytes = hex::decode(&bad[2]).unwrap();
    bytes[40] ^= 1; // inside the Merkle root
    bad[2] = hex::encode(bytes);
    let mut c = fresh();
    assert!(matches!(c.connect(from, &bad), Err(SpvError::Work | SpvError::Link)));
    assert_eq!(c.tip_height(), f.checkpoint.height, "nothing may be kept from a bad batch");

    // an easy block mined at home: wrong difficulty
    let prev = fresh().header(f.checkpoint.height).unwrap().block_hash();
    let easy = mine(prev, TxMerkleNode::all_zeros(), 2_000_000_000, 0x207f_ffff);
    assert_eq!(fresh().connect(from, &[serialize_hex(&easy)]), Err(SpvError::Difficulty));

    // the right difficulty claimed but no work done
    let real_bits = fresh().header(f.checkpoint.height).unwrap().bits;
    let lazy = Header { bits: real_bits, ..easy };
    assert_eq!(fresh().connect(from, &[serialize_hex(&lazy)]), Err(SpvError::Work));

    // a skipped block
    assert_eq!(fresh().connect(from, &f.headers[1..]), Err(SpvError::Link));
    assert_eq!(fresh().connect(from + 1, &f.headers), Err(SpvError::Link));

    // a payment that is not in that block, a changed path, a wrong position
    let mut c = fresh();
    c.connect(from, &f.headers).unwrap();
    let other = Txid::from_byte_array([5; 32]);
    let (txid, path) = (f.txid(), f.path());
    assert_eq!(c.confirmations(other, f.tx_height, &path, f.pos), Err(SpvError::Proof));
    assert_eq!(c.confirmations(txid, f.tx_height - 1, &path, f.pos), Err(SpvError::Proof));
    assert_eq!(c.confirmations(txid, f.tx_height, &path, f.pos ^ 1), Err(SpvError::Proof));
    assert_eq!(c.confirmations(txid, f.tx_height, &path[1..], f.pos), Err(SpvError::Proof));
    assert_eq!(c.confirmations(txid, c.tip_height() + 1, &path, f.pos), Err(SpvError::Unknown));
    println!("mainnet: changed, easy, unworked and skipped headers refused; 4 false payment proofs refused");
}

fn mine(prev: BlockHash, root: TxMerkleNode, time: u32, bits: u32) -> Header {
    let mut h = Header { version: BlockVersion::TWO, prev_blockhash: prev, merkle_root: root, time, bits: CompactTarget::from_consensus(bits), nonce: 0 };
    if bits == 0x207f_ffff {
        while h.validate_pow(h.target()).is_err() {
            h.nonce += 1;
        }
    }
    h
}

fn regtest_blocks(prev: BlockHash, time: u32, roots: &[TxMerkleNode]) -> (Vec<String>, BlockHash) {
    let mut prev = prev;
    let mut out = Vec::new();
    for (i, root) in roots.iter().enumerate() {
        let h = mine(prev, *root, time + i as u32 + 1, 0x207f_ffff);
        prev = h.block_hash();
        out.push(serialize_hex(&h));
    }
    (out, prev)
}

#[test]
fn a_swap_payment_counts_only_with_the_exact_amount_and_the_heavier_chain() {
    let start = mine(BlockHash::all_zeros(), TxMerkleNode::all_zeros(), 1_000, 0x207f_ffff);
    let checkpoint = Checkpoint { height: 100, header: serialize_hex(&start), period_start_time: 0 };
    let mut chain = Headers::new(Network::Regtest, &checkpoint).unwrap();

    let secp = Secp256k1::new();
    let key = |n: u8| PublicKey::new(SecretKey::from_slice(&[n; 32]).unwrap().public_key(&secp));
    let lock = BtcLock::new([3; 32], key(1), key(2), 500).unwrap();
    let pay = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![TxOut { value: Amount::from_sat(70_000), script_pubkey: lock.script().to_p2wsh() }],
    };
    let in_block = TxMerkleNode::from_raw_hash(pay.compute_txid().to_raw_hash());
    let other = TxMerkleNode::all_zeros();

    let (blocks, _) = regtest_blocks(start.block_hash(), 1_000, &[in_block, other, other]);
    chain.connect(101, &blocks).unwrap();
    let (funding, conf) = chain.payment(&lock, 70_000, &pay, 101, &[], 0).unwrap();
    assert_eq!((funding.sats, conf), (70_000, 3));
    assert!(matches!(chain.payment(&lock, 80_000, &pay, 101, &[], 0), Err(SpvError::Payment(_))), "wrong amount");
    assert_eq!(chain.payment(&lock, 70_000, &pay, 102, &[], 0), Err(SpvError::Proof), "not in that block");

    // a shorter branch without the payment does not replace the chain
    let (short, _) = regtest_blocks(start.block_hash(), 2_000, &[other, other]);
    assert_eq!(chain.connect(101, &short), Err(SpvError::LessWork));
    // the same blocks again change nothing
    assert_eq!(chain.connect(101, &blocks[..2]), Ok(103));
    // a longer one does (a real reorganisation): the payment is gone and no longer counts
    let (long, _) = regtest_blocks(start.block_hash(), 3_000, &[other, other, other, other]);
    assert_eq!(chain.connect(101, &long), Ok(104));
    assert_eq!(chain.payment(&lock, 70_000, &pay, 101, &[], 0), Err(SpvError::Proof), "reorganised away");
}
