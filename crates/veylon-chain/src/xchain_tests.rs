//! T9 testnet EVM + B1/B2/B3 testnet bridge / HTLC end-to-end tests on a mined devnet chain.
//! Run with --nocapture to see the measured numbers (lines starting with "METRICS").
use super::*;
use std::time::Instant;
use veylon_crypto::keys::Address;
use veylon_crypto::mldsa::SigningKey;
use veylon_wallet_core::Wallet;

fn pp_base() -> PowParams {
    PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [2, 2], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_reorg_depth: 20, max_future_ms: 3_600_000, ..PowParams::mainnet_default() }
}
fn relayers(tag: u8, n: usize) -> Vec<SigningKey> {
    (0..n).map(|i| SigningKey::from_seed(&[tag + i as u8; 32])).collect()
}
fn pp_x(eth: &[SigningKey], sol: &[SigningKey]) -> PowParams {
    let hexes = |v: &[SigningKey]| v.iter().map(|k| hex::encode(k.public_key())).collect::<Vec<_>>();
    PowParams {
        evm_enabled: true,
        bridges_enabled: true,
        bridge_committees: vec![
            veylon_pow::BridgeCommitteeParams { chain: "ethereum".into(), source_network: "sepolia".into(), threshold: 2, members_pk_hex: hexes(eth), forced_exit_blocks: 3 },
            veylon_pow::BridgeCommitteeParams { chain: "solana".into(), source_network: "solana-devnet".into(), threshold: 3, members_pk_hex: hexes(sol), forced_exit_blocks: 3 },
        ],
        ..pp_base()
    }
}

struct T {
    c: PowChain,
    now: u64,
    miner: Wallet,
}
impl T {
    fn new(chain_id: &str, p: PowParams) -> T {
        T { c: PowChain::new(pow_genesis(chain_id, 1_000_000, p)).unwrap(), now: 1_000_000, miner: Wallet::generate() }
    }
    /// Mine one block containing exactly \`txs\` (all must be valid); returns ms spent applying it.
    fn mine(&mut self, txs: &[Tx]) -> f64 {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let a = Address::decode(&self.miner.address().unwrap()).unwrap();
        let t = self.c.template(&[(a, 1)], algo, txs, self.now, 0).unwrap();
        assert_eq!(t.txs.len(), txs.len() + 1, "every tx must be included");
        let b = solve(&self.c.pp, t, 0, 1_000_000).unwrap();
        let t0 = Instant::now();
        assert_eq!(self.c.add_block(b, self.now, true).unwrap(), Added::Tip);
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        self.c.state.check_supply().expect("invariant_ok");
        ms
    }
    fn fund(&mut self, w: &Wallet, amount: u64) -> H256 {
        // test fixture: move VEY from the unmined reserve to the account (supply-neutral)
        let id = w.current_account_id();
        self.c.state.reward_reserve -= amount;
        self.c.state.accounts.entry(id).or_default().available += amount;
        self.c.state.check_supply().unwrap();
        id
    }
    fn nonce(&self, w: &Wallet) -> u64 {
        self.c.state.accounts.get(&w.current_account_id()).map(|a| a.nonce).unwrap_or(0)
    }
    fn fee(&self) -> u64 {
        self.c.state.params.min_fee
    }
}
fn wallet_for(t: &T) -> Wallet {
    let mut w = Wallet::generate();
    w.ingest_genesis(&t.c.genesis).unwrap();
    w
}

// ------------------------------------------------------------- tiny EVM assembler (tests)
enum I {
    Op(Vec<u8>),
    Label(&'static str),
    Jump(&'static str),
}
fn asm(items: &[I]) -> Vec<u8> {
    let mut pos = std::collections::HashMap::new();
    let mut n = 0usize;
    for i in items {
        match i {
            I::Op(b) => n += b.len(),
            I::Label(l) => {
                pos.insert(*l, n);
                n += 1;
            }
            I::Jump(_) => n += 3,
        }
    }
    let mut out = vec![];
    for i in items {
        match i {
            I::Op(b) => out.extend_from_slice(b),
            I::Label(_) => out.push(0x5b),
            I::Jump(l) => {
                let p = pos[l] as u16;
                out.push(0x61);
                out.extend_from_slice(&p.to_be_bytes());
            }
        }
    }
    out
}
fn sel(s: &str) -> [u8; 4] {
    let h = veylon_evm::keccak256(s.as_bytes());
    [h[0], h[1], h[2], h[3]]
}
fn op(b: &[u8]) -> I {
    I::Op(b.to_vec())
}
fn push4(s: &str) -> I {
    let mut v = vec![0x63];
    v.extend_from_slice(&sel(s));
    I::Op(v)
}
fn push32(b: &[u8; 32]) -> I {
    let mut v = vec![0x7f];
    v.extend_from_slice(b);
    I::Op(v)
}
/// dispatcher: SEL = calldata[0..4]; jumps to label for each selector, else REVERT
fn dispatch(cases: &[(&str, &'static str)]) -> Vec<I> {
    let mut v = vec![op(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c])];
    for (s, l) in cases {
        v.push(op(&[0x80]));
        v.push(push4(s));
        v.push(op(&[0x14]));
        v.push(I::Jump(l));
        v.push(op(&[0x57]));
    }
    v.push(op(&[0x60, 0x00, 0x80, 0xfd]));
    v
}
const RET_WORD: [u8; 8] = [0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]; // MSTORE(0,x) RETURN(0,32)
/// init code: CODECOPY runtime to memory and RETURN it
fn initcode(runtime: &[u8]) -> Vec<u8> {
    let l = (runtime.len() as u16).to_be_bytes();
    let mut c = vec![0x61, l[0], l[1], 0x60, 0x0e, 0x60, 0x00, 0x39, 0x61, l[0], l[1], 0x60, 0x00, 0xf3];
    c.extend_from_slice(runtime);
    c
}
/// Contract 1: storage counter + pure arithmetic. increment() -> ++slot0; add(a,b) -> a+b; get() -> slot0
fn counter() -> Vec<u8> {
    let mut v = dispatch(&[("increment()", "inc"), ("add(uint256,uint256)", "add"), ("get()", "get")]);
    v.push(I::Label("inc"));
    v.push(op(&[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x80, 0x60, 0x00, 0x55]));
    v.push(op(&RET_WORD));
    v.push(I::Label("add"));
    v.push(op(&[0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x01]));
    v.push(op(&RET_WORD));
    v.push(I::Label("get"));
    v.push(op(&[0x60, 0x00, 0x54]));
    v.push(op(&RET_WORD));
    asm(&v)
}
/// Contract 2: ERC-20-like balances (slot = holder address): mint(uint256), transfer(address,uint256)
/// with balance check (REVERT) and a Transfer(address,address,uint256) event, balanceOf(address).
fn token() -> Vec<u8> {
    let topic = veylon_evm::keccak256(b"Transfer(address,address,uint256)").0;
    let mut v = dispatch(&[("mint(uint256)", "mint"), ("transfer(address,uint256)", "tr"), ("balanceOf(address)", "bal")]);
    v.push(I::Label("mint"));
    v.push(op(&[0x33, 0x54, 0x60, 0x04, 0x35, 0x01, 0x33, 0x55, 0x00]));
    v.push(I::Label("tr"));
    // [amt] [amt,b] [amt,b,amt,b] LT(b<amt) -> fail
    v.push(op(&[0x60, 0x24, 0x35, 0x33, 0x54, 0x81, 0x81, 0x10]));
    v.push(I::Jump("fail"));
    v.push(op(&[0x57]));
    // b-amt -> bal[caller]; bal[to] += amt
    v.push(op(&[0x81, 0x90, 0x03, 0x33, 0x55, 0x60, 0x04, 0x35, 0x54, 0x01, 0x60, 0x04, 0x35, 0x55]));
    // LOG3(0, 32, topic, caller, to) with data = amt
    v.push(op(&[0x60, 0x24, 0x35, 0x60, 0x00, 0x52, 0x60, 0x04, 0x35, 0x33]));
    v.push(push32(&topic));
    v.push(op(&[0x60, 0x20, 0x60, 0x00, 0xa3, 0x00]));
    v.push(I::Label("fail"));
    v.push(op(&[0x60, 0x00, 0x80, 0xfd]));
    v.push(I::Label("bal"));
    v.push(op(&[0x60, 0x04, 0x35, 0x54]));
    v.push(op(&RET_WORD));
    asm(&v)
}
/// Contract 3: event logger: log(uint256) -> LOG2(Logged(address,uint256), caller) data = x; ++slot0;
/// count() -> slot0
fn logger() -> Vec<u8> {
    let topic = veylon_evm::keccak256(b"Logged(address,uint256)").0;
    let mut v = dispatch(&[("log(uint256)", "log"), ("count()", "cnt")]);
    v.push(I::Label("log"));
    v.push(op(&[0x60, 0x04, 0x35, 0x60, 0x00, 0x52, 0x33]));
    v.push(push32(&topic));
    v.push(op(&[0x60, 0x20, 0x60, 0x00, 0xa2]));
    v.push(op(&[0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00]));
    v.push(I::Label("cnt"));
    v.push(op(&[0x60, 0x00, 0x54]));
    v.push(op(&RET_WORD));
    asm(&v)
}
fn word(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}
fn addr_word(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}
fn cd(s: &str, args: &[[u8; 32]]) -> Vec<u8> {
    let mut v = sel(s).to_vec();
    for a in args {
        v.extend_from_slice(a);
    }
    v
}
fn u64_out(o: &[u8]) -> u64 {
    assert_eq!(o.len(), 32);
    u64::from_be_bytes(o[24..].try_into().unwrap())
}

fn evm_deploy(t: &T, w: &Wallet, code: &[u8], gas: u64, nonce: u64) -> Tx {
    let tx = Tx::EvmDeploy { from_pk: w.account_pk().unwrap(), bytecode: initcode(code), gas_limit: gas, value: 0, fee: t.fee().max(gas * EVM_GAS_PRICE_VEILS), nonce, sig: vec![] };
    w.sign_account_tx(tx).unwrap()
}
fn evm_call(t: &T, w: &Wallet, to: &[u8; 20], data: Vec<u8>, gas: u64, nonce: u64) -> Tx {
    let tx = Tx::EvmCall { from_pk: w.account_pk().unwrap(), to: to.to_vec(), calldata: data, gas_limit: gas, value: 0, fee: t.fee().max(gas * EVM_GAS_PRICE_VEILS), nonce, sig: vec![] };
    w.sign_account_tx(tx).unwrap()
}
fn hex20(s: &str) -> [u8; 20] {
    hex::decode(s.trim_start_matches("0x")).unwrap().try_into().unwrap()
}
/// validate + execute one tx against the tip state (ML-DSA-65 verify + EVM run), in ms
fn exec_ms(t: &T, tx: &Tx) -> f64 {
    let t0 = Instant::now();
    t.c.check_tx(tx, &[]).unwrap();
    t0.elapsed().as_secs_f64() * 1e3
}

#[test]
fn t9_testnet_evm_three_contracts_end_to_end() {
    let mut t = T::new("veylon-devnet-evm", PowParams { evm_enabled: true, ..pp_base() });
    let alice = wallet_for(&t);
    let bob = wallet_for(&t);
    t.mine(&[]);
    t.fund(&alice, 100 * UNIT);
    let gas = 1_000_000;
    let codes = [("counter", counter()), ("erc20_like", token()), ("logger", logger())];
    let state0 = t.c.state.evm_state_bytes();
    let mut addrs = vec![];
    let mut metrics = vec![];
    for (i, (name, code)) in codes.iter().enumerate() {
        let tx = evm_deploy(&t, &alice, code, gas, i as u64);
        let ms = exec_ms(&t, &tx);
        let before = t.c.state.evm_state_bytes();
        t.mine(std::slice::from_ref(&tx));
        let r = t.c.state.evm_receipts[&tx.hash()].clone();
        assert_eq!(r.status, 1, "{name} deploy");
        let a = hex20(r.contract_address.as_deref().unwrap());
        assert_eq!(t.c.state.evm.accounts[&a].code, *code, "{name}: runtime code stored on chain");
        metrics.push(serde_json::json!({"step": format!("deploy {name}"), "runtime_bytes": code.len(), "gas_used": r.gas_used, "exec_ms": ms, "state_growth_bytes": t.c.state.evm_state_bytes() - before, "fee_veils": r.fee}));
        addrs.push(a);
    }
    let (counter_a, token_a, logger_a) = (addrs[0], addrs[1], addrs[2]);
    let bob_evm = evm_address(&bob.current_account_id());
    let alice_evm = evm_address(&alice.current_account_id());
    let calls: Vec<(&str, [u8; 20], Vec<u8>)> = vec![
        ("counter.increment()", counter_a, cd("increment()", &[])),
        ("counter.increment()", counter_a, cd("increment()", &[])),
        ("token.mint(1000)", token_a, cd("mint(uint256)", &[word(1000)])),
        ("token.transfer(bob,250)", token_a, cd("transfer(address,uint256)", &[addr_word(&bob_evm), word(250)])),
        ("logger.log(42)", logger_a, cd("log(uint256)", &[word(42)])),
    ];
    let mut n = 3u64;
    for (name, to, data) in calls {
        let tx = evm_call(&t, &alice, &to, data, gas, n);
        n += 1;
        let ms = exec_ms(&t, &tx);
        let before = t.c.state.evm_state_bytes();
        t.mine(std::slice::from_ref(&tx));
        let r = t.c.state.evm_receipts[&tx.hash()].clone();
        assert_eq!(r.status, 1, "{name}");
        metrics.push(serde_json::json!({"step": name, "gas_used": r.gas_used, "exec_ms": ms, "state_growth_bytes": t.c.state.evm_state_bytes() as i64 - before as i64, "logs": r.logs.len()}));
    }
    // a reverting call (transfer more than the balance) is included: fee charged, no state change
    let bad = evm_call(&t, &alice, &token_a, cd("transfer(address,uint256)", &[addr_word(&bob_evm), word(1_000_000)]), gas, n);
    t.mine(std::slice::from_ref(&bad));
    let rb = &t.c.state.evm_receipts[&bad.hash()];
    assert_eq!((rb.status, rb.status_detail.as_str()), (0, "revert"));
    // eth_call (read-only)
    let call = |to: [u8; 20], d: Vec<u8>| t.c.state.evm_view_call(alice_evm, to, d, 100_000).unwrap();
    assert_eq!(u64_out(&call(counter_a, cd("get()", &[])).output), 2);
    assert_eq!(u64_out(&call(counter_a, cd("add(uint256,uint256)", &[word(2), word(3)])).output), 5);
    assert_eq!(u64_out(&call(token_a, cd("balanceOf(address)", &[addr_word(&alice_evm)])).output), 750);
    assert_eq!(u64_out(&call(token_a, cd("balanceOf(address)", &[addr_word(&bob_evm)])).output), 250);
    assert_eq!(u64_out(&call(logger_a, cd("count()", &[])).output), 1);
    let t0 = Instant::now();
    let v = call(token_a, cd("balanceOf(address)", &[addr_word(&bob_evm)]));
    let view_ms = t0.elapsed().as_secs_f64() * 1e3;
    // eth_getLogs
    let logs = t.c.state.evm_logs(0, t.c.height(), None, None);
    assert_eq!(logs.len(), 2);
    let tr = t.c.state.evm_logs(0, t.c.height(), Some(&veylon_state::h20(&token_a)), None);
    assert_eq!(tr.len(), 1);
    assert_eq!(tr[0].topics.len(), 3);
    assert_eq!(tr[0].topics[2], format!("0x{}", hex::encode(addr_word(&bob_evm))));
    assert_eq!(u64::from_str_radix(&tr[0].data[50..], 16).unwrap(), 250);
    // the caller's evm nonce advanced once per EVM tx (deploy addresses never collide)
    assert_eq!(t.c.state.evm.accounts[&alice_evm].nonce, 9);
    // determinism: replay from genesis on a fresh chain reproduces the exact EVM state
    let mut replay = PowChain::new(t.c.genesis.clone()).unwrap();
    for h in 1..=t.c.height() {
        replay.add_block(t.c.block_at(h).unwrap().into_owned(), t.now, true).unwrap();
        if h == 1 {
            // same supply-neutral funding fixture as above
            replay.state.reward_reserve -= 100 * UNIT;
            replay.state.accounts.entry(alice.current_account_id()).or_default().available += 100 * UNIT;
        }
    }
    assert_eq!(replay.state.evm, t.c.state.evm, "deterministic EVM state on replay");
    assert_eq!(replay.state.evm_receipts, t.c.state.evm_receipts);
    // supply invariant
    t.c.state.check_supply().unwrap();
    let total_state = t.c.state.evm_state_bytes() - state0;
    let receipts = t.c.state.evm_receipt_bytes();
    println!("METRICS T9 {}", serde_json::json!({"steps": metrics, "eth_call_ms": view_ms, "eth_call_gas": v.gas_used, "evm_state_bytes_total": total_state, "receipts_logs_bytes": receipts, "revert_gas_used": rb.gas_used, "invariant_ok": true}));

    // MAINNET-style chain (evm_enabled = false) rejects EVM txs
    let mut m = T::new("veylon-devnet-noevm", pp_base());
    let w = wallet_for(&m);
    m.mine(&[]);
    m.fund(&w, 10 * UNIT);
    let e = m.c.check_tx(&evm_deploy(&m, &w, &counter(), gas, 0), &[]).unwrap_err();
    assert!(e.contains("EVM is DISABLED"), "{e}");
    assert!(m.c.state.evm_view_call(alice_evm, counter_a, vec![], 100_000).is_err());
    // v2.0.0 owner decision: mainnet launches with EVM and bridges ON
    assert!(veylon_pow::PowParams::mainnet_final().evm_enabled);
    assert!(veylon_pow::PowParams::mainnet_final().bridges_enabled);
}

#[test]
fn mainnet_v2_genesis_has_shielded_evm_bridges_on_and_no_committee() {
    let g: Genesis = serde_json::from_str(include_str!("../../../deploy/mainnet/genesis.json")).unwrap();
    let pp = g.pow.clone().unwrap();
    assert!(pp.shielded_enabled && pp.evm_enabled && pp.bridges_enabled && pp.bridge_committees.is_empty());
    assert_eq!(g.genesis_time_ms, veylon_pow::MAINNET_LAUNCH_MS);
    assert_eq!(pp.launch_time_ms, veylon_pow::MAINNET_LAUNCH_MS);
    assert!(!pp.launch_tba);
    // the built-in file equals the deterministic derivation from mainnet_final() + start time
    let derived = pow_genesis("veylon-mainnet", veylon_pow::MAINNET_LAUNCH_MS, veylon_pow::PowParams::mainnet_final());
    assert_eq!(derived.hash(), g.hash(), "deploy/mainnet/genesis.json must equal pow_genesis(mainnet_final)");
    let js = serde_json::to_string(&pp).unwrap();
    assert!(js.contains("evm_enabled") && js.contains("bridges_enabled") && !js.contains("bridge_committees"));
    // State only (PowChain::new would switch the process-global address network to mainnet and
    // disturb tests running in parallel)
    let s = State::from_genesis(&g).unwrap();
    assert!(s.evm_enabled() && s.bridges_enabled() && s.committees.is_empty());
}

// ------------------------------------------------------------------ bridges
fn attest(keys: &[SigningKey], idx: &[u16], digest: &H256) -> Vec<RelayerSig> {
    idx.iter().map(|i| RelayerSig { index: *i, sig: keys[*i as usize].sign(digest) }).collect()
}
fn deposit(t: &T, sub: &Wallet, msg: &BridgeMessage, atts: Vec<RelayerSig>, nonce: u64) -> Tx {
    sub.sign_account_tx(Tx::BridgeDeposit { submitter_pk: sub.account_pk().unwrap(), message: msg.clone(), attestations: atts, fee: t.fee(), nonce, sig: vec![] }).unwrap()
}
fn bal(t: &T, chain: BridgeChain, w: &Wallet) -> u64 {
    t.c.state.token_balances.get(&(wrapped_token_id(chain), w.current_account_id())).copied().unwrap_or(0)
}

#[test]
fn b1_ethereum_lock_mint_burn_release_replay_forgery_forced_exit() {
    let (eth, sol) = (relayers(10, 3), relayers(40, 5));
    let mut t = T::new("veylon-devnet-bridge", pp_x(&eth, &sol));
    let relayer = wallet_for(&t);
    let user = wallet_for(&t);
    t.mine(&[]);
    t.fund(&relayer, 10 * UNIT);
    t.fund(&user, 10 * UNIT);
    let ten_eth = 10 * 1_000_000_000; // 10 ETH in gwei (wETH has 9 decimals)
    let msg = BridgeMessage { chain: BridgeChain::Ethereum, emitter_chain: 2, emitter: vec![0x11; 20], source_tx: vec![0xaa; 32], sequence: 1, timestamp: 1_765_500_000, consistency_level: 1, amount: ten_eth, recipient: user.current_account_id(), buy_min_vey: 0 };
    let d = msg.digest(&t.c.genesis.chain_id);
    let (mut ok, mut tried) = (0, 0);
    // lock 10 ETH (Sepolia) -> 2-of-3 attestations -> mint 10 wETH
    let tx = deposit(&t, &relayer, &msg, attest(&eth, &[0, 2], &d), 0);
    let ms_dep = exec_ms(&t, &tx);
    let blk_dep = t.mine(&[tx]);
    tried += 1;
    ok += (bal(&t, BridgeChain::Ethereum, &user) == ten_eth) as u32;
    assert_eq!(bal(&t, BridgeChain::Ethereum, &user), ten_eth);
    // replay of the same lock event (new submitter nonce, other relayer pair) is rejected
    let e1 = t.c.check_tx(&deposit(&t, &relayer, &msg, attest(&eth, &[1, 2], &d), 1), &[]).unwrap_err();
    assert!(e1.contains("replay"), "{e1}");
    // 1-of-3 single-relayer forgery is rejected
    let forged = BridgeMessage { sequence: 2, source_tx: vec![0xbb; 32], amount: 1_000 * 1_000_000_000, ..msg.clone() };
    let fd = forged.digest(&t.c.genesis.chain_id);
    let e2 = t.c.check_tx(&deposit(&t, &relayer, &forged, attest(&eth, &[1], &fd), 1), &[]).unwrap_err();
    assert!(e2.contains("insufficient relayer attestations: 1 of required 2"), "{e2}");
    // an outsider key posing as relayer 0 + the real relayer 1 is rejected (invalid signature)
    let outsider = SigningKey::from_seed(&[99; 32]);
    let e3 = t.c.check_tx(&deposit(&t, &relayer, &forged, vec![RelayerSig { index: 0, sig: outsider.sign(&fd) }, RelayerSig { index: 1, sig: eth[1].sign(&fd) }], 1), &[]).unwrap_err();
    assert!(e3.contains("invalid ML-DSA-65 relayer signature"), "{e3}");
    // the same relayer signing twice does not count twice
    let e4 = t.c.check_tx(&deposit(&t, &relayer, &forged, vec![RelayerSig { index: 1, sig: eth[1].sign(&fd) }, RelayerSig { index: 1, sig: eth[1].sign(&fd) }], 1), &[]).unwrap_err();
    assert!(e4.contains("duplicate relayer index"), "{e4}");
    // attestations for another Veylon chain id do not verify here (no cross-chain replay)
    let other = msg.digest("veylon-testnet-v2");
    let msg3 = BridgeMessage { sequence: 3, ..msg.clone() };
    assert!(t.c.check_tx(&deposit(&t, &relayer, &msg3, attest(&eth, &[0, 1], &other), 1), &[]).is_err());
    // burn 10 wETH -> withdrawal ticket -> 2-of-3 release attestation
    let n = t.nonce(&user);
    let w = user.sign_account_tx(Tx::BridgeWithdraw { from_pk: user.account_pk().unwrap(), chain: BridgeChain::Ethereum, amount: ten_eth, dest: vec![0x22; 20], fee: t.fee(), nonce: n, sig: vec![] }).unwrap();
    let ms_wd = exec_ms(&t, &w);
    t.mine(&[w]);
    tried += 1;
    ok += (bal(&t, BridgeChain::Ethereum, &user) == 0) as u32;
    assert_eq!(bal(&t, BridgeChain::Ethereum, &user), 0);
    assert_eq!(t.c.state.tokens[&wrapped_token_id(BridgeChain::Ethereum)].supply, 0);
    let ticket = bridge_ticket_id(&t.c.genesis.chain_id, &user.current_account_id(), n);
    let rtx = vec![0xcc; 32];
    let rd = bridge_release_digest(&t.c.genesis.chain_id, &ticket, &rtx);
    let rel_bad = relayer.sign_account_tx(Tx::BridgeRelease { submitter_pk: relayer.account_pk().unwrap(), ticket, release_tx: rtx.clone(), attestations: attest(&eth, &[2], &rd), fee: t.fee(), nonce: 1, sig: vec![] }).unwrap();
    assert!(t.c.check_tx(&rel_bad, &[]).unwrap_err().contains("insufficient"));
    let rel = relayer.sign_account_tx(Tx::BridgeRelease { submitter_pk: relayer.account_pk().unwrap(), ticket, release_tx: rtx.clone(), attestations: attest(&eth, &[0, 1], &rd), fee: t.fee(), nonce: 1, sig: vec![] }).unwrap();
    let ms_rel = exec_ms(&t, &rel);
    t.mine(&[rel]);
    tried += 1;
    ok += (t.c.state.bridge_tickets[&ticket].status == "released") as u32;
    assert_eq!(t.c.state.bridge_tickets[&ticket].status, "released");
    // forced exit: lock 1 ETH, withdraw, committee stays silent -> owner re-mints after the timelock
    let m2 = BridgeMessage { sequence: 4, source_tx: vec![0xdd; 32], amount: 1_000_000_000, ..msg.clone() };
    let d2 = m2.digest(&t.c.genesis.chain_id);
    t.mine(&[deposit(&t, &relayer, &m2, attest(&eth, &[1, 2], &d2), 2)]);
    let n2 = t.nonce(&user);
    t.mine(&[user.sign_account_tx(Tx::BridgeWithdraw { from_pk: user.account_pk().unwrap(), chain: BridgeChain::Ethereum, amount: 1_000_000_000, dest: vec![0x22; 20], fee: t.fee(), nonce: n2, sig: vec![] }).unwrap()]);
    let tk2 = bridge_ticket_id(&t.c.genesis.chain_id, &user.current_account_id(), n2);
    let fe = |t: &T, n| user.sign_account_tx(Tx::BridgeForcedExit { from_pk: user.account_pk().unwrap(), ticket: tk2, fee: t.fee(), nonce: n, sig: vec![] }).unwrap();
    assert!(t.c.check_tx(&fe(&t, n2 + 1), &[]).unwrap_err().contains("forced exit only from block"));
    let mut blocks_waited = 0;
    while t.c.check_tx(&fe(&t, n2 + 1), &[]).is_err() {
        t.mine(&[]);
        blocks_waited += 1;
    }
    t.mine(&[fe(&t, n2 + 1)]);
    assert_eq!(t.c.state.bridge_tickets[&tk2].status, "forced_exit");
    assert_eq!(bal(&t, BridgeChain::Ethereum, &user), 1_000_000_000);
    // a late release attestation after the forced exit is rejected (no double payout on Veylon)
    let rd2 = bridge_release_digest(&t.c.genesis.chain_id, &tk2, &rtx);
    let late = relayer.sign_account_tx(Tx::BridgeRelease { submitter_pk: relayer.account_pk().unwrap(), ticket: tk2, release_tx: rtx.clone(), attestations: attest(&eth, &[0, 1], &rd2), fee: t.fee(), nonce: t.nonce(&relayer), sig: vec![] }).unwrap();
    assert!(t.c.check_tx(&late, &[]).unwrap_err().contains("forced_exit"));
    t.c.state.check_supply().unwrap();
    println!("METRICS B1 {}", serde_json::json!({"deposit_validate_exec_ms": ms_dep, "deposit_block_apply_ms": blk_dep, "withdraw_validate_exec_ms": ms_wd, "release_validate_exec_ms": ms_rel, "fee_per_tx_veils": t.fee(), "valid_flow_success": format!("{ok}/{tried}"), "rejected": ["replay", "1-of-3 forgery", "outsider key", "duplicate relayer", "cross-chain-id attestation", "1-of-3 release", "early forced exit", "late release after forced exit"], "forced_exit_blocks_waited": blocks_waited, "invariant_ok": true}));
}

#[test]
fn b2_solana_vaa_mint_duplicate_burn_release() {
    let (eth, sol) = (relayers(10, 3), relayers(40, 5));
    let mut t = T::new("veylon-devnet-bridge-sol", pp_x(&eth, &sol));
    let relayer = wallet_for(&t);
    let user = wallet_for(&t);
    t.mine(&[]);
    t.fund(&relayer, 10 * UNIT);
    t.fund(&user, 10 * UNIT);
    let ten_sol = 10 * 1_000_000_000; // lamports
    let vaa = BridgeMessage { chain: BridgeChain::Solana, emitter_chain: 1, emitter: vec![0x5e; 32], source_tx: vec![0x01; 32], sequence: 7_001, timestamp: 1_765_500_100, consistency_level: 32, amount: ten_sol, recipient: user.current_account_id(), buy_min_vey: 0 };
    assert_eq!(vaa.body().len(), 51 + 97);
    let d = vaa.digest(&t.c.genesis.chain_id);
    let tx = deposit(&t, &relayer, &vaa, attest(&sol, &[0, 2, 4], &d), 0);
    let ms_dep = exec_ms(&t, &tx);
    t.mine(&[tx]);
    assert_eq!(bal(&t, BridgeChain::Solana, &user), ten_sol);
    // duplicate VAA sequence (same emitter_chain/emitter/sequence, different source tx) -> rejected
    let dup = BridgeMessage { source_tx: vec![0x02; 32], ..vaa.clone() };
    let dd = dup.digest(&t.c.genesis.chain_id);
    let e = t.c.check_tx(&deposit(&t, &relayer, &dup, attest(&sol, &[1, 2, 3], &dd), 1), &[]).unwrap_err();
    assert!(e.contains("replay"), "{e}");
    // 2 guardians are below the 3-of-5 quorum
    let v2 = BridgeMessage { sequence: 7_002, ..vaa.clone() };
    let d2 = v2.digest(&t.c.genesis.chain_id);
    assert!(t.c.check_tx(&deposit(&t, &relayer, &v2, attest(&sol, &[0, 1], &d2), 1), &[]).unwrap_err().contains("2 of required 3"));
    // wrong emitter_chain for a Solana message
    let v3 = BridgeMessage { emitter_chain: 2, sequence: 7_003, ..vaa.clone() };
    let d3 = v3.digest(&t.c.genesis.chain_id);
    assert!(t.c.check_tx(&deposit(&t, &relayer, &v3, attest(&sol, &[0, 1, 2], &d3), 1), &[]).is_err());
    // burn 10 wSOL -> ticket -> guardians attest the unlock on Solana devnet
    let n = t.nonce(&user);
    let w = user.sign_account_tx(Tx::BridgeWithdraw { from_pk: user.account_pk().unwrap(), chain: BridgeChain::Solana, amount: ten_sol, dest: vec![0x33; 32], fee: t.fee(), nonce: n, sig: vec![] }).unwrap();
    let ms_wd = exec_ms(&t, &w);
    t.mine(&[w]);
    assert_eq!(bal(&t, BridgeChain::Solana, &user), 0);
    let tk = bridge_ticket_id(&t.c.genesis.chain_id, &user.current_account_id(), n);
    let rd = bridge_release_digest(&t.c.genesis.chain_id, &tk, &[0x44; 64]);
    let rel = relayer.sign_account_tx(Tx::BridgeRelease { submitter_pk: relayer.account_pk().unwrap(), ticket: tk, release_tx: vec![0x44; 64], attestations: attest(&sol, &[1, 3, 4], &rd), fee: t.fee(), nonce: 1, sig: vec![] }).unwrap();
    let ms_rel = exec_ms(&t, &rel);
    t.mine(&[rel]);
    assert_eq!(t.c.state.bridge_tickets[&tk].status, "released");
    // the ETH-sized 20-byte destination is refused for Solana
    let bad = user.sign_account_tx(Tx::BridgeWithdraw { from_pk: user.account_pk().unwrap(), chain: BridgeChain::Solana, amount: 1, dest: vec![0x33; 20], fee: t.fee(), nonce: n + 1, sig: vec![] }).unwrap();
    assert!(t.c.check_tx(&bad, &[]).is_err());
    t.c.state.check_supply().unwrap();
    println!("METRICS B2 {}", serde_json::json!({"deposit_validate_exec_ms": ms_dep, "withdraw_validate_exec_ms": ms_wd, "release_validate_exec_ms": ms_rel, "fee_per_tx_veils": t.fee(), "valid_flow_success": "3/3", "rejected": ["duplicate VAA sequence", "2-of-5 below 3-of-5 quorum", "wrong emitter_chain", "20-byte dest for Solana"], "invariant_ok": true}));
}

/// Automatic purchase: SOL locked on Solana -> guardians attest -> ONE deposit mints wSOL and swaps
/// it for VEY in the wSOL pool; a buyer with 0 VEY ends with VEY, and the wSOL stays in the pool.
#[test]
fn b2_solana_deposit_with_automatic_vey_purchase() {
    let (eth, sol) = (relayers(10, 3), relayers(40, 5));
    let mut t = T::new("veylon-devnet-flex", pp_x(&eth, &sol));
    let (relayer, lp, buyer) = (wallet_for(&t), wallet_for(&t), wallet_for(&t));
    t.mine(&[]);
    t.fund(&relayer, 10 * UNIT);
    t.fund(&lp, 1_000 * UNIT);
    assert_eq!(t.c.state.accounts.get(&buyer.current_account_id()).map(|a| a.available).unwrap_or(0), 0, "the buyer starts with no VEY at all");
    let chain = t.c.genesis.chain_id.clone();
    let tok = wrapped_token_id(BridgeChain::Solana);
    let sol_n = |n: u64| n * 1_000_000_000;
    let mk = |seq: u64, rcpt: &Wallet, amount: u64, buy: u64| BridgeMessage { chain: BridgeChain::Solana, emitter_chain: 1, emitter: vec![0x5e; 32], source_tx: vec![seq as u8; 32], sequence: seq, timestamp: 1_765_500_100, consistency_level: 32, amount, recipient: rcpt.current_account_id(), buy_min_vey: buy };
    // the liquidity provider locks 50 SOL, gets 50 wSOL and opens the pool: 500 VEY / 50 wSOL (10 VEY per SOL)
    let m0 = mk(1, &lp, sol_n(50), 0);
    t.mine(&[deposit(&t, &relayer, &m0, attest(&sol, &[0, 1, 2], &m0.digest(&chain)), 0)]);
    let n = t.nonce(&lp);
    t.mine(&[lp.sign_account_tx(Tx::PoolCreate { from_pk: lp.account_pk().unwrap(), token: tok, vey_amount: 500 * UNIT, token_amount: sol_n(50), fee: t.fee(), nonce: n, sig: vec![] }).unwrap()]);
    let pool0 = t.c.state.dex_pool(&tok).cloned().expect("pool open");
    assert_eq!((pool0.reserve_vey, pool0.reserve_tok), (500 * UNIT, sol_n(50)));
    // the buyer locks 1 SOL and asks for at least 99% of the pool's quote
    let expect = veylon_types::dex::swap_out(sol_n(1), pool0.reserve_tok, pool0.reserve_vey);
    let min = expect * 99 / 100;
    let m1 = mk(2, &buyer, sol_n(1), min);
    assert_eq!(m1.body().len(), 51 + 97 + 8);
    let d1 = m1.digest(&chain);
    // a changed minimum after the guardians signed breaks the signatures
    let tampered = BridgeMessage { buy_min_vey: 1, ..m1.clone() };
    assert!(t.c.check_tx(&deposit(&t, &relayer, &tampered, attest(&sol, &[0, 1, 2], &d1), t.nonce(&relayer)), &[]).unwrap_err().contains("invalid ML-DSA-65"));
    let tx = deposit(&t, &relayer, &m1, attest(&sol, &[1, 3, 4], &d1), t.nonce(&relayer));
    let ms = exec_ms(&t, &tx);
    t.mine(&[tx]);
    let got = t.c.state.accounts.get(&buyer.current_account_id()).map(|a| a.available).unwrap_or(0);
    assert_eq!(got, expect, "the buyer got exactly the quoted VEY");
    assert!(got >= min);
    assert_eq!(bal(&t, BridgeChain::Solana, &buyer), 0, "all wSOL went into the pool");
    let pool1 = t.c.state.dex_pool(&tok).cloned().unwrap();
    assert_eq!(pool1.reserve_tok, sol_n(51), "the SOL stayed in the pool as liquidity");
    assert_eq!(pool1.reserve_vey, 500 * UNIT - expect);
    t.c.state.check_supply().expect("supply invariant");
    // price limit too tight: the deposit still counts, the buyer keeps the wSOL and gets no VEY
    let pool_now = t.c.state.dex_pool(&tok).cloned().unwrap();
    let q = veylon_types::dex::swap_out(sol_n(1), pool_now.reserve_tok, pool_now.reserve_vey);
    let m2 = mk(3, &buyer, sol_n(1), q + 1);
    let d2 = m2.digest(&chain);
    t.mine(&[deposit(&t, &relayer, &m2, attest(&sol, &[0, 2, 4], &d2), t.nonce(&relayer))]);
    assert_eq!(bal(&t, BridgeChain::Solana, &buyer), sol_n(1), "fallback: the buyer keeps the wSOL");
    assert_eq!(t.c.state.accounts.get(&buyer.current_account_id()).map(|a| a.available).unwrap_or(0), expect, "no extra VEY");
    // a buy larger than 30% of the pool's SOL side is not swapped (split it); wSOL kept
    let m3 = mk(4, &buyer, sol_n(40), 1);
    t.mine(&[deposit(&t, &relayer, &m3, attest(&sol, &[0, 1, 2], &m3.digest(&chain)), t.nonce(&relayer))]);
    assert_eq!(bal(&t, BridgeChain::Solana, &buyer), sol_n(41));
    t.c.state.check_supply().expect("supply invariant");
    // on a network without the switch (mainnet is not in the list) a buy-deposit is refused
    let mut t2 = T::new("veylon-devnet-bridge-nobuy", pp_x(&eth, &sol));
    let r2 = wallet_for(&t2);
    t2.mine(&[]);
    t2.fund(&r2, UNIT);
    let mm = mk(9, &buyer, sol_n(1), 5);
    let e = t2.c.check_tx(&deposit(&t2, &r2, &mm, attest(&sol, &[0, 1, 2], &mm.digest("veylon-devnet-bridge-nobuy")), 0), &[]).unwrap_err();
    assert!(e.contains("automatic purchase"), "{e}");
    assert!(!veylon_types::bridge_buy_active("veylon-mainnet", u64::MAX));
    println!("METRICS B2-BUY {}", serde_json::json!({"deposit_with_buy_validate_exec_ms": ms, "buyer_vey_before": 0, "buyer_vey_after": got, "quote": expect, "pool_after": [pool1.reserve_vey, pool1.reserve_tok], "fallbacks_ok": 2, "invariant_ok": true}));
}

#[test]
fn b3_htlc_sha256_hash160_blake3_claim_and_timelocked_refund() {
    let mut t = T::new("veylon-devnet-htlc", pp_x(&relayers(10, 3), &relayers(40, 5)));
    let alice = wallet_for(&t);
    let bob = wallet_for(&t);
    t.mine(&[]);
    t.fund(&alice, 100 * UNIT);
    let fee = t.fee();
    let amount = 5 * UNIT;
    let preimage = [0x42u8; 32];
    let mut timings = serde_json::Map::new();
    for (i, alg) in [HashLock::Sha256, HashLock::Hash160, HashLock::Blake3].into_iter().enumerate() {
        let n = t.nonce(&alice);
        let lock = alg.digest(&preimage);
        let create = alice.sign_account_tx(Tx::HtlcCreate { from_pk: alice.account_pk().unwrap(), recipient: bob.current_account_id(), amount, hash_alg: alg, hashlock: lock, refund_height: t.c.height() + 10, fee, nonce: n, sig: vec![] }).unwrap();
        let ms_c = exec_ms(&t, &create);
        t.mine(&[create]);
        assert_eq!(t.c.state.htlc_locked, amount);
        assert!(t.c.state.supply_breakdown().contains(&("htlc_locked", amount)));
        let id = htlc_id(&t.c.genesis.chain_id, &alice.current_account_id(), n);
        let bn = t.nonce(&bob);
        let claim = |p: Vec<u8>, nonce| bob.sign_account_tx(Tx::HtlcClaim { claimer_pk: bob.account_pk().unwrap(), htlc: id, preimage: p, fee, nonce, sig: vec![] }).unwrap();
        assert!(t.c.check_tx(&claim(vec![0x43; 32], bn), &[]).unwrap_err().contains("wrong preimage"));
        // alice cannot claim bob's HTLC even with the preimage
        let steal = alice.sign_account_tx(Tx::HtlcClaim { claimer_pk: alice.account_pk().unwrap(), htlc: id, preimage: preimage.to_vec(), fee, nonce: n + 1, sig: vec![] }).unwrap();
        assert!(t.c.check_tx(&steal, &[]).is_err());
        let ok = claim(preimage.to_vec(), bn);
        let ms_cl = exec_ms(&t, &ok);
        t.mine(&[ok]);
        assert_eq!(t.c.state.htlcs[&id].status, "claimed");
        assert_eq!(t.c.state.htlcs[&id].preimage, hex::encode(preimage));
        assert_eq!(t.c.state.accounts[&bob.current_account_id()].available, (i as u64 + 1) * (amount - fee));
        assert_eq!(t.c.state.htlc_locked, 0);
        timings.insert(format!("{alg:?}"), serde_json::json!({"create_ms": ms_c, "claim_ms": ms_cl}));
    }
    // Bitcoin compatibility: SHA-256 lock equals OP_SHA256 of the preimage (known vector: sha256("abc"))
    assert_eq!(hex::encode(HashLock::Sha256.digest(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(hex::encode(HashLock::Hash160.digest(b"abc")), "bb1be98c142444d7a56aa3981c3942a978e4dc33");
    // timeout: refund fails before refund_height, succeeds at/after; claim after expiry fails
    let n = t.nonce(&alice);
    let refund_h = t.c.height() + 4;
    t.mine(&[alice.sign_account_tx(Tx::HtlcCreate { from_pk: alice.account_pk().unwrap(), recipient: bob.current_account_id(), amount, hash_alg: HashLock::Sha256, hashlock: HashLock::Sha256.digest(&[7u8; 32]), refund_height: refund_h, fee, nonce: n, sig: vec![] }).unwrap()]);
    let id = htlc_id(&t.c.genesis.chain_id, &alice.current_account_id(), n);
    let refund = |t: &T| alice.sign_account_tx(Tx::HtlcRefund { sender_pk: alice.account_pk().unwrap(), htlc: id, fee, nonce: t.nonce(&alice), sig: vec![] }).unwrap();
    let mut early_rejections = 0;
    while t.c.height() + 1 < refund_h {
        let e = t.c.check_tx(&refund(&t), &[]).unwrap_err();
        assert!(e.contains("timelock"), "{e}");
        early_rejections += 1;
        t.mine(&[]);
    }
    let bal_before = t.c.state.accounts[&alice.current_account_id()].available;
    let r = refund(&t);
    let ms_r = exec_ms(&t, &r);
    t.mine(&[r]);
    assert_eq!(t.c.height(), refund_h);
    assert_eq!(t.c.state.htlcs[&id].status, "refunded");
    assert_eq!(t.c.state.accounts[&alice.current_account_id()].available, bal_before + amount - fee);
    let late = bob.sign_account_tx(Tx::HtlcClaim { claimer_pk: bob.account_pk().unwrap(), htlc: id, preimage: vec![7u8; 32], fee, nonce: t.nonce(&bob), sig: vec![] }).unwrap();
    assert!(t.c.check_tx(&late, &[]).is_err());
    t.c.state.check_supply().unwrap();
    println!("METRICS B3 {}", serde_json::json!({"per_hashlock": timings, "refund_ms": ms_r, "refund_early_rejections": early_rejections, "fee_per_tx_veils": fee, "invariant_ok": true}));
}

/// The wallet's own lock commands (the ones the Buy screen signs) create, claim and refund on a mined chain.
#[test]
fn wallet_builders_lock_claim_and_refund() {
    let mut t = T::new("veylon-devnet-htlc-wallet", pp_x(&relayers(10, 3), &relayers(40, 5)));
    let alice = wallet_for(&t);
    let bob = wallet_for(&t);
    t.mine(&[]);
    t.fund(&alice, 20 * UNIT);
    let fee = t.fee();
    let amount = 4 * UNIT;
    let secret = [9u8; 32];
    let n = t.nonce(&alice);
    let refund_h = t.c.height() + 6;
    let create = alice.build_htlc_create(bob.current_account_id(), amount, HashLock::Sha256, HashLock::Sha256.digest(&secret), refund_h, fee, n).unwrap();
    let id = htlc_id(&t.c.genesis.chain_id, &alice.current_account_id(), n);
    t.mine(&[create]);
    assert_eq!(t.c.state.htlcs[&id].status, "locked");
    assert_eq!(t.c.state.htlc_locked, amount);
    let wrong = bob.build_htlc_claim(id, vec![1u8; 32], fee, t.nonce(&bob)).unwrap();
    assert!(t.c.check_tx(&wrong, &[]).unwrap_err().contains("wrong preimage"));
    let steal = alice.build_htlc_claim(id, secret.to_vec(), fee, t.nonce(&alice)).unwrap();
    assert!(t.c.check_tx(&steal, &[]).is_err());
    t.mine(&[bob.build_htlc_claim(id, secret.to_vec(), fee, t.nonce(&bob)).unwrap()]);
    assert_eq!(t.c.state.htlcs[&id].status, "claimed");
    assert_eq!(t.c.state.accounts[&bob.current_account_id()].available, amount - fee);
    assert_eq!(t.c.state.htlc_locked, 0);

    let n2 = t.nonce(&alice);
    let back_h = t.c.height() + 3;
    t.mine(&[alice.build_htlc_create(bob.current_account_id(), amount, HashLock::Sha256, HashLock::Sha256.digest(&[3u8; 32]), back_h, fee, n2).unwrap()]);
    let id2 = htlc_id(&t.c.genesis.chain_id, &alice.current_account_id(), n2);
    let early = alice.build_htlc_refund(id2, fee, t.nonce(&alice)).unwrap();
    assert!(t.c.check_tx(&early, &[]).unwrap_err().contains("timelock"));
    while t.c.height() + 1 < back_h {
        t.mine(&[]);
    }
    let before = t.c.state.accounts[&alice.current_account_id()].available;
    t.mine(&[alice.build_htlc_refund(id2, fee, t.nonce(&alice)).unwrap()]);
    assert_eq!(t.c.height(), back_h);
    assert_eq!(t.c.state.htlcs[&id2].status, "refunded");
    assert_eq!(t.c.state.accounts[&alice.current_account_id()].available, before + amount - fee);
    assert_eq!(t.c.state.htlc_locked, 0);
    t.c.state.check_supply().unwrap();
}

/// Rules a Bitcoin-style SHA-256 lock must follow. This is not a Bitcoin node and it moves no BTC.
struct ForeignLock {
    from: String,
    to: String,
    amount: u64,
    hash: Vec<u8>,
    refund_at: u64,
    revealed: Option<Vec<u8>>,
    status: &'static str,
}

impl ForeignLock {
    fn claim(&mut self, who: &str, preimage: &[u8], now: u64) -> Result<(), String> {
        if self.status != "locked" {
            return Err("not locked".into());
        }
        if who != self.to {
            return Err("only the payee".into());
        }
        if now >= self.refund_at {
            return Err("expired".into());
        }
        if HashLock::Sha256.digest(preimage) != self.hash {
            return Err("wrong preimage".into());
        }
        self.revealed = Some(preimage.to_vec());
        self.status = "claimed";
        Ok(())
    }
    fn refund(&mut self, who: &str, now: u64) -> Result<(), String> {
        if self.status != "locked" {
            return Err("not locked".into());
        }
        if who != self.from {
            return Err("only the payer".into());
        }
        if now < self.refund_at {
            return Err("timelock".into());
        }
        self.status = "refunded";
        Ok(())
    }
}

/// Safe buy: the seller makes the secret and locks VEY first. The buyer locks the other coin
/// second, with a shorter wait. The seller reveals the secret by taking that coin. Then the buyer
/// takes the VEY. If the seller never takes the other coin, the secret stays hidden and both sides
/// get their own coin back.
#[test]
fn safe_buy_seller_reveals_the_secret_by_taking_the_other_coin() {
    let mut t = T::new("veylon-devnet-htlc-safe-buy", pp_x(&relayers(10, 3), &relayers(40, 5)));
    let seller = wallet_for(&t);
    let buyer = wallet_for(&t);
    t.mine(&[]);
    t.fund(&seller, 20 * UNIT);
    let fee = t.fee();
    let amount = 4 * UNIT;
    let secret = [11u8; 32];
    let hash = HashLock::Sha256.digest(&secret);
    let n = t.nonce(&seller);
    let vey_refund = t.c.height() + 8;
    t.mine(&[seller.build_htlc_create(buyer.current_account_id(), amount, HashLock::Sha256, hash.clone(), vey_refund, fee, n).unwrap()]);
    let id = htlc_id(&t.c.genesis.chain_id, &seller.current_account_id(), n);
    // The buyer does not know the secret yet, so a guess does not open the VEY.
    let guess = buyer.build_htlc_claim(id, vec![1u8; 32], fee, t.nonce(&buyer)).unwrap();
    assert!(t.c.check_tx(&guess, &[]).unwrap_err().contains("wrong preimage"));

    let mut other = ForeignLock { from: "buyer".into(), to: "seller".into(), amount: 100_000, hash: hash.clone(), refund_at: 4, revealed: None, status: "locked" };
    assert!(other.claim("buyer", &secret, 1).is_err());
    assert!(other.claim("seller", &[1u8; 32], 1).unwrap_err().contains("wrong preimage"));
    other.claim("seller", &secret, 1).unwrap();
    assert_eq!(other.status, "claimed");
    assert_eq!(other.amount, 100_000);
    let revealed = other.revealed.clone().unwrap();
    t.mine(&[buyer.build_htlc_claim(id, revealed, fee, t.nonce(&buyer)).unwrap()]);
    assert_eq!(t.c.state.htlcs[&id].status, "claimed");
    assert_eq!(t.c.state.accounts[&buyer.current_account_id()].available, amount - fee);
    assert_eq!(t.c.state.htlc_locked, 0);

    let secret2 = [12u8; 32];
    let n2 = t.nonce(&seller);
    let back_h = t.c.height() + 6;
    t.mine(&[seller.build_htlc_create(buyer.current_account_id(), amount, HashLock::Sha256, HashLock::Sha256.digest(&secret2), back_h, fee, n2).unwrap()]);
    let id2 = htlc_id(&t.c.genesis.chain_id, &seller.current_account_id(), n2);
    let mut abandoned = ForeignLock { from: "buyer".into(), to: "seller".into(), amount: 100_000, hash: HashLock::Sha256.digest(&secret2), refund_at: 4, revealed: None, status: "locked" };
    assert!(abandoned.refund("buyer", 3).unwrap_err().contains("timelock"));
    abandoned.refund("buyer", 4).unwrap();
    assert_eq!(abandoned.amount, 100_000);
    assert!(abandoned.revealed.is_none());
    let still_hidden = buyer.build_htlc_claim(id2, vec![2u8; 32], fee, t.nonce(&buyer)).unwrap();
    assert!(t.c.check_tx(&still_hidden, &[]).unwrap_err().contains("wrong preimage"));
    while t.c.height() + 1 < back_h {
        t.mine(&[]);
    }
    let before = t.c.state.accounts[&seller.current_account_id()].available;
    t.mine(&[seller.build_htlc_refund(id2, fee, t.nonce(&seller)).unwrap()]);
    assert_eq!(t.c.state.htlcs[&id2].status, "refunded");
    assert_eq!(t.c.state.accounts[&seller.current_account_id()].available, before + amount - fee);
    t.c.state.check_supply().unwrap();
}

/// A wallet that follows the chain through the scan data must keep the same note tree as the chain,
/// also when blocks carry cross-chain transactions; otherwise every private spend is refused.
#[test]
fn private_spend_still_works_after_an_htlc() {
    let mut t = T::new("veylon-devnet-scan", pp_x(&relayers(10, 3), &relayers(40, 5)));
    t.miner.ingest_genesis(&t.c.genesis).unwrap();
    let alice = wallet_for(&t);
    let bob = wallet_for(&t);
    for _ in 0..3 {
        t.mine(&[]);
    }
    t.fund(&alice, 100 * UNIT);
    let create = alice.sign_account_tx(Tx::HtlcCreate { from_pk: alice.account_pk().unwrap(), recipient: bob.current_account_id(), amount: 5 * UNIT, hash_alg: HashLock::Sha256, hashlock: HashLock::Sha256.digest(&[7u8; 32]), refund_height: t.c.height() + 10, fee: t.fee(), nonce: t.nonce(&alice), sig: vec![] }).unwrap();
    t.mine(&[create]);
    t.mine(&[]);
    let tip = t.c.height();
    let blocks: Vec<veylon_types::CompactBlock> = (1..=tip).filter_map(|h| t.c.block_at(h).and_then(|b| b.compact())).collect();
    t.miner.ingest_compact(tip, &blocks).unwrap();
    let to = bob.address().unwrap();
    let send = t.miner.build_send(&[veylon_wallet_core::Recipient { address: to, amount: 1, memo: String::new() }], t.fee()).unwrap();
    t.c.check_tx(&send, &[]).expect("private spend after an HTLC");
}
