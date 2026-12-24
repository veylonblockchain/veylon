use super::*;

// throwaway test helpers -----------------------------------------------------------------
fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}
fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}
fn out_u256(o: &CallOutcome) -> U256 {
    assert_eq!(o.output.len(), 32, "ABI uint256 return");
    U256::from_be_slice(&o.output)
}

/// Hand-assembled contract with an ABI selector dispatcher:
///   add(uint256,uint256) -> a + b        (pure)
///   increment()          -> ++slot0     (storage counter, returns the new value)
/// any other selector -> REVERT(0,0)
fn counter_contract() -> Vec<u8> {
    let a = selector("add(uint256,uint256)");
    let i = selector("increment()");
    let mut c = vec![0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, 0x80, 0x63];
    c.extend_from_slice(&a);
    c.extend_from_slice(&[0x14, 0x60, 0x1d, 0x57, 0x63]);
    c.extend_from_slice(&i);
    c.extend_from_slice(&[0x14, 0x60, 0x2d, 0x57, 0x60, 0x00, 0x80, 0xfd]);
    assert_eq!(c.len(), 0x1d);
    // L_add
    c.extend_from_slice(&[0x5b, 0x60, 0x24, 0x35, 0x60, 0x04, 0x35, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    assert_eq!(c.len(), 0x2d);
    // L_inc
    c.extend_from_slice(&[0x5b, 0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x80, 0x60, 0x00, 0x55, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    c
}
fn add_call(a: u64, b: u64) -> Vec<u8> {
    let mut d = selector("add(uint256,uint256)").to_vec();
    d.extend_from_slice(&word(a));
    d.extend_from_slice(&word(b));
    d
}
fn inc_call() -> Vec<u8> {
    selector("increment()").to_vec()
}

#[test]
fn exact_gas_simple_arithmetic() {
    // PUSH1 2 PUSH1 3 ADD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    let code = [0x60, 0x02, 0x60, 0x03, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
    let o = execute_call(&code, &[], 100_000, &StateView::default()).unwrap();
    assert_eq!(o.status, Status::Success);
    assert_eq!(out_u256(&o), U256::from(5u64));
    // 21000 intrinsic + 5 PUSH1 (3 each) + ADD 3 + MSTORE 3 + 1 word memory expansion 3 + RETURN 0
    assert_eq!(o.gas_used, 21_000 + 5 * 3 + 3 + 3 + 3); // = 21024
    assert!(o.diff.storage.is_empty());
}

#[test]
fn abi_add_and_storage_counter() {
    let code = counter_contract();
    let mut st = StateView::default();
    let o = execute_call(&code, &add_call(40, 2), 100_000, &st).unwrap();
    assert_eq!(o.status, Status::Success);
    assert_eq!(out_u256(&o), U256::from(42u64));
    assert!(o.diff.storage.is_empty(), "pure call writes nothing");
    for expected in 1u64..=5 {
        let o = execute_call(&code, &inc_call(), 100_000, &st).unwrap();
        assert_eq!(o.status, Status::Success);
        assert_eq!(out_u256(&o), U256::from(expected));
        let ch = o.diff.storage.get(&(SANDBOX_CONTRACT, U256::ZERO)).copied().unwrap();
        assert_eq!(ch, SlotChange { old: U256::from(expected - 1), new: U256::from(expected) });
        st.apply(&o.diff);
        assert_eq!(st.sload(&SANDBOX_CONTRACT, U256::ZERO), U256::from(expected));
    }
    // unknown selector -> REVERT, no state change, gas not fully consumed
    let o = execute_call(&code, &selector("nope()"), 100_000, &st).unwrap();
    assert_eq!(o.status, Status::Revert);
    assert!(o.diff.storage.is_empty());
    assert!(o.gas_used < 100_000);
}

#[test]
fn sha3_opcode_matches_keccak256() {
    // PUSH32 w PUSH1 0 MSTORE PUSH1 32 PUSH1 0 KECCAK256 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    let w = word(0xdead_beef);
    let mut code = vec![0x7f];
    code.extend_from_slice(&w);
    code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    let o = execute_call(&code, &[], 100_000, &StateView::default()).unwrap();
    assert_eq!(o.status, Status::Success);
    assert_eq!(o.output, keccak256(w).to_vec());
}

#[test]
fn deploy_then_call() {
    let runtime = counter_contract();
    assert!(runtime.len() < 256);
    // PUSH1 len DUP1 PUSH1 11 PUSH1 0 CODECOPY PUSH1 0 RETURN ++ runtime
    let mut init = vec![0x60, runtime.len() as u8, 0x80, 0x60, 0x0b, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    init.extend_from_slice(&runtime);
    let mut st = StateView::default();
    let d = deploy(&init, 1_000_000, &st).unwrap();
    assert_eq!(d.status, Status::Success);
    let addr = d.created_address.expect("created");
    assert_eq!(d.diff.created.get(&addr), Some(&runtime));
    st.apply(&d.diff);
    let o = call_contract(addr, &inc_call(), 100_000, &st).unwrap();
    assert_eq!(out_u256(&o), U256::from(1u64));
    st.apply(&o.diff);
    let o = call_contract(addr, &inc_call(), 100_000, &st).unwrap();
    assert_eq!(out_u256(&o), U256::from(2u64));
}

#[test]
fn out_of_gas_rolls_back_cleanly() {
    let code = counter_contract();
    let mut st = StateView::default();
    st.accounts.entry(SANDBOX_CONTRACT).or_default().storage.insert(U256::ZERO, U256::from(7u64));
    let before = st.clone();
    // enough for intrinsic + dispatch, not for SSTORE (20k for 0 -> non-zero / 2.9k+cold)
    let gas = 21_000 + 16 * 4 + 1_000;
    let o = execute_call(&code, &inc_call(), gas, &st).unwrap();
    assert!(matches!(o.status, Status::Halt(ref r) if r.contains("OutOfGas")), "{:?}", o.status);
    assert_eq!(o.gas_used, gas, "a halt consumes all gas");
    assert!(o.diff.storage.is_empty() && o.diff.created.is_empty());
    assert!(o.output.is_empty());
    assert_eq!(st, before, "input state untouched");
    // the same call with enough gas succeeds from the untouched state
    let ok = execute_call(&code, &inc_call(), 100_000, &st).unwrap();
    assert_eq!(out_u256(&ok), U256::from(8u64));
}

#[test]
fn gas_below_intrinsic_is_rejected_not_executed() {
    let e = execute_call(&counter_contract(), &inc_call(), 20_000, &StateView::default()).unwrap_err();
    assert!(matches!(e, EvmError::Invalid(_)), "{e:?}");
}

#[test]
fn invalid_opcodes_and_stack_errors_halt_cleanly() {
    let st = StateView::default();
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("INVALID 0xFE", vec![0xfe], "InvalidFEOpcode"),
        ("undefined 0x0C", vec![0x0c], "OpcodeNotFound"),
        ("undefined 0xEF", vec![0xef], "OpcodeNotFound"),
        ("stack underflow (ADD on empty)", vec![0x01], "StackUnderflow"),
        // JUMPDEST ADDRESS PUSH1 0 JUMP: +1 stack item per loop -> 1025th push overflows
        ("stack overflow", vec![0x5b, 0x30, 0x60, 0x00, 0x56], "StackOverflow"),
        ("bad jump", vec![0x60, 0x03, 0x56], "InvalidJump"),
    ];
    for (name, code, want) in cases {
        let o = execute_call(&code, &[], 1_000_000, &st).unwrap();
        match &o.status {
            Status::Halt(r) => assert!(r.contains(want), "{name}: got {r}"),
            s => panic!("{name}: expected halt, got {s:?}"),
        }
        assert_eq!(o.gas_used, 1_000_000, "{name}: halt consumes all gas");
        assert!(o.diff.storage.is_empty());
    }
}

#[test]
fn infinite_loop_is_bounded_by_gas() {
    // JUMPDEST PUSH1 0 JUMP (forever)
    let o = execute_call(&[0x5b, 0x60, 0x00, 0x56], &[], 5_000_000, &StateView::default()).unwrap();
    assert!(matches!(o.status, Status::Halt(ref r) if r.contains("OutOfGas")));
    assert_eq!(o.gas_used, 5_000_000);
}

#[test]
fn huge_memory_request_halts_not_allocates() {
    // PUSH32 0xff..ff PUSH1 0 MSTORE -> memory offset ~2^256
    let mut code = vec![0x7f];
    code.extend_from_slice(&[0xff; 32]);
    code.extend_from_slice(&[0x60, 0x00, 0x90, 0x52]);
    let o = execute_call(&code, &[], MAX_GAS_LIMIT, &StateView::default()).unwrap();
    assert!(matches!(o.status, Status::Halt(_)), "{:?}", o.status);
}

#[test]
fn limits_are_enforced() {
    let st = StateView::default();
    assert!(matches!(execute_call(&[0x00], &[], MAX_GAS_LIMIT + 1, &st), Err(EvmError::Invalid(_))));
    assert!(matches!(execute_call(&vec![0x5b; MAX_CODE_SIZE + 1], &[], 100_000, &st), Err(EvmError::Invalid(_))));
    assert!(matches!(execute_call(&[0x00], &vec![1u8; MAX_CALLDATA + 1], MAX_GAS_LIMIT, &st), Err(EvmError::Invalid(_))));
}

#[test]
fn host_context_is_fixed() {
    // TIMESTAMP NUMBER CHAINID -> returned as 3 words
    let code = [0x42, 0x60, 0x00, 0x52, 0x43, 0x60, 0x20, 0x52, 0x46, 0x60, 0x40, 0x52, 0x60, 0x60, 0x60, 0x00, 0xf3];
    let o = execute_call(&code, &[], 100_000, &StateView::default()).unwrap();
    assert_eq!(U256::from_be_slice(&o.output[0..32]), U256::from(1_765_400_000u64));
    assert_eq!(U256::from_be_slice(&o.output[32..64]), U256::from(1u64));
    assert_eq!(U256::from_be_slice(&o.output[64..96]), U256::from(SANDBOX_CHAIN_ID));
}

#[test]
fn deterministic_across_repeated_runs() {
    let code = counter_contract();
    let mut st = StateView::default();
    st.accounts.entry(SANDBOX_CONTRACT).or_default().storage.insert(U256::from(9u64), U256::from(1u64));
    let first = execute_call(&code, &inc_call(), 100_000, &st).unwrap();
    let first_add = execute_call(&code, &add_call(u64::MAX, u64::MAX), 100_000, &st).unwrap();
    for _ in 0..200 {
        assert_eq!(execute_call(&code, &inc_call(), 100_000, &st).unwrap(), first);
        assert_eq!(execute_call(&code, &add_call(u64::MAX, u64::MAX), 100_000, &st).unwrap(), first_add);
    }
}

/// Random bytecode must never panic or hang: every program ends in Ok(..) or a clean error.
#[test]
fn random_bytecode_fuzz_never_panics() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15; // fixed seed: reproducible
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let st = StateView::default();
    let (mut ok, mut halted, mut reverted) = (0u32, 0u32, 0u32);
    for _ in 0..3_000 {
        let len = (next() % 96 + 1) as usize;
        let code: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let data: Vec<u8> = (0..(next() % 64) as usize).map(|_| next() as u8).collect();
        match execute_call(&code, &data, 200_000, &st) {
            Ok(o) => match o.status {
                Status::Success => ok += 1,
                Status::Revert => reverted += 1,
                Status::Halt(_) => halted += 1,
            },
            Err(EvmError::Invalid(_)) => {}
            Err(EvmError::Internal(e)) => panic!("engine failure on random code: {e}"),
        }
    }
    eprintln!("fuzz: 3000 programs -> {ok} success, {reverted} revert, {halted} halt, 0 panics");
    assert_eq!(ok + reverted + halted, 3_000);
}

#[test]
#[ignore]
fn bench_counter_calls() {
    let code = counter_contract();
    let mut st = StateView::default();
    let n = 20_000u32;
    let t = std::time::Instant::now();
    for _ in 0..n {
        let o = execute_call(&code, &inc_call(), 100_000, &st).unwrap();
        st.apply(&o.diff);
    }
    let el = t.elapsed();
    assert_eq!(st.sload(&SANDBOX_CONTRACT, U256::ZERO), U256::from(n));
    eprintln!("bench: {n} increment() calls in {:.1} ms -> {:.1} us/call, {:.0} calls/s", el.as_secs_f64() * 1e3, el.as_secs_f64() * 1e6 / n as f64, n as f64 / el.as_secs_f64());
}

// L2 value transfers ---------------------------------------------------------------------
fn l2_env(caller: Address) -> ExecEnv {
    ExecEnv { caller, caller_nonce: 0, block_number: 5, timestamp: 1_800_000_000, chain_id: 0x5645_0001 }
}

#[test]
fn value_moves_between_accounts_and_is_reported() {
    let alice = address!("0x00000000000000000000000000000000000a11ce");
    let bob = address!("0x0000000000000000000000000000000000000b0b");
    let mut st = StateView::default();
    st.accounts.insert(alice, AccountState { balance: U256::from(1_000u64), ..Default::default() });
    let o = execute_tx_value(l2_env(alice), Some(bob), &[], U256::from(250u64), 100_000, &st).unwrap();
    assert_eq!(o.outcome.status, Status::Success);
    assert_eq!(o.outcome.gas_used, 21_000);
    assert_eq!(o.balances[&alice], U256::from(750u64));
    assert_eq!(o.balances[&bob], U256::from(250u64));
    // total coins are conserved over every reported account
    let total: U256 = o.balances.values().fold(U256::ZERO, |a, b| a + *b);
    assert_eq!(total, U256::from(1_000u64));
}

#[test]
fn value_above_balance_is_rejected_and_state_untouched() {
    let alice = address!("0x00000000000000000000000000000000000a11ce");
    let bob = address!("0x0000000000000000000000000000000000000b0b");
    let mut st = StateView::default();
    st.accounts.insert(alice, AccountState { balance: U256::from(10u64), ..Default::default() });
    let before = st.clone();
    let r = execute_tx_value(l2_env(alice), Some(bob), &[], U256::from(11u64), 100_000, &st);
    assert!(matches!(r, Err(EvmError::Invalid(_))), "{r:?}");
    assert_eq!(st, before);
    // a huge value (overflow attempt) is rejected too
    let r = execute_tx_value(l2_env(alice), Some(bob), &[], U256::MAX, 100_000, &st);
    assert!(matches!(r, Err(EvmError::Invalid(_))));
}

#[test]
fn reverted_call_moves_no_value() {
    let alice = address!("0x00000000000000000000000000000000000a11ce");
    let c = address!("0x00000000000000000000000000000000000c0de1");
    let mut st = StateView::default();
    st.accounts.insert(alice, AccountState { balance: U256::from(1_000u64), ..Default::default() });
    // PUSH1 0 PUSH1 0 REVERT
    st.accounts.insert(c, AccountState { code: vec![0x60, 0x00, 0x60, 0x00, 0xfd], nonce: 1, ..Default::default() });
    let o = execute_tx_value(l2_env(alice), Some(c), &[], U256::from(500u64), 100_000, &st).unwrap();
    assert_eq!(o.outcome.status, Status::Revert);
    assert!(o.balances.is_empty());
}

#[test]
fn contract_can_pay_out_only_what_it_holds() {
    let alice = address!("0x00000000000000000000000000000000000a11ce");
    let bob = address!("0x0000000000000000000000000000000000000b0b");
    let c = address!("0x00000000000000000000000000000000000c0de2");
    // contract: CALL(gas=GAS, to=bob, value=CALLVALUE*2, 0,0,0,0) then STOP  (tries to send twice what it got)
    // PUSH1 0 x4 (outLen,outOff,inLen,inOff), CALLVALUE PUSH1 2 MUL, PUSH20 bob, GAS, CALL, POP, STOP
    let mut code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x34, 0x60, 0x02, 0x02, 0x73];
    code.extend_from_slice(bob.as_slice());
    code.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]);
    let mut st = StateView::default();
    st.accounts.insert(alice, AccountState { balance: U256::from(1_000u64), ..Default::default() });
    st.accounts.insert(c, AccountState { code, nonce: 1, ..Default::default() });
    let o = execute_tx_value(l2_env(alice), Some(c), &[], U256::from(100u64), 200_000, &st).unwrap();
    assert_eq!(o.outcome.status, Status::Success);
    // the inner CALL failed (contract holds 100, wants to send 200): bob got nothing, nothing was minted
    assert_eq!(o.balances.get(&bob).copied().unwrap_or(U256::ZERO), U256::ZERO);
    assert_eq!(o.balances[&c], U256::from(100u64));
    let total: U256 = o.balances.values().fold(U256::ZERO, |a, b| a + *b);
    assert_eq!(total, U256::from(1_000u64));
}
