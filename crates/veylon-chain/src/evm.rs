//! T9: the revm-based executor (veylon-evm) plugged into veylon-state. Testnet only: the state
//! rejects every EVM tx while PowParams::evm_enabled is false (mainnet: OFF).
use veylon_evm::{EvmAddress, EvmU256, ExecEnv, StateView, Status};
use veylon_state::{EvmExecResult, EvmRequest, EvmWorld};

fn view(w: &EvmWorld) -> StateView {
    let mut v = StateView::default();
    for (a, acc) in &w.accounts {
        let e = v.accounts.entry(EvmAddress::from(*a)).or_default();
        e.code = acc.code.clone();
        e.nonce = acc.nonce;
        for (k, val) in &acc.storage {
            e.storage.insert(EvmU256::from_be_bytes(*k), EvmU256::from_be_bytes(*val));
        }
    }
    v
}

/// Deterministic EVM execution for the chain state (see veylon_state::EvmExecutor).
pub fn execute(req: &EvmRequest, world: &EvmWorld) -> Result<EvmExecResult, String> {
    let env = ExecEnv { caller: EvmAddress::from(req.caller), caller_nonce: req.caller_nonce, block_number: req.block_number, timestamp: req.timestamp, chain_id: req.chain_id };
    let to = req.to.map(EvmAddress::from);
    let t = veylon_evm::execute_tx(env, to, &req.data, req.gas_limit, &view(world)).map_err(|e| e.to_string())?;
    let o = &t.outcome;
    let (success, detail) = match &o.status {
        Status::Success => (true, "success".to_string()),
        Status::Revert => (false, "revert".to_string()),
        Status::Halt(r) => (false, format!("halt: {r}")),
    };
    let mut r = EvmExecResult { success, status_detail: detail, gas_used: o.gas_used, output: o.output.clone(), ..Default::default() };
    if success {
        r.created = o.created_address.map(|a| a.into_array());
        r.created_code = o.diff.created.iter().map(|(a, c)| (a.into_array(), c.clone())).collect();
        r.storage = o.diff.storage.iter().map(|((a, k), ch)| (a.into_array(), k.to_be_bytes::<32>(), ch.new.to_be_bytes::<32>())).collect();
        r.nonces = t.nonces.iter().map(|(a, n)| (a.into_array(), *n)).collect();
        r.logs = t.log_entries.iter().map(|l| (l.address.into_array(), l.topics.iter().map(|x| x.0).collect(), l.data.clone())).collect();
    }
    Ok(r)
}
