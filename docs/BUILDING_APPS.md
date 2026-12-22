# Building apps on Veylon (testnet prototype)

Veylon has **no smart contracts yet**. Apps today are clients of the node API: wallets, explorers, payment flows, faucets, monitoring.
Programmability is planned through L2 rollups (see `L2_L3_ROADMAP.md`).

## 1. Read the chain (any language, plain HTTP/JSON, CORS enabled)
```bash
RPC=http://127.0.0.1:8545
curl $RPC/api/status          # height, view, protocol_version, peers, validator role
curl "$RPC/api/blocks/latest?limit=5"
curl $RPC/api/block/38        # or /api/block/<hash>
curl $RPC/api/tx/<hash>       # status, kind, fee, nullifiers, commitments; amounts are hidden for shielded txs
curl $RPC/api/validators      # stake, commission, active set, jailed
curl $RPC/api/supply          # live 1B invariant breakdown
curl $RPC/api/governance      # proposals, votes, scheduled upgrade
curl $RPC/api/account/<account-id>
# JSON-RPC 2.0
curl -s $RPC/rpc -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"qv_status","params":[]}'
```
Methods: `qv_status, qv_getBlock, qv_getTx, qv_submitTx, qv_getValidators, qv_getSupply, qv_getAccount`.

## 2. Wallet functionality in the browser (WASM)
Load `website/pkg/veylon_wasm.js` (ES module, built from `crates/veylon-wasm`):
```js
import init, { WebWallet } from "./pkg/veylon_wasm.js";
await init();
const w = new WebWallet();                  // or WebWallet.from_seed(hex)
const genesis = await (await fetch(RPC + "/api/genesis")).text();
w.ingest_genesis(genesis);
const blocks = await (await fetch(RPC + "/api/blocks?from=1&limit=200")).text();
w.ingest_blocks(blocks);                    // trial-decrypts notes locally
console.log(JSON.parse(w.balance()));
const tx = w.build_send(recipientAddress, "1.5", "0.0001", "invoice #42");
await fetch(RPC + "/api/submit", { method: "POST", headers: {"content-type":"application/json"}, body: tx });
```
Other methods: `address(), account_id(), viewing_key(), seed(), synced_height(), notes(), export_state(), import_state(json),
build_stake(validator, amount, fee), build_unstake(validator, amount, nonce), build_withdraw(amount_base, nonce), clear_pending()`.
A full working example: `tests/web/wasm_e2e.mjs` (Node.js) and `website/assets/app.js` + `website/wallet.html`.

## 3. Rust
Use the crates directly: `veylon-wallet-core::Wallet` (scan, build txs), `veylon-types` (all wire types), `veylon-crypto` (keys, addresses),
`veylon-net::client` (HTTP). The `veylon-wallet` CLI (`crates/veylon-wallet/src/main.rs`) is a ~compact reference client.

## 4. Payment acceptance pattern (merchant)
1. Give the customer your address (2,509 chars — use copy button / QR TODO) and a unique memo (invoice id).
2. Run a watch-only scanner with your **viewing key** (`veylon-wallet balance --viewing-key merchant.vk --notes`) or the WASM wallet
   on a server; match memo + amount; wait for `committed` (≈ 4 s on the local testnet).
3. Never put the spending seed on the web server.

## Limits
Testnet only, placeholder proofs, API not versioned/stable, no websocket/subscriptions (poll `/api/status`), submit rate-limited per IP.
