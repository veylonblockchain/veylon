# Run your own node / become a validator

> Prototype software. Testnet only. No security audit. Binaries/source are provided to node operators; normal users only need the website.

## Requirements
Linux x86_64/ARM64 (macOS works for development), 4 CPU / 8 GB RAM / 100 GB SSD (see `STACK_AND_HARDWARE.md`), a static public IP for
validators, open TCP port for P2P (default 26600). RPC port (8545) only if you serve wallets — put it behind TLS.

## Install
- **Binaries** (when published): `veylon-node`, `veylon-wallet` for Linux x86_64 from the release archive; verify `SHA256SUMS`.
- **From source**: `cargo build --release` (Rust stable via rustup).
- **Docker**: `docker build -t veylon .` then see `docker-compose.yml`.

## Quickest: one container (any PaaS, VPS or home machine)
```bash
docker run -d -p 8080:8080 -v qvdata:/data \
  -e QV_ROLE=full -e QV_NAME=my-node \
  -e QV_BOOTNODES="wss://qv-val0-production.up.railway.app/p2p/ws wss://qv-rpc1-production.up.railway.app/p2p/ws" \
  veylon-node            # image from deploy/make-context.sh or deploy/Dockerfile.source
```
On HTTPS-only hosts the node advertises `wss://<your-host>/p2p/ws` automatically; behind NAT set `QV_P2P_EXTERNAL=nat://my-node`
(it then only dials out). All variables: `DEPLOY.md`. Validators add `QV_ROLE=validator` and `QV_VALIDATOR_KEY=<secret>`.

## Full node (config file)
1. Get the network's `genesis.json` and verify: `veylon-node genesis verify --genesis genesis.json` and compare the printed hash with the
   one published by the project.
2. Create `node.toml`:
```toml
name = "my-node"
data_dir = "data"
genesis = "genesis.json"
p2p_listen = "0.0.0.0:26600"
p2p_external = "<your.public.ip>:26600"
rpc_listen = "127.0.0.1:8545"
bootnodes = ["wss://qv-val0-production.up.railway.app/p2p/ws", "tcp://<bootnode-ip>:26600"]
```
3. `veylon-node run --config node.toml` (systemd unit recommended). The node discovers peers via bootnodes + peer exchange and syncs blocks;
   verify with `curl 127.0.0.1:8545/api/status`.
4. Firewall: allow inbound TCP 26600; keep RPC on localhost or behind a reverse proxy with TLS and rate limits.

## Becoming a validator
1. `veylon-node keygen --out validator.key` — generates the seed; `validator.pub` is your ML-DSA-65 consensus key. Back up `validator.key` offline.
2. Run a full node with `validator_key = "validator.key"` and let it sync.
3. Register: `veylon-node tx --rpc <rpc> --key validator.key register-validator --name <name> --commission-bps 500`.
4. Bond stake ≥ `min_validator_stake` to your validator index (from your own wallet or delegators):
   `veylon-wallet --wallet w.json stake --validator <index> --amount <VEY>` (import the same seed with `veylon-wallet import --seed-file validator.key`
   to use the validator's own account).
5. At the next-but-one **epoch boundary** the active set is recomputed (top `max_validators` by stake); your node logs
   `consensus key recognised as validator #N` and starts proposing/voting. Check `GET /api/validators`.
6. Rewards accrue to the validator account (commission + own stake share); withdraw with `veylon-wallet withdraw`.
7. **Never run the same validator key on two machines** (double-signing ⇒ 5 % slash + jail). `data/safety.json` stores your last vote;
   keep it with the key when migrating.

## Upgrades
- Releases support a maximum protocol version. Upgrades are proposed and approved on-chain by validators (>2/3 of stake) with an activation height.
- Watch `GET /api/governance` (`scheduled_upgrade`). Install the new binary **before** the activation height and restart (`scripts/stop.sh`; start again).
- If you miss it, your node stops at the activation height with `UPGRADE REQUIRED: block N uses protocol vX but this node supports up to vY`.
  Install the new release and restart; it resyncs from its block log/peers.
