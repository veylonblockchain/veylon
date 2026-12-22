# Veylon Mainnet - Public Node / VPS Guide (v2.0.0)

How to run an always-on public Veylon Mainnet full node (a "seed") that other nodes can connect to.
Every flag below was taken from the compiled v2.0.0 binary's `--help` output (`veylon-node init --help`, `veylon-node start --help`).

Network facts: chain `veylon-mainnet`, genesis hash `0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0`
(check: `veylon-node mainnet-genesis --launch-time-ms 1797070320000`). API and P2P share one listen address (default `127.0.0.1:9545` on mainnet);
peers connect over WebSocket at `/p2p/ws` (the public seeds use `wss://<host>/p2p/ws`).

## Important: ports are opened by you, not by the node
A node never opens operating-system or router firewall ports by itself. That is deliberate (security): only the machine owner decides what is reachable from the internet.
Once you open the port (or put a reverse proxy in front), everything else is automatic: the node dials the public seeds, exchanges peer lists, discovers other nodes and syncs the chain.
Without an open port your node still works fully (outbound-only): it syncs, verifies, relays and can mine. It just cannot accept inbound peers.

## Relevant node flags (v2.0.0)
- `veylon-node init --network mainnet --yes --dir DIR --rpc HOST:PORT [--public-url wss://HOST/p2p/ws] [--bootnode URL]... [--name NAME]`
  - `--rpc`: API/P2P listen address (default 127.0.0.1:9545 on mainnet)
  - `--public-url`: public ws(s) URL if this computer accepts inbound connections (default: outbound-only)
  - `--yes`: skip the interactive mainnet confirmation (scripts / services)
- `veylon-node start --dir DIR [--pruned | --archive | --light-node]`: run the full node (no mining unless enabled in node.toml)
- `veylon-node status --rpc HOST:PORT`: plain-language status

## Behind a firewall or proxy: sync over plain HTTPS (added 2026-12-12)
v2.0.0 already speaks its peer protocol over ordinary HTTPS (`/p2p/pow/...`). If WebSocket (`wss://`) connections hang or are blocked, give the node an `https://` bootnode. No new binary is needed.

`SEED_HOST` is the host name of any `https://` address in [seedlist-mainnet.json](../seedlist-mainnet.json).

**New node folder:**
```sh
veylon-node init --network mainnet --yes --dir DIR --rpc 127.0.0.1:9545 \
  --bootnode https://SEED_HOST
veylon-node start --dir DIR
```
**Existing node folder:** do NOT run `init --force` (it re-creates `wallet.key`). Stop the node, open `DIR/node.toml`, add the `https://` line to `bootnodes`, start again:
```toml
bootnodes = [
    "https://SEED_HOST",
    "wss://SEED_HOST/p2p/ws",
]
```
**Explicit proxy (the computer can only reach the internet through `HTTPS_PROXY`):** the node does not use proxy variables. Run the small relay [`veylon_https_relay.py`](../downloads/veylon_https_relay.py) (Python 3, standard library only). It listens on 127.0.0.1 and forwards the node's peer requests through your system proxy:
```sh
HTTPS_PROXY=http://proxy.example:3128 python3 veylon_https_relay.py          # leave running
veylon-node init --network mainnet --yes --dir DIR --bootnode http://127.0.0.1:9700
veylon-node start --dir DIR
```
**Check that it syncs:** `curl -s http://127.0.0.1:9545/api/status` should show `"peers"` above 0 and `"height"` equal to the seed's `https://SEED_HOST/api/status`.

## Check a public node from another computer
```sh
curl -s https://node.example.com/p2p/pow/status     # genesis_hash must start 0bdad840, height near the seed
veylon-node init --network mainnet --yes --dir /tmp/probe --rpc 127.0.0.1:9599 --bootnode https://node.example.com
veylon-node start --dir /tmp/probe                  # height must climb from 0; stop with Ctrl+C
```
Caddy above proxies both `/p2p/ws` and the HTTPS peer endpoints, so one public node serves both paths.

## 1. Linux VPS (Ubuntu / Debian, x86_64) - recommended
Any 2 vCPU / 2-4 GB RAM / 40 GB SSD VPS works (about EUR 4-5 per month at Hetzner, Contabo, OVH, Netcup). You need a domain or subdomain pointing at the VPS (A record), e.g. `node.example.com`.

```sh
# 1) install Veylon (verifies SHA-256 automatically), as root: installs to /opt/veylon, data in /var/lib/veylon/mainnet
curl -fsSL https://aegisai-sol.github.io/veylon-site/install.sh | sudo sh -s -- --no-start

# 2) create a public node folder (API/P2P stays on localhost; Caddy publishes it with TLS)
sudo useradd --system --home-dir /var/lib/veylon --shell /usr/sbin/nologin veylon 2>/dev/null || true
sudo mkdir -p /var/lib/veylon && sudo chown veylon:veylon /var/lib/veylon
sudo -u veylon /opt/veylon/bin/veylon-node init --network mainnet --yes --force \
  --dir /var/lib/veylon/mainnet --rpc 127.0.0.1:9545 \
  --public-url wss://node.example.com/p2p/ws --name my-public-node

# 3) firewall: SSH + HTTPS only (Caddy terminates TLS on 443 and needs 80 for the certificate)
sudo apt-get update && sudo apt-get install -y ufw
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```
(`--force` re-creates the folder if the installer already made one; only use it before the node holds anything you need, and back up `wallet.key` first.)

### Caddy reverse proxy (automatic HTTPS + wss://)
```sh
sudo apt-get install -y caddy
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
node.example.com {
    encode gzip
    reverse_proxy 127.0.0.1:9545
}
EOF
sudo systemctl reload caddy
```
Caddy obtains a Let's Encrypt certificate and forwards both the REST API (`/api/...`) and the WebSocket P2P endpoint (`/p2p/ws`) - Caddy proxies WebSocket upgrades automatically.

### systemd unit (24/7, auto-restart)
```sh
sudo tee /etc/systemd/system/veylon-node.service >/dev/null <<'EOF'
[Unit]
Description=Veylon mainnet public node (v2.0.0)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=veylon
Group=veylon
ExecStart=/opt/veylon/bin/veylon-node start --dir /var/lib/veylon/mainnet
Restart=always
RestartSec=10
NoNewPrivileges=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now veylon-node
```

### Check it
```sh
systemctl status veylon-node
journalctl -u veylon-node -f
/opt/veylon/bin/veylon-node status --rpc 127.0.0.1:9545
curl -s https://node.example.com/api/status | head -c 400   # chain_id veylon-mainnet, genesis_hash 0bdad840...4cc0, peers
```
Other people can then add your node as a bootnode: `veylon-node init ... --bootnode wss://node.example.com/p2p/ws`.
To mine on the VPS as well, use the Veylon Miner console (`veylon-miner --url http://127.0.0.1:9545 --address vey1... --threads N`); mining needs about 3 GB free RAM.

## 2. Windows Server / Windows PC with a public IP or router port forwarding
1. Install: download and double-click `Install-Veylon-Windows.bat` from https://aegisai-sol.github.io/veylon-site/download.html (installs to `%LOCALAPPDATA%\Veylon\app`).
2. Create a node folder that listens on all interfaces (PowerShell):
```powershell
$App = "$env:LOCALAPPDATA\Veylon\app"
& "$App\veylon-node.exe" init --network mainnet --yes --force --dir "$env:LOCALAPPDATA\Veylon\public" --rpc 0.0.0.0:9545 --public-url ws://YOUR_PUBLIC_IP:9545/p2p/ws
```
3. Open the port in Windows Firewall (PowerShell as Administrator):
```powershell
New-NetFirewallRule -DisplayName "Veylon node 9545" -Direction Inbound -Protocol TCP -LocalPort 9545 -Action Allow
```
4. Router: if the PC is behind a home router, add a port-forwarding rule TCP 9545 (external) -> this PC's LAN IP, port 9545 (internal). Use a fixed LAN IP (DHCP reservation). Check with an online port checker while the node runs.
5. Start the node (keep the window open, or install it as a service with `install-service.ps1` from the ZIP, run as Administrator):
```powershell
& "$env:LOCALAPPDATA\Veylon\app\veylon-node.exe" start --dir "$env:LOCALAPPDATA\Veylon\public"
```
Notes: `0.0.0.0:9545` exposes the node's read API and P2P endpoint to the internet without TLS. For `wss://` put Caddy for Windows (or IIS/nginx) with a domain in front, exactly like the Linux section, and keep `--rpc 127.0.0.1:9545`.

## 3. Raspberry Pi (ARM64)
The prebuilt release binaries are x86_64 only, so on a Raspberry Pi 4/5 (64-bit OS, 4 GB+ RAM recommended) build from source:
```sh
sudo apt-get update && sudo apt-get install -y build-essential pkg-config git curl clang
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
# source: the Veylon source archive (veylon-source-<commit>-v2.0.0.zip from the project's Veylon-Source folder) or the repository if you have access
unzip veylon-source-*-v2.0.0.zip -d veylon && cd veylon
cargo build --release -p veylon-node -p veylon-wallet -p veylon-miner
./target/release/veylon-node --version            # 2.0.0
./target/release/veylon-node mainnet-genesis --launch-time-ms 1797070320000 | grep 0bdad840   # must print the mainnet genesis hash
./target/release/veylon-node init --network mainnet --yes --dir ~/.veylon/mainnet --rpc 127.0.0.1:9545
./target/release/veylon-node start --dir ~/.veylon/mainnet
```
Then follow the Linux VPS steps (ufw, Caddy, systemd) using `target/release/veylon-node` paths. Honest notes: an ARM64 build has not been tested by the project yet; the build takes 20-60 minutes on a Pi; the `veylon-gpu` crate is not needed for a node. Mining on a Pi works but is slow.

## 4. Free hosting plans or a small server
A small server with a persistent disk (about EUR 4-5 per month) and the systemd unit above is the recommended always-on public node. Free plans that sleep when idle or lose their disk on restart make the node resync often. More independent owners make the network stronger.
