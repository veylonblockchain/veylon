# Start a Veylon node (Windows 10/11 and Linux)

Status: **testnet-v2 public beta** (coins have no value). **Mainnet is STOPPED** (launch date TBA); nothing in this guide starts a mainnet node.
Release: `v2.0.0-rc.3`. Downloads: https://aegisai-sol.github.io/veylon-site/download.html

Honest status: STARK Phase 2 is sound, not yet zero-knowledge; shielded transactions remain OFF on mainnet until ZK trace masking and an external audit pass.

## 1. Download and verify (always check SHA-256)

| OS | File | Download |
|---|---|---|
| Linux x86_64 (static musl) | `veylon-2.0.0-rc.3-linux-x86_64.tar.gz` | https://aegisai-sol.github.io/veylon-site/downloads/veylon-2.0.0-rc.3-linux-x86_64.tar.gz |
| Windows 10/11 x86_64 | `veylon-2.0.0-rc.3-windows-x86_64.zip` | https://aegisai-sol.github.io/veylon-site/downloads/veylon-2.0.0-rc.3-windows-x86_64.zip |
| Checksums | `SHA256SUMS.txt` | https://aegisai-sol.github.io/veylon-site/downloads/SHA256SUMS.txt |

**Linux**
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing      # must print: <file>: OK
tar xzf veylon-2.0.0-rc.3-linux-x86_64.tar.gz
```

**Windows (PowerShell)**
```powershell
Get-FileHash .\veylon-2.0.0-rc.3-windows-x86_64.zip -Algorithm SHA256
# compare the Hash value with the line for the .zip in SHA256SUMS.txt; they must be identical
Expand-Archive .\veylon-2.0.0-rc.3-windows-x86_64.zip -DestinationPath .\veylon
```
(Command Prompt alternative: `certutil -hashfile veylon-2.0.0-rc.3-windows-x86_64.zip SHA256`.)
The Windows binaries are not code-signed yet, so SmartScreen may warn; the SHA-256 check is your proof that the file is the published one.
Windows note: the rc.3 Windows build was tested under Wine on Linux; a run on a native Windows 10/11 PC is still an open test item.
The zip also contains double-click launchers: `Start-Veylon-Node.bat`, `Start-Veylon-Miner.bat`, `Start-Veylon-Wallet.bat`, `Veylon-Console.bat`.

Every command below is the same on Windows; use `veylon-node.exe` etc. (or the launchers) and `.\` paths in PowerShell.

## 2. Run a full node (`veylon-node`)
```bash
./veylon-node init --dir mynode            # creates node folder: config, built-in testnet-v2 genesis, wallet.key for payouts
./veylon-node start --dir mynode           # full node, syncs from the public seeds (API on 127.0.0.1:8545)
./veylon-node status --dir mynode          # plain-language status (height, peers, sync)
```
Optional: `--public-url wss://your.host/p2p/ws` if the PC accepts inbound connections (default: outbound-only), `--web-root <site folder>` to serve the local web app.

### Mine with the node itself
```bash
./veylon-node mine --dir mynode            # mines to this node's wallet (mynode/wallet.addr)
./veylon-node mine --dir mynode --threads 4 --cpu-percent 60
```

### Built-in pool for your own PCs and phones (`--pool-enable`)
```bash
./veylon-node start --dir mynode --pool-enable --pool-name home-pool
```
Rewards are split PPLNS inside the block's coinbase and paid directly to each worker's address (the pool never holds coins). See `docs/POOL-SERVER.md`.

## 3. Standalone miner (`veylon-miner`)
```bash
./veylon-miner --url http://127.0.0.1:8545 --address <your veyt1... address>          # solo, against your node
./veylon-miner --pool http://<pool-node>:8545 --address <veyt1...> --worker pc-1     # pool worker
./veylon-miner --url http://127.0.0.1:8545 --address <veyt1...> --light               # low-RAM PC: no 2 GiB dataset (about 20x slower)
```
`veylon-node bench` measures this computer's hashrate for both algorithms.

## 4. Wallet (`veylon-wallet`)
```bash
./veylon-wallet new                          # encrypted keystore wallet.json (Argon2id + AES-256-GCM); asks for a password
./veylon-wallet address
./veylon-wallet balance                      # syncs from --rpc (default 127.0.0.1:8545)
./veylon-wallet send --to <veyt1...> --amount 1.5
```
Non-interactive use: `--password-file <file>` or `VEYLON_WALLET_PASS`. Back up with `export-seed` and keep the seed offline.

### Pay a `.vey` name with mined coins (shielded-enabled testnet)
On testnet-v2, mining rewards arrive as **shielded notes**, while `.vey` names are paid from the **transparent account**. Move funds first:
```bash
./veylon-wallet unshield --amount 30 --wait          # shielded notes -> your transparent account (amount becomes public)
./veylon-wallet domain-register --name myname --wait # 5+ chars: 1 VEY/term on new chains (5 VEY on testnet-v2 legacy fees); on chains with a Genesis Treasury (mainnet since block 29,900) all of it goes to the Treasury, nothing is burned
./veylon-wallet domain-resolve --name myname
```
`unshield` needs nodes that run the release containing it (after `v2.0.0-rc.3`); older nodes reject the transaction.

## 5. Stop / update
- Stop with Ctrl+C (or close the launcher window). Data stays in the node folder.
- `veylon-node update-check` reads the ML-DSA-65 signed release manifest and never installs anything by itself.
