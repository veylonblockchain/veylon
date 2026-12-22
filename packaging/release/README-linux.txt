Veylon 2.0.0 for Linux (x86_64) - Mainnet (genesis 2026-12-12 12:12 EET / 10:12 UTC). Coins can have real value. Shielded, EVM and bridges are NOT externally audited: use small amounts.

EASY START
  1. Double-click install-veylon.sh (choose "Run"), or in a terminal: ./install-veylon.sh
  2. Open "Veylon Wallet", "Veylon Node" or "Veylon Miner" from your applications menu.
     The node starts in the background and the app opens in your browser at http://127.0.0.1:9545
  Without installing: ./veylon-start.sh wallet   (or node / miner / console)

WHAT IS INSIDE
  bin/veylon-node    full node + built-in miner + local dashboard/web wallet server
  bin/veylon-wallet  command-line wallet
  bin/veylon-miner   standalone miner
  web/               the Veylon web apps served by your node (wallet, dashboard, explorer, forge)
  Static binaries (musl): work on any 64-bit Linux, no dependencies.

DATA
  Node folder: ~/.veylon/mainnet  (wallet.key = your mining wallet: back it up, never share it)
  Mining needs about 3 GB of free memory. Mining and transactions open at the genesis time; the node connects to the public
  mainnet seeds and checks the genesis hash 0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0.

COMMAND LINE: open "Veylon Console", or see docs: veylon-node --help, veylon-wallet --help, veylon-miner --help
Prototype software, not audited.
