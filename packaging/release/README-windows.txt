Veylon 2.0.0 for Windows 10/11 (64-bit) - Mainnet (genesis 2026-12-12 12:12 EET / 10:12 UTC). Coins can have real value. Shielded, EVM and bridges are NOT externally audited: use small amounts.

EASY START
  1. Extract the whole ZIP (right-click -> Extract All). Do not run the files from inside the ZIP.
  2. Double-click one of:
       Start-Veylon-Wallet.bat   opens your wallet in the browser
       Start-Veylon-Node.bat     starts the node and opens its dashboard
       Start-Veylon-Miner.bat    starts the node and mining
     The node runs in a minimized window called "Veylon Node". Close that window to stop it.
  If Windows SmartScreen appears: "More info" -> "Run anyway" (beta builds are not code-signed yet).

POWER USERS
  Veylon-Console.bat opens a command prompt with veylon-node.exe, veylon-wallet.exe, veylon-miner.exe.
  install-service.ps1 (Administrator) installs the node as a Windows service.

DATA
  Node folder: %LOCALAPPDATA%\Veylon\mainnet  (wallet.key = your mining wallet: back it up, never share it)
  Mining needs about 3 GB of free memory.

TEST STATUS: cross-compiled on Linux (x86_64-pc-windows-gnu) and tested under Wine; not yet run on a native
Windows PC by us. Please report problems.  Prototype software, not audited.
