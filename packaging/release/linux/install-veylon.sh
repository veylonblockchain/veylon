#!/usr/bin/env bash
# Veylon installer for Linux (x86_64). No root needed: installs into your user account only.
#   ./install-veylon.sh            install + add Veylon Wallet / Node / Miner / Console to the app menu
#   ./install-veylon.sh --no-launch  install without opening the wallet afterwards
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="${XDG_DATA_HOME:-$HOME/.local/share}/veylon"
BIN="$HOME/.local/bin"
MENU="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
echo "Installing Veylon (Mainnet v2.0.0: coins can have real value) into $APP"
mkdir -p "$APP" "$BIN" "$MENU"
rm -rf "$APP/bin" "$APP/web"
cp -r "$HERE/bin" "$HERE/web" "$APP/"
cp "$HERE/veylon-start.sh" "$HERE/uninstall-veylon.sh" "$HERE/icon.png" "$HERE/README.txt" "$APP/"
chmod +x "$APP"/bin/* "$APP/veylon-start.sh" "$APP/uninstall-veylon.sh"
for b in veylon-node veylon-wallet veylon-miner; do ln -sf "$APP/bin/$b" "$BIN/$b"; done
mk() { # file name comment arg terminal
  cat > "$MENU/$1.desktop" <<D
[Desktop Entry]
Type=Application
Name=$2
Comment=$3
Exec="$APP/veylon-start.sh" $4
Icon=$APP/icon.png
Terminal=$5
Categories=Office;Finance;
D
  chmod +x "$MENU/$1.desktop"
}
mk veylon-wallet "Veylon Wallet" "Post-quantum Veylon wallet (Mainnet)" wallet false
mk veylon-node "Veylon Node" "Run a Veylon full node and open its dashboard" node false
mk veylon-miner "Veylon Miner" "Mine test VEY with this computer" miner false
mk veylon-console "Veylon Console" "Command line: veylon-node, veylon-wallet, veylon-miner" console true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$MENU" >/dev/null 2>&1 || true
# set up the node folder now (first run), without starting anything
VEYLON_QUIET=1 VEYLON_NO_BROWSER=1 "$APP/veylon-start.sh" setup-only >/dev/null 2>&1 &
SETUP=$!
echo
echo "Done. Open 'Veylon Wallet', 'Veylon Node', 'Veylon Miner' or 'Veylon Console' from your applications menu."
echo "Command line: veylon-node / veylon-wallet / veylon-miner (in $BIN)."
case ":$PATH:" in *":$BIN:"*) ;; *) echo "Note: add $BIN to your PATH for the command line tools.";; esac
echo "Uninstall: $APP/uninstall-veylon.sh (keeps your wallet and chain data in ~/.veylon)"
wait $SETUP 2>/dev/null || true
if [ "${1:-}" != "--no-launch" ] && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then "$APP/veylon-start.sh" wallet; fi
