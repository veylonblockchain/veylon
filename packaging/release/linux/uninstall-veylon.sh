#!/usr/bin/env bash
# Removes the Veylon programs and menu entries. Your wallet and chain data in ~/.veylon are KEPT.
APP="${XDG_DATA_HOME:-$HOME/.local/share}/veylon"
MENU="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
pkill -f "$APP/bin/veylon-node" 2>/dev/null || true
rm -f "$MENU"/veylon-{wallet,node,miner,console}.desktop
for b in veylon-node veylon-wallet veylon-miner; do [ "$(readlink "$HOME/.local/bin/$b")" = "$APP/bin/$b" ] && rm -f "$HOME/.local/bin/$b"; done
rm -rf "$APP"
echo "Veylon removed. Wallet and chain data kept in ~/.veylon (delete that folder yourself only if you have backed up your wallet)."
