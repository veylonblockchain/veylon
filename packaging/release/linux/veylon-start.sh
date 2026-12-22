#!/usr/bin/env bash
# Veylon launcher (Linux): veylon-start.sh wallet|node|miner|console
# Sets up the node on first run, starts it in the background if needed, then opens the app in your browser.
set -u
APP="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
DATA="${VEYLON_DATA:-$HOME/.veylon/mainnet}"
RPC="${VEYLON_RPC:-127.0.0.1:9545}"
NODE="$APP/bin/veylon-node"
MODE="${1:-wallet}"
say() { echo "[veylon] $*"; command -v notify-send >/dev/null 2>&1 && [ -z "${VEYLON_QUIET:-}" ] && notify-send -i "$APP/icon.png" "Veylon" "$*" 2>/dev/null || true; }
fail() { echo "[veylon] ERROR: $*" >&2; command -v notify-send >/dev/null 2>&1 && notify-send -u critical "Veylon" "$*" 2>/dev/null; command -v zenity >/dev/null 2>&1 && zenity --error --text="Veylon: $*" 2>/dev/null; exit 1; }
up() { "$NODE" status --rpc "$RPC" >/dev/null 2>&1; }
if [ ! -f "$DATA/node.toml" ]; then
  say "First run: setting up your Veylon node in $DATA"
  mkdir -p "$(dirname "$DATA")"
  "$NODE" init --network mainnet --yes --dir "$DATA" --rpc "$RPC" --web-root "$APP/web" > "$(dirname "$DATA")/init.log" 2>&1 || fail "node setup failed, see $(dirname "$DATA")/init.log"
  chmod 600 "$DATA/wallet.key" 2>/dev/null || true
fi
[ "$MODE" = "setup-only" ] && exit 0
if [ "$MODE" = "console" ]; then
  export PATH="$APP/bin:$PATH"
  echo "Veylon console. Commands: veylon-node, veylon-wallet, veylon-miner (add --help to any)."
  echo "Node folder: $DATA   API: http://$RPC"
  "$NODE" status --rpc "$RPC" 2>&1 || echo "(node not running: start it with 'veylon-node start --dir $DATA')"
  exec "${SHELL:-bash}" -i
fi
if ! up; then
  say "Starting Veylon Node..."
  QV_NO_UPDATE_CHECK=1 nohup "$NODE" start --dir "$DATA" >> "$DATA/node.log" 2>&1 < /dev/null &
  for _ in $(seq 1 90); do up && break; sleep 1; done
  up || fail "the node did not start, see $DATA/node.log"
fi
case "$MODE" in
  wallet) URL="http://$RPC/wallet/" ;;
  miner)  URL="http://$RPC/app.html?mine=1" ;;
  *)      URL="http://$RPC/" ;;
esac
say "Veylon is running. Opening $URL"
[ -n "${VEYLON_NO_BROWSER:-}" ] && exit 0
( xdg-open "$URL" || sensible-browser "$URL" || x-www-browser "$URL" ) >/dev/null 2>&1 &
exit 0
