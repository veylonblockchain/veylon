#!/bin/sh
# Veylon v2.0.0 one-command installer for Linux (desktop and servers), x86_64.
#
#   curl -fsSL https://aegisai-sol.github.io/veylon-site/install.sh | sh
#   curl -fsSL https://aegisai-sol.github.io/veylon-site/install.sh | sh -s -- --server
#   curl -fsSL https://aegisai-sol.github.io/veylon-site/install.sh | sh -s -- --mine
#
# Options:
#   --server     headless server mode: print a systemd unit; install + enable it when run as root (or with --systemd)
#   --systemd    install the systemd unit (system unit as root, --user unit otherwise)
#   --mine       start the node in mining mode (mining waits for the mainnet launch gate: 2026-12-12 10:12 UTC)
#   --no-start   install only, do not start the node
#   --help       show this help
#
# Environment: VEYLON_DIR (install folder), VEYLON_DATA (mainnet node folder), VEYLON_BASE_URL (download mirror).
# Installs the desktop apps Veylon Node, Veylon Miner and Veylon Wallet (menu + desktop shortcuts; no browser).
# The download is always checked against SHA256SUMS.txt automatically; nothing has to be checked by hand.
set -eu

VERSION=2.0.0
FILE="veylon-${VERSION}-linux-x86_64.tar.gz"
BASE="${VEYLON_BASE_URL:-https://aegisai-sol.github.io/veylon-site/downloads}"
BASE="${BASE%/}"
SERVER=0; SYSTEMD=0; MINE=0; START=1

while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER=1 ;;
    --systemd) SYSTEMD=1 ;;
    --mine) MINE=1 ;;
    --no-start) START=0 ;;
    -h|--help) sed -n '2,16p' "$0" 2>/dev/null || echo "Veylon installer: --server --systemd --mine --no-start"; exit 0 ;;
    *) echo "Veylon installer: unknown option '$1' (use --help)" >&2; exit 2 ;;
  esac
  shift
done

say() { printf '%s\n' "[veylon] $*"; }
die() { printf '%s\n' "[veylon] ERROR: $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "this installer is for Linux. Windows: irm https://aegisai-sol.github.io/veylon-site/install.ps1 | iex"
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) die "unsupported CPU $(uname -m): Veylon ${VERSION} Linux builds are published for x86_64 only." ;;
esac

ROOT=0; [ "$(id -u)" = "0" ] && ROOT=1
if [ "$ROOT" = 1 ]; then
  APP="${VEYLON_DIR:-/opt/veylon}"; BINDIR=/usr/local/bin; DATA="${VEYLON_DATA:-/var/lib/veylon/mainnet}"
else
  APP="${VEYLON_DIR:-$HOME/.veylon}"; BINDIR="$HOME/.local/bin"; DATA="${VEYLON_DATA:-$HOME/.veylon/mainnet}"
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "curl or wget is required."
fi
command -v tar >/dev/null 2>&1 || die "tar is required."

TMP="$(mktemp -d 2>/dev/null || mktemp -d -t veylon)"
trap 'rm -rf "$TMP"' EXIT INT TERM

say "Veylon ${VERSION} (mainnet) installer"
say "Downloading ${FILE} ..."
fetch "$BASE/$FILE" "$TMP/$FILE" || die "download failed: $BASE/$FILE"
fetch "$BASE/SHA256SUMS.txt" "$TMP/SHA256SUMS.txt" || die "download failed: $BASE/SHA256SUMS.txt"

WANT="$(awk -v f="$FILE" '{ n=$2; sub(/^\*/, "", n); if (n == f) print tolower($1) }' "$TMP/SHA256SUMS.txt" | head -n 1)"
[ -n "$WANT" ] || die "SHA256SUMS.txt has no entry for $FILE. Aborting."
if command -v sha256sum >/dev/null 2>&1; then
  HAVE="$(sha256sum "$TMP/$FILE" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  HAVE="$(shasum -a 256 "$TMP/$FILE" | awk '{print tolower($1)}')"
else
  die "sha256sum or shasum is required to verify the download."
fi
if [ "$WANT" != "$HAVE" ]; then
  die "SHA-256 CHECKSUM MISMATCH for $FILE (expected $WANT, got $HAVE). Nothing was installed."
fi
say "SHA-256 verified: $HAVE"

tar -xzf "$TMP/$FILE" -C "$TMP" || die "could not extract $FILE"
SRC="$TMP/veylon-${VERSION}-linux-x86_64"
[ -x "$SRC/bin/veylon-node" ] || die "unexpected archive layout."

mkdir -p "$APP" "$BINDIR"
rm -rf "$APP/bin" "$APP/web"
cp -R "$SRC/bin" "$SRC/web" "$APP/"
rm -rf "$APP/gui"; [ -d "$SRC/gui" ] && cp -R "$SRC/gui" "$APP/"
rm -f "$APP/veylon-start.sh"
for f in Start-Veylon-Node.sh Start-Veylon-Miner.sh Start-Veylon-Wallet.sh Start-Veylon-Miner-Console.sh install-veylon.sh uninstall-veylon.sh icon.png README.txt; do
  [ -f "$SRC/$f" ] && cp "$SRC/$f" "$APP/"
done
chmod +x "$APP"/Start-Veylon-*.sh "$APP/gui/veylon_gui.py" 2>/dev/null || true
chmod +x "$APP"/bin/* 2>/dev/null || true

# Mainnet command-line launcher (start|mine|status|stop). Desktop apps: Start-Veylon-Node.sh, -Miner.sh, -Wallet.sh.
cat > "$APP/veylon-mainnet.sh" <<EOF
#!/bin/sh
# Veylon mainnet launcher: veylon-mainnet.sh [start|mine|status|stop]
APP="$APP"
DATA="$DATA"
NODE="\$APP/bin/veylon-node"
RPC=127.0.0.1:9545
CMD="\${1:-start}"
if [ ! -f "\$DATA/node.toml" ]; then
  echo "[veylon] First run: preparing the mainnet node folder \$DATA"
  mkdir -p "\$(dirname "\$DATA")"
  "\$NODE" init --network mainnet --yes --dir "\$DATA" --web-root "\$APP/web" || exit 1
  chmod 600 "\$DATA/wallet.key" 2>/dev/null || true
fi
up() { "\$NODE" status --rpc "\$RPC" >/dev/null 2>&1; }
case "\$CMD" in
  status) exec "\$NODE" status --rpc "\$RPC" ;;
  stop)
    if [ -f "\$DATA/node.pid" ] && kill "\$(cat "\$DATA/node.pid")" 2>/dev/null; then echo "[veylon] node stopped"; else echo "[veylon] node is not running (or was started differently)"; fi
    rm -f "\$DATA/node.pid"; exit 0 ;;
  start|mine) ;;
  *) echo "usage: veylon-mainnet.sh [start|mine|status|stop]"; exit 2 ;;
esac
if up; then
  echo "[veylon] node already running on http://\$RPC"
else
  mkdir -p "\$DATA"
  if [ "\$CMD" = mine ]; then
    nohup "\$NODE" mine --dir "\$DATA" --threads "\${VEYLON_THREADS:-2}" >> "\$DATA/node.log" 2>&1 < /dev/null &
  else
    nohup "\$NODE" start --dir "\$DATA" >> "\$DATA/node.log" 2>&1 < /dev/null &
  fi
  echo "\$!" > "\$DATA/node.pid"
  n=0; while [ "\$n" -lt 90 ]; do up && break; n=\$((n+1)); sleep 1; done
  up || { echo "[veylon] the node did not start, see \$DATA/node.log" >&2; exit 1; }
fi
echo "[veylon] Veylon mainnet node is running (API http://\$RPC)."
echo "[veylon] Log: \$DATA/node.log   Stop: \$APP/veylon-mainnet.sh stop"
echo "[veylon] Desktop apps: \$APP/Start-Veylon-Node.sh, Start-Veylon-Miner.sh, Start-Veylon-Wallet.sh"
EOF
chmod +x "$APP/veylon-mainnet.sh"

for b in veylon-node veylon-wallet veylon-miner; do ln -sf "$APP/bin/$b" "$BINDIR/$b"; done
ln -sf "$APP/veylon-mainnet.sh" "$BINDIR/veylon-mainnet"

for m in node miner wallet; do
  M="$(printf '%s' "$m" | cut -c1 | tr a-z A-Z)$(printf '%s' "$m" | cut -c2-)"
  printf '#!/bin/sh\nexec "%s/Start-Veylon-%s.sh" "$@"\n' "$APP" "$M" > "$BINDIR/veylon-$m-app"
  chmod +x "$BINDIR/veylon-$m-app"
done
printf '#!/bin/sh\nexec "%s/Start-Veylon-Miner-Console.sh" "$@"\n' "$APP" > "$BINDIR/veylon-miner-console"; chmod +x "$BINDIR/veylon-miner-console"

# Desktop apps (non-root desktop installs): Veylon Node, Veylon Miner, Veylon Wallet (native windows, no browser).
if [ "$ROOT" = 0 ] && [ "$SERVER" = 0 ]; then
  MENU="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
  mkdir -p "$MENU"
  rm -f "$MENU/veylon-mainnet.desktop"
  DESK=""; command -v xdg-user-dir >/dev/null 2>&1 && DESK="$(xdg-user-dir DESKTOP 2>/dev/null)"; [ -n "$DESK" ] || DESK="$HOME/Desktop"
  for m in Node Miner Wallet; do
    lc="$(printf '%s' "$m" | tr A-Z a-z)"
    cat > "$MENU/veylon-$lc.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Veylon $m
Comment=Veylon $m (mainnet desktop app)
Exec="$APP/Start-Veylon-$m.sh"
Icon=$APP/icon.png
Terminal=false
Categories=Office;Finance;
EOF
    chmod +x "$MENU/veylon-$lc.desktop"
    if [ -d "$DESK" ]; then cp "$MENU/veylon-$lc.desktop" "$DESK/" && chmod +x "$DESK/veylon-$lc.desktop"; fi
  done
  if ! python3 -c "import tkinter" 2>/dev/null; then say "For the desktop windows install Tk: sudo apt install python3-tk (without it the apps run in a terminal)."; fi
fi

say "Installed Veylon $("$APP/bin/veylon-node" --version 2>/dev/null || echo "$VERSION") into $APP"
say "Commands: $BINDIR/veylon-node, veylon-wallet, veylon-miner, veylon-mainnet"

# Prepare the mainnet node folder (allowed before launch; mining stays gated until 2026-12-12 10:12 UTC).
if [ ! -f "$DATA/node.toml" ]; then
  mkdir -p "$(dirname "$DATA")"
  "$APP/bin/veylon-node" init --network mainnet --yes --dir "$DATA" --web-root "$APP/web" > "$APP/init.log" 2>&1 \
    || { cat "$APP/init.log" >&2; die "mainnet node setup failed"; }
  chmod 600 "$DATA/wallet.key" 2>/dev/null || true
  say "Mainnet node folder ready: $DATA (wallet.key there is SECRET: back it up)"
else
  say "Existing mainnet node folder kept: $DATA"
fi

unit() {
  cat <<EOF
[Unit]
Description=Veylon mainnet node (v${VERSION})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$APP/bin/veylon-node $1 --dir $DATA
Restart=on-failure
RestartSec=10
$( [ "$ROOT" = 1 ] && printf 'User=veylon\nGroup=veylon\nStateDirectory=veylon\n' )
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
}
RUNMODE=start; [ "$MINE" = 1 ] && RUNMODE=mine

if [ "$SERVER" = 1 ] || [ "$SYSTEMD" = 1 ]; then
  if [ "$ROOT" = 1 ] && command -v systemctl >/dev/null 2>&1; then
    id veylon >/dev/null 2>&1 || useradd --system --home-dir /var/lib/veylon --shell /usr/sbin/nologin veylon 2>/dev/null || true
    mkdir -p "$(dirname "$DATA")"; chown -R veylon:veylon "$(dirname "$DATA")" 2>/dev/null || true
    unit "$RUNMODE" > /etc/systemd/system/veylon-node.service
    systemctl daemon-reload
    if [ "$START" = 1 ]; then systemctl enable --now veylon-node.service; else systemctl enable veylon-node.service; fi
    say "systemd service veylon-node installed. Status: systemctl status veylon-node"
    exit 0
  elif [ "$SYSTEMD" = 1 ] && command -v systemctl >/dev/null 2>&1; then
    mkdir -p "$HOME/.config/systemd/user"
    unit "$RUNMODE" | grep -v '^User=\|^Group=\|^StateDirectory=' | sed 's/multi-user.target/default.target/' > "$HOME/.config/systemd/user/veylon-node.service"
    systemctl --user daemon-reload
    if [ "$START" = 1 ]; then systemctl --user enable --now veylon-node.service; else systemctl --user enable veylon-node.service; fi
    say "user systemd service installed. Status: systemctl --user status veylon-node"
    exit 0
  else
    say "Server mode. To run the node as a systemd service, save this as /etc/systemd/system/veylon-node.service (as root):"
    echo "----------------------------------------------------------------"
    unit "$RUNMODE"
    echo "----------------------------------------------------------------"
    say "Then: sudo systemctl daemon-reload && sudo systemctl enable --now veylon-node"
    say "Or re-run this installer with sudo: curl -fsSL https://aegisai-sol.github.io/veylon-site/install.sh | sudo sh -s -- --server"
  fi
fi

case ":$PATH:" in *":$BINDIR:"*) ;; *) say "Note: add $BINDIR to PATH to use the commands by name: export PATH=\"$BINDIR:\$PATH\"" ;; esac

if [ "$START" = 1 ] && [ "$SERVER" = 0 ]; then
  if [ "$MINE" = 1 ]; then "$APP/veylon-mainnet.sh" mine; else "$APP/veylon-mainnet.sh" start; fi
  if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && [ -z "${VEYLON_NO_GUI:-}" ]; then ( VEYLON_DATA="$DATA" nohup "$APP/Start-Veylon-Node.sh" >/dev/null 2>&1 & ); say "Opening the Veylon Node desktop app."; fi
else
  if [ "$MINE" = 1 ]; then
    say "Start mining with: $APP/veylon-mainnet.sh mine"
  else
    say "Start the node with: $APP/veylon-mainnet.sh start"
  fi
fi
