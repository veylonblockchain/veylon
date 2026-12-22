#!/bin/sh
# Veylon one-command installer for Linux servers (x86_64 and ARM64 / Raspberry Pi 64-bit).
# Downloads the latest release, checks its SHA-256, installs it to /opt/veylon and starts the node as a
# system service that comes back after a reboot.
#
#   Node only:        curl -fsSL https://aegisai-sol.github.io/veylon-site/downloads/install-veylon.sh | sudo sh
#   Node and miner:   curl -fsSL https://aegisai-sol.github.io/veylon-site/downloads/install-veylon.sh | sudo sh -s -- --mine
#   Install only:     ... | sudo sh -s -- --no-start
#
# Safe to run again: it upgrades the programs and keeps your data (wallet and chain).
set -eu

BASE="${VEYLON_BASE_URL:-https://github.com/aegisai-sol/veylon-site/releases/latest/download}"
DIR="${VEYLON_DIR:-/opt/veylon}"
MINE=0; START=1
for a in "$@"; do
  case "$a" in
    --mine) MINE=1 ;;
    --no-start) START=0 ;;
    -h|--help) sed -n '2,10p' "$0" 2>/dev/null; exit 0 ;;
    *) echo "unknown option: $a (use --mine or --no-start)" >&2; exit 2 ;;
  esac
done
say() { printf '%s\n' "[veylon] $*"; }
die() { printf '%s\n' "[veylon] ERROR: $*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "this installer is for Linux."
[ "$(id -u)" = 0 ] || die "run it as root: put 'sudo' before 'sh' (curl ... | sudo sh)."
case "$(uname -m)" in
  x86_64|amd64) FILE=veylon-linux-x86_64.tar.gz ;;
  aarch64|arm64) FILE=veylon-linux-aarch64.tar.gz ;;
  *) die "unsupported processor $(uname -m). Needed: x86_64 or 64-bit ARM (aarch64). 32-bit ARM is not built." ;;
esac
command -v systemctl >/dev/null 2>&1 || die "systemd is required for the service. You can still run it in front: ./veylon-console run"

if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    say "installing curl, tar and ca-certificates ..."
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl tar coreutils ca-certificates
  else
    die "curl, tar and sha256sum are required."
  fi
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT INT TERM
say "downloading $FILE ..."
curl -fL --retry 3 -m 900 -o "$TMP/$FILE" "$BASE/$FILE" || die "download failed: $BASE/$FILE"
curl -fsSL --retry 3 -m 60 -o "$TMP/SHA256SUMS.txt" "$BASE/SHA256SUMS.txt" || die "download failed: $BASE/SHA256SUMS.txt"
WANT="$(awk -v f="$FILE" '{ n=$2; sub(/^\*/, "", n); if (n == f) print tolower($1) }' "$TMP/SHA256SUMS.txt" | head -n 1)"
[ -n "$WANT" ] || die "SHA256SUMS.txt has no entry for $FILE. Stopped."
HAVE="$(sha256sum "$TMP/$FILE" | awk '{print tolower($1)}')"
[ "$WANT" = "$HAVE" ] || die "the download does not match its SHA-256 (wanted $WANT, got $HAVE). Stopped, nothing installed."
say "SHA-256 OK"

if systemctl is-active --quiet veylon 2>/dev/null; then say "stopping the running service for the upgrade ..."; systemctl stop veylon || true; fi
mkdir -p "$DIR"
tar -xzf "$TMP/$FILE" -C "$DIR"
chmod 755 "$DIR"/veylon-*
for p in veylon-console veylon-node veylon-miner veylon-wallet; do [ -x "$DIR/$p" ] && ln -sf "$DIR/$p" "/usr/local/bin/$p"; done
say "installed in $DIR"

if [ "$START" = 0 ]; then
  say "not started (--no-start). Start later: cd $DIR && ./veylon-console service"; exit 0
fi
if [ "$MINE" = 1 ]; then "$DIR/veylon-console" service --mine; else "$DIR/veylon-console" service; fi
sleep 5
if systemctl is-active --quiet veylon 2>/dev/null; then
  say "the service 'veylon' is running. Logs: journalctl -u veylon -f   Stop: systemctl disable --now veylon"
else
  die "the service did not start. See: journalctl -u veylon -n 50"
fi
