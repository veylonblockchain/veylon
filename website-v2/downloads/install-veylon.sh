#!/bin/sh
# Veylon one-command installer for Linux servers (x86_64 and ARM64 / Raspberry Pi 64-bit).
# Downloads the latest release, checks its SHA-256, installs it to /opt/veylon and starts the node as a
# system service that comes back after a reboot. It also installs a daily self-update (systemd timer):
# the update takes only a NEWER release whose checksum list carries the Veylon ML-DSA-65 signature.
#
#   Node only:        curl -fsSL https://aegisai-sol.github.io/veylon-site/downloads/install-veylon.sh | sudo sh
#   Node and miner:   curl -fsSL https://aegisai-sol.github.io/veylon-site/downloads/install-veylon.sh | sudo sh -s -- --mine
#   Install only:     ... | sudo sh -s -- --no-start
#   No self-update:   ... | sudo sh -s -- --no-auto-update
#
# Safe to run again: it upgrades the programs and keeps your data (wallet and chain).
set -eu

BASE="${VEYLON_BASE_URL:-https://github.com/aegisai-sol/veylon-site/releases/latest/download}"
DIR="${VEYLON_DIR:-/opt/veylon}"
MINE=0; START=1; AUTO=1
for a in "$@"; do
  case "$a" in
    --mine) MINE=1 ;;
    --no-start) START=0 ;;
    --no-auto-update) AUTO=0 ;;
    -h|--help) sed -n '2,12p' "$0" 2>/dev/null; exit 0 ;;
    *) echo "unknown option: $a (use --mine, --no-start or --no-auto-update)" >&2; exit 2 ;;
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
  if [ "$MINE" = 1 ] && ! "$DIR/veylon-console" address 2>/dev/null | grep -q vey1; then
    say "mining WAITS: no wallet is made for you. Set your wallet address: sudo veylon-console address vey1...  then: sudo systemctl restart veylon"
  fi
else
  die "the service did not start. See: journalctl -u veylon -n 50"
fi

# ---- daily self-update (systemd timer) -------------------------------------------------------------
if [ "$AUTO" = 0 ]; then
  systemctl disable --now veylon-update.timer >/dev/null 2>&1 || true
  say "self-update is OFF (--no-auto-update). Update by running this installer again."
  exit 0
fi
cat > "$DIR/veylon-update.sh" <<'UPDATE_EOF'
#!/bin/sh
# Veylon daily self-update. Installed by install-veylon.sh; run by veylon-update.timer.
# Takes a release only if (1) it is NEWER than the installed one, (2) its checksum list and version list
# carry a valid ML-DSA-65 signature of the Veylon release key (checked by the installed veylon-node, key
# built in), (3) the package matches the signed SHA-256, (4) the new node starts. A failed start brings
# the previous programs back.
set -eu
DIR="${VEYLON_DIR:-/opt/veylon}"
SITE="${VEYLON_SITE_URL:-https://aegisai-sol.github.io/veylon-site/downloads}"
BASE="${VEYLON_BASE_URL:-https://github.com/aegisai-sol/veylon-site/releases/latest/download}"
WAIT="${VEYLON_UPDATE_WAIT:-30}"
log() { printf '%s\n' "[veylon-update] $*"; }
case "$(uname -m)" in
  x86_64|amd64) FILE=veylon-linux-x86_64.tar.gz ;;
  aarch64|arm64) FILE=veylon-linux-aarch64.tar.gz ;;
  *) log "unsupported processor"; exit 0 ;;
esac
LOCK="$DIR/.update.lock"
if ! mkdir "$LOCK" 2>/dev/null; then
  # a lock older than 2 hours is a leftover of a crashed run
  if [ -n "$(find "$LOCK" -maxdepth 0 -mmin +120 2>/dev/null)" ]; then rm -rf "$LOCK"; mkdir "$LOCK" || exit 0; else log "another update is running"; exit 0; fi
fi
T="$(mktemp -d)"; trap 'rm -rf "$T" "$LOCK"' EXIT INT TERM
NODE="$DIR/veylon-node"
[ -x "$NODE" ] || { log "no $NODE"; exit 1; }
for f in SHA256SUMS.txt SHA256SUMS.txt.mldsa65.sig updates.json updates.json.mldsa65.sig; do
  curl -fsSL --retry 2 -m 60 -o "$T/$f" "$SITE/$f" || { log "the site does not answer; will try again at the next run"; exit 0; }
done
"$NODE" release verify --file "$T/SHA256SUMS.txt" >/dev/null 2>&1 || { log "REFUSED: SHA256SUMS.txt signature is not valid"; exit 1; }
"$NODE" release verify --file "$T/updates.json" >/dev/null 2>&1 || { log "REFUSED: updates.json signature is not valid"; exit 1; }
NEW="$(grep -o '"version": *"[0-9][0-9.]*"' "$T/updates.json" | head -n 1 | grep -o '[0-9][0-9.]*')"
CUR="$("$NODE" --version 2>/dev/null | awk '{print $2}')"
[ -n "$NEW" ] && [ -n "$CUR" ] || { log "cannot read versions (new '$NEW', installed '$CUR')"; exit 1; }
if [ "$NEW" = "$CUR" ] || [ "$(printf '%s\n%s\n' "$CUR" "$NEW" | sort -V | tail -n 1)" != "$NEW" ]; then
  log "up to date (installed $CUR, signed latest $NEW)"; exit 0
fi
log "new signed release $NEW (installed $CUR): downloading $FILE ..."
WANT="$(awk -v f="$FILE" '{ n=$2; sub(/^\*/, "", n); if (n == f) print tolower($1) }' "$T/SHA256SUMS.txt" | head -n 1)"
[ -n "$WANT" ] || { log "the signed list has no entry for $FILE"; exit 1; }
curl -fL --retry 3 -m 900 -o "$T/$FILE" "$BASE/$FILE" || { log "download failed; will try again at the next run"; exit 0; }
HAVE="$(sha256sum "$T/$FILE" | awk '{print tolower($1)}')"
[ "$WANT" = "$HAVE" ] || { log "the package does not match the signed SHA-256 (the release may still be uploading); nothing changed"; exit 0; }
mkdir "$T/x"; tar -xzf "$T/$FILE" -C "$T/x"; chmod 755 "$T/x"/veylon-* 2>/dev/null || true
"$T/x/veylon-node" --version 2>/dev/null | grep -q " $NEW " || { log "the new node does not start as version $NEW; nothing changed"; exit 1; }
WAS=0; systemctl is-active --quiet veylon 2>/dev/null && WAS=1
rm -rf "$DIR/.prev"; mkdir "$DIR/.prev"
for p in "$DIR"/veylon-*; do case "$p" in *.sh) ;; *) cp -p "$p" "$DIR/.prev/" ;; esac; done
[ "$WAS" = 1 ] && systemctl stop veylon || true
for p in "$T/x"/veylon-*; do cp -f "$p" "$DIR/.new.$$" && chmod 755 "$DIR/.new.$$" && mv -f "$DIR/.new.$$" "$DIR/$(basename "$p")"; done
if [ "$WAS" = 1 ]; then
  systemctl start veylon || true
  sleep "$WAIT"
  if ! systemctl is-active --quiet veylon 2>/dev/null; then
    log "the service did not start with $NEW; putting $CUR back"
    systemctl stop veylon 2>/dev/null || true
    for p in "$DIR/.prev"/veylon-*; do cp -f "$p" "$DIR/.new.$$" && chmod 755 "$DIR/.new.$$" && mv -f "$DIR/.new.$$" "$DIR/$(basename "$p")"; done
    systemctl start veylon || true
    exit 1
  fi
fi
log "updated $CUR -> $NEW"
UPDATE_EOF
chmod 755 "$DIR/veylon-update.sh"
cat > /etc/systemd/system/veylon-update.service <<EOF
[Unit]
Description=Veylon self-update (signed releases only)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$DIR/veylon-update.sh
EOF
cat > /etc/systemd/system/veylon-update.timer <<EOF
[Unit]
Description=Veylon self-update, once a day

[Timer]
OnBootSec=15min
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now veylon-update.timer >/dev/null 2>&1 || say "could not start the update timer (the node itself runs)"
say "self-update ON: checks once a day. See: journalctl -u veylon-update   Off: systemctl disable --now veylon-update.timer"
