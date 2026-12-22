#!/usr/bin/env bash
# Builds the downloadable Veylon release bundles into website-v2/downloads/ (+ SHA256SUMS.txt, release.json).
# Needs: static musl + mingw Windows builds (scripts/build-static-linux.sh; cargo build --target x86_64-pc-windows-gnu).
set -euo pipefail
cd "$(dirname "$0")/../.."
V=$(tr -d ' \r\n' < VERSION)   # the ONE release version (MAJOR.MINOR.PATCH); scripts/sync-version.py spreads it, release-verify.py enforces it
[ "$V" = "$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)" ] || { echo "FAIL: VERSION ($V) != Cargo.toml workspace version; run scripts/sync-version.py"; exit 1; }
# The binaries must have been built with the same commit: VEYLON_GIT_HASH=$(git rev-parse --short=12 HEAD) cargo build --release ... (build.rs embeds it in --version)
GIT_SHORT=$(git rev-parse --short=12 HEAD); python3 scripts/release-verify.py || { echo "FAIL: source tree version check"; exit 1; }
OUT=website-v2/downloads; ST=release-out/stage; rm -rf "$ST"; mkdir -p "$OUT" "$ST"
# website-v2/ is the source of truth (hand-maintained pages such as pool.html); do not regenerate it here
rm -f "$OUT"/veylon-*
web() { mkdir -p "$1"; (cd website-v2 && tar --exclude=./downloads -cf - .) | tar -xf - -C "$1"; }
# Linux
L="$ST/veylon-$V-linux-x86_64"; mkdir -p "$L/bin"
for b in veylon-node veylon-wallet veylon-miner; do install -m755 target/x86_64-unknown-linux-musl/release/$b "$L/bin/"; done
web "$L/web"; cp packaging/release/linux/*.sh "$L/"; cp packaging/release/README-linux.txt "$L/README.txt"; cp website-v2/assets/logo-192.png "$L/icon.png"
(cd "$ST" && tar --owner=0 --group=0 -czf "../../$OUT/veylon-$V-linux-x86_64.tar.gz" "veylon-$V-linux-x86_64")
# Windows
W="$ST/veylon-$V-windows-x86_64"; mkdir -p "$W"
for b in veylon-node veylon-wallet veylon-miner; do cp target/x86_64-pc-windows-gnu/release/$b.exe "$W/"; done
web "$W/web"; cp packaging/release/windows/* "$W/"; cp packaging/windows/*.ps1 "$W/"; cp packaging/release/README-windows.txt "$W/README.txt"
python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1], 'zip', sys.argv[2], sys.argv[3])" "$OUT/veylon-$V-windows-x86_64" "$ST" "veylon-$V-windows-x86_64"
python3 packaging/release/release_json.py "$V" "$(git rev-parse --short HEAD)"
python3 packaging/release/make-manifests.py "$OUT" && cat "$OUT/SHA256SUMS.txt"
# Gate: refuse to finish with any version/checksum mismatch (assets, SHA256SUMS, release.json, binaries' --version and commit)
python3 scripts/release-verify.py --assets "$OUT" --bins target/x86_64-unknown-linux-musl/release --commit "$GIT_SHORT" || { echo "RELEASE REFUSED: version/checksum mismatch (see FAIL lines above)"; exit 1; }
