#!/usr/bin/env bash
# Re-packs the published Veylon release bundles with the current website-v2/ as web/ and the current launcher scripts / READMEs,
# keeping the node / wallet / miner binaries byte-for-byte identical (checked). Nothing is recompiled.
# usage: packaging/release/repack-web.sh [work-dir]
set -euo pipefail
cd "$(dirname "$0")/../.."
V=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
OUT=website-v2/downloads
WORK=${1:-release-out/repack}
LTGZ="veylon-$V-linux-x86_64.tar.gz"; WZIP="veylon-$V-windows-x86_64.zip"
rm -rf "$WORK"; mkdir -p "$WORK/old" "$WORK/lin" "$WORK/win"
cp "$OUT/$LTGZ" "$OUT/$WZIP" "$WORK/old/"
tar -xzf "$WORK/old/$LTGZ" -C "$WORK/lin"
(cd "$WORK/win" && unzip -q "../old/$WZIP")
L="$WORK/lin/veylon-$V-linux-x86_64"; W="$WORK/win/veylon-$V-windows-x86_64"
bins() { (cd "$L" && sha256sum bin/veylon-node bin/veylon-wallet bin/veylon-miner); (cd "$W" && sha256sum veylon-node.exe veylon-wallet.exe veylon-miner.exe); }
bins > "$WORK/bins-before.txt"
web() { rm -rf "$1"; mkdir -p "$1"; (cd website-v2 && tar --exclude=./downloads -cf - .) | tar -xf - -C "$1"; }
web "$L/web"; web "$W/web"
# launchers + READMEs (text only; same copies as build-release.sh makes)
cp packaging/release/linux/*.sh "$L/"; cp packaging/release/README-linux.txt "$L/README.txt"
cp packaging/release/windows/* "$W/"; cp packaging/windows/*.ps1 "$W/"; cp packaging/release/README-windows.txt "$W/README.txt"
bins > "$WORK/bins-after.txt"
cmp "$WORK/bins-before.txt" "$WORK/bins-after.txt"
(cd "$WORK/lin" && tar --owner=0 --group=0 -czf "../new-$LTGZ" "veylon-$V-linux-x86_64")
python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1], 'zip', sys.argv[2], sys.argv[3])" "$WORK/new-veylon-$V-windows-x86_64" "$WORK/win" "veylon-$V-windows-x86_64"
cp "$WORK/new-$LTGZ" "$OUT/$LTGZ"; cp "$WORK/new-veylon-$V-windows-x86_64.zip" "$OUT/$WZIP"
(cd "$OUT" && sha256sum veylon-$V-* > SHA256SUMS.txt && cat SHA256SUMS.txt)
python3 packaging/release/release_json.py "$V" "${RELEASE_COMMIT:-$(git rev-parse --short HEAD)}"
echo "binaries byte-identical before/after:"; cat "$WORK/bins-after.txt"
