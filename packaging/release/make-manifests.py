#!/usr/bin/env python3
"""Writes SHA256SUMS.txt, updates.json and android.json FROM THE REAL FILES in a release folder.

  python3 packaging/release/make-manifests.py [DIR]      (default: website-v2/downloads)

* SHA256SUMS.txt lists EVERY asset (all files except itself, the manifests and *.sig).
* updates.json (product veylon-apps) lists the app packages  veylon-<edition>-<V>-<platform>.zip|tar.gz
  with edition in node-miner|node|miner|wallet and platform in windows-x86_64|linux-x86_64|linux-aarch64
  (this is exactly what apps/src/update.rs reads). If no such package exists, updates.json is NOT written
  (an old one is left alone and release-verify.py will say so).
* android.json lists veylon-<V>-android.apk, versionCode from android/AndroidManifest.xml.
* The version is the ONE in VERSION. Manifests are written unsigned: the signature (.mldsa65.sig) needs the
  release/update key, which only the owner uses (veylon-node release sign). Nothing here touches any key.
"""
import hashlib, json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
V = (ROOT / "VERSION").read_text().strip()
D = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "website-v2" / "downloads"
EDITIONS = ("node-miner", "node", "miner", "wallet")
PLATFORMS = ("windows-x86_64", "linux-x86_64", "linux-aarch64")
SKIP = {"SHA256SUMS.txt", "updates.json", "android.json", "release.json"}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def dump(name, obj):
    (D / name).write_text(json.dumps(obj, indent=1) + "\n", encoding="utf-8", newline="\n")


assets = sorted(p for p in D.iterdir() if p.is_file() and p.name not in SKIP and not p.name.endswith(".sig"))
if not assets:
    sys.exit(f"FAIL: no assets in {D}")
sums = "".join(f"{sha(p)}  {p.name}\n" for p in assets)
(D / "SHA256SUMS.txt").write_text(sums, encoding="utf-8", newline="\n")
print(f"SHA256SUMS.txt: {len(assets)} assets")

pk = re.compile(rf"^veylon-({'|'.join(EDITIONS)})-{re.escape(V)}-({'|'.join(PLATFORMS)})\.(zip|tar\.gz)$")
files = []
for p in assets:
    m = pk.match(p.name)
    if m:
        files.append(dict(platform=m[2], edition=m[1], file=p.name, size=p.stat().st_size, sha256=sha(p)))
if files:
    dump("updates.json", dict(product="veylon-apps", version=V, files=files))
    print(f"updates.json: version {V}, {len(files)} packages")
else:
    print(f"updates.json: no veylon-<edition>-{V}-<platform> packages here; not written")

apk = D / f"veylon-{V}-android.apk"
if apk.is_file():
    code = re.search(r'android:versionCode="(\d+)"', (ROOT / "android" / "AndroidManifest.xml").read_text()).group(1)
    dump("android.json", dict(product="veylon-android", version=V, versionCode=int(code), file=apk.name, size=apk.stat().st_size, sha256=sha(apk)))
    print(f"android.json: version {V}, versionCode {code}")
else:
    print(f"android.json: {apk.name} missing; not written")
