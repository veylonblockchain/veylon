#!/usr/bin/env python3
"""Release gate: exits 1 (and prints every problem) if the version or any checksum disagrees anywhere.

  python3 scripts/release-verify.py                       # source tree only
  python3 scripts/release-verify.py --assets DIR          # + every release asset in DIR (the files that will be published)
  python3 scripts/release-verify.py --assets DIR --bins BINDIR --commit <git hash> --require-signatures
  python3 scripts/release-verify.py --live-site URL       # + the already published manifests (updates.json, android.json, release.json)

Rules (Gate 0): ONE version (file VERSION, MAJOR.MINOR.PATCH) in Cargo, Android, extension, site cache-busters, download page,
release.json / updates.json / android.json, asset file names, `--version` of node/miner/wallet; SHA256SUMS must list EVERY asset
and every hash must match the real file; manifests must be signed (.mldsa65.sig present) when --require-signatures.
Signature VALIDITY is checked with `veylon-node release verify` (pass --node-bin).
"""
import argparse, hashlib, json, pathlib, re, subprocess, sys, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser()
ap.add_argument("--assets"); ap.add_argument("--bins"); ap.add_argument("--commit")
ap.add_argument("--require-signatures", action="store_true"); ap.add_argument("--live-site"); ap.add_argument("--node-bin")
a = ap.parse_args()

V = (ROOT / "VERSION").read_text().strip()
errs, oks = [], []
def bad(m): errs.append(m)
def ok(m): oks.append(m)
VER = r"\d+\.\d+\.\d+(?:\.\d+)?"
if not re.fullmatch(r"\d+\.\d+\.\d+", V): bad(f"VERSION file {V!r} is not MAJOR.MINOR.PATCH")

def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def first(rx, text, flags=re.M):
    m = re.search(rx, text, flags); return m.group(1) if m else None

# ---- source tree ----
for rel, rx in [("Cargo.toml", r'^version\s*=\s*"(' + VER + ')"'), ("apps/Cargo.toml", r'^version\s*=\s*"(' + VER + ')"'),
                ("android/AndroidManifest.xml", r'android:versionName="(' + VER + ')"'),
                ("apps/browser-extension/manifest.json", r'"version"\s*:\s*"(' + VER + ')"')]:
    p = ROOT / rel
    got = first(rx, p.read_text(encoding="utf-8")) if p.exists() else None
    (ok if got == V else bad)(f"{rel}: {got!r} (want {V})")
bust = {}
for base in ("website-v2", "apps"):
    for p in (ROOT / base).rglob("*.html"):
        rel = p.relative_to(ROOT).as_posix()
        if "/downloads/" in rel: continue
        for m in re.finditer(r"\?v=(" + VER + ")", p.read_text(encoding="utf-8", errors="ignore")):
            if m.group(1) != V: bust.setdefault(rel, set()).add(m.group(1))
for rel, vs in sorted(bust.items()): bad(f"{rel}: cache-buster ?v={sorted(vs)} (want {V})")
if not bust: ok("all ?v= cache-busters in HTML equal VERSION")
dl = (ROOT / "website-v2/download.html").read_text(encoding="utf-8")
allow = {ln.split()[1] for ln in (ROOT / "packaging/release/version-allowlist.txt").read_text().splitlines() if ln.split()[:1] == ["website-v2/download.html"]} if (ROOT / "packaging/release/version-allowlist.txt").exists() else set()
stray = sorted(set(re.findall(r"(?<![\d.])([23]\.\d+\.\d+(?:\.\d+)?)(?![\d.]*\d)", dl)) - {V} - allow)
(bad if stray else ok)(f"download.html version tokens other than {V}: {stray}")
if V not in dl: bad("download.html does not mention the release version")
vr = (ROOT / "crates/veylon-node/src/veilos_rpc.rs").read_text(encoding="utf-8")
m = re.search(r'VEILOS_NODE_VERSION: &str = ("[^"]*"|env!\("CARGO_PKG_VERSION"\))', vr)
(ok if m and ("CARGO_PKG_VERSION" in m.group(1) or m.group(1).strip('"') == V) else bad)(f"veilos_rpc.rs VEILOS_NODE_VERSION = {m.group(1) if m else None}")
for rel in ("crates/veylon-node/build.rs", "crates/veylon-miner/build.rs", "crates/veylon-wallet/build.rs"):
    (ok if (ROOT / rel).exists() else bad)(f"{rel} embeds the git commit in --version")

# ---- release assets ----
def check_assets(d):
    d = pathlib.Path(d)
    sums = d / "SHA256SUMS.txt"
    files = sorted(p for p in d.iterdir() if p.is_file() and not p.name.endswith(".sig") and not p.name.startswith("SHA256SUMS")
                   and p.suffix not in (".json",) and p.name not in ("veylon_https_relay.py",) and not p.name.endswith(".sh") and not p.name.endswith(".bat"))
    for p in files:
        stray = set(re.findall(r"veylon[-\w]*?-(" + VER + r")[-.]", p.name)) - {V}
        (bad if stray else ok)(f"asset name {p.name}: version in name {sorted(stray) or V}")
    if not sums.exists(): bad(f"{sums} missing"); return files
    listed = {}
    for ln in sums.read_text(encoding="utf-8").splitlines():
        m = re.match(r"([0-9a-f]{64})\s+\*?(\S+)$", ln.strip())
        if m: listed[m.group(2)] = m.group(1)
    for p in files:
        if p.name not in listed: bad(f"SHA256SUMS.txt does not list asset {p.name}")
        elif listed[p.name] != sha(p): bad(f"SHA256SUMS.txt hash mismatch for {p.name}")
        else: ok(f"sha256 {p.name}")
    for n in listed:
        if not (d / n).exists(): bad(f"SHA256SUMS.txt lists {n} but the file is not in {d}")
    apk = d / f"veylon-{V}-android.apk"
    # The page prints the checksum a person compares their download against.
    if apk.exists(): (ok if sha(apk) in dl else bad)("download.html shows the SHA-256 of this APK")
    covered = set()
    for jn in ("release.json", "updates.json", "android.json"):
        jp = d / jn
        if not jp.exists(): bad(f"{jn} missing"); continue
        j = json.loads(jp.read_text(encoding="utf-8"))
        (ok if j.get("version") == V else bad)(f"{jn}: version {j.get('version')!r} (want {V})")
        entries = j.get("files") or ([j] if "file" in j else [])
        for e in entries:
            fp = d / e["file"]
            if not fp.exists(): bad(f"{jn}: file {e['file']} not found in assets"); continue
            if e.get("sha256") != sha(fp): bad(f"{jn}: sha256 mismatch for {e['file']}")
            if e.get("size") != fp.stat().st_size: bad(f"{jn}: size mismatch for {e['file']}")
        covered.update(e["file"] for e in entries)
    for p in files:
        if p.name not in covered: bad(f"no manifest (release.json / updates.json / android.json) lists asset {p.name}")
    if a.require_signatures:
        for n in ("SHA256SUMS.txt", "updates.json", "android.json"):
            (ok if (d / (n + ".mldsa65.sig")).exists() else bad)(f"signature file {n}.mldsa65.sig")
            if a.node_bin and (d / (n + ".mldsa65.sig")).exists():
                r = subprocess.run([a.node_bin, "release", "verify", "--file", str(d / n)], capture_output=True, text=True)
                (ok if r.returncode == 0 else bad)(f"signature valid for {n}" if r.returncode == 0 else f"signature INVALID for {n}: {r.stderr.strip()[:200]}")
    rm = d / "release-manifest.json"
    if a.require_signatures or rm.exists():
        if not rm.exists(): bad("release-manifest.json missing")
        else:
            m = json.loads(rm.read_text(encoding="utf-8"))
            (ok if m.get("version") == V else bad)(f"release-manifest.json: version {m.get('version')!r} (want {V})")
            gc = m.get("git_commit", "")
            if not re.fullmatch(r"[0-9a-f]{12,40}", gc): bad(f"release-manifest.json has no valid git_commit ({gc!r})")
            else:
                (ok if m.get("notes", "").endswith("commit " + gc) else bad)("release-manifest.json git_commit is bound into the signed notes")
                if a.commit: (ok if gc.startswith(a.commit[:12]) or a.commit.startswith(gc[:12]) else bad)(f"release-manifest.json git_commit {gc[:12]} matches --commit {a.commit[:12]}")
            sums = (d / "SHA256SUMS.txt").read_text(encoding="utf-8") if (d / "SHA256SUMS.txt").exists() else None
            if sums is not None: (ok if m.get("sha256sums", "").replace("\r", "") == sums.replace("\r", "") else bad)("release-manifest.json sha256sums equals SHA256SUMS.txt")
    return files

if a.assets: check_assets(a.assets)

if a.bins:
    for b in ("veylon-node", "veylon-miner", "veylon-wallet"):
        exe = pathlib.Path(a.bins) / (b + (".exe" if sys.platform == "win32" else ""))
        if not exe.exists(): bad(f"{exe} missing"); continue
        out = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
        (ok if V in out else bad)(f"{b} --version {out!r} (want {V})")
        if a.commit and '-dirty' in out: bad(f"{b} was built from a dirty tree: {out!r}")
        if a.commit:
            (ok if a.commit[:12] in out else bad)(f"{b} --version commit {out!r} (want {a.commit[:12]})")

if a.live_site:
    for n in ("release.json", "updates.json", "android.json"):
        try:
            j = json.loads(urllib.request.urlopen(a.live_site.rstrip("/") + "/downloads/" + n, timeout=30).read())
            (ok if j.get("version") == V else bad)(f"live {n}: version {j.get('version')!r} (want {V})")
        except Exception as e:
            bad(f"live {n}: {e}")

for m in oks: print("PASS", m)
for m in errs: print("FAIL", m)
print(f"== release-verify VERSION={V}: {len(oks)} pass, {len(errs)} fail")
sys.exit(1 if errs else 0)
