#!/usr/bin/env python3
"""Assembles the public release files of VERSION from binaries that were already built (nothing is compiled here,
nothing touches a key). Writes every package into OUT, then runs make-manifests.py on it (SHA256SUMS.txt, updates.json,
android.json; the .mldsa65.sig signatures are made afterwards by the release key holder with `veylon-node release sign`).

  python packaging/release/assemble-release.py --nodes <target-cross> --apps <target-cross-apps> \
         --apk dist/veylon-<V>-android.apk --out release-out/v<V>/public

Packages (names the website links and the app updater read):
  Veylon-Setup.exe                               ONE file installer for Windows (setup program + flat zip inside)
  veylon-windows-x86_64.zip / .tar.gz            all programs, flat
  veylon-<edition>-<V>-windows-x86_64.zip        update packages read by apps/src/update.rs (node-miner|node|miner|wallet)
  veylon-linux-x86_64.tar.gz, veylon-linux-aarch64.tar.gz, veylon-macos-{aarch64,x86_64}.{tar.gz,zip}   flat; a window program
      (veylon-app) is included only where it was really built for that system
  veylon-browser-extension-v<V>.zip, veylon-<V>-android.apk, veylon-website-v2.tar.gz
Missing inputs are reported and the script exits 1 (a release is never completed with a hole in it).
"""
import argparse, io, os, pathlib, shutil, subprocess, sys, tarfile, zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
V = (ROOT / "VERSION").read_text().strip()
ap = argparse.ArgumentParser()
ap.add_argument("--nodes", required=True)
ap.add_argument("--apps", required=True)
ap.add_argument("--apk", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--without-macos", action="store_true",
                help="publish without macOS packages (only when they could not be built); it is printed loudly and never silent")
a = ap.parse_args()
NODES, APPS, OUT = pathlib.Path(a.nodes), pathlib.Path(a.apps), pathlib.Path(a.out)
OUT.mkdir(parents=True, exist_ok=True)
missing = []


def need(p):
    p = pathlib.Path(p)
    if not p.is_file():
        missing.append(str(p))
    return p


def prog(target, name, ext=""):
    return need(NODES / target / "release" / (name + ext))


def app(target, name, ext=""):
    return need(APPS / target / "release" / (name + ext))


README = """Veylon {title} {V}  (Veylon mainnet)

Windows: double-click Install.cmd  (or run {appname}: on the first start it installs itself, with the icon)
No screen / server: veylon-console  (menu; 'veylon-console help')
  run in background:  veylon-console background
  public node:        veylon-node start --public-door

First start: the program asks once, in plain words, "Make this node public?". Your answer is remembered and can be
changed later. If you say No, the node only synchronises: no port is opened and no Tor onion service is created.
If you say Yes, it tries to open one port by itself (router first, then the firewall), and checks from outside, through
other nodes, that it really works. Behind a strict router or an office firewall it can still be public through another
node (relay) or through Tor. The wallet and admin ports are never exposed. The status says what is true:
  Public / Public through relay / Public through Tor / Synchronising only / Isolated / Blocked by router/provider

Updates: a newer version is checked against a signed list. Version {V} uses a NEW signing key: versions before 3.0.4
cannot verify it, so install {V} by hand once; after that updates work again.
Back up your recovery key. Mainnet coins can have real value.
The programs are not code-signed by Microsoft or Apple, so SmartScreen / Gatekeeper may warn: More info > Run anyway.
"""

EDITIONS = {  # edition: (title, window program file, programs)
    "node-miner": ("Node + Miner", "Veylon-Node-Miner", ["node", "miner", "wallet"]),
    "node": ("Node", "Veylon-Node-App", ["node"]),
    "miner": ("Miner", "Veylon-Miner-App", ["node", "miner"]),
    "wallet": ("Wallet", "Veylon-Wallet-App", ["wallet"]),
}


def write_zip(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, src in entries:
            if isinstance(src, bytes):
                z.writestr(name, src)
            else:
                z.write(src, name)


def write_tgz(path, entries):
    with tarfile.open(path, "w:gz") as t:
        for name, src in entries:
            if isinstance(src, bytes):
                ti = tarfile.TarInfo(name)
                ti.size = len(src)
                ti.mode = 0o644
                t.addfile(ti, io.BytesIO(src))
            else:
                ti = t.gettarinfo(str(src), name)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                ti.mode = 0o755
                with open(src, "rb") as f:
                    t.addfile(ti, f)


# Windows: update packages per edition (+ flat all-in-one)
win = "x86_64-pc-windows-gnu"
wv2 = None
for _base in (pathlib.Path.home() / ".cargo" / "registry" / "src", pathlib.Path(os.environ.get("CARGO_HOME", str(pathlib.Path.home() / ".cargo"))) / "registry" / "src"):
    _found = sorted(_base.glob("*/webview2-com-sys-*/x64/WebView2Loader.dll"))
    if _found:
        wv2 = _found[0]
        break
if wv2 is None:
    raise SystemExit("WebView2Loader.dll was not found in the cargo registry; Windows builds with embedded VeilOS need it beside veylon-app.exe")
for ed, (title, appname, progs) in EDITIONS.items():
    folder = f"veylon-{ed}-{V}-windows-x86_64"
    ents = [(f"{folder}/{appname}.exe", app(win, "veylon-app", ".exe")), (f"{folder}/veylon-console.exe", app(win, "veylon-console", ".exe"))]
    ents.append((f"{folder}/WebView2Loader.dll", wv2))
    ents += [(f"{folder}/veylon-{p}.exe", prog(win, f"veylon-{p}", ".exe")) for p in progs]
    ents += [(f"{folder}/README.txt", README.format(title=title, V=V, appname=appname + ".exe").encode()),
             (f"{folder}/Install.cmd", f'@echo off\r\n"%~dp0veylon-console.exe" install || (pause & exit /b 1)\r\nstart "" "%LOCALAPPDATA%\\Veylon\\app\\{appname}.exe"\r\n'.encode())]
    write_zip(OUT / f"{folder}.zip", ents)
flat = [("veylon-app.exe", app(win, "veylon-app", ".exe")), ("veylon-console.exe", app(win, "veylon-console", ".exe")), ("WebView2Loader.dll", wv2)]
flat += [(f"veylon-{p}.exe", prog(win, f"veylon-{p}", ".exe")) for p in ("node", "miner", "wallet")]
write_zip(OUT / "veylon-windows-x86_64.zip", flat)
write_tgz(OUT / "veylon-windows-x86_64.tar.gz", flat)

# ONE-file Windows installer: the setup program + the flat zip + trailer (see apps/src/bin/setup.rs).
# Double-click: unpacks, makes the Desktop/Start shortcuts with the icon, starts at sign-in, opens the app.
import struct
_setup = app(win, "veylon-setup", ".exe")
if _setup.is_file():
    _zip = (OUT / "veylon-windows-x86_64.zip").read_bytes()
    (OUT / "Veylon-Setup.exe").write_bytes(_setup.read_bytes() + _zip + b"VEYSET01" + struct.pack("<Q", len(_zip)))

# Linux / macOS: flat, window program only if it was built
for plat, ntarget, atarget, gui, both in (
    ("linux-x86_64", "x86_64-unknown-linux-musl", "x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu", False),
    ("linux-aarch64", "aarch64-unknown-linux-musl", "aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu", False),
    ("macos-aarch64", "aarch64-apple-darwin", "aarch64-apple-darwin", None, True),
    ("macos-x86_64", "x86_64-apple-darwin", "x86_64-apple-darwin", None, True),
):
    if both and a.without_macos:
        print(f"NOT BUILT for {V}: {plat} (skipped by --without-macos; the release has no macOS package)")
        continue
    ents = [(f"veylon-{p}", prog(ntarget, f"veylon-{p}")) for p in ("node", "miner", "wallet")]
    ents.append(("veylon-console", app(atarget, "veylon-console")))
    if gui and (APPS / gui / "release" / "veylon-app").is_file():
        window = APPS / gui / "release" / "veylon-app"
        # a window program left over from an earlier version must never ship under this one
        if V.encode() not in window.read_bytes():
            raise SystemExit(f"STALE: {window} is not version {V}; build it again or remove it")
        ents.append(("veylon-app", window))
    write_tgz(OUT / f"veylon-{plat}.tar.gz", ents)
    if plat.startswith("linux-"):
        # update package read by apps/src/update.rs on a server: the console programs only, in a folder named like the file
        folder = f"veylon-node-miner-{V}-{plat}"
        write_tgz(OUT / f"{folder}.tar.gz", [(f"{folder}/{n}", src) for n, src in ents if n in ("veylon-node", "veylon-miner", "veylon-wallet", "veylon-console")])
    if both:
        write_zip(OUT / f"veylon-{plat}.zip", ents)
        # zip loses the executable bit; the tar.gz is the one with it. Both are published like before.

# extension, android, website
ext = ROOT / "apps" / "browser-extension"
write_zip(OUT / f"veylon-browser-extension-v{V}.zip", [(str(p.relative_to(ext)).replace("\\", "/"), p) for p in sorted(ext.rglob("*")) if p.is_file()])
# the web wallet as its own extension (python apps/wallet-extension/build.py makes it, from the same website-v2)
wext = need(ROOT / "apps" / "wallet-extension" / "dist" / f"veylon-wallet-{V}.zip")
if wext.is_file():
    shutil.copyfile(wext, OUT / wext.name)
apk = need(a.apk)
if apk.is_file():
    shutil.copyfile(apk, OUT / f"veylon-{V}-android.apk")
site = ROOT / "website-v2"
with tarfile.open(OUT / "veylon-website-v2.tar.gz", "w:gz") as t:
    for p in sorted(site.rglob("*")):
        rel = p.relative_to(site)
        if rel.parts[0] == "downloads" or not p.is_file():
            continue
        ti = t.gettarinfo(str(p), "./" + str(rel).replace("\\", "/"))
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        with open(p, "rb") as f:
            t.addfile(ti, f)

if a.without_macos:
    missing = [m for m in missing if "apple-darwin" not in m]
if missing:
    print("MISSING INPUTS (release is NOT complete):")
    print("\n".join("  " + m for m in missing))
    sys.exit(1)
# nothing published may carry this computer's account or folder names (build with `. scripts/release-env.sh`)
subprocess.run([sys.executable, str(ROOT / "scripts" / "check-no-local-paths.py"), str(OUT)], check=True)
subprocess.run([sys.executable, str(ROOT / "packaging" / "release" / "make-manifests.py"), str(OUT)], check=True)

# release.json: what the download page and the checker read (same shape as the previously published one)
import datetime, hashlib, json
BASE = f"https://github.com/aegisai-sol/veylon-site/releases/download/v{V}/"
def entry(platform, edition, name):
    p = OUT / name
    return dict(platform=platform, edition=edition, file=name, url=BASE + name, size=p.stat().st_size,
                sha256=hashlib.sha256(p.read_bytes()).hexdigest())
rfiles = [entry("windows-x86_64", "suite", "veylon-windows-x86_64.tar.gz")]
rfiles.append(entry("windows-x86_64", "installer", "Veylon-Setup.exe"))
rfiles.append(entry("windows-x86_64", "suite-zip", "veylon-windows-x86_64.zip"))
for plat in ("macos-aarch64", "macos-x86_64"):
    if (OUT / f"veylon-{plat}.tar.gz").is_file():
        rfiles.append(entry(plat, "suite", f"veylon-{plat}.tar.gz"))
        rfiles.append(entry(plat, "suite-zip", f"veylon-{plat}.zip"))
for plat in ("linux-x86_64", "linux-aarch64"):
    rfiles.append(entry(plat, "suite", f"veylon-{plat}.tar.gz"))
rfiles.append(entry("browser-extension", "mv3", f"veylon-browser-extension-v{V}.zip"))
rfiles.append(entry("browser-extension", "wallet", f"veylon-wallet-{V}.zip"))
rfiles.append(entry("web", "website-v2", "veylon-website-v2.tar.gz"))
apkp = OUT / f"veylon-{V}-android.apk"
vcode = json.loads((OUT / "android.json").read_text(encoding="utf-8")).get("versionCode")
rel = dict(version=V, release_tag=f"v{V}", release_url=f"https://github.com/aegisai-sol/veylon-site/releases/tag/v{V}",
           network="mainnet", updated=datetime.date.today().isoformat(),
           mainnet=dict(chain_id="veylon-mainnet", launch_utc="2026-12-12T10:12:00Z", genesis_time_ms=1797070320000,
                        genesis_hash="0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0",
                        shielded_enabled=True, evm_enabled=True, bridges_enabled=True, bridge_committees=0,
                        staking="scaffold-only",
                        audit="No external third-party audit yet (on the roadmap). Weekly AI-assisted review: see review.html"),
           testnet="testnet-v3", files=rfiles,
           android=dict(version=V, versionCode=vcode, file=apkp.name, url=BASE + apkp.name, size=apkp.stat().st_size,
                        sha256=hashlib.sha256(apkp.read_bytes()).hexdigest()),
           checksums=dict(all=BASE + "SHA256SUMS.txt", local="downloads/SHA256SUMS.txt"))
if a.without_macos:
    rel["not_built"] = [dict(platform=x, reason="macOS programs for this version could not be built yet") for x in ("macos-aarch64", "macos-x86_64")]
(OUT / "release.json").write_text(json.dumps(rel, indent=2) + "\n", encoding="utf-8")
print("assembled", len(list(OUT.iterdir())), "files in", OUT)
