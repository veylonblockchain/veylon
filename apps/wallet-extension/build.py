#!/usr/bin/env python3
"""Builds the Veylon wallet browser extension from the web wallet, byte for byte the same every time.

    python build.py          dist/veylon-wallet-<version>.zip plus SHA256SUMS
    python build.py --lab http://127.0.0.1:PORT
                             dist-lab/ only: an unpacked copy pointed at a local test chain (never publish it)
"""
import hashlib
import json
import posixpath
import re
import shutil
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WEB = ROOT / "website-v2"
LAB = "--lab" in sys.argv[1:]
LAB_NODE = (sys.argv[sys.argv.index("--lab") + 1:] or [""])[0] if LAB else ""
if LAB and not re.fullmatch(r"http://(127\.0\.0\.1|localhost):\d{2,5}", LAB_NODE):
    sys.exit("--lab needs a node on this computer, such as http://127.0.0.1:18765")
OUT = HERE / ("dist-lab" if LAB else "dist")

ASSETS = ["site.css", "site.js", "logo.webp", "logo-192.png", "logo-512.png", "favicon.png", "apple-touch-icon.png", "x-logo.svg"]
ROOT_FILES = ["network.json", "seedlist-mainnet.json"]
SKIP = {"sw.js", "manifest.webmanifest"}
TEXT = {".js", ".html", ".css", ".json", ".txt", ".ts"}
# every file that a packaged page or script loads by a relative path
LOADS = {
    ".js": [r"""^\s*(?:import|export)\s[^;'"]*?from\s*['"](\.[^'"?]+)""", r"""^\s*import\s*['"](\.[^'"?]+)""",
            r"""\bimport\(\s*['"](\.[^'"?]+)""", r"""new URL\(\s*['"]([^'":?]+\.(?:js|wasm))['"]\s*,\s*import\.meta\.url"""],
    ".html": [r"""<script\b[^>]*?\ssrc="([^"?:]+)""", r"""<link\b[^>]*?rel="stylesheet"[^>]*?\shref="([^"?:]+)"""],
}


def version() -> str:
    found = re.search(r'^version\s*=\s*"(\d+\.\d+\.\d+)"', (ROOT / "Cargo.toml").read_text(encoding="utf-8"), re.M)
    if not found:
        sys.exit("cannot read the version from Cargo.toml")
    return found.group(1)


def replace_once(text: str, old: str, new: str, where: str) -> str:
    if text.count(old) != 1:
        sys.exit(f"build stopped: expected exactly one {old!r} in {where}")
    return text.replace(old, new)


def collect() -> dict:
    files = {}
    for path in sorted((WEB / "wallet").rglob("*")):
        rel = path.relative_to(WEB).as_posix()
        if path.is_file() and path.name not in SKIP and not path.name.startswith("."):
            files[rel] = path.read_bytes()
    for name in ASSETS:
        files["assets/" + name] = (WEB / "assets" / name).read_bytes()
    for name in ROOT_FILES:
        files[name] = (WEB / name).read_bytes()
    for name in ["background.js", "ext.js", "ext.css"]:
        files[name] = (HERE / name).read_bytes()

    # the same bytes on every operating system, whatever line endings the checkout used
    for name, data in files.items():
        if Path(name).suffix in TEXT:
            files[name] = data.replace(b"\r\n", b"\n")

    for page in ["wallet/index.html", "wallet/mine.html"]:
        html = files[page].decode("utf-8")
        html = replace_once(html, "</head>", '<link rel="stylesheet" href="../ext.css"></head>', page)
        html = replace_once(html, "</body>", '<script src="../ext.js"></script></body>', page)
        files[page] = html.encode("utf-8")

    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    manifest["version"] = version()
    if LAB:
        manifest["name"] += " (test chain)"
        site = files["assets/site.js"].decode("utf-8")
        site = replace_once(site, "['localhost', '127.0.0.1'].includes(location.hostname) ?",
                            "(location.protocol === 'chrome-extension:' || ['localhost', '127.0.0.1'].includes(location.hostname)) ?",
                            "assets/site.js")
        files["assets/site.js"] = site.encode("utf-8")
        opener = files["background.js"].decode("utf-8")
        opener = replace_once(opener, "getURL('wallet/index.html')", f"getURL('wallet/index.html?testchain={LAB_NODE}')", "background.js")
        files["background.js"] = opener.encode("utf-8")
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    check_loads(files)
    return files


def check_loads(files: dict) -> None:
    """A missing script leaves the wallet on 'Loading' for ever, so the build stops instead."""
    missing = []
    for name, data in sorted(files.items()):
        for pattern in LOADS.get(Path(name).suffix, []):
            for ref in re.findall(pattern, data.decode("utf-8"), re.M):
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), ref))
                if target not in files:
                    missing.append(f"{name} loads {ref}")
    if missing:
        sys.exit("build stopped, files missing from the package:\n  " + "\n  ".join(missing))


def main() -> None:
    files = collect()
    if OUT.exists():
        shutil.rmtree(OUT)
    unpacked = OUT / "unpacked"
    for name, data in sorted(files.items()):
        target = unpacked / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    print(f"unpacked: {unpacked} ({len(files)} files)")
    if LAB:
        return
    package = OUT / f"veylon-wallet-{version()}.zip"
    with zipfile.ZipFile(package, "w") as zf:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3
            zf.writestr(info, data, compresslevel=9)
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    (OUT / "SHA256SUMS").write_text(f"{digest}  {package.name}\n", encoding="utf-8", newline="\n")
    print(f"package: {package} ({package.stat().st_size} bytes)\nsha256:  {digest}")


if __name__ == "__main__":
    main()
