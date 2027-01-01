#!/usr/bin/env python3
"""Make the one release version (file VERSION, three parts MAJOR.MINOR.PATCH) the version everywhere in the source tree.

  python3 scripts/sync-version.py            # rewrite files to VERSION
  python3 scripts/sync-version.py --check    # only report (exit 1 if anything would change)

Touches: Cargo.toml (workspace), apps/Cargo.toml, android/AndroidManifest.xml (+versionCode when the name changes),
apps/browser-extension/manifest.json, ?v=X cache-busters in website-v2/** and apps/** HTML, node_version fallbacks,
website-v2/download.html release text. Cargo.lock files are NOT edited by hand: run `cargo metadata --offline` afterwards.
Does not touch generated release files (release.json, updates.json, android.json, SHA256SUMS*): scripts/release-verify.py checks those.
"""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
V = (ROOT / "VERSION").read_text().strip()
assert re.fullmatch(r"\d+\.\d+\.\d+", V), f"VERSION must be MAJOR.MINOR.PATCH, got {V!r}"
CHECK = "--check" in sys.argv
changed = []

def edit(rel, fn):
    p = ROOT / rel
    if not p.exists():
        return
    old = p.read_bytes().decode("utf-8")
    new = fn(old)
    if new != old:
        changed.append(rel)
        if not CHECK:
            p.write_bytes(new.encode("utf-8"))

VER = r"\d+\.\d+\.\d+(?:\.\d+)?"
edit("Cargo.toml", lambda t: re.sub(r'(?m)^(version\s*=\s*)"' + VER + '"', rf'\g<1>"{V}"', t, count=1))
edit("apps/Cargo.toml", lambda t: re.sub(r'(?m)^(version\s*=\s*)"' + VER + '"', rf'\g<1>"{V}"', t, count=1))
edit("apps/browser-extension/manifest.json", lambda t: re.sub(r'("version"\s*:\s*)"' + VER + '"', rf'\g<1>"{V}"', t, count=1))

def android(t):
    m = re.search(r'android:versionName="(' + VER + ')"', t)
    if m and m.group(1) != V:
        t = t.replace(m.group(0), f'android:versionName="{V}"')
        t = re.sub(r'android:versionCode="(\d+)"', lambda k: f'android:versionCode="{int(k.group(1)) + 1}"', t, count=1)
    return t
edit("android/AndroidManifest.xml", android)

for base in ("website-v2", "apps"):
    for p in (ROOT / base).rglob("*.html"):
        rel = p.relative_to(ROOT).as_posix()
        if "/downloads/" in rel or "node_modules" in rel:
            continue
        edit(rel, lambda t: re.sub(r"(\?v=)" + VER, rf"\g<1>{V}", t))

for rel in ("website-v2/assets/numbers.js", "website-v2/assets/numbers-worker.js"):
    edit(rel, lambda t: re.sub(r"(\?v=)" + VER, rf"\g<1>{V}", t))

for rel in ("apps/browser-extension/popup.js", "website-v2/assets/transparency.js"):
    edit(rel, lambda t: re.sub(r'(node_version \|\| ")' + VER + '"', rf'\g<1>{V}"', t))

def download(t):
    t = re.sub(r"(?<![\d.])(?<!From )3\.0\.\d+(?:\.\d+)?(?![\d])", V, t)  # release number text, tag and file names (hex hashes have no dots)
    return t
edit("website-v2/download.html", download)


# Product files (site pages, scripts and the apps' web UI): no four-part labels (3.0.3.7) and no stale 3.0.x / 2.0.0 product labels.
# Docs, evidence, downloads (generated per release), whitepaper file names and release history are left alone.
SKIP_PARTS = ("/downloads/", "/docs/", "node_modules", "/evidence/")
def product_labels(t):
    t = re.sub(r'(MESH_VERSION\s*=\s*")' + VER + '"', rf'\g<1>{V}"', t)
    t = re.sub(r'(<span class="pill ok">v)\d+\.\d+\.\d+(</span>)', rf'\g<1>{V}\g<2>', t)
    t = re.sub(r"(const CACHE = 'veylon-v)\d+\.\d+\.\d+'", rf"\g<1>{V}'", t)
    t = re.sub(r"(?<![\w.-])(v?)3\.0\.3\.\d+(?![\d])(?!\.pdf)", lambda m: m.group(1) + V, t)
    return t
for base in ("website-v2", "apps"):
    for ext in ("*.html", "*.js", "*.md", "*.css"):
        for p in (ROOT / base).rglob(ext):
            rel = p.relative_to(ROOT).as_posix()
            if any(x in "/" + rel for x in SKIP_PARTS) or rel.endswith(".min.js"):
                continue
            edit(rel, product_labels)

print(f"VERSION {V}: " + ("would change" if CHECK else "changed") + f" {len(changed)} file(s)")
for c in changed:
    print("  ", c)
sys.exit(1 if (CHECK and changed) else 0)
