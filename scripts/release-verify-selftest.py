#!/usr/bin/env python3
"""Proves that scripts/release-verify.py really fails on mismatches (run in CI: python3 scripts/release-verify-selftest.py)."""
import hashlib, json, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
V = (ROOT / "VERSION").read_text().strip()
def sha(b): return hashlib.sha256(b).hexdigest()

def build(d, files):
    d.mkdir(parents=True, exist_ok=True)
    for n, b in files.items(): (d / n).write_bytes(b)
    (d / "SHA256SUMS.txt").write_text("".join(f"{sha(b)}  {n}\n" for n, b in files.items()))
    ent = lambda n, b: {"file": n, "size": len(b), "sha256": sha(b)}
    (d / "release.json").write_text(json.dumps({"version": V, "files": [ent(n, b) for n, b in files.items() if not n.endswith(".apk")]}))
    (d / "updates.json").write_text(json.dumps({"version": V, "files": [ent(n, b) for n, b in files.items()]}))
    apk = [n for n in files if n.endswith(".apk")][0]
    (d / "android.json").write_text(json.dumps({"version": V, **ent(apk, files[apk])}))

def run(d, *extra):
    return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/release-verify.py"), "--assets", str(d), *extra], capture_output=True, text=True)

files = {f"veylon-{V}-linux-x86_64.tar.gz": b"linux", f"veylon-{V}-windows-x86_64.zip": b"win", f"veylon-{V}-android.apk": b"apk"}
results = []
def case(name, want_fail, fn):
    tmp = pathlib.Path(tempfile.mkdtemp())
    try:
        build(tmp, files); fn(tmp); r = run(tmp, *(["--require-signatures"] if name.startswith("unsigned") else []))
        got_fail = r.returncode != 0
        results.append((name, want_fail, got_fail))
        print(("OK  " if got_fail == want_fail else "BAD ") + name + f" (exit {r.returncode})")
        if got_fail != want_fail: print(r.stdout[-800:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

def drop_sums_line(d):
    p = d / "SHA256SUMS.txt"; p.write_text("".join(l for l in p.read_text().splitlines(True) if "windows" not in l))
def tamper(d): (d / f"veylon-{V}-linux-x86_64.tar.gz").write_bytes(b"tampered")
def stale_updates(d):
    p = d / "updates.json"; j = json.loads(p.read_text()); j["version"] = "3.0.2"; p.write_text(json.dumps(j))
def wrong_name(d): (d / "veylon-3.0.2-linux-x86_64.tar.gz").write_bytes(b"old")
def drop_release_json_entry(d):
    for n in ("release.json", "updates.json"):
        p = d / n; j = json.loads(p.read_text()); j["files"] = [e for e in j["files"] if "windows" not in e["file"]]; p.write_text(json.dumps(j))

case("consistent assets", False, lambda d: None)
case("asset missing from SHA256SUMS.txt", True, drop_sums_line)
case("tampered asset", True, tamper)
case("stale updates.json version", True, stale_updates)
case("asset with old version in its name", True, wrong_name)
case("asset missing from every manifest", True, drop_release_json_entry)
def regenerate(d):
    # packaging/release/make-manifests.py must write sums + manifests that the verifier accepts
    (d / f"veylon-node-{V}-linux-x86_64.tar.gz").write_bytes(b"node-edition")
    for n in ("SHA256SUMS.txt", "updates.json", "android.json"): (d / n).unlink()
    j = json.loads((d / "release.json").read_text()); n = f"veylon-node-{V}-linux-x86_64.tar.gz"
    j["files"].append({"file": n, "size": 12, "sha256": sha(b"node-edition")}); (d / "release.json").write_text(json.dumps(j))
    subprocess.run([sys.executable, "-I", str(ROOT / "packaging/release/make-manifests.py"), str(d)], check=True, capture_output=True)
    u = json.loads((d / "updates.json").read_text())
    assert u["product"] == "veylon-apps" and u["files"][0]["platform"] == "linux-x86_64" and u["files"][0]["edition"] == "node"

case("manifests written by make-manifests.py", False, regenerate)
def write_manifest(d, **kw):
    m = {"product": "veylon", "version": V, "channel": "mainnet", "released_utc": "1", "sha256sums": (d / "SHA256SUMS.txt").read_text(), "notes": "x commit 0123456789ab", "git_commit": "0123456789ab", "sig": "00"}
    m.update(kw); (d / "release-manifest.json").write_text(json.dumps(m))
case("release-manifest.json with bound git_commit", False, lambda d: write_manifest(d))
case("release-manifest.json without git_commit", True, lambda d: write_manifest(d, git_commit=""))
case("release-manifest.json git_commit not bound to signed notes", True, lambda d: write_manifest(d, notes="x"))
case("release-manifest.json sha256sums differ from SHA256SUMS.txt", True, lambda d: write_manifest(d, sha256sums="deadbeef  other\n"))
case("release-manifest.json wrong version", True, lambda d: write_manifest(d, version="3.0.2"))
case("unsigned manifests with --require-signatures", True, lambda d: None)
bad = [r for r in results if r[1] != r[2]]
print(f"== selftest: {len(results) - len(bad)}/{len(results)} behaved as expected")
sys.exit(1 if bad else 0)
