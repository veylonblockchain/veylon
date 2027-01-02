#!/usr/bin/env python3
"""Measures the numbers shown on the public numbers page and writes website-v2/numbers.json.

    python -I scripts/measure-numbers.py sizes proofs nodes      # needs a node on this computer
    python -I scripts/measure-numbers.py tps                     # starts its own local test network
    python -I scripts/measure-numbers.py sync                    # a fresh node syncs mainnet from zero

Each part writes only its own rows; the others stay. Nothing here sends coins on mainnet: `sizes`
and `nodes` only read, `tps` uses a test chain that lives in a temporary folder, `sync` runs a
node that downloads and checks blocks and is deleted afterwards.
"""
import argparse, datetime, json, os, pathlib, platform, re, shutil, subprocess, sys, tempfile, time, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
EXE = ".exe" if os.name == "nt" else ""

# a test node must stay on this computer: no public lists, no LAN, no router ports, no updates
QUIET = {"QV_NO_DHT": "1", "QV_NO_LAN": "1", "QV_NO_UPDATE_CHECK": "1", "QV_NO_DOOR_PROMPT": "1",
         "VEYLON_NO_PORT_MAPPING": "1", "VEYLON_PUBLIC_DOOR": "0"}


def api(base, path, timeout=60):
    # some public nodes sit behind a front that refuses the default Python client name
    req = urllib.request.Request(base + path, headers={"User-Agent": "veylon-numbers/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def cpu_name():
    try:
        if os.name == "nt":
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.machine()


def machine():
    return f"{cpu_name()}, {os.cpu_count()} threads, {platform.system()}."


def run_example(package, name, args, prebuilt):
    """Runs a release example of the workspace (or the given build of it) and returns its output."""
    cmd = [prebuilt] if prebuilt else ["cargo", "run", "--release", "--locked", "-q", "-p", package, "--example", name, "--"]
    return subprocess.run(cmd + args, cwd=ROOT, capture_output=True, text=True, check=True).stdout


def row(rows, key, what, value, how):
    rows[key] = {"what": what, "value": value, "how": how, "date": datetime.date.today().isoformat(), "version": VERSION}
    print(f"  {what}: {value}")


def sizes(a, rows):
    out = run_example("veylon-node", "wire_bench", [a.p2p, "--blocks", a.shielded_block], a.wire_bench)

    def binary(label):
        for line in out.splitlines():
            cells = [c.strip() for c in line.split("|")]
            if len(cells) > 5 and cells[1].startswith(label):
                return int(cells[4])
        raise SystemExit(f"wire_bench printed no line for {label!r}")

    row(rows, "transfer_bytes", "Transfer between computers", f"{binary('the transaction alone'):,} bytes",
        "Binary form between nodes, real ML-DSA-65 key and signature, sender key already known. wire_bench.")
    row(rows, "shielded_bytes", "Private payment between computers", f"{binary(f'block {a.shielded_block}: one shielded'):,} bytes",
        f"The private payment in mainnet block {a.shielded_block}, binary form. wire_bench.")


def proofs(a, rows):
    out = run_example("veylon-proof", "stark_bench", [str(a.runs), "--zk"], a.stark_bench)
    m = re.search(r"^1-in/2-out: prove avg ([\d.]+) ms.*?verify avg ([\d.]+) ms.*?proof (\d+) bytes", out, re.M)
    if not m:
        raise SystemExit("stark_bench printed no 1-in/2-out line")
    prove, verify, size = float(m[1]), float(m[2]), int(m[3])
    how = f"Zero-knowledge proof system (mainnet since block 133,056), 1 coin in and 2 out, average of {a.runs} runs, one core of the computer above. stark_bench --zk."
    row(rows, "prove_ms", "Proving a private payment (computer)", f"{prove:.0f} ms", how)
    row(rows, "verify_ms", "Checking a private payment (computer)", f"{verify:.1f} ms", how)
    row(rows, "proof_bytes", "Proof size", f"{size:,} bytes", how)


def nodes(a, rows):
    # one node, one count: a node appears twice in the list when both sides have dialled each other
    net = api(a.node, "/api/peers")
    seen = {net["node_id"]: True} if net.get("node_id") else {}
    for peer in net.get("peers", []):
        key = peer.get("node_id") or peer.get("addr")
        if key:
            seen[key] = seen.get(key, False) or bool(peer.get("up"))
    up = sum(seen.values())
    row(rows, "nodes", "Nodes", f"{up} connected, {len(seen) - up} not answering",
        "Different node identities in the peer list of one full node, itself included (/api/peers). Not a count of the whole network.")


class Net:
    """A few test nodes on this computer, stopped when the block ends."""

    def __init__(self, node_bin, folder):
        self.bin, self.folder, self.procs = node_bin, folder, []
        self.env = dict(os.environ, **QUIET, QV_HOME=str(folder / "home"))

    def call(self, *args):
        subprocess.run([self.bin, *args], env=self.env, check=True, capture_output=True)

    def start(self, name, *args):
        log = open(self.folder / f"{name}.log", "wb")
        p = subprocess.Popen([self.bin, *args], env=self.env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.procs.append((p, log))
        return p

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        for p, log in self.procs:
            p.kill()
            p.wait(timeout=30)
            log.close()


def wait_for(what, check, seconds, every=2.0):
    end = time.time() + seconds
    while time.time() < end:
        try:
            got = check()
            if got:
                return got
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(every)
    raise SystemExit(f"timed out waiting for {what}")


def build_tps_bench(a):
    if a.tps_bench:
        return a.tps_bench
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "veylon-node", "--example", "tps_bench"], cwd=ROOT, check=True)
    target = pathlib.Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target")
    return str(target / "release" / "examples" / f"tps_bench{EXE}")


def tps(a, rows):
    bench = build_tps_bench(a)
    chain = "veylon-devnet-flex"
    with tempfile.TemporaryDirectory(prefix="veylon-tps-", ignore_cleanup_errors=True) as tmp:
        tmp = pathlib.Path(tmp)
        key = tmp / "key.json"
        address = subprocess.run([bench, "keygen", str(key)], capture_output=True, text=True, check=True).stdout.strip()
        with Net(a.node_bin, tmp) as net:
            net.call("pow-genesis", "--chain-id", chain, "--out", str(tmp / "genesis.json"), "--fast", "--block-ms", "10000")
            ports = [a.base_port, a.base_port + 1, a.base_port + 2]
            for i, port in enumerate(ports):
                args = ["init", "--network", "devnet", "--genesis", str(tmp / "genesis.json"), "--dir", str(tmp / f"n{i}"),
                        "--rpc", f"127.0.0.1:{port}", "--yes", "--no-storage"]
                if i:
                    args += ["--bootnode", f"pq://127.0.0.1:{ports[0]}"]
                net.call(*args)
            net.start("n0", "mine", "--dir", str(tmp / "n0"), "--address", address, "--public-payout", "--threads", "1")
            net.start("n1", "start", "--dir", str(tmp / "n1"))
            net.start("n2", "start", "--dir", str(tmp / "n2"))
            urls = [f"http://127.0.0.1:{p}" for p in ports]
            wait_for("the test network", lambda: all(api(u, "/api/status")["height"] >= 40 for u in urls), 900)
            out = subprocess.run([bench, "run", urls[1], urls[2], str(key), chain, str(a.count)], capture_output=True, text=True, timeout=1800)
            if out.returncode:
                raise SystemExit(out.stderr.strip())
            r = json.loads(out.stdout.strip().splitlines()[-1])
            print(json.dumps(r))
    if r["in_blocks"] != r["sent"]:
        raise SystemExit(f"only {r['in_blocks']} of {r['sent']} transfers reached blocks; not publishing a number from a broken run")
    # the test chain's blocks come a little faster or slower than 10 s, so the figure is the fullest
    # block at the 10 s target, and the raw result is stated next to it
    pace = r["seconds"] / r["blocks"]
    row(rows, "tps", "Transfers per second", f"{r['most_in_a_block'] / 10:.0f}",
        f"Test network of 3 nodes on one computer. {r['sent']:,} signed transfers sent to one node, all of them counted in the blocks of another: "
        f"{r['blocks']} blocks in {r['seconds']:.0f} s (one every {pace:.1f} s), at most {r['most_in_a_block']} in one block. "
        "The figure is that block at the 10 s target. Today the size limit of a block message fills it before the 500 transfer rule does.")


def sync(a, rows):
    reference = a.reference.rstrip("/")
    with tempfile.TemporaryDirectory(prefix="veylon-sync-", ignore_cleanup_errors=True) as tmp:
        tmp = pathlib.Path(tmp)
        with Net(a.node_bin, tmp) as net:
            net.env.pop("QV_NO_DHT", None) if a.use_dht else None
            url = f"http://127.0.0.1:{a.base_port}"
            net.call("init", "--network", "mainnet", "--dir", str(tmp / "n"), "--rpc", f"127.0.0.1:{a.base_port}", "--yes", "--no-storage")
            target = api(reference, "/p2p/pow/status")["height"]
            began = time.time()
            net.start("n", "start", "--dir", str(tmp / "n"))
            last = [0.0]

            def caught_up():
                h = api(url, "/api/status")["height"]
                if time.time() - last[0] > 30:
                    last[0] = time.time()
                    print(f"  {h} of {target} after {time.time() - began:.0f} s", flush=True)
                return h if h >= target else None

            height = wait_for("the sync", caught_up, a.sync_limit, 5.0)
            seconds = time.time() - began
    text = f"{seconds / 60:.1f} minutes" if seconds >= 120 else f"{seconds:.0f} seconds"
    row(rows, "sync", "A new node syncs from zero", f"{text} for {height:,} blocks",
        f"Released node program, mainnet, every block checked, {a.where}.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("parts", nargs="+", choices=["sizes", "proofs", "nodes", "tps", "sync"])
    ap.add_argument("--node", default="http://127.0.0.1:9545", help="API of a node on this computer")
    ap.add_argument("--p2p", default="http://127.0.0.1:9546", help="node-to-node port of that node")
    ap.add_argument("--shielded-block", default="48724", help="a mainnet block that holds one private payment")
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--count", type=int, default=3000, help="transfers for the load test")
    ap.add_argument("--node-bin", default=f"veylon-node{EXE}", help="node program for the load and sync tests")
    ap.add_argument("--base-port", type=int, default=19710)
    ap.add_argument("--reference", default="https://veylon-laptop.fthelper.app", help="public node that says how high the chain is")
    ap.add_argument("--where", default="over the internet from public nodes", help="said next to the sync time")
    ap.add_argument("--use-dht", action="store_true", help="let the syncing node also look in the public DHT")
    ap.add_argument("--sync-limit", type=int, default=6 * 3600)
    ap.add_argument("--wire-bench", help="a built wire_bench, instead of cargo run")
    ap.add_argument("--stark-bench", help="a built stark_bench, instead of cargo run")
    ap.add_argument("--tps-bench", help="a built tps_bench, instead of cargo build")
    ap.add_argument("--out", default=str(ROOT / "website-v2" / "numbers.json"))
    a = ap.parse_args()

    out = pathlib.Path(a.out)
    data = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    rows = {r["id"]: {k: v for k, v in r.items() if k != "id"} for r in data.get("rows", [])}
    for part in a.parts:
        print(part)
        {"sizes": sizes, "proofs": proofs, "nodes": nodes, "tps": tps, "sync": sync}[part](a, rows)
    order = ["transfer_bytes", "shielded_bytes", "prove_ms", "verify_ms", "proof_bytes", "tps", "sync", "nodes"]
    listed = [dict(id=k, **rows[k]) for k in order if k in rows]
    data = {"measured": datetime.date.today().isoformat(), "version": VERSION, "machine": "Computer: " + machine(), "rows": listed}
    out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("written", out.name)


if __name__ == "__main__":
    main()
