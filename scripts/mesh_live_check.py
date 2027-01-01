"""A fresh Veylon node on a computer outside the project, with every known door and web list blocked,
finds mainnet through the public BitTorrent DHT, syncs it from zero and agrees on the chain.

    python -I mesh_live_check.py NODE_BINARY EMPTY_WORK_DIR

The workflow blocks the known names in /etc/hosts. The node gets VEYLON_TEST_BLOCK as well, so the
built-in doors and the web seed lists are unusable to it. This script (never the node) may still ask
one public node how high the chain is, through the address the workflow saved in REF_IP before the
block. Only counts, heights, block hashes and times are printed, never the address of a peer. The
node's own log stays on the runner.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

REF_HOST = os.environ.get("REF_HOST", "veylon-laptop.fthelper.app")
REF_IP = os.environ.get("REF_IP", "")
RPC = "127.0.0.1:19800"
BLOCKED = "fthelper,railway,github"
SYNC_LIMIT_S = int(os.environ.get("SYNC_LIMIT_S", "18000"))
RESULTS, NUMBERS = [], {}


def check(what, ok, detail):
    RESULTS.append({"check": what, "pass": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'}  {what}: {detail}", flush=True)


def reference(path):
    cmd = ["curl", "-fsS", "-m", "30"] + (["--resolve", f"{REF_HOST}:443:{REF_IP}"] if REF_IP else []) + [f"https://{REF_HOST}{path}"]
    return json.loads(subprocess.run(cmd, capture_output=True, check=True).stdout)


def local(path):
    with urllib.request.urlopen(f"http://{RPC}{path}", timeout=60) as r:
        return json.load(r)


def quietly(f):
    try:
        return f()
    except Exception:
        return None


class Node:
    def __init__(self, exe, work):
        self.exe, self.dir = exe, os.path.join(work, "n")
        self.log = os.path.join(work, "node.log")
        self.env = dict(os.environ, VEYLON_TEST_BLOCK=BLOCKED, QV_NO_LAN="1", QV_NO_UPDATE_CHECK="1", QV_NO_DOOR_PROMPT="1",
                        VEYLON_NO_PORT_MAPPING="1", VEYLON_PUBLIC_DOOR="0", QV_HOME=os.path.join(work, "home"))
        self.env.pop("QV_NO_DHT", None)
        self.proc = None

    def init(self):
        subprocess.run([self.exe, "init", "--network", "mainnet", "--dir", self.dir, "--rpc", RPC, "--yes", "--no-storage"],
                       env=self.env, check=True, capture_output=True, timeout=600)

    def start(self):
        out = open(self.log, "ab")
        self.proc = subprocess.Popen([self.exe, "start", "--dir", self.dir], env=self.env, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def peers_view():
    d = local("/api/peers")
    up = [p for p in d.get("peers", []) if p.get("up")]
    disc = d.get("discovery") or {}
    first = disc.get("first_peer") or {}
    found = (disc.get("public_dht") or {}).get("found", 0)  # this field is in /api/peers, not /api/status
    return len(up), sum(any(w in p.get("addr", "") for w in BLOCKED.split(",")) for p in up), first.get("source"), found


def run(exe, work):
    ref = reference("/api/status")
    target, genesis = ref["height"], ref["genesis_hash"]
    print(f"reference height {target}", flush=True)
    node = Node(exe, work)
    node.init()
    node.start()
    t0 = time.time()
    found_at = peer_at = block_at = done_at = None
    last = 0.0
    try:
        while time.time() - t0 < SYNC_LIMIT_S and node.proc.poll() is None:
            time.sleep(5)
            st = quietly(lambda: local("/api/status"))
            if not st:
                continue
            now = round(time.time() - t0, 1)
            view = quietly(peers_view) or (0, 0, None, 0)
            found = view[3]
            if found and found_at is None:
                found_at = now
            if view[0] and peer_at is None:
                peer_at = now
            if st["height"] > 0 and block_at is None:
                block_at = now
            if st["height"] >= target:
                done_at = now
                break
            if now - last >= 60:
                last = now
                print(f"  {now:>7.0f} s: height {st['height']} of {target}, addresses found in the DHT {found}, peers up {view[0]}", flush=True)
            if now > 900 and not view[0]:
                break
        up, on_blocked, source, _ = quietly(peers_view) or (0, 0, None, 0)
        NUMBERS.update(dht_found_after_s=found_at, first_peer_after_s=peer_at, first_block_after_s=block_at, synced_after_s=done_at,
                       target_height=target, peers_up=up, first_peer_source=source)
        check("found node addresses in the public DHT with every known door blocked", found_at is not None, f"after {found_at} s")
        check("connected to the network through them", peer_at is not None and on_blocked == 0,
              f"first peer after {peer_at} s (source: {source}); peers up {up}, of them on a blocked name {on_blocked}")
        check("synced mainnet from zero", done_at is not None, f"height {target} after {done_at} s")
        if done_at is None:
            return
        check("same chain: genesis", local("/api/status")["genesis_hash"] == genesis, genesis[:16])
        agreed = None
        for _ in range(60):
            mine, theirs = quietly(lambda: local("/api/status")), quietly(lambda: reference("/api/status"))
            if mine and theirs and mine["height"] == theirs["height"]:
                agreed = (mine["height"], mine["tip"] == theirs["tip"], mine["chain_work"] == theirs["chain_work"])
                if agreed[1]:
                    break
            time.sleep(3)
        check("same tip and same total work as a public node", bool(agreed and agreed[1] and agreed[2]),
              f"at height {agreed[0] if agreed else None}: tip equal {agreed[1] if agreed else None}, work equal {agreed[2] if agreed else None}")
        h = target - 100
        a, b = local(f"/api/block/{h}")["hash"], reference(f"/api/block/{h}")["hash"]
        check("same block 100 below the start tip", a == b, f"height {h}: {a[:16]}")
        # resume from saved state
        node.stop()
        time.sleep(60)
        node.start()
        t1 = time.time()
        back = None
        while time.time() - t1 < 900 and node.proc.poll() is None:
            time.sleep(5)
            st = quietly(lambda: local("/api/status"))
            theirs = quietly(lambda: reference("/api/status"))
            if st and theirs and (quietly(peers_view) or (0,))[0] and st["height"] >= theirs["height"] - 1:
                back = round(time.time() - t1, 1)
                break
        NUMBERS["resume_after_60s_down_s"] = back
        check("stopped for 60 s, started again from the saved state and back at the tip", back is not None, f"after {back} s")
    finally:
        node.stop()


if __name__ == "__main__":
    exe, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    os.makedirs(work, exist_ok=True)
    if os.listdir(work):
        sys.exit("the work folder must be empty")
    try:
        run(exe, work)
    except Exception as e:
        check("ran to the end", False, type(e).__name__)
    finally:
        passed = sum(r["pass"] for r in RESULTS)
        print(f"{passed}/{len(RESULTS)} checks passed", flush=True)
        with open(os.path.join(work, "mesh-live.json"), "w", encoding="utf-8") as f:
            json.dump({"passed": passed, "total": len(RESULTS), "checks": RESULTS, "numbers": NUMBERS}, f, indent=2)
    sys.exit(0 if RESULTS and passed == len(RESULTS) else 1)
