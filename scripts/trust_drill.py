"""Node Trust Protocol drills on a private local test network. Every number printed is measured.

    python -I trust_drill.py NODE_BINARY EMPTY_WORK_DIR

Each node gets its own loopback range (127.<n>.0.1) so it counts as a separate network. Time runs
360x faster (QV_TRUST_SCALE=360): 1 second of drill stands for 6 minutes of the published mainnet
values, so the 6 hour window is 60 s. The mainnet values themselves are covered by unit tests.

The work folder holds throwaway keys of the test nodes. Never publish it.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request

SCALE = 360
WINDOW = 60
NO_HOSTS = "qv-main-seed-production.up.railway.app,aegisai-sol.github.io,raw.githubusercontent.com"
RESULTS = []
PROCS = []
T0 = time.time()


def say(text):
    print(f"[{time.time() - T0:7.1f}s] {text}", flush=True)


def check(drill, name, ok, detail):
    RESULTS.append({"drill": drill, "check": name, "pass": bool(ok), "detail": detail})
    say(("PASS " if ok else "FAIL ") + f"{drill} | {name} | {detail}")


# no system proxy lookup: on Windows it adds about two seconds to every request
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get(url, timeout=8):
    with DIRECT.open(urllib.request.Request(url, headers={"User-Agent": "veylon-drill"}), timeout=timeout) as r:
        return json.loads(r.read().decode())


def wait(fn, seconds, step=0.5):
    end = time.time() + seconds
    while time.time() < end:
        try:
            value = fn()
            if value:
                return value
        except Exception:
            pass
        time.sleep(step)
    return None


class Node:
    def __init__(self, exe, work, name, net, bind=None, advertise=None):
        self.exe, self.name = exe, name
        self.dir = os.path.join(work, name)
        self.log = os.path.join(work, name + ".log")
        self.rpc = 21000 + net
        self.p2p = 22000 + net
        self.ip = bind or f"127.{net}.0.1"
        self.address = f"{self.ip}:{self.p2p}"
        self.public = advertise or f"ws://{self.address}/p2p/ws"
        self.api = f"http://127.0.0.1:{self.rpc}"
        self.proc = None
        self.env = {}
        self._id = None

    def init(self, genesis, bootnodes):
        shutil.rmtree(self.dir, ignore_errors=True)
        args = [self.exe, "init", "--network", "devnet", "--genesis", genesis, "--dir", self.dir, "--name", self.name,
                "--rpc", f"127.0.0.1:{self.rpc}", "--no-storage"]
        if self.name in ("n00", "fake-chain"):  # 3.0.41+: a miner needs a reward address; a throwaway test wallet
            args.append("--make-wallet")
        for b in bootnodes:
            args += ["--bootnode", b]
        subprocess.run(args, check=True, capture_output=True, text=True, timeout=120)
        return self

    def start(self, mine=False):
        env = dict(os.environ, QV_NO_LAN="1", QV_NO_UPDATE_CHECK="1", QV_NO_DOOR_PROMPT="1", VEYLON_TEST_BLOCK=NO_HOSTS, QV_TRUST_SCALE=str(SCALE), **self.env)
        out = open(self.log, "a", encoding="utf-8")
        args = [self.exe, "mine" if mine else "start", "--dir", self.dir, "--p2p-listen", self.address, "--public-url", self.public]
        if mine:
            args += ["--threads", "1", "--cpu-percent", "15"]
        self.t0 = time.time()
        self.proc = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, env=env)
        PROCS.append(self.proc)
        return self

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=30)

    def cli(self, *args):
        return subprocess.run([self.exe, *args], capture_output=True, text=True, timeout=120)

    def text(self):
        with open(self.log, "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    def id(self):
        if not self._id:
            self._id = wait(lambda: get(self.api + "/api/peers")["discovery"]["node_address"].rsplit("/", 1)[1], 60)
        return self._id

    def height(self):
        return get(self.api + "/api/status")["height"]

    def trust(self, node_id=None):
        url = self.api + "/api/trust" + (f"?id={node_id}" if node_id else "")
        return get(url)["trust"]

    def seen(self, other):
        """What this node has recorded about another one (or None)."""
        nodes = self.trust(other if isinstance(other, str) else other.id())["nodes"]
        return nodes[0] if nodes else None

    def promoted(self, other):
        r = self.seen(other)
        return bool(r and r["promoted"])

    def status_of(self, other):
        r = self.seen(other)
        return r["status"] if r else "unknown"


def wait_promoted(observer, nodes, seconds, since=None):
    """Seconds until the observer promotes each node (None = not within the limit)."""
    since = since or time.time()
    took = {n.name: None for n in nodes}
    end = time.time() + seconds
    while time.time() < end and any(v is None for v in took.values()):
        for n in nodes:
            try:
                if took[n.name] is None and observer.promoted(n):
                    took[n.name] = round(time.time() - since, 1)
            except Exception:
                pass
        time.sleep(0.5)
    return took


def same_block(a, b):
    h = min(a.height(), b.height()) - 2
    if h < 1:
        return False, h, None  # nothing mined yet: an empty chain proves nothing
    x, y = get(f"{a.api}/api/block/{h}"), get(f"{b.api}/api/block/{h}")
    return x.get("hash") == y.get("hash") and bool(x.get("hash")), h, x.get("hash")


# ------------------------------------------------------------------ helpers for attacks
class TamperProxy(threading.Thread):
    """Man in the middle: passes requests on, changes answers on the way back."""

    def __init__(self, listen, target):
        super().__init__(daemon=True)
        self.target, self.changed = target, 0
        self.server = socket.socket()
        self.server.bind(listen)
        self.server.listen(64)

    def run(self):
        while True:
            client, _ = self.server.accept()
            try:
                upstream = socket.create_connection(self.target, timeout=10)
            except OSError:
                client.close()
                continue
            state = {"plain": True, "first": True}
            threading.Thread(target=self.pipe, args=(client, upstream, state, False), daemon=True).start()
            threading.Thread(target=self.pipe, args=(upstream, client, state, True), daemon=True).start()

    def pipe(self, src, dst, state, back):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if not back and state["first"]:
                    state["plain"], state["first"] = data[:4] in (b"GET ", b"POST", b"OPTI"), False
                if back:
                    data = self.alter(data, state["plain"])
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def alter(self, data, plain):
        buf = bytearray(data)
        if plain:
            i = data.find(b'height')
            while i >= 0:
                for j in range(i + 6, min(i + 14, len(buf))):
                    if 48 <= buf[j] <= 57:
                        buf[j] = 48 + (buf[j] - 48 + 1) % 10
                        self.changed += 1
                        return bytes(buf)
                i = data.find(b'height', i + 6)
        else:
            buf[-1] ^= 1
            self.changed += 1
        return bytes(buf)


def connect_from(source, target, timeout=5):
    s = socket.socket()
    s.settimeout(timeout)
    s.bind((source, 0))
    s.connect(target)
    return s


def is_open(s):
    s.setblocking(False)
    try:
        return s.recv(1, socket.MSG_PEEK) != b""
    except BlockingIOError:
        return True
    except OSError:
        return False


def http_from(source, target, request, timeout=5):
    try:
        s = connect_from(source, target, timeout)
        s.sendall(request)
        answer = s.recv(200)
        s.close()
        return int(answer.split()[1]) if answer.startswith(b"HTTP/") else 0
    except (OSError, IndexError, ValueError):
        return 0


def ws_flood(source, target, path, count):
    """`count` requests over one WebSocket connection; returns {status: replies}.
    One connection keeps the test fast on computers that open new sockets slowly."""
    s = connect_from(source, target, 10)
    s.sendall(b"GET /p2p/ws HTTP/1.1\r\nHost: drill\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
    reader = s.makefile("rb")
    if b" 101 " not in reader.readline():
        s.close()
        return {}
    while reader.readline() not in (b"\r\n", b""):
        pass

    def send():
        try:
            for i in range(1, count + 1):
                body = json.dumps({"t": "q", "i": i, "m": "GET", "p": path, "s": 0, "b": ""}, separators=(",", ":")).encode()
                head = bytes([0x81, 0x80 | len(body)]) if len(body) < 126 else bytes([0x81, 0xFE]) + len(body).to_bytes(2, "big")
                # a zero mask is valid and leaves the payload as it is
                s.sendall(head + bytes(4) + body)
        except OSError:
            pass

    sender = threading.Thread(target=send, daemon=True)
    sender.start()
    answers, got = {}, 0
    try:
        while got < count:
            first, size = reader.read(2)
            size &= 0x7F
            if size >= 126:
                size = int.from_bytes(reader.read(2 if size == 126 else 8), "big")
            payload = reader.read(size)
            if first & 0x0F != 1:
                continue
            reply = json.loads(payload)
            if reply.get("t") == "r":
                got += 1
                answers[reply["s"]] = answers.get(reply["s"], 0) + 1
    except (OSError, ValueError):
        pass
    sender.join(5)
    s.close()
    return answers


def memory_mb(proc):
    if os.name == "nt":
        # asked from the system directly: tasklist can take a minute and would outlast the flood
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in "peak_ws ws peak_paged paged peak_nonpaged nonpaged pagefile peak_pagefile".split()]

        counters = Counters(cb=ctypes.sizeof(Counters))
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        if not kernel.K32GetProcessMemoryInfo(int(proc._handle), ctypes.byref(counters), counters.cb):
            return 0
        return round(counters.ws / 1048576, 1)
    with open(f"/proc/{proc.pid}/status") as f:
        return next(round(int(line.split()[1]) / 1024, 1) for line in f if line.startswith("VmRSS"))


# ------------------------------------------------------------------ the drills
def main(exe, work):
    genesis = os.path.join(work, "drill.json")
    subprocess.run([exe, "pow-genesis", "--chain-id", "veylon-devnet-trust", "--out", genesis, "--fast", "--block-ms", "3000", "--initial-difficulty", "300"], check=True, capture_output=True)

    def node(name, net, boot, **kw):
        return Node(exe, work, name, net, **kw).init(genesis, boot)

    seed = node("seed", 10, [])
    boot = [seed.public]
    miner, comm, obs = node("miner", 20, boot), node("community", 30, boot), node("observer", 40, boot)
    sleeper, victim = node("sleeper", 33, boot), node("victim", 34, boot)
    lie_file = os.path.join(work, "sleeper-lies")
    clock_file = os.path.join(work, "observer-clock")
    sleeper.env["QV_TRUST_LIE_FILE"] = lie_file
    obs.env["QV_TRUST_CLOCK_FILE"] = clock_file
    recovery = os.path.join(work, "victim-recovery.key")
    os.makedirs(os.path.join(victim.dir, "data"), exist_ok=True)
    made = victim.cli("identity", "--dir", victim.dir, "recovery-new", "--out", recovery)
    if made.returncode != 0:
        sys.exit("recovery key: " + made.stderr)

    seed.start()
    miner.start(mine=True)
    start = time.time()
    for n in (comm, obs, sleeper, victim):
        n.start()

    # ---------------------------------------------------------- 1. automatic promotion and bootstrap
    group = [miner, comm, sleeper, victim]
    early = wait_promoted(obs, group, WINDOW - 8, since=start)
    check("1 promotion", "nobody is promoted before the window", all(v is None for v in early.values()), f"after {WINDOW - 8} s: {early}")
    took = wait_promoted(obs, group, 100, since=start)
    for n in group:
        if early[n.name] is not None:
            took[n.name] = early[n.name]
    check("1 promotion", "stable nodes are promoted with no manual step", all(v is not None and v >= WINDOW - 2 for v in took.values()),
          f"seconds from start (window {WINDOW} s = 6 h): {took}")

    seed.stop()
    fresh = node("fresh", 41, [comm.public])
    fresh.start()
    wait(lambda: miner.height() >= 5, 180)
    target = miner.height()
    reached = wait(lambda: fresh.height() >= target, 120)
    ok, h, block = same_block(fresh, miner) if reached else (False, 0, None)
    check("1 bootstrap", "original seed off: a fresh node joins through one community node only", reached and ok,
          f"height {target} after {time.time() - fresh.t0:.1f} s; same block {str(block)[:16]} at height {h}")

    obs.stop()
    for f in ("peers.dat", "nodes.json"):
        p = os.path.join(obs.dir, "data", f)
        if os.path.exists(p):
            os.remove(p)
    obs.start()
    first = wait(lambda: get(obs.api + "/api/peers")["discovery"]["first_peer"], 90)
    # stored blocks alone must not pass: ask for blocks mined after the restart
    target = miner.height() + 2
    reached = wait(lambda: obs.height() >= target, 120)
    check("1 bootstrap", "restart with the seed dead and no address book: promoted memory leads back", reached and first and first["source"] == "promoted",
          f"first peer {first['addr'] if first else None} (source: {first['source'] if first else None}), height {target} after {time.time() - obs.t0:.1f} s")
    back = wait_promoted(obs, group, 90, since=obs.t0)
    check("1 bootstrap", "remembered nodes come back faster than newcomers", all(v is not None and v < WINDOW - 5 for v in back.values()),
          f"seconds to re-promote after the observer's restart: {back}")

    # ---------------------------------------------------------- 3. the sleeper node
    sleeper_id = sleeper.id()
    t = time.time()
    open(lie_file, "w").close()
    evicted = wait(lambda: obs.status_of(sleeper_id).startswith("evicted"), 40)
    check("3 sleeper", "a promoted node is evicted on its first lie", evicted, f"evicted {time.time() - t:.1f} s after it started lying: {obs.status_of(sleeper_id)}")
    other = wait(lambda: miner.status_of(sleeper_id).startswith("evicted"), 40)
    check("3 sleeper", "another node reaches the same verdict", other, f"miner: {miner.status_of(sleeper_id)}; signed proofs held by observer: {obs.trust()['evidence']}")
    os.remove(lie_file)
    sleeper.stop()
    sleeper.start()
    time.sleep(25)
    check("3 sleeper", "honest again and restarted: the record is not washed", obs.status_of(sleeper_id).startswith("evicted") and not obs.promoted(sleeper_id),
          f"25 s later: {obs.status_of(sleeper_id)}")
    late = node("late", 42, [miner.public])
    late.start()
    heard = wait(lambda: late.status_of(sleeper_id).startswith("evicted"), 60)
    check("3 sleeper", "the proof travels to a node that never saw the lie", heard, f"newly joined node: {late.status_of(sleeper_id)}")
    ok, h, block = same_block(obs, miner)
    check("3 sleeper", "the lie changed nothing in the chain", ok, f"observer and miner agree at height {h}: {str(block)[:16]}")

    # ---------------------------------------------------------- 2. man in the middle
    comm_id = comm.id()
    comm.stop()
    forger = node("forger", 30, [miner.public])  # its own key, the community node's address
    t = time.time()
    forger.start()
    rejected = wait(lambda: "a different key answers at this address" in obs.text(), 40)
    demoted = wait(lambda: not obs.promoted(comm_id), 40)
    check("2 mitm", "another key at a promoted address is rejected", rejected and demoted,
          f"rejected after {time.time() - t:.1f} s; original no longer promoted: {bool(demoted)}")
    time.sleep(8)
    check("2 mitm", "the impostor inherits no trust", not obs.promoted(forger), f"impostor status: {obs.status_of(forger)}")
    forger.stop()
    t = time.time()
    comm.start()
    again = wait_promoted(obs, [comm], 60, since=t)["community"]
    check("2 mitm", "the real node is taken back quickly", again is not None and again < WINDOW - 5, f"re-promoted after {again} s")

    target_node = node("target", 32, [miner.public], advertise="ws://127.31.0.1:22031/p2p/ws")
    proxy = TamperProxy(("127.31.0.1", 22031), ("127.32.0.1", 22032))
    proxy.start()
    before = obs.trust()["rejected"]
    target_node.start()
    target_node.id()
    time.sleep(WINDOW + 30)
    after = obs.trust()["rejected"]
    check("2 mitm", "a node behind a tampering relay is never promoted", proxy.changed > 0 and not obs.promoted(target_node),
          f"answers altered by the relay: {proxy.changed}; observer rejected {after - before} more; status: {obs.status_of(target_node)}")
    target_node.stop()

    # ---------------------------------------------------------- 4. stolen identity
    wait(lambda: obs.promoted(victim), 90)
    old_id = victim.id()
    thief = node("thief", 35, [miner.public])
    os.makedirs(os.path.join(thief.dir, "data"), exist_ok=True)
    shutil.copyfile(os.path.join(victim.dir, "data", "node_identity.key"), os.path.join(thief.dir, "data", "node_identity.key"))
    victim.stop()
    t = time.time()
    out = victim.cli("identity", "--dir", victim.dir, "rotate", "--recovery", recovery, "--submit", obs.public, "--submit", miner.public)
    victim._id = None
    victim.start()
    revoked = wait(lambda: obs.status_of(old_id).startswith("revoked"), 40)
    check("4 hijack", "the owner's offline recovery key revokes the stolen key", out.returncode == 0 and revoked, f"observer: {obs.status_of(old_id)} ({time.time() - t:.1f} s)")
    heir = wait_promoted(obs, [victim], 60, since=t)["victim"]
    check("4 hijack", "history moves to the new key, so the owner is back fast", heir is not None and heir < WINDOW - 5, f"new key promoted after {heir} s")
    thief.start()
    time.sleep(20)
    check("4 hijack", "the thief's copy gets nowhere", not obs.promoted(old_id), f"old key: {obs.status_of(old_id)}")
    thief.stop()
    answer = thief.cli("identity", "--dir", thief.dir, "rotate", "--submit", obs.public).stdout.strip().replace("\n", " | ")
    check("4 hijack", "the thief cannot rotate over the owner", "already revoked with the recovery key" in answer, answer[:200])

    # ---------------------------------------------------------- 6. many fake nodes from one range
    sybils = [Node(exe, work, f"sybil-{i}", 60 + i, bind=f"127.60.0.{i + 1}").init(genesis, [miner.public]) for i in range(8)]
    for s in sybils:
        s.start()
    ids = [s.id() for s in sybils]
    time.sleep(WINDOW + 30)
    known = [obs.seen(i) for i in ids]
    count = sum(bool(r and r["promoted"]) for r in known)
    check("6 sybil", "eight nodes in one network range get at most two places", 1 <= count <= 2,
          f"observed: {sum(r is not None for r in known)} of 8, promoted: {count} (limit 2 per range)")
    for s in sybils:
        s.stop()

    # ---------------------------------------------------------- 5. overload
    door = (miner.ip, miner.p2p)
    partial = b"GET /p2p/pow/status HTTP/1.1\r\nX-Slow: "
    mem_before = memory_mb(miner.proc)
    held = []
    for _ in range(200):
        try:
            s = connect_from("127.66.0.1", door)
            s.sendall(partial)
            held.append(s)
        except OSError:
            pass
    time.sleep(2)
    still = sum(is_open(s) for s in held)
    check("5 ddos", "one address cannot hold more than 64 connections", still <= 64, f"200 slow connections opened, {still} still held")
    for i in range(2, 24):
        for _ in range(64):
            try:
                s = connect_from(f"127.66.0.{i}", door, 2)
                s.sendall(partial)
                held.append(s)
            except OSError:
                pass
    time.sleep(2)
    # a slot held by a short honest request while the flood arrived is free again: take it too
    for i in range(1, 33):
        try:
            s = connect_from(f"127.66.200.{i}", door, 2)
            s.sendall(partial)
            held.append(s)
        except OSError:
            pass
    time.sleep(1)
    still = sum(is_open(s) for s in held)
    stranger = http_from("127.67.0.1", door, b"GET /p2p/pow/status HTTP/1.1\r\n\r\n")
    local = http_from("127.0.0.1", door, b"GET /p2p/pow/status HTTP/1.1\r\n\r\n")
    check("5 ddos", "a distributed flood fills only the strangers' share", 500 <= still <= 576 and local == 200,
          f"{len(held)} connections tried from 23 addresses, {still} held (cap 576 of 768); new stranger got {stranger or 'closed'}, known peer got {local}")
    target = miner.height() + 3
    t = time.time()
    synced = wait(lambda: obs.height() >= target, 40)
    check("5 ddos", "honest sync continues during the flood", synced, f"observer followed to height {target} in {time.time() - t:.1f} s")
    time.sleep(33)
    left = sum(is_open(s) for s in held)
    check("5 ddos", "slow requests are cut off", left == 0, f"{left} of them still open after the 30 s request deadline")
    for s in held:
        s.close()
    # one address asking as fast as it can; a cheap path, so the node's own speed
    # on this computer does not decide whether the limit is ever reached
    t = time.time()
    answers = ws_flood("127.66.1.1", door, "/p2p/none", 4000)
    took = time.time() - t
    other = http_from("127.66.1.2", door, b"GET /p2p/pow/status HTTP/1.1\r\n\r\n")
    check("5 ddos", "a request flood is rate limited per source", answers.get(429, 0) >= 400 and other == 200,
          f"4000 requests from one address in {took:.1f} s: {answers.get(404, 0)} answered, {answers.get(429, 0)} refused (429); another address: {other}")
    bomb_start = time.time()
    try:
        s = connect_from("127.66.2.1", door, 10)
        for _ in range(64):
            s.sendall(b"A" * 65536)
        s.close()
        sent = "4 MB accepted by the socket"
    except OSError:
        sent = "cut off while sending"
    mem_after = memory_mb(miner.proc)
    check("5 ddos", "an endless header costs no memory", miner.height() > 0 and mem_after - mem_before < 60,
          f"4 MB header without end: {sent} ({time.time() - bomb_start:.1f} s); node memory {mem_before} MB before the floods, {mem_after} MB after")
    over = get(miner.api + "/api/peers")["overload"]
    say(f"miner overload counters: {over}")

    # ---------------------------------------------------------- returning node
    wait(lambda: obs.promoted(comm), 90)
    credit = obs.seen(comm)["reputation_s"]
    say(f"community node reputation on the observer: {credit} s of 240 (scaled 24 h)")

    def away(label, days, newcomer):
        comm.stop()
        time.sleep(2)
        jump = int(days * 86_400_000 / SCALE)
        previous = int(open(clock_file).read()) if os.path.exists(clock_file) else 0
        with open(clock_file, "w") as f:
            f.write(str(previous + jump))
        time.sleep(3)
        t = time.time()
        comm.start()
        other = None
        if newcomer:
            other = node("newcomer", 43, [miner.public])
            other.start()
        first = wait_promoted(obs, [comm], WINDOW + 40, since=t)["community"]
        need = obs.seen(comm)["required_s"]
        new = wait_promoted(obs, [other], WINDOW + 40, since=t)["newcomer"] if other else None
        say(f"{label}: same identity {first} s (required observation {need} s), new identity {new} s")
        return first, need, new

    short_first, short_need, new = away("away 3 days", 3, True)
    check("returning", "same identity after 3 days away is back after a short observation", short_first is not None and short_first < 25,
          f"same identity {short_first} s (observation {short_need} s = {short_need * SCALE / 60:.0f} min mainnet)")
    check("returning", "a new identity waits the full window", new is not None and new >= WINDOW - 2, f"new identity {new} s (window {WINDOW} s = 6 h)")
    long_first, long_need, _ = away("away 180 days", 180, False)
    check("returning", "after half a year a node is nearly a newcomer", long_first is not None and long_need >= WINDOW - 4,
          f"promoted after {long_first} s (observation {long_need} s of {WINDOW} s)")
    check("returning", "the evicted node is still evicted after the absences", obs.status_of(sleeper_id).startswith("evicted"), obs.status_of(sleeper_id))

    # ---------------------------------------------------------- 7. signed delivery
    files = os.path.join(work, "update")
    os.makedirs(files, exist_ok=True)
    key, package = os.path.join(files, "test-release.key"), os.path.join(files, "package.bin")
    pk = subprocess.run([exe, "release", "keygen", "--out", key], check=True, capture_output=True, text=True).stdout.strip().split()[-1]
    shutil.copyfile(exe, package)

    def release(*args):
        return subprocess.run([exe, "release", *args], capture_output=True, text=True, timeout=120)

    release("sign", "--key", key, "--file", package)
    good = release("verify", "--file", package, "--pk", pk).returncode == 0
    with open(package, "r+b") as f:
        f.seek(os.path.getsize(package) // 2)
        b = f.read(1)
        f.seek(-1, 1)
        f.write(bytes([b[0] ^ 1]))
    bad = release("verify", "--file", package, "--pk", pk).returncode != 0
    builtin = release("verify", "--file", exe, "--sig", package + ".mldsa65.sig", "--pk", pk).returncode == 0
    with open(package, "r+b") as f:
        f.seek(os.path.getsize(package) // 2)
        f.write(b)
    foreign = release("verify", "--file", package).returncode != 0
    check("7 update", "signed package verifies, one flipped byte is refused", good and bad, f"original accepted: {good}; altered refused: {bad} ({os.path.getsize(package)} bytes)")
    check("7 update", "a package signed with another key is refused by the built-in release key", foreign, f"refused: {foreign}; untouched copy still matches its signature: {builtin}")


if __name__ == "__main__":
    exe, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    os.makedirs(work, exist_ok=True)
    if os.listdir(work):
        sys.exit("the work folder must be empty")
    try:
        main(exe, work)
    finally:
        for p in PROCS:
            if p.poll() is None:
                p.kill()
        passed = sum(r["pass"] for r in RESULTS)
        say(f"{passed}/{len(RESULTS)} checks passed")
        with open(os.path.join(work, "results.json"), "w", encoding="utf-8") as f:
            json.dump({"scale": SCALE, "seconds": round(time.time() - T0), "passed": passed, "total": len(RESULTS), "checks": RESULTS}, f, indent=2)
    sys.exit(0 if RESULTS and passed == len(RESULTS) else 1)
