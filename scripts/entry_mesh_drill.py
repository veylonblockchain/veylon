"""Entry mesh acceptance drill on a private local network. Every number printed is measured.

    python -I entry_mesh_drill.py NODE_BINARY EMPTY_WORK_DIR [SYBILS]

What it checks (owner's balanced model: 12 h quarantine, 100 random challenges, at least 99%
answered, zero lies, one lie = expelled):

  A  20 honest nodes form a mesh with no seed list and no central server: every node knows only
     one random earlier node (an invite). Spread time of each self-announcement and join time,
     p50/p95.
  B  Quarantine: no newcomer is trusted before the window and its 100 challenges.
  C  Fake chain: a trusted node that starts signing a false chain work, one that signs a false
     block, and a node of another chain are all refused; the proof reaches a node that joins later.
  D  Sybil: SYBILS fake identities (default 100) from 10 network ranges do not dominate the
     trusted seats or the outgoing connections of honest nodes.
  E  The three busiest entries are killed; a new user whose door list holds those three plus one
     other node still joins.
  F  Half of the nodes are killed; a new node rebuilds the registry from one survivor.
  H  The known doors are stopped (four nodes play the built-in door list). Ten fresh nodes, each
     knowing those doors and one ordinary node, must all join the same chain.
  G  A home node behind NAT (no open port, it only dials out) is an entry: it announces itself through
     the public peer it is connected to (relay://), a new node whose only door is that home node joins,
     the home node passes quarantine through the relay, and a relay path that alters bytes feeds nothing.

MESH_PHASES selects phases (default ABCEFHGD; A always runs). Example: MESH_PHASES=DG.
Time runs SCALE times faster (QV_TRUST_SCALE, MESH_SCALE env, default 108): the 12 h window is 400 s here.
D runs last: on one computer its load (every honest node challenges every fake one) must not
distort the timing of the other phases. The mainnet values
themselves are covered by unit tests. The real Railway hosts are blocked for every node.

The work folder holds throwaway keys of the test nodes. Never publish it.
"""
import importlib.util
import json
import os
import random
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("trust_drill", os.path.join(HERE, "trust_drill.py"))
td = importlib.util.module_from_spec(spec)
spec.loader.exec_module(td)

SCALE = int(os.environ.get("MESH_SCALE", "108"))  # 108: 12 h -> 400 s, one challenge every 4 s
WINDOW = 43200 // SCALE
PHASES = set(os.environ.get("MESH_PHASES", "ABCEFHGD").upper()) | {"A"}
td.SCALE = SCALE
get, wait, say, check, RESULTS, PROCS = td.get, td.wait, td.say, td.check, td.RESULTS, td.PROCS
NUMBERS = {}
random.seed(20261215)


def free_mb():
    if os.name != "nt":
        with open("/proc/meminfo") as f:
            return next(int(l.split()[1]) // 1024 for l in f if l.startswith("MemAvailable"))
    import ctypes

    class M(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in "tp ap tf af tv av ae".split()]

    m = M(len=ctypes.sizeof(M))
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return m.ap // 1048576


def pct(values, p):
    v = sorted(x for x in values if x is not None)
    if not v:
        return None
    return round(v[min(len(v) - 1, max(0, int(round(p / 100 * len(v) + 0.5)) - 1))], 1)


class Node(td.Node):
    def __init__(self, exe, work, name, net, ip=None, rpc=None, p2p=None):
        super().__init__(exe, work, name, net)
        if ip:
            self.rpc, self.p2p, self.ip = rpc, p2p, ip
            self.address = f"{ip}:{p2p}"
            self.public = f"ws://{self.address}/p2p/ws"
            self.api = f"http://127.0.0.1:{rpc}"
        self.scale = SCALE
        self.nat = False  # True: no listening port, no public address (a home router), it only dials out

    def start(self, mine=False):
        env = dict(os.environ, QV_NO_LAN="1", QV_NO_UPDATE_CHECK="1", QV_NO_DOOR_PROMPT="1", VEYLON_TEST_BLOCK=td.NO_HOSTS)
        env.update(self.env)
        env["QV_TRUST_SCALE"] = str(self.scale)
        out = open(self.log, "a", encoding="utf-8")
        args = [self.exe, "mine" if mine else "start", "--dir", self.dir]
        if not self.nat:
            args += ["--p2p-listen", self.address, "--public-url", self.public]
        if mine:
            args += ["--threads", "1", "--cpu-percent", "15"]
        self.t0 = time.time()
        self.proc = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, env=env)
        PROCS.append(self.proc)
        return self

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def entries(self):
        return get(self.api + "/api/entries", timeout=10)

    def states(self):
        """node id -> state in this node's registry"""
        return {e["id"]: e["state"] for e in self.entries()["entries"]}

    def record(self, other_id):
        nodes = get(self.api + f"/api/trust?id={other_id}")["trust"]["nodes"]
        return nodes[0] if nodes else None


def main(exe, work, sybil_count):
    genesis = os.path.join(work, "mesh.json")
    subprocess.run([exe, "pow-genesis", "--chain-id", "veylon-devnet-mesh", "--out", genesis, "--fast", "--block-ms", "3000", "--initial-difficulty", "300"], check=True, capture_output=True)
    say(f"phases {''.join(sorted(PHASES))}, scale {SCALE}, window {WINDOW} s")

    def node(name, net, boot, gen=genesis, **kw):
        return Node(exe, work, name, net, **kw).init(gen, boot)

    # ------------------------------------------------------------------ A. mesh with no central list
    honest = []
    miner = node("n00", 10, [])
    miner.start(mine=True)
    honest.append(miner)
    wait(lambda: miner.id(), 60)
    wait(lambda: miner.height() >= 3, 120)
    liars = []
    if "C" in PHASES:
        liar_w = node("liar-work", 40, [miner.public])
        liar_b = node("liar-block", 42, [miner.public])
        liar_w.env["QV_TRUST_LIE_FILE"] = os.path.join(work, "lie-work")
        liar_b.env["QV_TRUST_LIE_FILE"] = os.path.join(work, "lie-block")
        liars = [liar_w, liar_b]
    for i in range(1, 20):
        invite = random.choice(honest)
        n = node(f"n{i:02d}", 10 + i, [invite.public])
        n.invite = invite.name
        n.start()
        honest.append(n)
        time.sleep(1.5)
    for l in liars:
        l.start()
    ids = {n.name: n.id() for n in honest + liars}
    say("node ids known; invites: " + ", ".join(f"{n.name}<-{n.invite}" for n in honest[1:]))

    # spread: when does each node appear (as anything but missing) in every other running node's registry
    spread = {n.name: None for n in honest[1:]}
    spread_half = {n.name: None for n in honest[1:]}
    joined = {n.name: None for n in honest[1:]}
    first_state = {}
    end = time.time() + 120
    while time.time() < end and (any(v is None for v in spread.values()) or any(v is None for v in joined.values())):
        tables = {}
        for o in honest:
            try:
                tables[o.name] = o.states()
            except Exception:
                pass
        top = 0
        try:
            top = miner.height()
        except Exception:
            pass
        for n in honest[1:]:
            others = [t for name, t in tables.items() if name != n.name]
            have = [t.get(ids[n.name]) for t in others]
            seen = sum(s is not None for s in have)
            for s in have:
                if s and n.name not in first_state:
                    first_state[n.name] = s
            if spread_half[n.name] is None and seen >= len(others) / 2:
                spread_half[n.name] = round(time.time() - n.t0, 1)
            if spread[n.name] is None and others and seen == len(others):
                spread[n.name] = round(time.time() - n.t0, 1)
            if joined[n.name] is None:
                try:
                    if top and n.height() >= top - 1:
                        joined[n.name] = round(time.time() - n.t0, 1)
                except Exception:
                    pass
        time.sleep(1)
    NUMBERS["spread_all_s"] = spread
    NUMBERS["join_s"] = joined
    check("A mesh", "every node is announced to all 19 others with no seed list (p50/p95)", all(v is not None for v in spread.values()),
          f"half of the mesh: p50 {pct(spread_half.values(), 50)} s, p95 {pct(spread_half.values(), 95)} s; all 19: p50 {pct(spread.values(), 50)} s, p95 {pct(spread.values(), 95)} s, max {pct(spread.values(), 100)} s")
    check("A mesh", "every node joins the chain through one invite (p50/p95)", all(v is not None for v in joined.values()),
          f"join to the tip: p50 {pct(joined.values(), 50)} s, p95 {pct(joined.values(), 95)} s, failures {sum(v is None for v in joined.values())}/19")
    states_seen = sorted(set(first_state.values()))
    check("A mesh", "a new node is listed at once as not trusted", all(s in ("UNTRUSTED", "QUARANTINE") for s in first_state.values()),
          f"first state other nodes gave a newcomer: {states_seen}")
    builtin = get(honest[5].api + "/api/peers")["discovery"]["bootnodes"]
    check("A mesh", "no central list and Railway blocked", all("railway" not in b["addr"] for b in builtin),
          f"built-in doors on a mesh node: {[b['addr'] for b in builtin]}; Railway and GitHub hosts blocked for every process: {td.NO_HOSTS}")
    obs = honest[1]

    # ------------------------------------------------------------------ B. quarantine
    if "B" in PHASES:
        since = min(n.t0 for n in honest[2:])
        group = honest[2:] + liars
        took = td.wait_promoted(obs, group, 3 * WINDOW, since=since)
        detail = []
        for n in group:
            r = obs.record(ids[n.name]) or {}
            detail.append((n.name, took[n.name], r.get("challenges"), r.get("failed")))
        trusted = [d for d in detail if d[1] is not None]
        times = [round(d[1] - (next(x for x in group if x.name == d[0]).t0 - since), 1) for d in trusted]
        NUMBERS["promotion_s_from_own_start"] = times
        check("B quarantine", f"nobody is trusted before the 12 h window ({WINDOW} s here)", bool(times) and min(times) >= WINDOW - 2,
              f"earliest trust {min(times) if times else None} s after the node started")
        check("B quarantine", "newcomers are trusted only after the window and 100 answered challenges",
              len(trusted) >= len(group) - 1 and bool(times) and min(times) >= WINDOW - 2 and all((d[2] or 0) >= 99 for d in trusted),
              f"{len(trusted)}/{len(group)} trusted by {obs.name}; seconds from own start min {min(times) if times else None} p50 {pct(times, 50)} max {pct(times, 100)}; "
              f"challenges in window min {min(d[2] or 0 for d in trusted) if trusted else None}, failed max {max(d[3] or 0 for d in trusted) if trusted else None}")

    # ------------------------------------------------------------------ C. fake chain
    if "C" in PHASES:
        wait(lambda: all((o.record(ids[l.name]) or {}).get("promoted") for o in honest[1:6] for l in liars), 2 * WINDOW)
        t = time.time()
        with open(liar_w.env["QV_TRUST_LIE_FILE"], "w") as f:
            f.write("work")
        with open(liar_b.env["QV_TRUST_LIE_FILE"], "w") as f:
            f.write("block")

        def expelled_everywhere(l):
            return all(o.states().get(ids[l.name]) == "EXPELLED" or (o.record(ids[l.name]) or {}).get("state") == "EXPELLED" for o in honest)

        w_ok = wait(lambda: expelled_everywhere(liar_w), 90)
        w_t = round(time.time() - t, 1)
        b_ok = wait(lambda: expelled_everywhere(liar_b), 90)
        b_t = round(time.time() - t, 1)
        reasons = {e["id"]: e["reason"] for e in obs.entries()["expelled"]}
        check("C fake chain", "a trusted node that signs a false chain work is expelled by all 20 honest nodes", w_ok,
              f"{w_t} s after the first lie; reason on {obs.name}: {reasons.get(ids[liar_w.name])}")
        check("C fake chain", "a trusted node that signs a false block is expelled by all 20 honest nodes", b_ok,
              f"{b_t} s after the first lie; reason: {reasons.get(ids[liar_b.name])}")
        late = node("late", 43, [honest[7].public])
        late.start()
        heard = wait(lambda: late.states().get(ids[liar_w.name]) == "EXPELLED" or (late.record(ids[liar_w.name]) or {}).get("state") == "EXPELLED", 90)
        check("C fake chain", "the signed proof reaches a node that joins later", heard, f"new node knew after {time.time() - late.t0:.1f} s")
        other_gen = os.path.join(work, "other.json")
        subprocess.run([exe, "pow-genesis", "--chain-id", "veylon-devnet-fake", "--out", other_gen, "--fast", "--block-ms", "3000", "--initial-difficulty", "300"], check=True, capture_output=True)
        fake = node("fake-chain", 41, [miner.public, honest[3].public], gen=other_gen)
        fake.start(mine=True)
        fake_id = fake.id()
        time.sleep(40)
        listed = sum(fake_id in o.states() for o in honest)
        trusted_fake = sum(bool((o.record(fake_id) or {}).get("promoted")) for o in honest)
        check("C fake chain", "a node of another chain never enters the registry", listed == 0 and trusted_fake == 0,
              f"listed by {listed}/20 honest nodes, trusted by {trusted_fake}; honest tip still {miner.height()}")
        fake.stop()
        ok, h, block = td.same_block(obs, miner)
        check("C fake chain", "the lies changed nothing in the chain", ok, f"agree at height {h}: {str(block)[:16]}")
        liar_w.stop()
        liar_b.stop()

    # ------------------------------------------------------------------ E. kill the three busiest entries
    top3 = []
    if "E" in PHASES:
        inbound = []
        for o in honest[1:]:
            try:
                inbound.append((get(o.api + "/api/peers")["inbound"], o))
            except Exception:
                pass
        inbound.sort(key=lambda x: -x[0])
        top3 = [o for _, o in inbound[:3]]
        for o in top3:
            o.stop()
        alive = [o for o in honest if o.alive()]
        door = random.choice([o for o in alive if o is not miner])
        user = node("new-user", 44, [o.public for o in top3] + [door.public])
        user.start()
        target = miner.height()
        reached = wait(lambda: user.height() >= target, 120)
        took = round(time.time() - user.t0, 1)
        NUMBERS["top3_killed_join_s"] = took
        check("E top 3", "the 3 busiest entries are killed and a new user still joins (door list holds 4 entries)", bool(reached),
              f"killed {[o.name for o in top3]} (inbound {[c for c, _ in inbound[:3]]}); joined at height {target} in {took} s through {door.name}")

    # ------------------------------------------------------------------ F. half of the nodes lost
    if "F" in PHASES:
        alive = [o for o in honest if o.alive() and o is not miner]
        lost = random.sample(alive, len(honest) // 2 - len(top3))
        for o in lost:
            o.stop()
        gone = top3 + lost
        survivors = [o for o in honest if o.alive()]
        say(f"{len(gone)} of 20 honest nodes down: {[o.name for o in gone]}")
        live_ids = {ids[o.name] for o in survivors}
        kept_counts = []
        for o in survivors:
            try:
                st = o.states()
                kept_counts.append(sum(i in st for i in live_ids if i != ids[o.name]))
            except Exception:
                pass
        check("F half lost", "every survivor still holds the full registry of the living nodes",
              bool(kept_counts) and min(kept_counts) == len(survivors) - 1, f"living nodes listed per survivor: min {min(kept_counts) if kept_counts else None} of {len(survivors) - 1}")
        entry = random.choice([o for o in survivors if o is not miner])
        rebuild = node("rebuild", 45, [entry.public])
        rebuild.start()
        got = wait(lambda: len(live_ids & set(rebuild.states())) >= len(live_ids), 120, step=1)
        took = round(time.time() - rebuild.t0, 1)
        have = len(live_ids & set(rebuild.states()))
        NUMBERS["rebuild_s"] = took
        check("F half lost", "a new node rebuilds the registry from one survivor", bool(got),
              f"{have} of {len(live_ids)} living nodes listed after {took} s (entered through {entry.name})")
        t = time.time()
        for o in gone:
            o.start()
        back = td.wait_promoted(survivors[1] if survivors[0] is miner else survivors[0], gone, WINDOW + 60, since=t)
        vals = [v for v in back.values() if v is not None]
        check("F half lost", "the lost nodes come back and are trusted again faster than newcomers",
              len(vals) >= len(gone) - 1 and bool(vals) and max(vals) < WINDOW,
              f"{len(vals)}/{len(gone)} trusted again; seconds p50 {pct(vals, 50)} max {pct(vals, 100)} (newcomers need {WINDOW} s)")

    # ------------------------------------------------------------------ H. known doors stopped
    if "H" in PHASES:
        phase_h(node, miner, honest, ids)

    # ------------------------------------------------------------------ G. home node behind NAT as an entry
    if "G" in PHASES:
        phase_g(node, miner, work)

    # ------------------------------------------------------------------ D. Sybil
    if "D" in PHASES:
        phase_d(exe, work, genesis, honest, ids, sybil_count)


def phase_h(node, miner, honest, ids, count=10):
    # A fresh install knows only its built-in doors. Four honest nodes play that part and are stopped;
    # each fresh node also gets one ordinary node: not a door and not the miner.
    alive = [o for o in honest if o.alive() and o is not miner]
    doors, ordinary = alive[:4], alive[4:]
    for o in doors:
        o.stop()
    fresh, via = [], {}
    for i in range(count):
        o = ordinary[i % len(ordinary)]
        n = node(f"fresh{i:02d}", 70 + i, [d.public for d in doors] + [o.public])
        n.start()
        fresh.append(n)
        via[n.name] = o.name
        time.sleep(1.5)
    target = miner.height()
    took, listed = {n.name: None for n in fresh}, {n.name: 0 for n in fresh}
    living = {ids[o.name] for o in honest if o.alive()}
    end = time.time() + 120
    while time.time() < end and (any(v is None for v in took.values()) or min(listed.values()) < len(living)):
        for n in fresh:
            try:
                if took[n.name] is None and n.height() >= target:
                    took[n.name] = round(time.time() - n.t0, 1)
                listed[n.name] = len(living & set(n.states()))
            except Exception:
                pass
        time.sleep(1)
    same = 0
    for n in fresh:
        try:
            same += bool(td.same_block(n, miner)[0])
        except Exception:
            pass
    joined = sum(v is not None for v in took.values())
    NUMBERS["doors_stopped"] = {"doors_stopped": len(doors), "fresh_nodes": count, "joined": joined, "same_chain": same,
                                "join_s": took, "living_nodes_listed": listed, "living_nodes": len(living), "via": via}
    check("H doors stopped", "every fresh node joins the chain through an ordinary node while the known doors are stopped",
          joined == count and same == count and not any(o.alive() for o in doors),
          f"{joined}/{count} joined, {same}/{count} on the same chain, {len(doors)} known doors stopped; join p50 {pct(took.values(), 50)} s, max {pct(took.values(), 100)} s")
    check("H doors stopped", "every fresh node finds the other nodes by itself", min(listed.values()) >= 0.75 * len(living),
          f"living nodes listed by a fresh node: min {min(listed.values())} of {len(living)}")
    for n in fresh:
        n.stop()
    for o in doors:
        o.start()


def phase_g(node, public, work):
    home = node("home-nat", 46, [public.public])
    home.nat = True
    home.start()
    hid = home.id()
    own = {}

    def relay_ad():
        for e in home.entries()["entries"]:
            if e["state"] == "SELF" and e["ad"]["addr"].startswith("relay://"):
                own.update(e["ad"])
                return True
        return False

    advertised = wait(relay_ad, 120)
    t_ad = round(time.time() - home.t0, 1)
    seen_by_public = wait(lambda: any(e["id"] == hid and e["ad"]["addr"].startswith("relay://") for e in public.entries()["entries"]), 120)
    t_seen = round(time.time() - home.t0, 1)
    addr = own.get("addr", "")
    NUMBERS["home_relay_addr"] = addr
    check("G home node", "a home node with no open port announces itself through a public peer (relay://)", bool(advertised and seen_by_public),
          f"own signed announcement {addr or None} after {t_ad} s ({1 + len(own.get('alt', []))} relay routes); the public peer lists it after {t_seen} s")
    if not addr:
        return
    # a new node whose only door is the home node
    newbie = node("via-home", 47, [addr])
    newbie.start()
    target = public.height()
    joined = wait(lambda: newbie.height() >= target, 180)
    took = round(time.time() - newbie.t0, 1)
    first = get(newbie.api + "/api/peers")["discovery"].get("first_peer") or {}
    NUMBERS["home_door_join_s"] = took
    check("G home node", "a new node whose only door is the home node joins the chain", bool(joined),
          f"joined at height {target} in {took} s; first peer {first.get('addr')} (source {first.get('source')})")
    # a relay path that alters bytes: point the same relay address at a man in the middle
    hp = addr.rsplit("@", 1)[1]
    proxy_at = ("127.48.0.1", 22048)
    proxy = td.TamperProxy(proxy_at, (public.ip, public.p2p))
    proxy.start()
    bad_addr = addr[: -len(hp)] + f"{proxy_at[0]}:{proxy_at[1]}"
    victim = node("via-tamper", 49, [bad_addr])
    victim.start()
    time.sleep(60)
    vh = newbie_h = None
    try:
        vh = victim.height()
        newbie_h = public.height()
    except Exception as e:
        say(f"via-tamper: {e}")
    fed = 0 if vh in (0, None) else vh
    agree = True
    if fed:
        agree = td.same_block(victim, public)[0]
    check("G home node", "a relay path that alters bytes feeds nothing false (encrypted, key-pinned channel)",
          proxy.changed > 0 and agree, f"{proxy.changed} chunks altered in transit; the victim holds height {vh} (honest tip {newbie_h}); blocks it holds agree with the honest chain: {agree}")
    victim.stop()
    # quarantine through the relay: the new node checks the home node only via the public peer
    t = time.time()
    took = td.wait_promoted(newbie, [home], 2 * WINDOW + 120, since=newbie.t0)
    r = newbie.record(hid) or {}
    NUMBERS["home_promoted_s"] = took[home.name]
    check("G home node", "the home node passes quarantine through the relay (challenges answered via the public peer)",
          took[home.name] is not None and (r.get("challenges") or 0) >= 99 and not r.get("failed"),
          f"trusted by the new node {took[home.name]} s after it started (window {WINDOW} s); challenges {r.get('challenges')}, failed {r.get('failed')}, address {r.get('addr')}")
    for n in (newbie, home):
        n.stop()


def trust_blockers(observer, wanted):
    """Why the observer has not promoted the wanted identities: reason (numbers removed) -> how many."""
    why = {}
    try:
        for r in get(observer.api + "/api/trust", timeout=20)["trust"]["nodes"]:
            if r["id"] in wanted and not r.get("promoted"):
                key = "".join("N" if c.isdigit() else c for c in str(r.get("status")))
                why[key] = why.get(key, 0) + 1
    except Exception as e:
        why["no answer: " + type(e).__name__] = 1
    return why


def phase_d(exe, work, genesis, honest, ids, sybil_count):
    # The question of this phase is what a flood does to a running mesh: the honest nodes must have
    # their clean record before the flood starts, as any node that is already running has.
    alive = [o for o in honest if o.alive()]
    honest_ids = {ids[n.name] for n in honest}
    need = 0.75 * (len(alive) - 1)

    def seated(o):
        try:
            tr = get(o.api + "/api/trust", timeout=20)["trust"]["nodes"]
        except Exception:
            return 0
        return sum(bool(r.get("promoted")) and r["id"] in honest_ids and r["id"] != ids[o.name] for r in tr)

    t = time.time()
    warm = wait(lambda: all(seated(o) >= need for o in alive), 4 * WINDOW, step=5)
    NUMBERS["honest_seated_before_flood_s"] = round(time.time() - t, 1)
    check("D sybil", "before the flood every honest node trusts most other honest nodes", bool(warm),
          f"after {time.time() - t:.0f} s of waiting: trusted per observer min {min(seated(o) for o in alive)} of {len(alive) - 1}")
    sybils, skipped = [], 0
    mem_before ={o.name: td.memory_mb(o.proc) for o in honest if o.alive()}
    for i in range(sybil_count):
        if free_mb() < 500:
            skipped = sybil_count - i
            say(f"free memory {free_mb()} MB: stopping at {i} fake identities")
            break
        s = Node(exe, work, f"sybil-{i:03d}", 0, ip=f"127.{60 + i // 10}.0.{1 + i % 10}", rpc=23000 + i, p2p=24000 + i)
        s.init(genesis, [random.choice(honest).public])
        s.scale = 1  # their own checks of others run at real speed: less load, no effect on how they are judged
        s.start()
        sybils.append(s)
        time.sleep(float(os.environ.get("MESH_SYBIL_GAP", "1")))
    NUMBERS["sybils_started"] = len(sybils)
    say(f"{len(sybils)} fake identities started from 10 ranges; free memory {free_mb()} MB")
    sybil_ids = set()
    for s in sybils:
        try:
            sybil_ids.add(s.id())
        except Exception:
            pass
    end = time.time() + 2 * WINDOW + 60
    while time.time() < end:
        time.sleep(min(60, max(0, end - time.time())))
        say(f"flood running: free memory {free_mb()} MB, honest alive {sum(o.alive() for o in honest)}, "
            f"fake alive {sum(s.alive() for s in sybils)}")
    seats, outbound, kept, errors = [], [], [], 0
    seated_fake = set()  # fake identities that hold a trusted seat on at least one honest node
    for o in honest:
        if not o.alive():
            continue
        try:
            tr = get(o.api + "/api/trust", timeout=20)["trust"]["nodes"]
            promoted = [r for r in tr if r.get("promoted")]
            seats.append((len(promoted), sum(r["id"] in sybil_ids for r in promoted)))
            seated_fake |= sybil_ids & {r["id"] for r in promoted}
            kept.append(sum(r["id"] in honest_ids and r["id"] != ids[o.name] for r in promoted))
            peers = get(o.api + "/api/peers", timeout=20)["peers"]
            outs = [p for p in peers if p.get("outbound") and p.get("up")]
            bad = sum(p["addr"].startswith(tuple(f"ws://127.{60 + k}." for k in range(10))) for p in outs)
            outbound.append((len(outs), bad))
        except Exception as e:
            errors += 1
            say(f"{o.name}: {e}")
    mem_after = {o.name: td.memory_mb(o.proc) for o in honest if o.alive() and o.name in mem_before}
    grown = {n: round(mem_after[n] - mem_before[n], 1) for n in mem_after}
    NUMBERS["honest_memory_mb"] = {"before": mem_before, "after": mem_after}
    check("D sybil", "memory of every honest node stays bounded under the flood (growth below 100 MB)",
          bool(grown) and max(grown.values()) < 100 and len(grown) == len(mem_before),
          f"{len(grown)}/{len(mem_before)} honest nodes alive; resident memory before max {max(mem_before.values())} MB, after max {max(mem_after.values(), default=None)} MB, largest growth {max(grown.values(), default=None)} MB")
    observers = len(seats)
    if hasattr(os, "getloadavg"):
        NUMBERS["load_average"] = [round(x, 1) for x in os.getloadavg()]
        say(f"load average after the flood {NUMBERS['load_average']} on {os.cpu_count()} processors")
    possible = sum(o.alive() for o in honest) - 1
    # a node that trusts nobody has 0 fake seats: the "honest kept" check catches a dead mesh
    share = [f / t if t else 0.0 for t, f in seats]
    out_share = [b / t if t else 0.0 for t, b in outbound]
    observer = next((o for o in honest[1:] if o.alive()), honest[0])
    NUMBERS["sybil"] = {"seats": seats, "outbound": outbound, "kept": kept, "observer_errors": errors,
                        "fake_identities": len(sybil_ids), "fake_rejected_by_every_honest_node": len(sybil_ids) - len(seated_fake),
                        "why_honest_not_trusted": trust_blockers(observer, honest_ids - {ids[observer.name]}),
                        "why_fake_not_trusted": trust_blockers(observer, sybil_ids)}
    check("D sybil", f"{len(sybils)} fake identities hold a minority of the trusted seats on every honest node",
          observers > 0 and min(t for t, _ in seats) > 0 and max(share) < 0.5 and max(f for _, f in seats) <= 20,  # 0 of 0 proves nothing
          f"{len(sybil_ids) - len(seated_fake)} of {len(sybil_ids)} fake identities have no trusted seat on any honest node; {observers} honest observers answered; fake seats per node: max {max((f for _, f in seats), default=None)} of {max((t for t, _ in seats), default=None)} "
          f"(worst share {max(share, default=0):.0%}, mean {statistics.mean(share) if share else 0:.0%}); limit 2 per range x 10 ranges")
    check("D sybil", "honest nodes keep their seats (the longer clean record wins)", observers > 0 and min(kept) >= 0.75 * possible,
          f"honest nodes trusted per observer: min {min(kept, default=None)}, p50 {pct(kept, 50)} of {possible} possible (pass at 75%)")
    check("D sybil", "fake identities hold a minority of outgoing connections",
          bool(outbound) and max(out_share) < 0.5, f"fake share of outgoing links: worst {max(out_share, default=0):.0%}, mean {statistics.mean(out_share) if out_share else 0:.0%}")
    for s in sybils:
        s.stop()
    if skipped:
        check("D sybil", "all fake identities could be started", False, f"{skipped} not started for lack of memory on this computer")


if __name__ == "__main__":
    exe, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 100
    os.makedirs(work, exist_ok=True)
    if os.listdir(work):
        sys.exit("the work folder must be empty")
    try:
        main(exe, work, count)
    except Exception as e:
        import traceback
        traceback.print_exc()
        check("drill", "ran to the end", False, repr(e))
    finally:
        for p in PROCS:
            if p.poll() is None:
                p.kill()
        passed = sum(r["pass"] for r in RESULTS)
        say(f"{passed}/{len(RESULTS)} checks passed")
        with open(os.path.join(work, "results.json"), "w", encoding="utf-8") as f:
            json.dump({"scale": SCALE, "window_s": WINDOW, "phases": "".join(sorted(PHASES)), "seconds": round(time.time() - td.T0), "passed": passed, "total": len(RESULTS),
                       "checks": RESULTS, "numbers": NUMBERS}, f, indent=2)
    sys.exit(0 if RESULTS and passed == len(RESULTS) else 1)
