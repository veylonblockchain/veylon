#!/usr/bin/env bash
# testnet-v2 (PoW) local multi-miner devnet, end to end:
#   3 independent node processes (2 miners + 1 outbound-only full node) -> mine -> private transfer
#   -> create a token -> send it -> check everything on another node; prints block-time stats.
# usage: scripts/devnet-v2.sh [run|stop]     (BIN=... to use other binaries, BLOCK_MS=5000)
set -euo pipefail
# wallets are encrypted keystores (T4b): a random per-run password for these throwaway devnet wallets
export VEYLON_WALLET_PASS="${VEYLON_WALLET_PASS:-$(head -c 18 /dev/urandom | base64)}"
cd "$(dirname "$0")/.."
ROOT=$(pwd); BIN=${BIN:-$ROOT/target/release}; RUN=${RUN:-$ROOT/run-devnet-v2}
stop_all() { for f in "$RUN"/*.pid; do [ -e "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; done; }
[ "${1:-run}" = stop ] && { stop_all; exit 0; }
stop_all; rm -rf "$RUN"; mkdir -p "$RUN"
"$BIN/veylon-node" pow-genesis --chain-id veylon-devnet-v2 --out "$RUN/genesis.json" --fast --block-ms "${BLOCK_MS:-5000}"
mk() { # name port public(yes/no) bootnode...
  local n=$1 p=$2 pub=$3; shift 3
  local extra=(); for b in "$@"; do extra+=(--bootnode "$b"); done
  local pubarg=(); [ "$pub" = yes ] && pubarg=(--public-url "ws://127.0.0.1:$p/p2p/ws")
  "$BIN/veylon-node" init --make-wallet --network devnet --dir "$RUN/$n" --name "$n" --genesis "$RUN/genesis.json" --rpc "127.0.0.1:$p" "${pubarg[@]}" "${extra[@]}" > /dev/null
}
run() { local n=$1; shift; (QV_NO_UPDATE_CHECK=1 setsid nohup "$BIN/veylon-node" "$@" --dir "$RUN/$n" >> "$RUN/$n.log" 2>&1 < /dev/null & echo $! > "$RUN/$n.pid"); }
mk m1 9901 yes
mk m2 9902 yes ws://127.0.0.1:9901/p2p/ws
mk f3 9903 no  ws://127.0.0.1:9901/p2p/ws ws://127.0.0.1:9902/p2p/ws   # outbound-only (home NAT)
run m1 mine --threads 1 --algo both --signal 3   # miners signal: activate hybrid PQ signatures
run m2 mine --threads 1 --algo cpu --signal 3
run f3 start
echo "== 3 nodes started (m1, m2 mining; f3 full node, outbound-only)"
h() { curl -fsS "127.0.0.1:$1/api/status" | python3 -c 'import json,sys;print(json.load(sys.stdin)["height"])' 2>/dev/null || echo 0; }
for i in $(seq 1 120); do [ "$(h 9903)" -ge 8 ] && break; sleep 2; done
echo "== heights: m1=$(h 9901) m2=$(h 9902) f3=$(h 9903)"
W="$BIN/veylon-wallet"; A=$RUN/alice.json; B=$RUN/bob.json
$W --wallet "$A" --rpc 127.0.0.1:9903 import --seed-file "$RUN/m1/wallet.key" > /dev/null
$W --wallet "$B" --rpc 127.0.0.1:9903 new > /dev/null
echo "== miner m1 wallet (synced via the outbound-only full node f3):"; $W --wallet "$A" --rpc 127.0.0.1:9903 balance | sed -n '1,3p'
echo "== private transfer 25 VEY alice -> bob (submitted to f3, mined by m1/m2):"
$W --wallet "$A" --rpc 127.0.0.1:9903 send --to "$($W --wallet "$B" address)" --amount 25 --memo "first PoW payment" --wait | tail -1
# wallets count a note after 3 confirmations: poll bob's wallet (via node m2) until it shows up
for i in $(seq 1 90); do $W --wallet "$B" --rpc 127.0.0.1:9902 balance | grep -q "spendable : 25 VEY" && break; sleep 2; done
$W --wallet "$B" --rpc 127.0.0.1:9902 balance | sed -n '1,2p'
echo "== token: alice creates DEMO (VRC-1 fixed supply) and sends 1000 to bob"
OUT=$($W --wallet "$A" --rpc 127.0.0.1:9903 token-create --symbol DEMO --name "Devnet demo token" --decimals 2 --supply 1000000 --wait)
echo "$OUT" | tail -2; TID=$(echo "$OUT" | awk '/token id/{print $3}')
sleep 5
$W --wallet "$A" --rpc 127.0.0.1:9903 token-send --token "$TID" --to "$($W --wallet "$B" account-id)" --amount 1000 --wait | tail -1
echo "== bob's tokens as seen by node m2:"; $W --wallet "$B" --rpc 127.0.0.1:9902 tokens
echo "== crypto-agility: wait for miners to activate hybrid ML-DSA+SLH-DSA (bit 3), then migrate alice's account key"
dep() { curl -fsS "127.0.0.1:9901/api/status" | python3 -c 'import json,sys;print(json.load(sys.stdin)["deployments"]["3"]["status"])'; }
for i in $(seq 1 150); do [ "$(dep)" = active ] && break; sleep 2; done
echo "deployment 3 (alg-hybrid-mldsa65-slhdsa128s): $(dep) at height $(h 9901)"
OLDACC=$($W --wallet "$A" account-id)
$W --wallet "$A" --rpc 127.0.0.1:9903 key-migrate --alg hybrid | tail -1
echo "old account $OLDACC"
echo "== alice sends 1 DEMO with the new hybrid key; alice's tokens via m2:"
$W --wallet "$A" --rpc 127.0.0.1:9903 token-send --token "$TID" --to "$($W --wallet "$B" account-id)" --amount 1 --wait | tail -1
$W --wallet "$A" --rpc 127.0.0.1:9902 tokens; $W --wallet "$B" --rpc 127.0.0.1:9902 tokens
echo "== block-time and consensus check"
python3 - <<'PY'
import json,urllib.request
def get(p,u): return json.load(urllib.request.urlopen(f"http://127.0.0.1:{p}{u}"))
bl=get(9901,"/api/blocks/latest?limit=200")
ts=sorted(b["timestamp_ms"] for b in bl)
d=[(b-a)/1000 for a,b in zip(ts,ts[1:])]
print(f"blocks={len(bl)} mean interval={sum(d)/max(len(d),1):.2f}s (target 5 s) min={min(d):.2f} max={max(d):.2f}")
tips={p:get(p,"/api/status")["tip"][:12] for p in (9901,9902,9903)}
print("tips:",tips, "AGREE" if len(set(tips.values()))==1 else "differ (propagating?)")
s=get(9903,"/api/supply"); print("supply invariant ok:",s["invariant_ok"],"premine:",s["premine"],"mined:",s["mined_total"])
PY
echo "nodes left running; stop with: scripts/devnet-v2.sh stop"
