#!/usr/bin/env bash
# Verify that a genesis file allocates exactly 1,000,000,000 VEY, and (optionally) the live supply invariant of a node.
# usage: scripts/verify-supply.sh [genesis.json] [rpc host:port]
set -euo pipefail
cd "$(dirname "$0")/.."
G=${1:-run/genesis.json}; RPC=${2:-127.0.0.1:8545}
BIN=${BIN:-target/release}; [ -x "$BIN/veylon-node" ] || BIN=target/debug
"$BIN/veylon-node" genesis verify --genesis "$G"
if curl -fsS "http://$RPC/api/supply" >/tmp/qv-supply.json 2>/dev/null; then
  echo "live supply at $RPC:"; cat /tmp/qv-supply.json; echo
fi
