#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")/.." && pwd)
require_env() {
  local value
  value=$(printenv "$1" 2>/dev/null || true)
  if [[ -z "$value" ]]; then echo "required environment variable $1 is unset" >&2; exit 2; fi
}
for name in WO05_CKB_BIN WO05_CKB_DATA_DIR WO05_RUN_DIR; do require_env "$name"; done
export WO05_CKB_BIN WO05_CKB_DATA_DIR WO05_RUN_DIR
if [[ ! -f "$WO05_RUN_DIR/canonical-rpc.jsonl" ]]; then
  echo "canonical-rpc.jsonl is missing; run scripts/run-real-node.sh first" >&2
  exit 1
fi
actual_hash=$(sha256sum "$WO05_CKB_BIN" | awk '{print $1}')
expected_hash=a6424a34b2adba5011d3ec1d49569c5effacb54b8dcf97cbb99c0c5800300bf0
if [[ "$actual_hash" != "$expected_hash" ]]; then echo "CKB binary hash mismatch: $actual_hash" >&2; exit 1; fi
ip link set lo up
{
  echo "execution_netns=$(readlink /proc/self/ns/net)"
  ip -brief link
  echo ipv4_routes
  ip -4 route show
  echo ipv6_routes
  ip -6 route show
} > "$WO05_RUN_DIR/fork-network-isolation-proof.txt"
python3 "$here/scripts/verify-netns.py" | tee -a "$WO05_RUN_DIR/fork-network-isolation-proof.txt"
python3 "$here/scripts/extract-rpc-fixtures.py" "$WO05_RUN_DIR/canonical-rpc.jsonl" "$WO05_RUN_DIR/fork-fixtures" > "$WO05_RUN_DIR/fork-fixture-index.txt"
python3 "$here/scripts/create-fork-template.py" "$WO05_CKB_DATA_DIR" "$WO05_RUN_DIR/node-fork-seed"
python3 "$here/scripts/configure-isolated-node.py" "$WO05_RUN_DIR/node-fork-seed" --rpc 28120 --p2p 28121 --outbound 0
seed_pid=""
stop_seed() {
  if [[ -n "$seed_pid" ]] && kill -0 "$seed_pid" 2>/dev/null; then
    kill "$seed_pid"
    wait "$seed_pid" 2>/dev/null || true
  fi
}
trap stop_seed EXIT
"$WO05_CKB_BIN" -C "$WO05_RUN_DIR/node-fork-seed" run > "$WO05_RUN_DIR/node-fork-seed.log" 2>&1 &
seed_pid=$!
ready=0
for attempt in $(seq 1 90); do
  if curl -fsS http://127.0.0.1:28120 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"get_tip_header","params":[]}' >/dev/null; then ready=1; break; fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then cat "$WO05_RUN_DIR/node-fork-seed.log"; exit 1; fi
python3 "$here/scripts/prepare-fork-seed.py" "$WO05_RUN_DIR/canonical-rpc.jsonl" > "$WO05_RUN_DIR/fork-seed-results.log" 2>&1
cat "$WO05_RUN_DIR/fork-seed-results.log"
stop_seed
seed_pid=""
trap - EXIT
python3 "$here/scripts/clone-fork-nodes.py"
python3 "$here/scripts/configure-isolated-node.py" "$WO05_RUN_DIR/node-fork-a8" --rpc 28130 --p2p 28131 --outbound 1
python3 "$here/scripts/configure-isolated-node.py" "$WO05_RUN_DIR/node-fork-b8" --rpc 28132 --p2p 28133 --outbound 0
WO05_RUN_DIR="$WO05_RUN_DIR" WO05_CKB_BIN="$WO05_CKB_BIN" python3 "$here/scripts/fork_controller.py" > "$WO05_RUN_DIR/fork-qualification-results.log" 2>&1
cat "$WO05_RUN_DIR/fork-qualification-results.log"
echo "fork RPC evidence: $WO05_RUN_DIR/fork-qualification-rpc.jsonl"
