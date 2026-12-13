#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")/.." && pwd)
require_env() {
  local value
  value=$(printenv "$1" 2>/dev/null || true)
  if [[ -z "$value" ]]; then echo "required environment variable $1 is unset" >&2; exit 2; fi
}
for name in WO05_CKB_BIN WO05_CKB_DATA_DIR WO05_ARTIFACT_DIR WO05_RUN_DIR WO05_FUNDING_SECRET WO05_FUNDING_TX_HASH WO05_FUNDING_INDEX WO05_SECP_DEP_GROUP_TX_HASH; do
  require_env "$name"
done
mkdir -p "$WO05_RUN_DIR"
actual_hash=$(sha256sum "$WO05_CKB_BIN" | awk '{print $1}')
expected_hash=a6424a34b2adba5011d3ec1d49569c5effacb54b8dcf97cbb99c0c5800300bf0
if [[ "$actual_hash" != "$expected_hash" ]]; then
  echo "CKB binary hash mismatch: $actual_hash" >&2
  exit 1
fi
if [[ -e "$WO05_CKB_DATA_DIR/data/db/CURRENT" ]]; then
  echo "refusing an existing chain database; provide a fresh disposable CKB data directory" >&2
  exit 1
fi
for artifact in morph-research-atomic-state morph-research-atomic-vault morph-research-atomic-fee-lock; do
  if [[ ! -f "$WO05_ARTIFACT_DIR/$artifact" ]]; then echo "candidate artifact missing: $artifact" >&2; exit 1; fi
done
check_artifact_hash() {
  local name="$1" expected="$2" actual
  actual=$(sha256sum "$WO05_ARTIFACT_DIR/$name" | awk '{print $1}')
  if [[ "$actual" != "$expected" ]]; then
    echo "candidate artifact hash mismatch for $name: $actual" >&2
    exit 1
  fi
}
check_artifact_hash morph-research-atomic-state 8577f146747a73c205936e1d6dc3ae5226a25860646a903eebcea49dcbb6dba3
check_artifact_hash morph-research-atomic-vault 693bf12eaa110847d375a696d7eaab14cfee536a39977b784914a8dd018a4588
check_artifact_hash morph-research-atomic-fee-lock 00b8ca02a740183bd575f67e88944d658ed597d196fea4b2c113a8a9999e9b13
target=$(printenv CARGO_TARGET_DIR 2>/dev/null || true)
if [[ -z "$target" ]]; then target="$here/node-harness/target"; fi
harness="$target/release/wo-morph-05-node-harness"
if [[ ! -x "$harness" ]]; then
  echo "node harness missing; run scripts/build-node-harness.sh first" >&2
  exit 1
fi
ip link set lo up
{
  echo "execution_netns=$(readlink /proc/self/ns/net)"
  ip -brief link
  echo ipv4_routes
  ip -4 route show
  echo ipv6_routes
  ip -6 route show
} > "$WO05_RUN_DIR/network-isolation-proof.txt"
python3 "$here/scripts/verify-netns.py" | tee -a "$WO05_RUN_DIR/network-isolation-proof.txt"
python3 "$here/scripts/configure-isolated-node.py" "$WO05_CKB_DATA_DIR" --rpc 28114 --p2p 28115 --outbound 0
node_pid=""
stop_node() {
  if [[ -n "$node_pid" ]] && kill -0 "$node_pid" 2>/dev/null; then
    kill "$node_pid"
    wait "$node_pid" 2>/dev/null || true
  fi
}
trap stop_node EXIT
"$WO05_CKB_BIN" -C "$WO05_CKB_DATA_DIR" run > "$WO05_RUN_DIR/node.log" 2>&1 &
node_pid=$!
ready=0
for attempt in $(seq 1 90); do
  if curl -fsS http://127.0.0.1:28114 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"get_tip_header","params":[]}' >/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then cat "$WO05_RUN_DIR/node.log"; exit 1; fi
curl -fsS http://127.0.0.1:28114 -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"get_block_by_number","params":["0x0"]}' > "$WO05_RUN_DIR/genesis-block.json"
set +e
WO05_RPC_ADDR=127.0.0.1:28114 WO05_RPC_LOG="$WO05_RUN_DIR/canonical-rpc.jsonl" \
  "$harness" run > "$WO05_RUN_DIR/canonical-results.log" 2>&1
status=$?
set -e
cat "$WO05_RUN_DIR/canonical-results.log"
if [[ "$status" != 0 ]]; then
  echo "node harness failed with exit code $status" >&2
  exit "$status"
fi
echo "raw RPC evidence: $WO05_RUN_DIR/canonical-rpc.jsonl"
echo "node log: $WO05_RUN_DIR/node.log"
