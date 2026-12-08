#!/usr/bin/env bash
set -euo pipefail
SCRIPT_PATH="$(readlink -f "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
: "${CKB_BIN:?set pinned Linux CKB binary}"
: "${CKB_DIR:?set a fresh isolated node directory}"
: "${RPC_PORT:?set an unused RPC port}"
: "${P2P_PORT:?set an unused P2P port}"
: "${BLOCK_ASSEMBLER_ARG:?set owner secp256k1 lock args}"
: "${OWNER_KEY_FILE:?set private key path outside repository}"
: "${CARGO_TARGET_DIR:?set Linux-native Cargo target directory}"
: "${EVIDENCE_DIR:?set a new evidence directory}"
TARGET_HEIGHT="${TARGET_HEIGHT:-120}"
RPC_URL="http://127.0.0.1:${RPC_PORT}"

[[ "$(uname -s)" == "Linux" ]] || { echo "Linux/WSL required" >&2; exit 2; }
FS_TYPE="$(findmnt -n -o FSTYPE -T "$ROOT")"
[[ "$FS_TYPE" != "drvfs" && "$FS_TYPE" != "9p" ]] || { echo "move checkout to Linux-native filesystem" >&2; exit 2; }
[[ "$CKB_BIN" == /* && -x "$CKB_BIN" && "$CKB_DIR" == /* ]] || { echo "CKB paths must be absolute" >&2; exit 2; }
[[ "$OWNER_KEY_FILE" == /* && -r "$OWNER_KEY_FILE" && "$CARGO_TARGET_DIR" == /* && "$EVIDENCE_DIR" == /* ]] || { echo "key, target and evidence paths must be absolute" >&2; exit 2; }
[[ "$BLOCK_ASSEMBLER_ARG" =~ ^0x[0-9a-fA-F]{40}$ && "$TARGET_HEIGHT" =~ ^[0-9]+$ && "$TARGET_HEIGHT" -ge 100 ]] || { echo "invalid assembler args or target height" >&2; exit 2; }

if [[ "${WO_MORPH_08_IN_NETNS:-0}" != "1" ]]; then
  (cd "$ROOT" && make build-contracts)
  export WO_MORPH_08_IN_NETNS=1
  exec unshare --user --map-root-user --net --fork bash "$SCRIPT_PATH" "$@"
fi

ip link set lo up
[[ ! -e "$CKB_DIR" ]] || { echo "refusing existing CKB_DIR; choose a fresh path" >&2; exit 2; }
[[ ! -e "$EVIDENCE_DIR" ]] || { echo "refusing existing EVIDENCE_DIR; choose a fresh path" >&2; exit 2; }
mkdir -p "$EVIDENCE_DIR"
chmod 700 "$EVIDENCE_DIR"
if ps -C ckb -o args= | awk -v dir="$CKB_DIR" 'index($0, dir)>0 {found=1} END {exit !found}'; then
  echo "refusing duplicate node for CKB_DIR" >&2
  exit 2
fi

export CKB_BIN CKB_DIR RPC_PORT P2P_PORT BLOCK_ASSEMBLER_ARG
"$ROOT/scripts/devnet-node.sh" > "$EVIDENCE_DIR/node.log" 2>&1 &
NODE_PID=$!
cleanup(){ kill "$NODE_PID" 2>/dev/null || true; wait "$NODE_PID" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 60); do
  if curl -fsS -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"get_tip_block_number","params":[]}' "$RPC_URL" >/dev/null 2>&1; then break; fi
  sleep 1
done

python3 - "$RPC_URL" "$TARGET_HEIGHT" "$EVIDENCE_DIR/canonical-blocks.jsonl" <<'PY'
import json, sys, time, urllib.request
url, target, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def rpc(method, params=[]):
    req=urllib.request.Request(url,data=json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params}).encode(),headers={"content-type":"application/json"})
    with urllib.request.urlopen(req,timeout=10) as r: result=json.load(r)
    if "error" in result: raise RuntimeError((method,result["error"]))
    return result["result"]
records=[]
while int(rpc("get_tip_block_number"),16)<target:
    before=rpc("get_tip_header"); before_n=int(before["number"],16)
    expected=rpc("generate_block")
    if expected==before["hash"]:
        time.sleep(.2)
        continue
    deadline=time.time()+20
    while time.time()<deadline:
        header=rpc("get_tip_header")
        if int(header["number"],16)>before_n:
            if header["hash"]!=expected: raise RuntimeError({"expected":expected,"actual":header["hash"]})
            records.append({"height":int(header["number"],16),"hash":header["hash"],"parent_hash":header["parent_hash"]})
            break
        time.sleep(.1)
    else: raise RuntimeError("generated block did not become canonical")
with open(path,"w") as f:
    for row in records: f.write(json.dumps(row,separators=(",",":"))+"\n")
print(json.dumps({"mined_canonical_blocks":len(records),"final_height":int(rpc("get_tip_block_number"),16)}))
PY

export WO_MORPH_08_RPC_URL="$RPC_URL" WO_MORPH_08_OWNER_KEY_FILE="$OWNER_KEY_FILE" CARGO_TARGET_DIR
cargo +1.95.0 test --locked -p morph-cli --features devnet --bin morph-cli \
  wo_morph_08_native_harness::consolidate_mature_operator_cells_for_contract_deployment \
  -- --ignored --nocapture 2>&1 | tee "$EVIDENCE_DIR/consolidation-test.log"
cargo +1.95.0 run --locked -p morph-cli --features devnet --bin morph-cli -- \
  devnet --devnet-only --rpc-url "$RPC_URL" deploy-contracts \
  --contracts-dir "$ROOT/target/riscv64imac-unknown-none-elf/release" \
  --private-key-file "$OWNER_KEY_FILE" --json \
  2>&1 | tee "$EVIDENCE_DIR/deployment.json"
python3 "$ROOT/findings/WO-MORPH-08/scripts/verify-node-deployment.py" "$RPC_URL" "$EVIDENCE_DIR"
