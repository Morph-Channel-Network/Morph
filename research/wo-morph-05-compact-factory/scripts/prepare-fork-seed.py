#!/usr/bin/env python3
"""Replay the candidate deployment through publication #1 for fork fixtures."""
import json
import os
import pathlib
import sys
import time
import urllib.request

base = pathlib.Path(os.environ["WO05_RUN_DIR"])
rpc_url = os.environ.get("WO05_SEED_RPC_URL", "http://127.0.0.1:28120")
source = pathlib.Path(sys.argv[1])
records = []
decoder = json.JSONDecoder()
for line in source.read_text().splitlines():
    method, rest = line.split(" ", 1)
    params, used = decoder.raw_decode(rest)
    result, _ = decoder.raw_decode(rest[used:].lstrip())
    if method == "send_transaction":
        records.append((params, result))

selected = [
    ("candidate_deployment", 1),
    ("active_root_funding", 4),
    ("activation", 5),
    ("publish_older_certificate", 6),
]
log = (base / "fork-seed-rpc.jsonl").open("w", encoding="utf-8")
request_id = 0


def rpc(method, params):
    global request_id
    request_id += 1
    body = {"id": request_id, "jsonrpc": "2.0", "method": method, "params": params}
    req = urllib.request.Request(rpc_url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as response:
        result = json.loads(response.read())
    log.write(json.dumps({"request": body, "response": result}, separators=(",", ":")) + "\n")
    log.flush()
    if "error" in result:
        raise RuntimeError(f"{method}: {result['error']}")
    return result["result"]


def mine_until_committed(tx_hash, limit=20):
    for _ in range(limit):
        rpc("generate_block", [])
        status = rpc("get_transaction", [tx_hash, "0x2"])
        if status.get("tx_status", {}).get("status") == "committed":
            return status["tx_status"]["block_hash"]
    raise RuntimeError(f"not committed: {tx_hash}")


for name, index in selected:
    params, original_result = records[index]
    tx = params[0]
    tx_hash = rpc("send_transaction", [tx, "passthrough"])
    expected = original_result.get("result")
    if tx_hash != expected:
        raise RuntimeError(f"{name}: hash mismatch {tx_hash} != {expected}")
    block_hash = mine_until_committed(tx_hash)
    status = rpc("get_transaction", [tx_hash, "0x2"])
    block_number = status["tx_status"]["block_number"]
    print(f"fixture={name} tx={tx_hash} block={block_hash} height={block_number} status=committed")

tip = rpc("get_tip_header", [])
for label, index in [("active_root", 4), ("published_state", 6)]:
    params, result = records[index]
    tx_hash = result["result"]
    out_index = 1 if label == "active_root" else 0
    point = {"tx_hash": tx_hash, "index": hex(out_index)}
    live = rpc("get_live_cell", [point, True])
    if live.get("status") != "live":
        raise RuntimeError(f"expected live {label} {point}: {live}")
    print(f"live_fixture={label} outpoint={tx_hash}:{out_index} capacity={live['cell']['output']['capacity']} data_bytes={len(live['cell']['data']['content'][2:])//2}")

(base / "fork-common-history.json").write_text(json.dumps({
    "genesis": rpc("get_block_by_number", ["0x0"])["header"]["hash"],
    "tip_hash": tip["hash"],
    "tip_number": tip["number"],
    "published_state": records[6][1]["result"] + ":0",
    "vault": records[4][1]["result"] + ":1",
    "correction_tx": records[7][1]["result"],
    "settlement_tx": records[11][1]["result"],
}, indent=2) + "\n")
print(f"common_tip={tip['hash']} height={tip['number']}")
log.close()
