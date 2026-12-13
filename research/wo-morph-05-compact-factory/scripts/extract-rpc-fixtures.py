#!/usr/bin/env python3
"""Extract raw transactions from the isolated candidate lifecycle RPC log."""
import json
import pathlib
import sys

source = pathlib.Path(sys.argv[1])
dest = pathlib.Path(sys.argv[2])
dest.mkdir(parents=True, exist_ok=True)
decoder = json.JSONDecoder()
transactions = []
for line in source.read_text().splitlines():
    method, rest = line.split(" ", 1)
    params, consumed = decoder.raw_decode(rest)
    result, _ = decoder.raw_decode(rest[consumed:].lstrip())
    if method == "send_transaction":
        transactions.append({"params": params, "result": result})

for index, record in enumerate(transactions):
    tx = record["params"][0]
    path = dest / f"send-{index:02}.json"
    path.write_text(json.dumps(record, indent=2) + "\n")
    refs = [f"{i['previous_output']['tx_hash']}:{i['previous_output']['index']}" for i in tx["inputs"]]
    status = record["result"].get("result", record["result"].get("error", {}))
    data_lengths = [len(value[2:]) // 2 for value in tx.get("outputs_data", [])]
    print(f"{index:02} inputs={refs} outputs={len(tx['outputs'])} data_bytes={data_lengths} response={status}")

names = {
    "deploy": 1,
    "active-root-funding": 4,
    "activation": 5,
    "publish-old": 6,
    "correction": 7,
    "mature-settlement": 11,
}
for name, index in names.items():
    if index >= len(transactions):
        raise SystemExit(f"missing expected send_transaction record {index} for {name}")
    (dest / f"{name}.json").write_text(json.dumps(transactions[index], indent=2) + "\n")
print(f"extracted={len(transactions)} directory={dest}")
