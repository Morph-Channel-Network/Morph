#!/usr/bin/env python3
import json
import pathlib
import re
import sys
import urllib.request

url, directory = sys.argv[1], pathlib.Path(sys.argv[2])
def rpc(method, params=[]):
    request=urllib.request.Request(url,data=json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params}).encode(),headers={"content-type":"application/json"})
    with urllib.request.urlopen(request,timeout=10) as response: result=json.load(response)
    if "error" in result: raise RuntimeError((method,result["error"]))
    return result["result"]

raw=(directory/"deployment.json").read_text()
deployment=json.loads(raw[raw.index('{\n  "tx_hash"'):])
con_log=(directory/"consolidation-test.log").read_text()
match=re.search(r"operator consolidation tx=(0x[0-9a-f]{64}) included_height=Some\((\d+)\)",con_log)
if not match: raise RuntimeError("consolidation result missing")
con_hash, con_height=match.group(1), int(match.group(2))
con=rpc("get_transaction",[con_hash]); status=con["tx_status"]
con_block=rpc("get_block_hash",[hex(con_height)])
if status["status"]!="committed" or int(status["block_number"],16)!=con_height or status["block_hash"]!=con_block:
    raise RuntimeError({"consolidation":status,"canonical_block":con_block})

first=rpc("get_transaction",[deployment["transactions"][0]["tx_hash"]])["transaction"]
if "inner" in first: first=first["inner"]
inputs=first.get("inputs",first.get("raw",{}).get("inputs",[]))
linked=any(i["previous_output"]["tx_hash"]==con_hash and int(i["previous_output"]["index"],16)==0 for i in inputs)
if not linked: raise RuntimeError("deployment does not spend the consolidated owner cell")

canonical=[]
for item in deployment["transactions"]:
    result=rpc("get_transaction",[item["tx_hash"]]); status=result["tx_status"]; height=int(item["block_number"])
    block=rpc("get_block_hash",[hex(height)])
    if status["status"]!="committed" or int(status["block_number"],16)!=height or status["block_hash"]!=item["block_hash"] or block!=item["block_hash"]:
        raise RuntimeError({"transaction":item["tx_hash"],"status":status,"canonical":block})
    canonical.append({"tx_hash":item["tx_hash"],"height":height,"block_hash":block,"status":"committed"})

live_cells=[]
for item in deployment["scripts"]:
    point=item["out_point"]
    live=rpc("get_live_cell",[{"tx_hash":point["tx_hash"],"index":hex(point["index"])},True])
    if live["status"]!="live": raise RuntimeError({"script":item["name"],"status":live["status"]})
    data=live["cell"]["data"]["content"]; output=live["cell"]["output"]
    observed={"name":item["name"],"out_point":point,"capacity_shannons":int(output["capacity"],16),"data_bytes":(len(data)-2)//2,"data_hash":live["cell"]["data"]["hash"]}
    if observed["capacity_shannons"]!=item["capacity"] or observed["data_bytes"]!=item["data_len"]:
        raise RuntimeError({"reported":item,"observed":observed})
    live_cells.append(observed)

verification={"tip_number":int(rpc("get_tip_block_number"),16),"consolidation":{"tx_hash":con_hash,"height":con_height,"block_hash":con_block,"status":"committed","output_spent_by_deployment":linked},"deployment_transactions_canonical":canonical,"deployed_cells_live":live_cells}
(directory/"deployment-live-verification.json").write_text(json.dumps(verification,indent=2)+"\n")
print(json.dumps({"tip":verification["tip_number"],"consolidation_canonical":True,"deployment_transactions_canonical":len(canonical),"deployed_cells_live":len(live_cells)},separators=(",",":")))
