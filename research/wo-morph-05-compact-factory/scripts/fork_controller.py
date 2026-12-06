#!/usr/bin/env python3
"""Two-node real-chain correction and settlement reorganization qualification."""
import json
import os
import pathlib
import socket
import subprocess
import time
import urllib.error
import urllib.request

BASE = pathlib.Path(os.environ["WO05_RUN_DIR"])
CKB = os.environ["WO05_CKB_BIN"]
FIX = BASE / "fork-fixtures"
RPC_LOG = BASE / "fork-qualification-rpc.jsonl"
CHALLENGE_BLOCKS = 10
PEERS = {"a": (28130, 28131, BASE / "node-fork-a8"), "b": (28132, 28133, BASE / "node-fork-b8")}

request_id = 0
log = RPC_LOG.open("w", encoding="utf-8")
processes = {}
logfiles = {}


def rpc(node, method, params):
    global request_id
    request_id += 1
    port = PEERS[node][0]
    body = {"id": request_id, "jsonrpc": "2.0", "method": method, "params": params}
    request = urllib.request.Request(f"http://127.0.0.1:{port}", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.loads(response.read())
    except urllib.error.HTTPError as error:
        result = json.loads(error.read())
    log.write(json.dumps({"node": node, "request": body, "response": result}, separators=(",", ":")) + "\n")
    log.flush()
    return result


def call(node, method, params):
    result = rpc(node, method, params)
    if "error" in result:
        raise RuntimeError(f"{node}.{method}: {result['error']}")
    return result["result"]


def start(node):
    _, _, directory = PEERS[node]
    logfiles[node] = open(BASE / f"node-fork-{node}8.log", "ab")
    proc = subprocess.Popen([CKB, "-C", str(directory), "run"], stdout=logfiles[node], stderr=subprocess.STDOUT, start_new_session=True)
    processes[node] = proc
    for _ in range(90):
        if proc.poll() is not None:
            raise RuntimeError(f"node {node} exited {proc.returncode}")
        try:
            call(node, "get_tip_header", [])
            return
        except Exception:
            time.sleep(1)
    raise RuntimeError(f"node {node} RPC did not become ready")


def stop(node):
    proc = processes.get(node)
    if proc is not None and proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=30)
    file = logfiles.get(node)
    if file:
        file.close()


def fixture(index):
    return json.loads((FIX / f"send-{index:02}.json").read_text())


def tx_hash(record):
    result = record["result"]
    value = result.get("result") if isinstance(result, dict) else result
    if not isinstance(value, str):
        raise RuntimeError(f"fixture has no successful transaction hash: {value}")
    return value


def submit_record(node, record, label):
    tx = record["params"][0]
    expected = tx_hash(record)
    result = rpc(node, "send_transaction", [tx, "passthrough"])
    if "error" in result:
        raise RuntimeError(f"{label} submission failed: {result['error']}")
    if result["result"] != expected:
        raise RuntimeError(f"{label} hash mismatch {result['result']} != {expected}")
    print(f"submitted label={label} tx={expected}")
    return expected


def mine(node, count=1):
    for _ in range(count):
        before = tip(node)[1]
        call(node, "generate_block", [])
        for _ in range(40):
            if tip(node)[1] > before:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(f"{node} generated no committed block after height {before}")


def tip(node):
    result = call(node, "get_tip_header", [])
    return result["hash"], int(result["number"], 16)


def mine_until_committed(node, hash_, count=30):
    for _ in range(count):
        mine(node)
        status = call(node, "get_transaction", [hash_, "0x2"])["tx_status"]
        if status.get("status") == "committed":
            return status
    raise RuntimeError(f"transaction not committed: {hash_}")


def wait_same_tip(a, b, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        if tip(a) == tip(b):
            return tip(a)
        time.sleep(0.5)
    raise RuntimeError(f"nodes failed to converge: A={tip(a)} B={tip(b)}")


def live(node, tx_hash_, index, expected):
    point = {"tx_hash": tx_hash_, "index": hex(index)}
    result = call(node, "get_live_cell", [point, True])
    status = result.get("status")
    if expected == "live" and status != "live":
        raise RuntimeError(f"cell {point} expected live: {result}")
    if expected == "dead" and status == "live":
        raise RuntimeError(f"cell {point} expected spent: {result}")
    if expected == "live":
        data = result["cell"]["data"]["content"]
        capacity = int(result["cell"]["output"]["capacity"], 16)
        print(f"cell_state node={node} outpoint={tx_hash_}:{index} status=live capacity_ckb={capacity//100000000} data_bytes={(len(data)-2)//2}")
    else:
        print(f"cell_state node={node} outpoint={tx_hash_}:{index} status={status} expected=spent")
    return result


def connect(outbound, inbound):
    peer = call(inbound, "local_node_info", [])
    address = f"/ip4/127.0.0.1/tcp/{PEERS[inbound][1]}"
    existing = call(outbound, "get_peers", [])
    if any(item.get("node_id") == peer["node_id"] for item in existing):
        print(f"peer_connect outbound={outbound} inbound={inbound} already_connected=true")
        return
    result = call(outbound, "add_node", [peer["node_id"], address])
    print(f"peer_connect outbound={outbound} inbound={inbound} peer_id={peer['node_id']} address={address} result={result}")


def remove_peer(node, other):
    peer = call(other, "local_node_info", [])
    existing = call(node, "get_peers", [])
    if not any(item.get("node_id") == peer["node_id"] for item in existing):
        print(f"peer_remove node={node} other={other} already_disconnected=true")
        return
    result = call(node, "remove_node", [peer["node_id"]])
    print(f"peer_remove node={node} other={other} result={result}")


def tc_run(args):
    result = subprocess.run(["/usr/sbin/tc", *args], capture_output=True, text=True)
    record = {"argv": ["/usr/sbin/tc", *args], "returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
    with (BASE / "fork-tc-evidence.jsonl").open("a", encoding="utf-8") as evidence:
        evidence.write(json.dumps(record, separators=(",", ":")) + "\n")
    if result.returncode:
        raise RuntimeError(f"tc failed: {record}")
    return record


def partition_p2p():
    show = tc_run(["qdisc", "show", "dev", "lo"])
    if "clsact" not in show["stdout"]:
        tc_run(["qdisc", "add", "dev", "lo", "clsact"])
    for offset, port in enumerate((28131, 28133)):
        tc_run(["filter", "replace", "dev", "lo", "egress", "protocol", "ip", "pref", str(500 + offset), "u32", "match", "ip", "dport", str(port), "0xffff", "action", "drop"])
    stats = tc_run(["-s", "filter", "show", "dev", "lo", "egress"])
    if "drop" not in stats["stdout"]:
        raise RuntimeError(f"P2P egress filters are not installed: {stats}")
    for port in (28131, 28133):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.25)
        try:
            probe.connect(("127.0.0.1", port))
        except (TimeoutError, OSError):
            pass
        else:
            raise RuntimeError(f"P2P port {port} remained reachable across the partition")
        finally:
            probe.close()
    stats = tc_run(["-s", "filter", "show", "dev", "lo", "egress"])
    print(f"p2p_partition_installed blocked_ports=[28131,28133] rpc_ports=[28130,28132] counters={stats['stdout'].strip()}")


def resume_p2p():
    for pref in (500, 501):
        tc_run(["filter", "del", "dev", "lo", "egress", "pref", str(pref)])
    stats = tc_run(["-s", "filter", "show", "dev", "lo", "egress"])
    print(f"p2p_partition_removed filters={stats['stdout'].strip()}")


def expect_rejection(node, record, label, fragment):
    result = rpc(node, "send_transaction", [record["params"][0], "passthrough"])
    message = json.dumps(result.get("error", result), separators=(",", ":"))
    if "error" not in result or fragment not in message:
        raise RuntimeError(f"{label}: expected rejection fragment {fragment!r}, got {message}")
    print(f"rejected label={label} reason={message}")


def verify_settlement(node, record, label, payout_ckb, state_index=2):
    hash_ = tx_hash(record)
    status = call(node, "get_transaction", [hash_, "0x2"])["tx_status"]
    if status.get("status") != "committed":
        raise RuntimeError(f"{label} not committed: {status}")
    print(f"settlement_inclusion label={label} tx={hash_} block={status.get('block_hash')} height={status.get('block_number')} status={status.get('status')}")
    tx = record["params"][0]
    caps = [int(output["capacity"], 16) // 100000000 for output in tx["outputs"]]
    if caps[:2] != payout_ckb or caps[state_index] != 766:
        raise RuntimeError(f"{label} output geometry mismatch: {caps}")
    live(node, hash_, state_index, "live")
    print(f"settlement_outputs label={label} capacities_ckb={caps} exact_payouts_ckb={payout_ckb} carrier_refund_ckb=766")
    return status


try:
    start("a")
    start("b")
    genesis_a = call("a", "get_block_by_number", ["0x0"])["header"]["hash"]
    genesis_b = call("b", "get_block_by_number", ["0x0"])["header"]["hash"]
    if genesis_a != genesis_b or tip("a") != tip("b"):
        raise RuntimeError("fork nodes do not share the frozen common history")
    common_tip, common_height = tip("a")
    print(f"common_history genesis={genesis_a} tip={common_tip} height={common_height}")

    correction = fixture(7)
    correction_hash = submit_record("a", correction, "higher_state_correction_branch_a")
    correction_inclusion = mine_until_committed("a", correction_hash)
    correction_height = int(correction_inclusion["block_number"], 16)
    correction_block = correction_inclusion["block_hash"]
    print(f"branch_a_correction block={correction_block} height={correction_height} tx={correction_hash}")
    mine("b", 5)
    branch_b_tip = tip("b")
    print(f"branch_b_empty_tip hash={branch_b_tip[0]} height={branch_b_tip[1]}")
    connect("a", "b")
    adopted_tip = wait_same_tip("a", "b")
    canonical_block = call("a", "get_block_by_number", [hex(correction_height)])
    canonical_tx_hashes = [tx["hash"] for tx in canonical_block["transactions"]]
    if correction_hash in canonical_tx_hashes:
        raise RuntimeError("correction branch remained canonical instead of yielding to longer empty branch")
    history = json.loads((BASE / "fork-common-history.json").read_text())
    state_tx, state_index = history["published_state"].split(":")
    vault_tx, vault_index = history["vault"].split(":")
    live("a", state_tx, int(state_index), "live")
    live("a", vault_tx, int(vault_index), "live")
    correction_status = call("a", "get_transaction", [correction_hash, "0x2"])["tx_status"]
    print(f"correction_orphaned branch_block={correction_block} canonical_replacement={canonical_block['header']['hash']} adopted_tip={adopted_tip} tx_status={correction_status}")

    stop("a")
    start("a")
    if tip("a") != tip("b"):
        raise RuntimeError("observer restart did not restore the common canonical tip")
    print(f"observer_restart node=a tip={tip('a')} recovery_evidence={FIX/'correction.json'}")
    replay_submit = rpc("a", "send_transaction", [correction["params"][0], "passthrough"])
    correction_hash = tx_hash(correction)
    if "error" in replay_submit and "PoolRejectedDuplicatedTransaction" not in json.dumps(replay_submit):
        raise RuntimeError(f"replayed persisted correction rejected: {replay_submit}")
    pending_status = call("a", "get_transaction", [correction_hash, "0x2"])["tx_status"]["status"]
    print(f"replay_after_restart tx={correction_hash} submission={replay_submit} status_before_mining={pending_status}")
    correction_inclusion = mine_until_committed("a", correction_hash)
    correction_height = int(correction_inclusion["block_number"], 16)
    connect("b", "a")
    wait_same_tip("a", "b")
    corrected_state_tx = correction_hash
    live("b", corrected_state_tx, 0, "live")
    live("b", vault_tx, int(vault_index), "live")
    early_settlement = fixture(11)
    expect_rejection("b", early_settlement, "settlement_before_renewed_maturity", "Immature")
    start_height = tip("b")[1]
    while tip("b")[1] < correction_height + CHALLENGE_BLOCKS + 1:
        mine("b")
    settlement = early_settlement
    settlement_hash = tx_hash(settlement)
    settle_result = rpc("b", "send_transaction", [settlement["params"][0], "passthrough"])
    if "error" in settle_result or settle_result["result"] != settlement_hash:
        raise RuntimeError(f"mature settlement submission failed: {settle_result}")
    settle_status = mine_until_committed("b", settlement_hash)
    elapsed = int(settle_status["block_number"], 16) - correction_height
    if elapsed < CHALLENGE_BLOCKS:
        raise RuntimeError(f"settlement challenge was not mature: {elapsed}")
    live("b", corrected_state_tx, 0, "dead")
    live("b", vault_tx, int(vault_index), "dead")
    verify_settlement("b", settlement, "replayed_correction_finalization", [250, 150])
    expect_rejection("b", settlement, "canonical_duplicate_settlement", "Unknown")
    print(f"renewed_maturity correction_height={correction_height} settlement_height={int(settle_status['block_number'],16)} elapsed_blocks={elapsed} wait_started_tip_height={start_height}")
    wait_same_tip("a", "b")

    # Independent root C fixture, used to orphan an already included settlement.
    for index, label in [(13, "second_root_funding"), (14, "second_activation"), (15, "second_old_certificate_publication")]:
        record = fixture(index)
        hash_ = submit_record("a", record, label)
        mine_until_committed("a", hash_)
        connect("b", "a")
        wait_same_tip("a", "b")
    settlement_c = fixture(17)
    root_c_hash = tx_hash(fixture(13))
    published_c_hash = tx_hash(fixture(15))
    vault_c = root_c_hash
    print(f"second_common_state root={root_c_hash}:1 state={published_c_hash}:0")
    base_tip, base_height = tip("a")
    peers_a = call("a", "get_peers", [])
    peers_b = call("b", "get_peers", [])
    if not peers_a or not peers_b:
        raise RuntimeError(f"nodes are not connected before tc partition: peers_a={peers_a} peers_b={peers_b}")
    partition_p2p()
    print(f"partition_confirmed base_tip={base_tip} height={base_height} peers_a={len(peers_a)} peers_b={len(peers_b)} method=tc_p2p_egress_drop")
    mine("b", CHALLENGE_BLOCKS + 15)
    mine("a", CHALLENGE_BLOCKS + 2)
    final_hash = submit_record("a", settlement_c, "settlement_on_competing_branch_a")
    final_inclusion = mine_until_committed("a", final_hash)
    final_height = int(final_inclusion["block_number"], 16)
    print(f"branch_a_settlement block={final_inclusion['block_hash']} height={final_height} tx={final_hash}")
    if tip("b")[1] <= final_height:
        raise RuntimeError(f"empty competing branch is not longer than settlement branch: B={tip('b')} settlement_height={final_height}")
    resume_p2p()
    adopted_b_tip = wait_same_tip("a", "b")
    canonical_after = call("b", "get_block_by_number", [hex(final_height)])
    canonical_after_hashes = [tx["hash"] for tx in canonical_after["transactions"]]
    if final_hash in canonical_after_hashes:
        raise RuntimeError("settlement branch remained canonical instead of yielding to longer empty branch")
    live("b", published_c_hash, 0, "live")
    live("b", vault_c, 1, "live")
    orphan_status = call("b", "get_transaction", [final_hash, "0x2"])["tx_status"]
    print(f"settlement_orphaned branch_block={final_inclusion['block_hash']} canonical_replacement={canonical_after['header']['hash']} adopted_tip={adopted_b_tip} tx_status={orphan_status}")

    replay_result = rpc("b", "send_transaction", [settlement_c["params"][0], "passthrough"])
    if "error" in replay_result and "PoolRejectedDuplicatedTransaction" not in json.dumps(replay_result):
        raise RuntimeError(f"settlement replay failed after rollback: {replay_result}")
    replay_inclusion = mine_until_committed("b", final_hash)
    live("b", published_c_hash, 0, "dead")
    live("b", vault_c, 1, "dead")
    verify_settlement("b", settlement_c, "replayed_after_settlement_reorg", [220, 180])
    expect_rejection("b", settlement_c, "post_reorg_canonical_duplicate_settlement", "Unknown")
    print(f"settlement_replay_after_reorg tx={final_hash} block={replay_inclusion['block_hash']} height={replay_inclusion['block_number']} exact_once=true")
    print("fork_qualification=PASS correction_orphan_recovery=true settlement_orphan_recovery=true")
finally:
    for node in ("a", "b"):
        try:
            stop(node)
        except Exception as error:
            print(f"cleanup_error node={node} error={error}")
    log.close()
