#!/usr/bin/env python3
"""Read-only preflight and lifecycle plan for the WO-MORPH-08B producer.

This tool deliberately has no transaction submission or mining RPC method. It
checks the captured native deployment and funding context, optionally rechecks
the same cells against an isolated devnet RPC, and emits a sanitized plan.
The WO-07B packed CKB-VM fixtures are provenance inputs only; they are never
rewritten or presented as native transactions.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request


ROOT = pathlib.Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "findings" / "WO-MORPH-08" / "evidence"
FIXTURES = ROOT / "findings" / "WO-MORPH-07" / "transaction-fixtures-07b.json"
ENVELOPE = ROOT / "release" / "factory-preproduction" / "envelope.json"
REQUIRED_CONTRACTS = (
    "morph-state-lock",
    "morph-state-type",
    "morph-factory-type",
    "morph-factory-vault-lock",
    "morph-vault-lock",
    "morph-batch-lock",
    "morph-sponsor-lock",
    "morph-devnet-xudt",
)
REQUIRED_FIXTURES = (
    "root_funding",
    "activation",
    "epoch_opening",
    "opening_fallback",
    "certificate_sequence_1",
    "certificate_correction_sequence_2",
    "maturity",
    "alice_reduced_release",
    "retained_factory_activation",
    "bob_reduced_child",
    "retained_factory_activation_after_bob",
    "successor_epoch_opening",
    "successor_opening_fallback",
)
MODELED_STATE_CARRIER_SHANNONS = 100_000_000_000
MODELED_VAULT_RESERVE_SHANNONS = 80_000_000_000
MODELED_VAULT_BUSINESS_SHANNONS = 900_000_000_000
MODELED_FACTORY_CUSTODY_FLOOR = (
    MODELED_STATE_CARRIER_SHANNONS
    + MODELED_VAULT_RESERVE_SHANNONS
    + MODELED_VAULT_BUSINESS_SHANNONS
)
READ_ONLY_RPC_METHODS = frozenset(
    {"get_blockchain_info", "get_tip_header", "get_live_cell"}
)

# This is a planning DAG, not a claim that these packed transactions have been
# constructed. State/Vault outpoints are bound only after each predecessor's
# exact raw transaction is finalized. A signature is scoped to the named
# context and must be recomputed whenever that context changes.
LIFECYCLE = (
    ("root_funding", (), "three-member root authorization; wallet inputs"),
    ("activation", ("root_funding",), "permissionless; independent fee input"),
    ("epoch_open", ("activation",), "fresh complete N-of-N; exact consumed State"),
    ("offchain_certificates", ("epoch_open",), "complete ordered N-of-N; no custody input"),
    ("publish_older_certificate", ("offchain_certificates",), "permissionless; fresh fee"),
    ("correct_to_higher_certificate", ("publish_older_certificate",), "existing certificate; fresh fee"),
    ("premature_maturity_rejection", ("correct_to_higher_certificate",), "expected consensus rejection"),
    ("mature_and_resolve", ("correct_to_higher_certificate",), "permissionless; relative-block since; fresh fee"),
    ("alice_withdraw_2000_ckb", ("mature_and_resolve",), "Alice touched-member signature; independent fee"),
    ("retained_activation_after_alice", ("alice_withdraw_2000_ckb",), "permissionless; independent fee"),
    ("bob_materialises_500_ckb_child", ("retained_activation_after_alice",), "Bob authorization plus child recovery receipts"),
    ("child_activation_and_recovery", ("bob_materialises_500_ckb_child",), "existing child recovery and private-exit checks"),
    ("retained_activation_after_bob", ("bob_materialises_500_ckb_child",), "permissionless; updated Vault OutPoint"),
    ("successor_epoch_open", ("retained_activation_after_bob",), "fresh complete N-of-N; new consumed State"),
    ("successor_opening_fallback", ("successor_epoch_open",), "permissionless opening allocation; fresh fee"),
)

REORG_PLAN = (
    "Commit a higher-certificate correction on branch A and record its canonical State OutPoint.",
    "Extend branch B from the correction's parent until it becomes canonical; observe correction orphaning.",
    "Reconcile the restored older CHALLENGING State from canonical RPC lineage; do not roll back signer reservations.",
    "Rebuild the higher certificate transaction against the restored State and a fresh live fee cell; re-sign every changed context.",
    "Commit the replayed correction, restart relative-block maturity from that inclusion, and reject the orphan-branch maturity body.",
    "Separately orphan a custody-changing transaction; restore the parent State/Vault OutPoints and reject stale successor proofs and approvals.",
)


class PreflightError(Exception):
    pass


def read_json(path: pathlib.Path) -> object:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PreflightError(f"cannot read {path.name}: {exc}") from exc
    return value


def is_hash(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 66
        and value.startswith("0x")
        and all(char in "0123456789abcdef" for char in value[2:])
    )


def rpc_call(url: str, method: str, params: list) -> object:
    # Only methods used here are read-only chain observations. No send*, mine,
    # truncate, or peer-management method is reachable through this function.
    if method not in READ_ONLY_RPC_METHODS:
        raise PreflightError(f"RPC method {method} is outside the read-only preflight allowlist")
    endpoint = urllib.parse.urlsplit(url)
    if endpoint.scheme != "http" or endpoint.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise PreflightError("RPC preflight is restricted to the isolated local node")
    if endpoint.port not in {28414, 28424} or endpoint.username or endpoint.password:
        raise PreflightError("RPC preflight requires an approved local WO-08 port and no credentials")
    body = json.dumps({"id": 1, "jsonrpc": "2.0", "method": method, "params": params}).encode()
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = json.loads(response.read())
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise PreflightError(f"read-only RPC {method} failed: {exc}") from exc
    if payload.get("error") is not None:
        raise PreflightError(f"read-only RPC {method} returned {payload['error']}")
    if "result" not in payload:
        raise PreflightError(f"read-only RPC {method} omitted result")
    return payload["result"]


def verify_snapshot(as_of: dt.date, rpc_url: str | None = None) -> dict:
    deployed = read_json(EVIDENCE / "deployment-live-verification.json")
    final_outputs = read_json(EVIDENCE / "final-deployment-tx-live-outputs.json")
    fixtures = read_json(FIXTURES)
    envelope = read_json(ENVELOPE)
    if not all(isinstance(value, dict) for value in (deployed, fixtures, envelope)):
        raise PreflightError("deployment, fixture and admission records must be JSON objects")

    if fixtures.get("schema") != "morph.wo_morph_07_vm_transactions.v1":
        raise PreflightError("unexpected WO-07B fixture schema")
    provenance = fixtures.get("provenance", "")
    if "test Context cells" not in provenance or "not broadcastable" not in provenance:
        raise PreflightError("WO-07B fixture provenance no longer marks test-only transactions")
    fixture_transactions = fixtures.get("transactions")
    fixture_names = [tx.get("name") for tx in fixture_transactions or []]
    if tuple(fixture_names) != REQUIRED_FIXTURES:
        raise PreflightError("WO-07B fixture transaction order or names differ from the expected lifecycle")

    live_cells = {cell.get("name"): cell for cell in deployed.get("deployed_cells_live", [])}
    if set(live_cells) != set(REQUIRED_CONTRACTS):
        raise PreflightError("captured deployment does not contain the exact eight required code cells")
    committed = {entry.get("tx_hash"): entry for entry in deployed.get("deployment_transactions_canonical", [])}
    if len(committed) != len(REQUIRED_CONTRACTS):
        raise PreflightError("expected eight canonical code deployment transactions")
    canonical_blocks = {
        entry.get("height"): entry
        for entry in deployed.get("canonical_blocks_46_to_tip", [])
        if isinstance(entry, dict)
    }
    for name in REQUIRED_CONTRACTS:
        cell = live_cells[name]
        point = cell.get("out_point", {})
        tx_hash = point.get("tx_hash")
        if not is_hash(tx_hash) or tx_hash not in committed:
            raise PreflightError(f"{name} is not tied to a recorded canonical deployment")
        if point.get("index") != 0:
            raise PreflightError(f"{name} is not the expected output 0 of its deployment transaction")
        if cell.get("data_bytes", 0) <= 0 or not is_hash(cell.get("data_hash")):
            raise PreflightError(f"{name} has incomplete captured cell data identity")
        tx = committed[tx_hash]
        if tx.get("status") != "committed":
            raise PreflightError(f"{name} deployment is not recorded committed")
        block = canonical_blocks.get(tx.get("height"))
        if block is None or block.get("hash") != tx.get("block_hash"):
            raise PreflightError(f"{name} deployment does not match the captured canonical block lineage")

    final_cells = final_outputs if isinstance(final_outputs, list) else final_outputs.get("outputs", [])
    owner = next(
        (
            cell for cell in final_cells
            if cell.get("out_point", {}).get("index") == 1
            and cell.get("status") == "live"
            and cell.get("data_bytes") == 0
            and cell.get("type") is None
        ),
        None,
    )
    if owner is None or not is_hash(owner.get("out_point", {}).get("tx_hash")):
        raise PreflightError("the captured live plain owner funding cell is missing")
    code_output = next((cell for cell in final_cells if cell.get("out_point", {}).get("index") == 0), None)
    if code_output is None or owner.get("lock") != code_output.get("lock"):
        raise PreflightError("owner funding output does not preserve the final deployment wallet lock")

    network_check = {"checked": False, "mode": "captured-canonical-evidence"}
    if rpc_url:
        info = rpc_call(rpc_url, "get_blockchain_info", [])
        tip = rpc_call(rpc_url, "get_tip_header", [])
        if "dev" not in str(info.get("chain", "")).lower():
            raise PreflightError("RPC is not an isolated devnet")
        for cell in [live_cells[name] for name in REQUIRED_CONTRACTS] + [owner]:
            point = cell["out_point"]
            result = rpc_call(
                rpc_url,
                "get_live_cell",
                [{"tx_hash": point["tx_hash"], "index": hex(point["index"])}, True],
            )
            if result.get("status") != "live":
                raise PreflightError(f"RPC no longer observes expected live cell {point}")
        network_check = {
            "checked": True,
            "chain": info.get("chain"),
            "genesis_hash": info.get("genesis_hash"),
            "tip_number": tip.get("number"),
            "tip_hash": tip.get("hash"),
            "live_cells_rechecked": len(REQUIRED_CONTRACTS) + 1,
            "methods": ["get_blockchain_info", "get_tip_header", "get_live_cell"],
        }

    review_by = dt.date.fromisoformat(envelope["review_by"])
    admitted_members = int(envelope["factory"]["participant_count"])
    admitted_capacity = int(envelope["factory"]["max_capacity_shannons"])
    blockers = []
    if review_by < as_of:
        blockers.append(f"admission review_by {review_by.isoformat()} expired before {as_of.isoformat()}")
    if admitted_members != 3:
        blockers.append(f"admission participant_count is {admitted_members}; experiment requires exactly 3")
    if admitted_capacity < MODELED_FACTORY_CUSTODY_FLOOR:
        blockers.append(
            "admission max_capacity_shannons is below the modeled retained State+Vault custody floor "
            f"({MODELED_FACTORY_CUSTODY_FLOOR} Shannons)"
        )

    return {
        "schema": "morph.wo_morph_08b_offline_preflight.v1",
        "as_of": as_of.isoformat(),
        "rpc_observation": network_check,
        "deployment": {
            "captured_tip_number": deployed.get("tip_number"),
            "canonical_deployments": len(committed),
            "live_code_cells": len(live_cells),
            "owner_funding_out_point": owner["out_point"],
            "owner_funding_capacity_shannons": owner["capacity_shannons"],
        },
        "fixture_handling": {
            "fixture_count": len(fixture_names),
            "provenance": "TestTool-only; never reused as native transactions",
            "native_outpoints_reconstructed": False,
            "native_signatures_generated": False,
        },
        "lifecycle_plan": [
            {"step": name, "depends_on": list(deps), "authorization": auth}
            for name, deps, auth in LIFECYCLE
        ],
        "controlled_reorg_plan": list(REORG_PLAN),
        "admission": {
            "review_by": review_by.isoformat(),
            "participant_count": admitted_members,
            "required_participant_count": 3,
            "max_capacity_shannons": admitted_capacity,
            "modeled_custody_floor_shannons": MODELED_FACTORY_CUSTODY_FLOOR,
            "unchanged": True,
            "broadcast_ready": not blockers,
            "blockers": blockers,
            "minimum_new_review_scope": {
                "new_owner_reviewed_envelope": True,
                "three_member_factory": True,
                "network": "isolated local devnet only",
                "assets": "native CKB only; no real assets",
                "vaults": 1,
                "factory_capacity_ceiling": f"at least {MODELED_FACTORY_CUSTODY_FLOOR} Shannons for the existing VM scenario (1,000 CKB State carrier + 800 CKB Vault reserve + 9,000 CKB business); recompute from actual packed native outputs",
                "child_scope": "one 500 CKB child for this scenario; retain existing per-transaction and lifetime caps unless separately reviewed",
                "code_identity": "recompute envelope identity over exact deployed ELFs and manifest",
                "admission_ledger": "new stable ledger identity; never reset an existing ledger",
            },
        },
        "producer_status": "preflight-and-plan-only",
        "constructed_or_broadcast_transactions": 0,
        "safe_to_broadcast": False,
    }


def validate_plan(plan: dict) -> None:
    steps = plan["lifecycle_plan"]
    seen = set()
    for step in steps:
        if any(dependency not in seen for dependency in step["depends_on"]):
            raise PreflightError(f"lifecycle dependency order invalid at {step['step']}")
        seen.add(step["step"])
    if plan["safe_to_broadcast"] or plan["constructed_or_broadcast_transactions"] != 0:
        raise PreflightError("offline preflight may not construct or broadcast Factory transactions")
    if plan["fixture_handling"]["native_outpoints_reconstructed"]:
        raise PreflightError("TestTool OutPoints must not be relabeled as native OutPoints")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--as-of", type=dt.date.fromisoformat, default=dt.date.today())
    parser.add_argument("--rpc-url", help="optional isolated devnet URL; used only for read-only preflight")
    parser.add_argument("--output", type=pathlib.Path)
    args = parser.parse_args()
    try:
        plan = verify_snapshot(args.as_of, args.rpc_url)
        validate_plan(plan)
    except (PreflightError, KeyError, TypeError, ValueError) as exc:
        print(json.dumps({"status": "FAIL", "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    encoded = json.dumps(plan, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
