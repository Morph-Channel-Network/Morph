#!/usr/bin/env python3
"""Run the bounded offline producer gate; no RPC or network transactions."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

NAMES = [
    "root_funding", "activation", "epoch_opening", "certificate_sequence_1",
    "certificate_correction_sequence_2", "maturity", "alice_reduced_release",
    "retained_factory_activation", "bob_reduced_child", "child_activation",
    "child_exit_publication", "child_recovery", "retained_factory_activation_after_bob",
    "successor_epoch_opening",
]
FEES = [5_000_000, 10_000, 5_000_000, 5_000_000, 5_000_000, 5_000_000,
        5_000_000, 5_000_000, 5_000_000, 0, 0, 0, 5_000_000, 5_000_000]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--toolchain", help="Optional rustup toolchain name")
    parser.add_argument("--out-dir", type=Path, required=True,
                        help="A new, nonexistent output directory")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cargo = [args.cargo]
    if args.toolchain:
        cargo.append("+" + args.toolchain)
    command = cargo + ["run", "--locked", "--offline", "-p", "morph-core",
                       "--example", "wo-morph-08c-produce", "--"]

    def run(*flags, succeeds=True):
        result = subprocess.run(command + list(map(str, flags)), cwd=root)
        if (result.returncode == 0) != succeeds:
            raise RuntimeError(f"unexpected producer exit {result.returncode}: {flags}")

    def validate(path):
        result = json.loads(path.read_bytes())
        assert result["schema"] == "morph.wo_morph_08c.offline_lifecycle.v1"
        txs = result["transactions"]
        assert [t["name"] for t in txs] == NAMES
        assert [int(t["expected_fee_shannons"]) for t in txs] == FEES
        assert len({t["raw_transaction_hash"] for t in txs}) == len(NAMES)
        for t in txs:
            assert 0 < t["vm_cycles"] <= 70_000_000
            assert len(bytes.fromhex(t["packed_transaction_hex"][2:])) == t["transaction_bytes"]
        return result

    a, b, changed = [out / name for name in ("bundle-a.json", "bundle-b.json", "bundle-rebound.json")]
    context = out / "context.json"
    run("--seed", 1, "--context-out", context, "--out", a)
    run("--context", context, "--out", b)
    first, second = validate(a), validate(b)
    assert a.read_bytes() == b.read_bytes(), "independent reconstruction is nondeterministic"
    # Rebind every external OutPoint while preserving its cell contents. An
    # actual producer must rebuild all descendants; a fixture copier cannot pass.
    spec = json.loads(context.read_bytes())
    for entry in spec["cells"]:
        original = bytes.fromhex(entry["outpoint_hex"])
        entry["outpoint_hex"] = (hashlib.sha256(b"WO08C-acceptance-rebind" + original).digest()
                                  + original[32:]).hex()
    rebound = out / "rebound-context.json"
    rebound.write_text(json.dumps(spec), encoding="utf-8")
    run("--context", rebound, "--out", changed)
    rebuilt = validate(changed)
    assert rebuilt["context"] == spec, "producer ignored the explicit context"
    assert all(x["raw_transaction_hash"] != y["raw_transaction_hash"]
               for x, y in zip(first["transactions"], rebuilt["transactions"])), "stale descendant hash"
    # Reject ambiguous seed-cell identities rather than quietly resolving them.
    spec["cells"][1]["outpoint_hex"] = spec["cells"][0]["outpoint_hex"]
    bad = out / "duplicate-context.json"
    bad.write_text(json.dumps(spec), encoding="utf-8")
    rejected = out / "must-not-exist.json"
    run("--context", bad, "--out", rejected, succeeds=False)
    assert not rejected.exists(), "failed construction emitted a bundle"
    print("PASS: 14 transactions, independent reconstruction, explicit context rebinding, duplicate seed rejection")
    print("bundle SHA-256:", hashlib.sha256(a.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
