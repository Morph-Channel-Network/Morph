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
        5_000_000, 5_000_000, 5_000_000, 5_000_000, 5_000_000, 5_000_000, 5_000_000, 5_000_000]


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
    cargo = (["rustup", "run", args.toolchain, "cargo"]
             if args.toolchain else [args.cargo])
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
        seed_cells = result["context"]["cells"]
        required = {index for index, cell in enumerate(seed_cells)
                    if cell.get("required_by_lifecycle", False)}
        assert required == set(result["required_seed_ordinals"])
        assert required, "no external cells are required by the final lifecycle"
        assert len(required) < len(seed_cells), "template-only cells were not distinguished"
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
    # Native-context negative cases exercise funding field and executable ELF
    # identity checks before a bundle can be written.
    native = json.loads(context.read_bytes())
    native["genesis_hash"] = [1] * 32
    negative_specs = {}
    duplicate = json.loads(json.dumps(native))
    duplicate["cells"][1]["outpoint_hex"] = duplicate["cells"][0]["outpoint_hex"]
    negative_specs["duplicate"] = duplicate
    missing = json.loads(json.dumps(native))
    missing["cells"].pop()
    negative_specs["missing"] = missing
    funding = json.loads(json.dumps(native))
    funding_entry = next(
        cell for cell in funding["cells"]
        if cell["kind"] == "funding" and cell.get("required_by_lifecycle", False)
    )
    changed_output = bytearray.fromhex(funding_entry["output_hex"])
    changed_output[16] ^= 1
    funding_entry["output_hex"] = changed_output.hex()
    negative_specs["funding-mismatch"] = funding
    code = json.loads(json.dumps(native))
    code_entry = next(
        cell for cell in code["cells"]
        if cell["kind"] == "code" and cell["data_hex"].startswith("7f454c46")
    )
    code_entry["data_hex"] = ("7f454c46" + "00" * ((len(code_entry["data_hex"]) - 8) // 2))
    negative_specs["deployment-mismatch"] = code
    for name, bad_spec in negative_specs.items():
        bad = out / f"{name}-context.json"
        bad.write_text(json.dumps(bad_spec), encoding="utf-8")
        rejected = out / f"{name}-must-not-exist.json"
        run("--context", bad, "--out", rejected, succeeds=False)
        assert not rejected.exists(), f"{name} context emitted a bundle"
    print("PASS: 14 transactions, deterministic reconstruction, rebinding, and native-context rejection cases")
    print("bundle SHA-256:", hashlib.sha256(a.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
