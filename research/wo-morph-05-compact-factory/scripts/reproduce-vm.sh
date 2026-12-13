#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")/.." && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
base_rev=312439a90d0f6f3460d304d5b6d835d03a082ce5
git -C "$root" merge-base --is-ancestor "$base_rev" HEAD
if ! git -C "$root" diff --quiet "$base_rev" HEAD -- contracts crates/morph-core; then
  echo "production Morph sources differ from the reviewed baseline" >&2
  exit 1
fi
output="$here/.local/vm"
if [[ $# -gt 0 ]]; then output="$1"; fi
mkdir -p "$output"
output=$(cd "$output" && pwd)
work=$(printenv WO05_WORK_DIR 2>/dev/null || true)
if [[ -z "$work" ]]; then work=$(mktemp -d); fi
mkdir -p "$work/contract/contracts" "$work/host/crates" "$work/host/contracts"
cp -a "$here/contracts/state" "$here/contracts/vault" "$here/contracts/fee-lock" "$work/contract/contracts/"
cp -a "$root/contracts/morph-script-common" "$work/contract/contracts/common"
cp "$here/contracts/common/src/atomic_factory.rs" "$work/contract/contracts/common/src/atomic_factory.rs"
(cd "$work/contract/contracts/common/src" && patch -s -p1 < "$here/contracts/common/src/morph-common.patch")
cp "$root/Cargo.lock" "$root/rust-toolchain.toml" "$root/README.md" "$work/contract/"
ln -s "$root/vendor" "$work/contract/vendor"
python3 - "$work/contract/Cargo.lock" <<'PY'
from pathlib import Path
import sys

lock = Path(sys.argv[1])
text = lock.read_text()
packages = {
    "morph-research-atomic-fee-lock": '[[package]]\nname = "morph-research-atomic-fee-lock"\nversion = "0.0.0"\ndependencies = [\n "ckb-std",\n "morph-script-common",\n]\n\n',
    "morph-research-atomic-state": '[[package]]\nname = "morph-research-atomic-state"\nversion = "0.0.0"\ndependencies = [\n "ckb-std",\n "morph-script-common",\n]\n\n',
    "morph-research-atomic-vault": '[[package]]\nname = "morph-research-atomic-vault"\nversion = "0.0.0"\ndependencies = [\n "ckb-std",\n]\n\n',
}
missing = [value for name, value in packages.items() if f'name = "{name}"' not in text]
if missing:
    marker = '[[package]]\nname = "morph-runtime-store"'
    if marker not in text:
        raise SystemExit("could not place research package lock entries in sorted order")
    text = text.replace(marker, "".join(missing) + marker, 1)
    lock.write_text(text)
PY
cp -a "$root/crates/morph-core" "$work/host/crates/"
cp -a "$root/contracts/morph-script-common" "$work/host/contracts/"
cp "$here/contracts/common/src/atomic_factory.rs" "$work/host/contracts/morph-script-common/src/atomic_factory.rs"
(cd "$work/host/contracts/morph-script-common/src" && patch -s -p1 < "$here/contracts/common/src/morph-common.patch")
cp "$root/Cargo.lock" "$root/rust-toolchain.toml" "$root/README.md" "$work/host/"
ln -s "$root/vendor" "$work/host/vendor"
ln -s "$root/fixtures" "$work/host/fixtures"
cp "$here/tests/atomic_lifecycle.rs" "$work/host/crates/morph-core/tests/atomic_lifecycle_research.rs"
python3 - "$root/Cargo.toml" "$work/contract/Cargo.toml" "$work/host/Cargo.toml" <<'PY'
from pathlib import Path
import sys

source = Path(sys.argv[1]).read_text()
start_marker = "members = ["
end_marker = 'exclude = ["vendor/*"]'
for path, members in (
    (sys.argv[2], '"contracts/state", "contracts/vault", "contracts/fee-lock", "contracts/common"'),
    (sys.argv[3], '"crates/morph-core", "contracts/morph-script-common"'),
):
    start = source.index(start_marker)
    end = source.index(end_marker, start) + len(end_marker)
    content = source[:start] + "members = [" + members + "]" + chr(10) + end_marker + source[end:]
    Path(path).write_text(content)
PY
contract_target=$(printenv CONTRACT_TARGET_DIR 2>/dev/null || true)
if [[ -z "$contract_target" ]]; then contract_target="$work/contract/target"; fi
host_target=$(printenv HOST_TARGET_DIR 2>/dev/null || true)
if [[ -z "$host_target" ]]; then host_target="$work/host/target"; fi
(cd "$work/contract" && CARGO_TARGET_DIR="$contract_target" RUSTFLAGS='-C passes=lower-atomic' cargo build --locked --release --target riscv64imac-unknown-none-elf -p morph-research-atomic-state -p morph-research-atomic-vault -p morph-research-atomic-fee-lock > "$output/build.log" 2>&1)
export STATE_ELF="$contract_target/riscv64imac-unknown-none-elf/release/morph-research-atomic-state"
export VAULT_ELF="$contract_target/riscv64imac-unknown-none-elf/release/morph-research-atomic-vault"
export FEE_ELF="$contract_target/riscv64imac-unknown-none-elf/release/morph-research-atomic-fee-lock"
(cd "$work/host" && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$host_target" cargo test --locked -p morph-core --test atomic_lifecycle_research -- --nocapture > "$output/vm-results.log" 2>&1)
mkdir -p "$output/binaries"
cp "$STATE_ELF" "$VAULT_ELF" "$FEE_ELF" "$output/binaries/"
python3 - "$STATE_ELF" "$VAULT_ELF" "$FEE_ELF" > "$output/artifact-hashes.json" <<'PY'
import hashlib
import json
import pathlib
import sys

result = {}
for name in sys.argv[1:]:
    path = pathlib.Path(name)
    data = path.read_bytes()
    result[path.name] = {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "ckb_data_hash": "0x" + hashlib.blake2b(data, digest_size=32, person=b"ckb-default-hash").hexdigest(),
    }
print(json.dumps(result, indent=2, sort_keys=True))
PY
python3 - "$here/evidence/artifact-hashes.json" "$output/artifact-hashes.json" <<'PY'
import json
import pathlib
import sys

expected = json.loads(pathlib.Path(sys.argv[1]).read_text())
actual = json.loads(pathlib.Path(sys.argv[2]).read_text())
for name, identity in expected.items():
    if actual.get(name, {}).get("sha256") != identity["sha256"]:
        raise SystemExit(f"qualified ELF SHA256 mismatch for {name}")
    if actual.get(name, {}).get("ckb_data_hash") != identity["ckb_data_hash"]:
        raise SystemExit(f"qualified CKB data hash mismatch for {name}")
print("candidate_artifact_hashes=verified")
PY
echo "Results: $output"
