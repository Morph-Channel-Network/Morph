#!/usr/bin/env bash
# Keep this experiment separate from MORPHSP1 and the release contracts.
set -euo pipefail
cd "$(dirname "$0")/.."
target=riscv64imac-unknown-none-elf
flags=()
export CARGO_TARGET_DIR="$PWD/target/rna-v2"
if [[ ${1:-} == --growth ]]; then
    flags=(--features growth)
    export CARGO_TARGET_DIR="$PWD/target/rna-growth"
fi
export RUSTFLAGS="-C passes=lower-atomic --remap-path-prefix=$PWD=/morph --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
unset CARGO_ENCODED_RUSTFLAGS MORPH_RNA_CORE_HASH
out="$CARGO_TARGET_DIR/$target/release"
build=(cargo build --locked --release --target "$target" "${flags[@]}")
"${build[@]}" -p morph-rna-core --bin morph-rna-core-type
MORPH_RNA_CORE_HASH=$(python3 - "$out/morph-rna-core-type" <<'PY'
import hashlib, pathlib, sys
print(hashlib.blake2b(pathlib.Path(sys.argv[1]).read_bytes(),digest_size=32,person=b"ckb-default-hash").hexdigest())
PY
)
export MORPH_RNA_CORE_HASH
"${build[@]}" -p morph-rna-core --bin morph-rna-core-mutant
# Application crates build *after* the core and rule are fixed.
"${build[@]}" -p morph-rna-policies --bins
"${build[@]}" -p morph-rna-market
printf '%s\n' "$out"
