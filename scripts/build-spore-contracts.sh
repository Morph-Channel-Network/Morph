#!/usr/bin/env bash
# Experimental pure asset custody. Keep these outputs outside the ordinary release directory.
set -euo pipefail
cd "$(dirname "$0")/.."
target=riscv64imac-unknown-none-elf
export CARGO_TARGET_DIR="${MORPH_SPORE_TARGET:-$PWD/target/spore}"
export RUSTFLAGS="-C passes=lower-atomic --remap-path-prefix=$PWD=/morph --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
unset CARGO_ENCODED_RUSTFLAGS MORPH_RNA_ELF_HASH
out="$CARGO_TARGET_DIR/$target/release"
cargo build --locked --release --target "$target" -p morph-spore-state-lock -p morph-spore-vault-lock -p morph-rna-state-type
MORPH_RNA_ELF_HASH=$(python3 - "$out/morph-rna-state-type" <<'PY'
import hashlib, pathlib, sys
print(hashlib.blake2b(pathlib.Path(sys.argv[1]).read_bytes(),digest_size=32,person=b"ckb-default-hash").hexdigest())
PY
)
export MORPH_RNA_ELF_HASH
cargo build --locked --release --target "$target" -p morph-spore-rna-mutant
printf '%s\n' "$out"
