#!/usr/bin/env bash
# Native Spore v3 implementation, compiled with upstream VM fixture Type IDs.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="${SPORE_REPO:-$PWD/../spore-contract}"
rev=1e33eed5c26056b4dfba723c2ddb58df4b72e590
export CARGO_TARGET_DIR="$PWD/target/rna-native"
mkdir -p "$CARGO_TARGET_DIR"
git -C "$repo" cat-file -e "$rev^{commit}"
src=$(mktemp -d "$CARGO_TARGET_DIR/src.XXXXXXXX")
trap 'rm -rf -- "$src"' EXIT
git -C "$repo" archive "$rev" | tar -x -C "$src"
cd "$src"
export CC_riscv64imac_unknown_none_elf="$src/scripts/clang-riscv.sh"
export SPORE_DEPLOYMENT_MANIFEST="$src/deployment/type-ids.fixture.toml"
cargo build --locked --release --target riscv64imac-unknown-none-elf -p spore -p spore_extension_rust
