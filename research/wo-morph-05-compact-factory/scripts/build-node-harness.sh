#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")/.." && pwd)
target=$(printenv CARGO_TARGET_DIR 2>/dev/null || true)
if [[ -z "$target" ]]; then target="$here/node-harness/target"; fi
cargo build --locked --release --manifest-path "$here/node-harness/Cargo.toml" --target-dir "$target"
echo "Harness binary: $target/release/wo-morph-05-node-harness"
