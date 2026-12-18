#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build-rna-native.sh
scripts/build-rna-contracts.sh
cargo test --locked -p morph-rna-policies --tests -- --include-ignored --nocapture
cargo test --locked -p morph-core --test spore_channel --test spore_custody_trace --test spore_rna_pairing
