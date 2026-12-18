#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/build-rna-native.sh
scripts/build-rna-contracts.sh
scripts/build-rna-contracts.sh --growth
if [[ ${1:-} == --factory ]]; then
    make build-contracts
    dir=$(mktemp -d "$PWD/target/rna-factory.XXXXXXXX")
    trap 'rm -rf -- "$dir"' EXIT
    export MORPH_TEST_RNA_RELEASE="$dir/release.bin"
    cargo test --locked -p morph-core --test contract_scripts \
        factory_multi_asset_reduced_release_executes_with_one_member_after_all_member_funding \
        -- --ignored --nocapture
    test -s "$MORPH_TEST_RNA_RELEASE"
    cargo test --locked -p morph-rna-policies --tests -- --include-ignored --nocapture
else
    cargo test --locked -p morph-rna-policies --tests -- --include-ignored --nocapture --skip from_factory
fi
cargo test --locked -p morph-rna-policies --features growth --test native evolution:: -- --ignored --nocapture
cargo test --locked -p morph-core --test spore_channel --test spore_custody_trace --test spore_rna_pairing
