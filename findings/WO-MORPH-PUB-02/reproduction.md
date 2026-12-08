# Reproduction instructions

These commands reproduce the source/host/CKB-VM and offline producer evidence. They do not submit, mine or broadcast transactions. Use the final publication branch in a Linux-native checkout with Rust 1.95.0 and locked dependencies.

## Contract ELF build prerequisites and command

Build ELFs in a Linux shell at the repository root. Prerequisites are Bash, GNU Make/coreutils, `rustup`/Cargo, the pinned Rust 1.95.0 host toolchain, the `riscv64imac-unknown-none-elf` Rust target, and access to the locked Cargo dependencies (pre-cached or fetchable). No separate C compiler is required by the contract build script. The script sets the required CKB-VM `-C passes=lower-atomic` flag, remaps build paths, and builds all eight contract ELFs into `target/riscv64imac-unknown-none-elf/release/`.

```sh
rustup toolchain install 1.95.0-x86_64-unknown-linux-gnu --profile minimal
rustup target add riscv64imac-unknown-none-elf --toolchain 1.95.0-x86_64-unknown-linux-gnu
RUSTUP_TOOLCHAIN=1.95.0-x86_64-unknown-linux-gnu make build-contracts
```

The `make build-contracts` command invokes `scripts/build-contracts.sh`; its `--locked` build uses the workspace `Cargo.lock`. It compiles the candidate ELFs, but it does not update the pinned release manifest or authorize deployment.

```sh
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/wo-morph-pub-02}"
cargo +1.95.0-x86_64-unknown-linux-gnu fmt --all --check
cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline -p morph-core --test wo_morph_06_model -- --nocapture
cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline -p morph-script-common --lib -- --nocapture
cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline -p morph-core --test contract_scripts -- --ignored --nocapture
cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline --features devnet -p morph-cli devnet::wo_morph_08c::tests -- --nocapture
python findings/WO-MORPH-08C/qualify_producer.py --toolchain 1.95.0-x86_64-unknown-linux-gnu --out-dir target/wo-morph-pub-02-producer-gate
python -m unittest findings/WO-MORPH-08B/test_producer_preflight.py -v
```

`qualify_producer.py` requires that its output directory does not exist. It constructs and replays 14 transactions from synthetic cells, reconstructs them deterministically, changes the external OutPoints to require dependent transaction rebuilding, and checks duplicate, missing, mismatched funding and mismatched ELF rejection. Those checks do not make the bundle native or broadcastable.

## Native runner boundary

The native runner interface is retained for future review. A real native `prepare` requires an isolated local `ckb_dev` node, canonical live OutPoints for every required funding/deployment/system dependency cell, exact candidate ELF deployments and a reviewed current envelope/manifest. `verify` and `admission-request` recheck canonical live context. The runner has not completed the actual Factory lifecycle at the time of this package.

The following shows the runner interface once those prerequisites and the exact setup transactions have been separately approved. It is not an instruction or authorization to submit funding/deployment transactions. Do not run the `execute` command until the approval-authenticity issue and envelope/manifest/capacity blockers in the audit have been resolved through the release process.

```sh
cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- \
  devnet --devnet-only --rpc-url http://127.0.0.1:18114 \
  wo-morph-08c prepare \
  --template-context target/wo-morph-pub-02-template-context.json \
  --outpoints target/wo-morph-pub-02-native-outpoints.json \
  --context-out target/wo-morph-pub-02-native-context.json \
  --bundle-out target/wo-morph-pub-02-native-bundle.json \
  --repo-root . --toolchain 1.95.0-x86_64-unknown-linux-gnu

cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- \
  devnet --devnet-only --rpc-url http://127.0.0.1:18114 \
  wo-morph-08c verify --bundle target/wo-morph-pub-02-native-bundle.json

cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- \
  devnet --devnet-only --rpc-url http://127.0.0.1:18114 \
  wo-morph-08c admission-request \
  --bundle target/wo-morph-pub-02-native-bundle.json \
  --output target/wo-morph-pub-02-native-admission-request.json
```

The emitted request must be reviewed against the actual constructed capacities, deployment identity, genesis, fee schedule and current policy. The current authorization JSON is not cryptographically authenticated; a reviewer string is not approval proof. The invocation below documents the runner interface, not an approved execution procedure.

The request records raw transaction body hashes, capacity totals and deployment script identities; it does not bind the complete signed witness bytes. Runner `verify` parses the packed transactions and checks their predicted input/output evolution with the lifecycle cell ledger, then checks required cells against RPC. It does not independently execute the contracts in CKB-VM. These checks are not independent signed-byte verification or script-execution qualification.

The runner's execution entry point, recorded for review only, is:

```sh
cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- \
  devnet --devnet-only --rpc-url http://127.0.0.1:18114 \
  wo-morph-08c execute \
  --bundle target/wo-morph-pub-02-native-bundle.json \
  --admission target/wo-morph-pub-02-research-authorization.json \
  --envelope release/factory-preproduction/envelope.json \
  --contracts-dir target/riscv64imac-unknown-none-elf/release \
  --mine-blocks 1 --timeout-secs 180
```

This is not authorized to run. With the current artifacts, the native bundle and authorization file do not exist; after those are separately and legitimately prepared, the checked-in envelope is still expired, restricts the scenario to two members, and has the disclosed gross-input/custody metric conflict. Do not create a hand-authored authorization file or change the policy to make this command pass. Actual-node execution remains uncompleted.

## Historical node evidence

`findings/WO-MORPH-08/qualification.md` and its `evidence/` directory preserve the isolated 28414/28415 CKB v0.210.0 code-deployment run. It deployed the eight script cells and confirmed canonical transactions/live outputs. It did not execute Factory rights adjudication or any partial exit/child lifecycle. The helper script was syntax checked, but the recorded deployment operation was run manually rather than through the complete script. Do not treat this evidence as native lifecycle acceptance.
