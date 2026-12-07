# WO-MORPH-08C offline lifecycle producer

Research-only, fixed three-member native-CKB profile. Do not broadcast these
transactions. Public test keys and AlwaysSuccess synthetic funding/payout locks
are intentional test geometry, not production wallet authorization.

## Architecture

The original lifecycle and operation builders are reused with a `BuildContext`
parameter. Existing tests keep their actual TestTool context. The example uses
an independent `OfflineContext` for deterministic external cell allocation,
immutable code identity, direct dependency completion and derived output points.
It does not read `vm-fixtures.json` or use TestTool to construct transactions.
TestTool is still linked for the existing public AlwaysSuccess ELF and actual
CKB-VM verification. The pure constructor's archive is not a live UTXO ledger.
A second context starts only from the explicit seed cells and replays the 14
serialized transactions, with a separate consuming ledger, direct code hash
checks, occupied capacity, independently specified fees and actual VM execution.
No bundle is emitted before these checks pass.

`opening_fallback` competes with sequence-one publication, so the old 16-item
VM fixture is not one sequential chain. The standalone canonical lifecycle
contains 14 operations through successor opening. Fallback and other adversarial
branches remain in the existing contract VM regression tests. The constructor
reuses the existing bilateral/template scaffolding; those intermediate template
transactions are not exported or imported into the replay context. The ordered
seed catalog includes scaffold-only external cells that the final chain may not
spend. The bounded catalog permits caller-chosen OutPoints but expects the fixed
scenario's cell contents and locally built code binaries to match exactly.

## Run

Use the same verified local toolchain and eight contract binaries used for the
existing VM regression. The producer needs the repository's contract build
artifacts at its existing `contract_bin` path. No admission change is required.

```sh
cargo run --locked --offline -p morph-core --example wo-morph-08c-produce -- --seed 1 --context-out target/wo08c-context.json --out target/wo08c-a.json
cargo run --locked --offline -p morph-core --example wo-morph-08c-produce -- --context target/wo08c-context.json --out target/wo08c-b.json
python findings/WO-MORPH-08C/qualify_producer.py --out-dir target/wo08c-producer-gate
```

The qualification script demands fresh reconstruction, byte identity on a
second execution, rebuilt raw hashes when explicitly supplied OutPoints change,
14 VM-qualified transactions with exact fees, and rejection of duplicate seed
identities. Use `--toolchain` if the local rustup default is unsuitable; preserve
the previously working GNU LLVM or Linux environment. It requires a fresh
output directory so old evidence cannot satisfy the gate.

Run the applicable existing contract VM regression after the producer gate
passes. Do not treat successful compilation or the old 116/116 alone as producer
qualification. Do not commit until the new producer gate and regressions pass.

## Limits

The child activation/publication/recovery transactions retain the original
zero-fee synthetic VM geometry. Relative `since` encodings are exercised, not
actual block maturity or chain confirmation. The synthetic context is not a
native RPC context; the example does not create real funding, resolve live
network cells, authenticate production wallets, or broadcast. Native admission
and independent full artifact verification remain separate work orders.
