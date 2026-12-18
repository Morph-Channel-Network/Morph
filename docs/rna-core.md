# RNA policies for Spore v3

`MORPHRN2` is an experimental CKB-VM profile. The [bilateral reference](spore-pair-review.md) uses `MORPHSP1` and its own encodings. Existing assets retain their original Type, rule, state and exit path. Neither experiment is part of the eight release contracts.

The separate [growth profile](rna-growth.md) supports application events and CKB sales in one channel. It uses different binaries.

## What a developer deploys

1. Use a reviewed Spore v3 deployment and the native rule built against the chosen RNA Core Data1 hash. The native rule requires the companion on mint and paired transfer. It rejects destruction.
2. Build a separate CKB RISC-V policy executable. Implement a canonical initial state and a validator for exactly one accepted event. The [example policies](../contracts/morph-rna-policies/src/lib.rs) use the Rust adapter. Another language can read the same script group and witness after CKB exec. Success is exit code zero. A policy has no authority to skip the preceding core checks.
3. Place the binary and its manifest in separate immutable deps using the deployment lock from the Spore experiment. Include the exact native Spore, lifecycle, rule, manifest and policy deps. Verify the full deployment against the application trust list before recognizing an asset. An arbitrary issuer can bind a permissive program to a different collection.
4. Mint a Spore carrying a `SporePairTag` with its immutable identity digest, rule ID and manifest data hash. Create its companion with the same owner. A new application changes the policy binary and manifest. Neither core executable needs rebuilding. A change to a deployed policy produces a new policy ID. Existing assets cannot be silently upgraded.
5. For a standalone update, use the live Spore as a dep. Spend the RNA under its owner lock and place the event in the first RNA group input's `WitnessArgs.input_type`. Keep one successor of the same Type, owner and capacity. For a transfer, spend both cells and deliver them together with identical contents and individual capacities. A transfer preserves application revision and history. Authorize a later event against the new RNA outpoint.

## Canonical bytes

All integers are little-endian. Hashes use CKB-personalized BLAKE2b-256. The [shared codec](../contracts/morph-script-common/src/rna.rs) defines the domain strings and byte order.

| Object | Content |
| --- | --- |
| Type args, 64 bytes | Spore Type script hash and manifest data hash. These carry the asset and policy IDs once. |
| Manifest, 273 bytes | `MORPHRN2`, the 200-byte native deployment descriptor, verification byte, policy ELF data hash, issuer commitment or 32 zero bytes. |
| RNA data, 72 bytes | Revision u64, state root, history root. Genesis uses revision zero and commits to both IDs and the initial root. |
| Event | `RNASTEP2`, four u16 lengths, then before state, after state, action and evidence in order. Each field is bounded at 1,024 bytes. Only evidence may be empty. The complete input witness is bounded at 6,160 bytes. |
| Update | The before preimage must match the current state root. Advance exactly one revision. Hash the previous checkpoint with the Type args, new revision, new root and action. Receipt bytes remain outside this digest. |

The core checks identity, unique succession, revision, roots, pair ownership, capacity and any issuer receipt. It then replaces its VM with the program resolved by immutable data hash. The policy checks genesis and semantic transitions, including RNA-only updates. The transferred pair cannot carry a state change. Preserve the event bytes in order for recovery. A checkpoint authenticates a replay and cannot supply missing history.

## Evidence and limits

| Mode | What is checked |
| --- | --- |
| 0, deterministic | The exact policy validates the event. The evidence field must be empty. A consistent equipment log alone cannot establish that a physical service took place. |
| 1, attested | The same checks plus a compressed 33-byte issuer key and compact 64-byte ECDSA signature over the domain-separated Type args, current RNA outpoint and successor checkpoint. This includes the proposed action through its history root. The owner lock still runs. The issuer cannot override policy arithmetic. |
| Other values | Rejected. Application-specific certificates can be checked inside a pinned program in mode 0 or 1. |

`WearPolicy` starts at 80 and reuses the original bounded trace parser. The three costs 6, 8 and 3 leave 63. Each submitted trace advances one RNA revision. The old channel's per-action game counter stays unchanged.

`MeterPolicy` keeps lifetime hours, service count, remaining hours and calibration class. Action 1 carries positive u16 hours, action 2 services a used meter and action 3 replaces its class with a different value from 1 to 4. Service restores the 1,000-hour interval without reversing lifetime counters. Neither measurement nor calibration implies external certification unless the asset pins an issuer.

[LayoutPolicy](rna-layout.md) verifies a certificate of optimality produced outside the VM. Its input is a published component placement problem. Its output is a certified manufacturing blueprint. The trusted boundary is explicit. The policy proves the assignment minimizes the cost in that table. It cannot establish the accuracy of the submitted costs. This example uses deterministic mode, so it needs no new Core opcode.

## Reproduce

Set `SPORE_REPO` to a local Git repository containing Spore commit `1e33eed5c26056b4dfba723c2ddb58df4b72e590`. A bare repository also works. The default is the sibling `spore-contract` directory. Use the workspace Rust toolchain with the RISC-V target and Clang installed.

```sh
SPORE_REPO=/path/to/spore-contract scripts/test-rna.sh
```

The runner compiles upstream fixture Type IDs, then the core, pinned native rule and three separate policy binaries. Tests use CKB-VM with actual native Spore, rule, Type and policy programs. Only the owner locks use the test tool's always-success fixture. The VM exercises paired issuance, standalone updates, transfer and later updates. It rejects missing or replaced programs, split ownership, missing or duplicate successors, forged history, stale receipts, incorrect initial states and issuer-approved illegal arithmetic. The host separately replays 200 changes spanning 100 services and 100,000 hours. These checks cover neither wallet authorization nor public deployments.

The [experimental market](rna-market.md) adds fixed-price CKB settlement and shared custody on top of these pairs. Run the same command with `--factory` to include the two-transaction Factory release and market funding check. The original channel retains its own signed wear history.
