# WO-MORPH-08 — Native CKB consensus qualification

**Result: PARTIAL.** The exact checkpoint contracts built, all existing host/VM regressions passed, and eight contract code cells were deployed and independently verified on an isolated CKB v0.210.0 dev chain. The requested three-member Factory lifecycle and controlled reorganization were not executed. No Factory State, Vault, child, adjudication or recovery transaction was broadcast.

## Checkpoint and workspace

- Upstream source checkpoint: 7926b41dcc417800327eb0e72f53416a2592d3d2
- Worktree: `<isolated-checkout>`
- Branch: research/wo-morph-08
- Protected fallback worktree remains at 7926b41dcc417800327eb0e72f53416a2592d3d2.
- The only Rust source change is a #[cfg(test)]-only native devnet funding helper in crates/morph-cli/src/devnet.rs. No contract implementation, Cargo manifest, lockfile, release envelope, upstream checkout or deployed artifact source was changed.
- Private keys remained in mode-0600 files outside the repository. No key bytes are included in evidence.
- Active Twillby, Fiber, CKB and Docker services were not stopped or modified.

## Native environment

- Ubuntu 24.04.4 WSL on the Linux-native ext4 filesystem.
- Rust 1.95.0 (59807616e 2026-04-14).
- CKB v0.210.0 portable Linux binary, SHA-256 a6424a34b2adba5011d3ec1d49569c5effacb54b8dcf97cbb99c0c5800300bf0.
- Node ran inside unshare --user --map-root-user --net --fork with loopback only, unique devnet directory and ports 28414/28415. No public testnet or mainnet assets were used, and no connection to public networks or active project nodes was used.
- Chain: ckb_dev; genesis hash 0x9ecdcb54fbcc491b5e4a603a13d4a46838f3e72cde04949c8e4ec79241207b2a. Final observed tip: height 145, hash 0xab290ce42ab8c7e33a4636e83524f7b71e0c3c446e276a379dfeedca29f04f8e (full value is in evidence/deployment-live-verification.json).
- The isolated node was stopped after each run. No process on the Morph ports remained.

## Observed native transactions

An initial contract deployment attempt failed before submission because the CLI selected one funding cell below the deployment amount:

    funding cell capacity 20098835422946 cannot cover deployed capacity 76566400000000 and total fee 800000000

After waiting for coinbase maturity and consolidating 58 mature operator cells, the consolidation transaction committed:

- Transaction 0xcc4da5715d46d8ae5d0e3f20fb2ca593e89ed94a5259699966399d232275d0de
- Height 113; canonical block 0x120bee7e2a01ddf71559026f70b59cf3e86ae2d2d999975ebe29cf021e866894
- Inputs 1,165,721,002,806,446 Shannons; output 1,165,720,002,806,446 Shannons; fee 1,000,000,000 Shannons.
- The deployed code transaction at height 117 spends the consolidation output.

The eight code-cell transactions committed at heights 117, 121, 125, 129, 133, 137, 141 and 145. Each has a 100,000,000-Shannon fee; total deployment fees were 800,000,000 Shannons. Their canonical hashes, data lengths, capacities, OutPoints and live-cell checks are in evidence/deployment-live-verification.json and evidence/deployment.json. All eight output cells were independently observed live. Their deployment transactions were confirmed by get_transaction and matched get_block_hash(height).

The deployed capacities total 765,664 CKB. The deployment input was 11,657,200.02806446 CKB; change was 10,891,528.02806446 CKB. The initial miner-reward maturity window had not begun at tip 45; after advancing the chain, consolidation succeeded at height 113. The canonical height/hash lineage from 46 through 145 is preserved in evidence/canonical-blocks-46-to-tip.jsonl.

The final deployment transaction's output 0 is the live xUDT code cell; output 1 is a live plain operator change cell with 1,089,152,802,806,446 Shannons. The independent final-output query is in evidence/final-deployment-tx-live-outputs.json. The chain also has miner-reward cells; this checkpoint does not claim an exhaustive scan of every unrelated coinbase cell. No Factory State, Vault or child cells were created.

The transaction metrics emitted by Morph's deployment command are tool estimates, not CKB-node cycle measurements. The measured serialized transaction sizes were:

| Code cell | Height | Transaction bytes | Data bytes | Capacity (CKB) | Transaction fee (CKB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| morph-state-lock | 117 | 13,420 | 12,960 | 13,021 | 1 |
| morph-state-type | 121 | 201,372 | 200,912 | 200,973 | 1 |
| morph-factory-type | 125 | 263,156 | 262,696 | 262,757 | 1 |
| morph-factory-vault-lock | 129 | 106,780 | 106,320 | 106,381 | 1 |
| morph-vault-lock | 133 | 101,500 | 101,040 | 101,101 | 1 |
| morph-batch-lock | 137 | 51,532 | 51,072 | 51,133 | 1 |
| morph-sponsor-lock | 141 | 17,052 | 16,592 | 16,653 | 1 |
| morph-devnet-xudt | 145 | 14,044 | 13,584 | 13,645 | 1 |

SHA-256 hashes of the exact RISC-V ELFs are in evidence/contract-elf-sha256.txt. Deployment data hashes and live output capacities are in the JSON verification record.

## Required Factory lifecycle

| Required step | WO-08 evidence |
| --- | --- |
| Three-member Factory funding and activation | Not run on a node. The existing native smoke accepts two members and was stopped by the expired review envelope before funding. |
| Authorized epoch opening | CKB-VM lifecycle only. |
| Repeated off-chain allocation certificates | Host model and CKB-VM only. |
| Older certificate publication | CKB-VM only. |
| Higher-state correction with fresh external fees and no new participant signatures | CKB-VM only. No native fee wallet or certificate was used. |
| Challenge maturity | Script-level relative-block validation only; no native pre-boundary or boundary transaction. |
| Alice's 2,000 CKB withdrawal | CKB-VM only. |
| Retained Factory activation | CKB-VM only. |
| Bob's 500 CKB child materialisation | CKB-VM only. |
| Child activation and independent recovery | CKB-VM only. |
| Retained activation after child materialisation | CKB-VM only. |
| Subsequent authorized epoch and fallback | CKB-VM only. |

No Factory State or Vault was created. No Factory rights root, Vault OutPoint, child output, participant wallet payout or entitlement conservation was observed on the native chain. There are therefore no Factory transaction hashes, State transitions, mempool/proposal observations, node rejection reasons or Factory live-cell inventory for this checkpoint.

## Native lifecycle blocker

The existing factory smoke control checks the checked-in preproduction envelope before it constructs or submits funding. That envelope says review_by: 2026-12-04, which had expired on the client date 2026-12-07. The observed command stopped with:

    Error: pre-production envelope expired at review_by; release owner review is required

The guard is PreproductionEnvelope::validate_at / verify_admission_identity; the smoke command stopped before any Factory or participant funding transaction. I did not alter the release envelope, bypass the review check, or manufacture a new approval.

Separately, morph-cli has no native adjudication transaction producer for the phase-versioned opening, certificate publication, correction, maturity or fallback formats. Existing adjudication fixtures are CKB TestTool fixtures and are expressly not broadcastable. A valid live-node run needs both a reviewed native admission envelope and an audited producer that constructs complete packed transactions against actual State/Vault OutPoints and external wallet inputs.

## Consensus timing and reorganization

Neither native consensus timing nor controlled Factory reorganization was attempted:

- No correctly constructed maturity transaction was submitted before or at a consensus boundary.
- No correction State was committed, so no old maturity transaction could be tested against it.
- No competing branch orphaned a correction or custody transaction.
- No transaction was replayed after a reorganization.
- No durable signer reservation or canonical lineage was changed or rolled back.

The WO-MORPH-05 native harness concerns a different two-member atomic Factory and has hard-coded ports. Its CKB start/isolation patterns were reused; its signed transactions and protocol-specific fork fixtures were not reused. Host-model controlled rollback remains model-only. No automated canonical recovery is claimed.

## Phase-gate evidence and limits

The exact-source 116-test CKB-VM suite includes both adjudication tests and valid transaction candidates in OPEN, CHALLENGING and RESOLVED. Existing path inventory in the WO-07 ADR remains applicable:

- **Factory State Type:** factory_multi_asset_runtime::validate_type dispatches MORPHFS, MORPHFR, MORPHFM and adjudication frames. The VM suite verifies correctly authorized phase transitions and RESOLVED controls.
- **Factory Vault lock:** validate_vault_gate checks the same global MORPHFR/MORPHFM frame and authenticates the source. Correct child and terminal controls execute this lock. Rejected OPEN/CHALLENGING transactions reject at transaction level; the evidence does not isolate per-script error ordering.
- **Child-origin / child State Type:** verify_child_creation requires a bound RESOLVED Factory parent and checks parent OutPoint, transaction hash, funding anchor and Factory origin. Positive child controls execute this verifier. The OPEN/CHALLENGING failures are not claimed as an independent isolated child-origin rejection.

The full route inventory remains: MORPHFS metadata UPDATE and ACTIVATE; MORPHFR ReducedRights, ReducedRelease, ReducedDeposit, ReducedChild and FullCustody; MORPHFM full materialisation; Factory Vault lock; and child-origin validation. The VM suite supplies transaction-level phase gates and RESOLVED controls. Independent script-by-script rejection attribution remains unqualified.

## Capacity correction

The phase-versioned State is 379 bytes. The measured occupied floor is 52,900,000,000 Shannons, which is **529 CKB** because 1 CKB = 100,000,000 Shannons. The old 306-byte State measures 45,600,000,000 Shannons = **456 CKB**. The increase is 73 CKB. Any earlier 52.9 CKB label is a unit-conversion error and is corrected in the WO-07 qualification; raw fields ending in _shannons were already denominated correctly.

The WO-07 CKB-VM fixture used a 100,000,000,000-Shannon (1,000 CKB) State carrier, 471 CKB above the 379-byte occupied floor. No native phase-versioned State was created or capacity-checked here. The direct packed CellOutput/Script calculation and VM evidence remain the source for the 529 CKB figure; it is not a measured native State output in WO-08.

## CKB-VM operation measurements

These figures are TestTool/CKB-VM measurements from the exact checkpoint regression run, not native-node cycles or native transaction fees:

| Operation | VM cycles | Serialized transaction bytes | Witness 0 bytes | Fee fixture (Shannons) |
| --- | ---: | ---: | ---: | ---: |
| Authorized epoch opening | 14,618,192 | 2,065 | 954 | 5,000,000 |
| Opening-allocation fallback | 7,514,806 | 1,674 | 563 | 5,000,000 |
| Certificate publication | 20,126,668 | 2,065 | 954 | 5,000,000 |
| Higher-state correction | 20,089,550 | 2,065 | 954 | 5,000,000 |
| Maturity | 7,508,583 | 1,674 | 563 | 5,000,000 |
| Alice ReducedRelease | 9,136,353 | 3,296 | 1,837 | 5,000,000 |
| Retained Factory activation | 1,937,357 | 1,329 | 181 | 5,000,000 |
| Bob selected-rights ReducedChild | 9,959,278 | 5,797 | 3,622 | 5,000,000 |
| Successor opening | 14,618,192 | 2,065 | 954 | 5,000,000 |
| Successor fallback | 7,507,341 | 1,674 | 563 | 5,000,000 |

The VM fee fixture is 0.05 CKB and is not evidence of a native wallet debit. Native deployment transaction sizes and fees are reported separately above.

## Workflow comparison

Existing Factory MORPHFS rights updates are exact transaction-bound changes: members coordinate N-of-N authorization over the transaction body and State context, then an on-chain State transaction consumes the prior State and pays an external fee. Repeating this for every update adds a chain transaction and transaction fee per update.

The adjudication candidate keeps repeated N-of-N certificates off-chain until publication. Opening consumes the previous State; fallback, initial publication, higher correction and maturity each still require a State-only on-chain transaction and independent external fee. A correction reuses a previously collected higher certificate rather than requesting fresh participant signatures. This reduces routine update transactions if the parties remain in agreement, but it does not remove signing coordination or withholding risk. A certificate may be withheld; no fair exchange or unconditional latest-state guarantee exists. This checkpoint produced no native fee comparison between these workflows.

## Regression results

All suites were rerun from the exact checkpoint source on the Linux-native filesystem with pinned Rust 1.95.0:

```sh
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/wo-morph-pub-02}"
```

| Command | Result |
| --- | --- |
| cargo +1.95.0 fmt --all --check | PASS |
| cargo +1.95.0 test --locked -p morph-core --test wo_morph_06_model -- --nocapture | PASS, 9/9 |
| cargo +1.95.0 test --locked -p morph-script-common --lib -- --nocapture | PASS, 13/13 |
| cargo +1.95.0 test --locked -p morph-core --test contract_scripts -- --ignored --nocapture | PASS, 116/116 |

All four commands used the exported `CARGO_TARGET_DIR`. Exact outputs are preserved in evidence/regressions/. The RISC-V artifacts were built with make build-contracts on the same toolchain and are recorded by name and hash. The passing regressions qualify the source and VM paths, not native timing or reorganization.

## Reproducibility

scripts/native-deployment-control.sh reproduces the limited devnet operation: build pinned RISC-V ELFs, start a fresh node in an isolated network namespace, mine unique canonical blocks through the coinbase maturity window, consolidate mature operator funds, deploy the eight code cells and independently check their canonical transactions and live outputs.

This is a **partial node control harness**, not an acceptance harness for Factory adjudication. It does not construct participant Factory transactions, challenge transactions or competing Factory branches. The script passed bash -n and the companion verifier passed Python AST parsing. The checkpoint's observed native operation was run manually with the same steps, not by invoking this script end-to-end. See evidence/ for outputs from the observed run.

## Changed files and checkpoint result

The only executable source change is the ignored test helper in crates/morph-cli/src/devnet.rs. Report, ADR, the partial native control script and sanitized evidence are in this directory. No deployment or upstream publication occurred.

**WO-MORPH-08 result: PARTIAL.** Native code-cell deployment is qualified on the isolated CKB node. Arthur's requested adjudication lifecycle, authenticated Factory fees, consensus maturity, transaction replay resistance and controlled reorganization remain unqualified.
