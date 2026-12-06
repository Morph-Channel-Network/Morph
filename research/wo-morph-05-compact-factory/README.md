# Compact atomic Factory settlement research

This is an additive research package for [Morph issue #65](https://github.com/Morph-Channel-Network/Morph/issues/65). It evaluates a dedicated off-chain Factory settlement path and the compact State format qualified in WO-MORPH-05. It does **not** completely solve issue #65 or change Morph's production contracts.

## Finding

For a fixed two-participant Factory holding one native CKB Vault, an N-of-N signed allocation certificate can authorize successive off-chain updates. Publishing an older valid certificate and later replacing it with a higher-numbered certificate lets consensus enforce a relative-block challenge delay before permissionless atomic settlement.

Atomic settlement pays every participant in one transaction and returns the State carrier. It does not offer independent incremental claims. The qualified compact State retains the complete signed certificate and both complete payout Scripts. This avoids a separate source for reconstructing payout Scripts and reduces the previously funded State carrier from 1,200 to 766 CKB.

The result is a bounded experimental lifecycle, not a general Factory mode. The evidence demonstrates behavior under the tested two-node chain and controlled forks. It does not prove universal reorganization safety or unconditional enforcement of an allocation whose certificate was withheld.

## Scope and limitations

- Fixed membership of two participants; one plain native-CKB Vault; no token, child-channel, dynamic-membership, migration, or independent-claim support.
- Atomic settlement requires all participant payouts to be executable together. Research fixtures use the AlwaysSuccess payout lock; they do not establish compatibility with arbitrary production payout locks.
- A higher certificate only helps if it is complete, retained, available to a participant or watcher, valid, and confirmed before conflicting settlement consumes the State Cell. A participant can withhold its signature; a coordinator can withhold a completed certificate.
- Publication, correction, and settlement require separately authenticated fee inputs. If an external fee provider is unavailable, those transactions cannot proceed. The fixture's 200 CKB fee cells are generous; measured paid fees were transaction bytes plus 1,000 shannons.
- Two isolated local CKB nodes qualified the tested correction and settlement reorganization paths. This is controlled fork evidence, not a universal guarantee across network partitions, consensus upgrades, or arbitrary rollback histories.
- No legacy migration, child-channel integration, production readiness, or independent security audit is claimed.

## Compact State

The candidate State data is 628 bytes and occupies 766 CKB. It keeps the two ordered participant records, both full payout Scripts, the bound Vault outpoint, the allocation, and the complete signed certificate. The implementation reconstructs deployment and Factory context from authenticated script identity and immutable arguments. The 482-byte proposal from WO04B was not adopted because deleting full payout Scripts would create an additional recovery-data dependency.

The prior 911-byte State occupied 1,049 CKB. In the qualified transaction fixtures, the original State carrier held 1,200 CKB, while the compact candidate was funded at its measured 766 CKB occupied minimum. State plus the fixed 400 CKB Vault therefore fell from 1,600 to 1,166 CKB, a 434 CKB capital reduction. Usable Vault backing remained 400 CKB.

## Revisions and artifact identities

- Morph source revision: 312439a90d0f6f3460d304d5b6d835d03a082ce5.
- Rust and Cargo: 1.95.0. Contract target: riscv64imac-unknown-none-elf. The Morph Cargo.lock SHA256 is recorded in evidence/dependencies.json; the locked vendor tree is part of the baseline checkout.
- CKB node: v0.210.0, SHA256 a6424a34b2adba5011d3ec1d49569c5effacb54b8dcf97cbb99c0c5800300bf0.
- Candidate State ELF SHA256: 8577f146747a73c205936e1d6dc3ae5226a25860646a903eebcea49dcbb6dba3; CKB data hash 0x7147e417d5ce64a1e918440c8c502e2ed78c3773ae7a1f0af85df96572f6d071.
- Candidate Vault ELF SHA256: 693bf12eaa110847d375a696d7eaab14cfee536a39977b784914a8dd018a4588; CKB data hash 0x03dfa7f18e66b386d5a79394e6bfaade5f03185caa75c31035371886a2c71ff9.
- Candidate Fee Lock ELF SHA256: 00b8ca02a740183bd575f67e88944d658ed597d196fea4b2c113a8a9999e9b13; CKB data hash 0x88d92161c1aaf5ca792b0939914acaf5e96f9eb13556565b3edef5d094c6a8f5.

The three candidate contract sources are unchanged from the qualified WO05 candidate. The research test and node harness use OS-generated ephemeral signing keys; no private keys are part of this package. Hashes are also in evidence/artifact-hashes.json.

## Verification

**Publication harness status:** The experimental candidate passed the original WO-MORPH-05 CKB-VM and controlled local real-node qualifications summarized below. The adapted publication harness in this package has not been independently compiled or rerun, so the reproduction commands below are not independently verified end to end. A focused compile attempt did not produce a completed build result. The recorded qualification is prior evidence for the candidate, not a fresh run of these packaged scripts.

The isolated CKB-VM workload passed 7 tests. It used Morph's hashing, participant-commitment, signature, capacity, and relative-block primitives. The linked testtool lifecycle covered authenticated creation and activation, initial recovery without new participant signatures, three signed allocation states, older-state publication and higher correction, settlement, payout capacity boundaries, and malformed, replayed, altered, missing-authority, and incompatible-witness cases.

The local CKB v0.210.0 lifecycle committed code deployment, root funding, activation, older-state publication, correction to state 3, and atomic settlement. It also demonstrated initial recovery without fresh participant signatures, premature settlement rejection, a spent-input stale-settlement rejection, duplicate-spend rejection, and rejection when fees were diverted from participant payouts.

Two isolated-node fork scenarios exercised actual chain selection and reorganization. One orphaned a confirmed correction and restored State/Vault; persisted correction evidence was resubmitted after observer restart, confirmed, and restarted the challenge delay. The other orphaned a confirmed settlement, restored custody, replayed the same settlement on the adopted branch, and rejected a later duplicate spend. This does not protect a newer unpublished or unconfirmed certificate from an older settlement that becomes canonical first.

The detailed selected results are in evidence/measurements.json, evidence/adversarial-results.json, and evidence/provenance.json. Full raw WO05 logs and chain data remain in the local research workspace and are intentionally not copied here.

### Resource comparison

| Transition | Baseline bytes / cycles / fee (shannons) | Compact bytes / cycles / fee (shannons) |
|---|---:|---:|
| Contract deployment | 248,505 / 1,646,498 / 249,505 | 244,945 / 1,632,507 / 245,945 |
| Root funding | 1,638 / 7,152,759 / 2,638 | 1,355 / 7,267,986 / 2,355 |
| Vault activation | 1,659 / 16,533,357 / 2,659 | 1,376 / 16,711,996 / 2,376 |
| Older certificate publication | 1,622 / 11,916,927 / 2,622 | 1,339 / 12,015,393 / 2,339 |
| State-3 correction | 1,622 / 11,977,106 / 2,622 | 1,339 / 11,989,155 / 2,339 |
| Initial recovery | 949 / 7,201,919 / 1,949 | 949 / 7,280,107 / 1,949 |
| Mature atomic settlement | 949 / 7,244,601 / 1,949 | 949 / 7,278,216 / 1,949 |

Cycle counts vary with signatures. Fees are the actual fixture fees, calculated at transaction size plus 1,000 shannons; they are not a fee-market recommendation. The 200 CKB Fee Lock cells are fixture funding, not measured fee requirements.

## Reproduction

Run the commands from a clean checkout at the revision above, with the repository's locked dependencies and vendored sources available. Required tooling:

- Linux or WSL with Bash, Rust/Cargo 1.95.0, the RISC-V target, Python 3.11+, iproute2, unshare, curl, and sha256sum.
- A local CKB v0.210.0 binary matching the SHA256 above.
- A fresh local development chain and one controlled, live secp256k1 funding cell large enough to cover all code-deployment, root, and fee outputs, plus its matching private key and the local secp data dep-group outpoint. The harness checks funding capacity before submission. These are local test inputs; do not put secrets in files or this package.
- For fork reproduction, user/network-namespace support sufficient to isolate the node processes and apply loopback P2P filters. The scripts fail closed if the network namespace has another interface, a route, or external connectivity.

Build and execute the targeted VM test:

~~~bash
bash research/wo-morph-05-compact-factory/scripts/reproduce-vm.sh \
  "$PWD/research/wo-morph-05-compact-factory/.local/vm"
~~~

The runner creates a temporary workspace containing only the experimental contracts, the targeted Morph core test, and shared primitives. It uses the baseline Cargo.lock, Morph's vendored sources, locked registry checksums, and a temporary compatibility patch. Cargo may fetch locked crates that are not included in the vendor tree or local cache. The runner checks the built ELF SHA256 and CKB data hashes against evidence/artifact-hashes.json and does not edit production sources.

Build the portable node harness and initialize a new local dev chain:

~~~bash
bash research/wo-morph-05-compact-factory/scripts/build-node-harness.sh
"$WO05_CKB_BIN" init -C "$WO05_CKB_DATA_DIR" --chain dev
~~~

Export WO05_CKB_BIN, WO05_CKB_DATA_DIR, WO05_ARTIFACT_DIR (the VM runner's binaries directory), and a new WO05_RUN_DIR. Export WO05_FUNDING_TX_HASH, WO05_FUNDING_INDEX, and WO05_SECP_DEP_GROUP_TX_HASH with the local test-chain outpoints. Supply WO05_FUNDING_SECRET from a local secret manager or a non-echoing prompt; never save it in the repository. The harness verifies the funding cell is live and node validation verifies its lock signature. WO05_SECP_DEP_GROUP_INDEX defaults to 0.

The canonical run verifies network isolation before starting CKB and writes raw RPC, node, transaction, genesis, and isolation evidence only under WO05_RUN_DIR:

~~~bash
unshare --user --map-root-user --net --fork \
  bash research/wo-morph-05-compact-factory/scripts/run-real-node.sh
~~~

After that run, the optional two-node fork qualification uses the same isolated CKB binary and the generated signed transaction evidence. Use a new WO05_RUN_DIR for each complete reproduction:

~~~bash
unshare --user --map-root-user --net --fork \
  bash research/wo-morph-05-compact-factory/scripts/reproduce-forks.sh
~~~

Previously recorded qualification results: 7 passing VM tests; State bytes/capacity of 628/766 CKB; successful funded lifecycle and both controlled fork recovery cases; actual node rejections for premature settlement and duplicate custody spends. These are the original candidate's recorded results, not independently reproduced results from the adapted publication harness. Fresh transaction hashes and signature-dependent cycles will differ.

## Package map

- contracts/: experimental State Type, Vault Lock, Fee Lock, and the small additive shared-primitives patch.
- tests/: targeted linked CKB-VM lifecycle and adversarial tests.
- node-harness/: actual local CKB transaction builder and RPC runner.
- scripts/: VM, CKB, isolation, and controlled fork runners.
- evidence/: selected machine-readable results, artifact identities, and source-log digests.
- DECISION.md: architecture decision record.
- PR.md: proposed upstream title and description.
