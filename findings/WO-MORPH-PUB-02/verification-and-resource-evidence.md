# Verification and resource evidence

## Exact-candidate checks

The checks below were rerun on local branch `research/wo-morph-pub-02`. The production/test source code is the qualified checkpoint `7ed86fce71d9eff406d0d0844b8753f0eb02fc23`; changes after that checkpoint in this publication candidate only normalize historical evidence paths, remove duplicate patch artifacts, and add research review documents.

| Check | Result | Scope |
| --- | --- | --- |
| `cargo +1.95.0-x86_64-unknown-linux-gnu fmt --all --check` | PASS | Formatting of exact candidate source. |
| `cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline -p morph-core --test wo_morph_06_model -- --nocapture` | PASS, 9/9 | Bounded host model, not CKB execution. |
| `cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline -p morph-script-common --lib -- --nocapture` | PASS, 13/13 | Shared library unit tests. |
| `cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline -p morph-core --test contract_scripts -- --ignored --nocapture` | PASS, 116/116 | CKB-VM/TestTool contract script regressions. Four helper functions produced non-fatal dead-code warnings. |
| `cargo +1.95.0-x86_64-unknown-linux-gnu test --locked --offline --features devnet -p morph-cli devnet::wo_morph_08c::tests -- --nocapture` | PASS, 4/4 | Runner request binding, supplied authorization-file checks, RPC loopback restriction, and missing/spent cell rejection. The auth-file test does not prove an authentic reviewer; see audit. |
| `python findings/WO-MORPH-08C/qualify_producer.py --toolchain 1.95.0-x86_64-unknown-linux-gnu --out-dir target/wo-morph-pub-02-producer-gate` | PASS | 14 transactions; deterministic reconstruction; changed-OutPoint descendant rebuild; duplicate, missing, funding-mismatch and deployment-ELF-mismatch rejection. Output bundle SHA-256: `9110ea3cebebb1372f2f50d565f963285e32c3d9bb6bcccf5dcf61a074eef81f`. Negative cases intentionally print panic diagnostics and return the expected nonzero result to the harness. |
| `python -m unittest findings/WO-MORPH-08B/test_producer_preflight.py -v` | PASS, 7/7 | Read-only preflight behavior, lifecycle ordering, rejection of public/unapproved RPC, and current envelope blockers. This is an earlier read-only preflight checkpoint, not native execution. |

All checks above completed with exit code 0. The CKB-VM regression suite is the final 116-test set; the earlier WO-MORPH-07B 115-test result is historical and not added to it. TestTool fixtures remain synthetic.

The signer-sequence journal behavior in the 9-test deterministic host model is a model assumption exercised by tests; production signer-journal integration, durable storage, key management and deployment are not implemented or qualified. Native admission records raw transaction hashes (which exclude witnesses) alongside capacity and deployment identity fields, and the runner verifies predicted lifecycle evolution through its cell ledger plus RPC liveness checks. That runner path is not independent CKB-VM execution and does not independently bind or verify complete signed witness bytes.

The candidate also changes Factory metadata-only `update_number` validation from strictly increasing to exactly one-step progression (`new == old + 1`, with checked overflow). This source behavior change is separate from the off-chain signer-journal model and is included in the publication diff.

## State, carrier and VM transaction measurements

The WO-MORPH-08 regression record contains per-operation output from the pinned TestTool/CKB-VM run. The phase-versioned State data is **379 bytes** and its occupied-capacity floor is **52,900,000,000 shannons = 529 CKB**. The sampled lifecycle carried **1,000 CKB** in the State cell, leaving **471 CKB** above the occupied floor. The earlier 306-byte State has a 456 CKB floor. Packed CellOutput size was 206 bytes; that value is not its occupied capacity.

| VM operation | Cycles | Packed tx bytes | State data bytes | Fee fixture |
| --- | ---: | ---: | ---: | ---: |
| Epoch opening | 14,618,192 | 2,065 | 379 | 5,000,000 shannons |
| Opening fallback | 7,514,806 | 1,674 | 379 | 5,000,000 shannons |
| Certificate publication | 20,126,668 | 2,065 | 379 | 5,000,000 shannons |
| Higher-state correction | 20,089,550 | 2,065 | 379 | 5,000,000 shannons |
| Maturity | 7,508,583 | 1,674 | 379 | 5,000,000 shannons |
| Alice's 2,000 CKB ReducedRelease | 9,136,353 | 3,296 | 379 | 5,000,000 shannons |
| Retained Factory activation | 1,937,357 | 1,329 | 379 | 5,000,000 shannons |
| Bob's 500 CKB ReducedChild | 9,959,278 | 5,797 | 379 | 5,000,000 shannons |
| Successor epoch opening | 14,618,192 | 2,065 | 379 | 5,000,000 shannons |
| Successor fallback | 7,507,341 | 1,674 | 379 | 5,000,000 shannons |

These 0.05 CKB transition fees are fixture inputs authenticated by standard CKB SighashAll locks in CKB-VM, not native wallet debits or fee estimates. The root custody in this lifecycle is 10,800 CKB (9,000 CKB member entitlements + 800 CKB reserve + 1,000 CKB State carrier). After Alice's withdrawal, the retained Vault capacity is 7,800 CKB and State carrier remains 1,000 CKB. After Bob materialises a 500 CKB child, retained Vault capacity is 7,300 CKB and the same State carrier remains. Child carrier and transaction fee funding are separate.

## Historical native node measurements — code deployment only

The WO-MORPH-08 record observed eight candidate contract code deployments on isolated CKB v0.210.0 at RPC/P2P ports 28414/28415. The node genesis was `0x9ecdcb54fbcc491b5e4a603a13d4a46838f3e72cde04949c8e4ec79241207b2a`; the final recorded tip was height 145. Each deployment transaction paid 1 CKB and the eight deployments paid 8 CKB total. These are measured node deployment transaction sizes and fees:

| Contract cell | Tx bytes | Data bytes | Output capacity | Fee |
| --- | ---: | ---: | ---: | ---: |
| morph-state-lock | 13,420 | 12,960 | 13,021 CKB | 1 CKB |
| morph-state-type | 201,372 | 200,912 | 200,973 CKB | 1 CKB |
| morph-factory-type | 263,156 | 262,696 | 262,757 CKB | 1 CKB |
| morph-factory-vault-lock | 106,780 | 106,320 | 106,381 CKB | 1 CKB |
| morph-vault-lock | 101,500 | 101,040 | 101,101 CKB | 1 CKB |
| morph-batch-lock | 51,532 | 51,072 | 51,133 CKB | 1 CKB |
| morph-sponsor-lock | 17,052 | 16,592 | 16,653 CKB | 1 CKB |
| morph-devnet-xudt | 14,044 | 13,584 | 13,645 CKB | 1 CKB |

Morph's deployment command cycle figures were tool estimates, not node cycle measurements. No Factory State, rights, partial exit, child, challenge-boundary or Factory reorganization transaction was submitted in that run. This table must not be interpreted as native lifecycle evidence.

## Native-runner and admission status

The native runner and four runner unit tests exist; actual-node Factory lifecycle execution is **not complete**. The current local envelope expired 2026-12-04, requires two members, and caps custody at 10,000 CKB. The runner scenario requires three. The candidate manifest differs from the upstream manifest in three ELFs. The runner compares the scenario's 13,000.0001 CKB gross transaction-input peak with the custody cap. The existing policy metric is State carrier plus Vault capacity, so gross inputs are a separate funding-exposure measure. The runner's authorization JSON is not cryptographically authenticated. No actual native admission request or request hash is reported.

The prior isolated preparation record identifies the local `ckb_dev` genesis as `0xb46fdbbf9330e6b14b9e8fe9c929169834ad6c731bf2f8b49f4d6da7ff23250d` at `127.0.0.1:18114`. That node remains at height zero for this scenario: no Factory funding or deployment transaction was submitted, so there are no native lifecycle OutPoints. The exact request hash cannot yet be generated: the runner requires canonical live seed OutPoints, and the existing 15 funding cells and five candidate deployments are only template requirements until their setup transactions are separately approved and confirmed.

The deterministic producer template describes a three-member, plain-CKB, one-Vault scenario with 10,000 CKB Factory custody (9,000 CKB Vault plus a 1,000 CKB State carrier). It requires 15 wallet-locked funding cells totaling 27,000.0502 CKB, five candidate deployment cells totaling 684,133 CKB, and two additional immutable code dependencies. The 14 lifecycle transactions have a 0.6501 CKB template fee total; the maximum gross inputs of any one transaction are 13,000.0001 CKB. These are producer/template figures, not native observations. Setup transaction fees are not yet constructed or included. The known capacity requirement across funding and deployment cells is 711,133.0502 CKB before setup fees; adding the lifecycle template fees gives 711,133.7003 CKB before those setup fees. These totals describe required capacity, not net loss or maximum wallet exposure after change.

The separate candidate manifest hash is `cc4578b49ef95c21b6292c9ef0739a13068a802df525d13911ab53a8ef3df52b`; it was prepared for review and does not replace the upstream manifest. Candidate CKB data hashes differ from the pinned upstream release manifest as follows:

| Script | Upstream pinned CKB data hash | Candidate CKB data hash | Candidate ELF SHA-256 |
| --- | --- | --- | --- |
| `morph-state-type` | `0x3d493ceb14cb6418cb4678146650e5579a3b5f9e8c97467d62e07c2088635a4c` | `0xc4c22dcff3aca4bea0b97304ee2d412295064f05e64ae4bbc3392214dc881d1f` | `dfc4c909893747481c31dec8a764bea06a0c4c108a61742127b720ccabdbc49f` |
| `morph-factory-type` | `0x0b0dece998e254eb038714a7f8e2ec48279df35162a99b87ed91ebc24d09d1d9` | `0xbb3d5bdfee21a31afe4004d18a99e87c9fe530a744c492818e6f6b283e5d128f` | `3b032fd46747ce868cf98e65e11efa48bc1148d0558f0e1d9d3a8153c1e04ae7` |
| `morph-factory-vault-lock` | `0x8a5c4ebedce4429af6a72f0c83e8776519f305afec6afd853396b1533567a4ac` | `0x1ad28b40a468c7609e53243cb06a0c4e01a359e59bb5ab60b07bef94ad56b554` | `46cbe67b589b7158f712acae456ca556421f08b26545e4a695f55c59ab16670b` |

The current envelope's `PreproductionEnvelope::validate` explicitly fixes `factory.participant_count` at 2. Its 10,000 CKB cap is the custody limit. The custody accounting for this request is the Factory State carrier plus its complete Vault set; summing transaction inputs measures temporary funding inputs and can count the same value across lifecycle steps. The runner currently compares the maximum per-transaction gross input against the custody cap, so this request is rejected even though modeled Factory custody is exactly at the cap. Do not raise or bypass the cap to make the comparison pass. See [release-owner actions](release-owner-actions.md) for the consolidated review and approval gates.
