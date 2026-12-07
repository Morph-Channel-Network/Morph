# WO-MORPH-07 qualification evidence

**WO-MORPH-07B result: PARTIAL.** The adjudication lifecycle now continues
through Alice's selected-right withdrawal, Bob's selected-right child creation,
retained Factory reactivation, and a second explicitly authorized epoch. The
actual ReducedChild transaction and existing child private-exit recovery path
execute in CKB-VM. The checkpoint remains partial because phase-gate adversarial
coverage is incomplete for every witness route and terminal MORPHFM still has
no selected-rights-to-payout mapping. The N-of-N cooperative redistribution
route is distinct in its authorization strength and is not adjudicated-rights
settlement. No node timing or reorganization claim is made.

## Workspace and build environment

- Isolated checkout: `C:\Users\timot\.codex-plus\worktrees\wo-morph-07\Morph`
- Protected WO-MORPH-07 fallback: `497adcb67a8806d0c1520ef82a8dcded45dfdec7`
- Branch: `research/wo-morph-07`
- Linux build mirror: `/home/timot/wo-morph-07-src` on ext4 (`/dev/sdd`)
- Toolchain: Rust `1.95.0 (59807616e 2026-04-14)`
- Build and test target: `/home/timot/wo-morph-07-target-tests` for host tests;
  repository `target/riscv64imac-unknown-none-elf/release` for contract ELFs.
- Cargo lockfile and pinned dependencies were preserved.
- Active CKB, Fiber and Twillby processes were inventoried and left running.

## Commands and results

| Command | Observed result |
| --- | --- |
| `cargo +1.95.0 fmt --all --check` | PASS after the final measurement change. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test wo_morph_06_model -- --nocapture` | PASS, 9/9. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-script-common --lib -- --nocapture` | PASS, 13/13. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts -- --ignored --nocapture` | PASS, 115/115 after the final lifecycle and capacity changes. |
| `WO_MORPH_07_FIXTURES=/mnt/c/Users/timot/.codex-plus/worktrees/wo-morph-07/Morph/findings/WO-MORPH-07/transaction-fixtures-07b.json CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts factory_adjudication_vm_accepts_open_fallback_certificate_correction_and_maturity -- --ignored --nocapture` | PASS, 1/1; generated 13 packed CKB transactions. |

Exact captured stdout/stderr is preserved in [`test-output-07b`](test-output-07b/): nine model results, 13 shared-library results, all 115 contract regression results, and the extended lifecycle measurements.

The nine preserved WO-06C model tests passed individually:

1. `authorization::opening_requires_ordered_n_of_n_and_signer_reservations_survive_restart`
2. `backing::fully_signed_excessive_allocation_is_rejected_by_backing_and_failures_are_atomic`
3. `custody_context::successor_epoch_inherits_post_withdrawal_child_custody_and_deposit_updates_outpoints`
4. `fallback::funding_and_every_open_epoch_have_permissionless_authenticated_fallback`
5. `lifecycle::correction_height_and_maturity_revision_overflows_are_atomic`
6. `lifecycle::lifecycle_accepts_sequence_one_and_restarts_maturity_on_higher_correction`
7. `proofs::compact_proofs_prove_exact_leaf_membership_and_stale_or_tampered_proofs_fail`
8. `recovery::rejected_overflow_transitions_leave_canonical_state_unchanged`
9. `recovery::withheld_certificates_incomplete_child_receipts_and_controlled_rollback_are_explicit`

The VM test uses real packed transactions and the built Type, State, and Vault
ELFs. Its observed adversaries include valid signatures for a wrong deployment,
valid ECDSA signatures with a wrong Factory member identity, an invalid
signature, a fully signed excessive allocation rejected by backing, a wrong
challenge-policy preimage, equal sequence, a valid old-epoch certificate
replayed into the successor, a conflicting epoch context, premature relative
`since`, a fully signed metadata update and ReducedRelease attempted in OPEN,
zero-fee adjudication, carrier diversion, Vault consumption during adjudication,
and a correctly N-of-N-signed RESOLVED metadata update that tries to replace
the selected root without opening a successor epoch. Both relative and
absolute `since` encodings are checked on the maturity path.

## WO-MORPH-07B lifecycle and resource measurements

CKB capacity uses 100,000,000 Shannons per CKB and one CKB per occupied byte.
The measurement asserts both `CellOutput::occupied_capacity` and the direct
formula `8 + lock(32 + hash-type byte + args) + Type(32 + hash-type byte + args)
+ data bytes`, using the actual packed State output Scripts and data. The
previous `52.9 CKB` label was a unit-conversion error: 52,900,000,000 Shannons
is **529 CKB**. The old 306-byte State is **456 CKB**; the 379-byte versioned
State is **529 CKB**, a 73 CKB increase. The packed CellOutput is 206 bytes;
its occupied-capacity calculation counts the CKB-defined Script payloads, not
Molecule table/offset overhead. The existing 1,000 CKB State carrier exceeds
the versioned State minimum by 471 CKB.

The passing lifecycle records a real standard CKB secp256k1-blake160 SighashAll
fee wallet input, deployed pinned system lock/data scripts, a recoverable
signature checked against the wallet key, and change returned to that same
wallet. State-only adjudication transitions spend an independent 1,000 CKB
fee cell, return 999.95 CKB, and pay 0.05 CKB (5,000,000 Shannons). Reduced
withdrawal/child fixtures likewise authenticate their fee wallet; the child
transaction separately funds its child carrier. Unauthorized fee signature,
change amount/lock diversion, zero-fee adjudication, State-carrier diversion,
and Vault input attempts are rejected. This qualifies the test fixture's lock
authorization and conservation, not wallet operation on a production node.

Observed final CKB-VM lifecycle metrics (cycle counts vary slightly between
runs due to test setup; the exact passing run is recorded in the test log):

| Operation | Cycles | Packed tx bytes | Witness 0 bytes | Frame bytes | Fee (Shannons) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Initial activation | 233,441 | 1,107 | 181 | — | 10,000 |
| Epoch opening | 14,495,612 | 2,065 | 954 | 934 | 5,000,000 |
| Opening-allocation fallback | 7,534,066 | 1,674 | 563 | 543 | 5,000,000 |
| Sequence-1 certificate publication | 20,163,144 | 2,065 | 954 | 934 | 5,000,000 |
| Higher-state correction, sequence 2 | 20,100,836 | 2,065 | 954 | 934 | 5,000,000 |
| Maturity | 7,502,193 | 1,674 | 563 | 543 | 5,000,000 |
| Alice's 2,000 CKB ReducedRelease | 9,061,773 | 3,296 | 1,837 | — | 5,000,000 |
| Retained Factory activation after Alice | 1,947,295 | 1,329 | 181 | — | 5,000,000 |
| Bob's selected-rights ReducedChild | 9,945,278 | 5,797 | 3,622 | 3,602 | 5,000,000 |
| Retained Factory activation after Bob | 1,956,037 | 1,329 | 181 | — | 5,000,000 |
| Successor epoch opening | 14,616,467 | 2,065 | 954 | 934 | 5,000,000 |
| Successor opening fallback | 7,499,866 | 1,674 | 563 | 543 | 5,000,000 |

After Alice's withdrawal, the retained Vault set is 7,800 CKB: 700 CKB reserve
and 7,100 CKB business value. The selected root records Alice at zero, Bob at
4,000 CKB and Charlie at 3,000 CKB. Bob's actual ReducedChild transaction
materialises a 500 CKB child package from Bob's entitlement, leaving the
retained Factory with 7,300 CKB (300 CKB reserve and 7,000 CKB business value).
Bob's remaining claim is 3,500 CKB; Charlie remains at 3,000 CKB. Alice remains
in the fixed roster. The retained Factory is activated against the actual
post-child Vault OutPoint and its next epoch is opened by all current roster
members; the new epoch's permissionless fallback executes without signatures.

The child transaction is verified by the existing ReducedChild wire/runtime
path, including child funding, child participant/recovery authorization,
private-exit delivery requirements, and the existing child activation and
private-exit settlement helper. This proves the local CKB-VM fixture composes
adjudicated rights with Morph's existing child recovery mechanism. It does not
establish real-node timing, relay, or reorganization behavior.

## Baseline Factory cost comparison

These observed baselines use the existing multi-Vault Factory implementation,
not PR #66:

| Existing Factory operation | Cycles | Packed tx bytes |
| --- | ---: | ---: |
| Root activation and one-child materialisation, 2 assets / 2 participants | 6,115,042 | Not printed by this test. |
| Root activation and one-child materialisation, 8 assets / 3 participants | 11,168,500 | Not printed by this test. |
| Maximum root materialisation, 8 assets / 4 children / 16 participants | 48,389,147 | Printed by test; transaction size not included here. |
| Existing one-member ReducedRelease | 11,506,161 | 4,022 |
| Existing ReducedChild | 12,523,168 | 6,962 |

The one-native-asset adjudication fixture is bounded at 1,525–1,916 bytes for
State-only transitions and 5.8–18.5 million cycles depending on signature and
proof work. These geometries are not an apples-to-apples replacement for the
existing multi-asset maximum profiles.

## Transaction fixtures

[`transaction-fixtures-07b.json`](transaction-fixtures-07b.json) contains 13
complete packed transaction hex fixtures and raw transaction hashes, including
Bob's selected-rights ReducedChild transaction and post-child Factory
activation. They are deterministic research artifacts using fixed test-only
keys and Context cells; they are not production-wallet transactions or
broadcastable transactions. The earlier [`transaction-fixtures.json`](transaction-fixtures.json)
remains preserved as WO-MORPH-07 evidence.

## Contract ELF hashes and sizes

SHA-256 hashes are from the successful pinned `make build-contracts` output.

| ELF | Bytes | SHA-256 |
| --- | ---: | --- |
| `morph-batch-lock` | 51,072 | `6561e92560767f33bd6c273f142c255a48efde171504df5864571fba2929260c` |
| `morph-devnet-xudt` | 13,584 | `6dfce05c6e5d355778f316de2d656b1399eb702b3d147e88ff8d32c50c9725b4` |
| `morph-factory-type` | 262,696 | `3b032fd46747ce868cf98e65e11efa48bc1148d0558f0e1d9d3a8153c1e04ae7` |
| `morph-factory-vault-lock` | 106,320 | `46cbe67b589b7158f712acae456ca556421f08b26545e4a695f55c9ab16670b` |
| `morph-sponsor-lock` | 16,592 | `09553dc7147c2d4425af229bd1a65ce09ace5a4fdfac3c1eeb87ebbfa5074d54` |
| `morph-state-lock` | 12,960 | `543522adf198697281aec7a748e4554a971f8d4d955a0c2101624ddbd93951ed` |
| `morph-state-type` | 200,912 | `dfc4c909893747481c31dec8a764bea06a0c4c108a61742127b720ccabdbc49f` |
| `morph-vault-lock` | 101,040 | `1af2325880134f035f0b7dafb8fcba7423bdcf621146f39154fcae83c4757894` |

## Remaining qualification work

- Phase-bypass VM evidence currently verifies a fully signed MORPHFS metadata
  update and an Alice ReducedRelease during OPEN. Runtime inspection enumerates
  and phase-gates ReducedRights, ReducedDeposit, FullCustody, ReducedChild,
  terminal MORPHFM, retained Factory activation, Vault-lock dispatch, and child
  origin. Correctly signed, otherwise-valid forbidden-phase VM transactions
  and permitted-phase positive controls are not yet present for every route.
- Terminal MORPHFM does not bind each terminal payout or child allocation to a
  selected rights record. The existing all-participant materialisation
  signature authorizes its exact transaction against the consumed resolved
  State OutPoint. That is a separate N-of-N cooperative redistribution path;
  it is not a selected-rights settlement proof. No claim is made that omitted
  or inconsistent terminal payouts are rejected as selected-right violations.
  Adjudicated-right terminal settlement needs an explicit owner-to-payout
  destination binding or must remain unavailable.
- The corrected Model and VM tests exercise actual wallet locks in CKB-VM, but
  node-level fee policy, relative-block acceptance timing, reorganization and
  mempool races are outside this checkpoint.
- A higher certificate can be withheld after signers exchange signatures.
  Durable signer non-equivocation reservations are a host-model property here,
  not an on-chain fair-exchange guarantee. No unconditional latest-state
  guarantee is claimed.
- Membership is fixed at three and the asset is native CKB. There is no
  threshold signing, membership change, virtual channel, or production
  deployment in this prototype.
