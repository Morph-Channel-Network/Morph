# WO-MORPH-07 qualification evidence

**Checkpoint result: PARTIAL.** The phase-aware adjudication lifecycle and
Alice's reduced CKB withdrawal execute in CKB-VM. The full requested lifecycle
is not complete because Bob's post-adjudication child creation and terminal
full-materialisation rights mapping remain unqualified. This report is scoped
to this local research checkpoint only.

## Workspace and build environment

- Isolated checkout: `C:\Users\timot\.codex-plus\worktrees\wo-morph-07\Morph`
- Branch base/fallback: `4bc7d5287df6fc0aeb0751b7d97fa6b1e64a2164`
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
| `make build-contracts` | PASS; pinned RISC-V release ELFs built. |
| `cargo +1.95.0 fmt --all --check` | PASS. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 check --locked -p morph-core --test contract_scripts` | PASS. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test wo_morph_06_model -- --test-threads=1` | PASS, 9/9. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-script-common --lib -- --test-threads=1` | PASS, 13/13. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts -- --ignored --test-threads=1` | PASS, 115/115. |
| `WO_MORPH_07_FIXTURES=/home/timot/wo-morph-07-src/findings/WO-MORPH-07/transaction-fixtures.json CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts factory_adjudication_vm_accepts_open_fallback_certificate_correction_and_maturity -- --ignored --nocapture` | PASS, 1/1; generated 11 packed CKB transaction fixtures. |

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

## Lifecycle measurements

CKB uses `100,000,000` Shannons per CKB. Values below are from the passing
CKB-VM test; cycle counts are VM cycles, not production-node wall time.

| Operation | Cycles | Packed tx bytes | Witness 0 bytes | Frame bytes | Fee (Shannons) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Root funding fixture | 7,199,736 | 1,541 | 536 | — | Setup transaction; not an adjudication fee. |
| Initial activation | 233,441 | 1,107 | 181 | — | 10,000 |
| Epoch opening | 12,824,609 | 1,916 | 954 | 934 | 1,000,000 |
| Opening-allocation fallback | 5,816,179 | 1,525 | 563 | 543 | 1,000,000 |
| Sequence-1 certificate publication | 18,373,268 | 1,916 | 954 | 934 | 1,000,000 |
| Higher-state correction, sequence 2 | 18,354,264 | 1,916 | 954 | 934 | 1,000,000 |
| Maturity | 5,816,239 | 1,525 | 563 | 543 | 1,000,000 |
| Alice's 2,000 CKB ReducedRelease | 7,359,612 | 3,123 | 1,837 | — | 1,000,000 |
| Retained Factory activation | 236,149 | 1,180 | 181 | — | 1,000,000 |
| Successor epoch opening | 12,837,040 | 1,916 | 954 | 934 | 1,000,000 |
| Successor opening fallback | 5,816,179 | 1,525 | 563 | 543 | 1,000,000 |

Every adjudication fee is computed from actual test transaction input and
output capacities: an independent 100 CKB plain input returns 99.99 CKB in
change, paying 0.01 CKB. Test fee inputs use the test harness's AlwaysSuccess
lock; wallet signature authorization is not measured.

The old State data is 306 bytes. The explicit phase State is 379 bytes (+73).
With identical Factory State lock and Type scripts, measured occupied minimum
increases from 45.6 CKB to 52.9 CKB (+7.3 CKB). The State carrier remains
1,000 CKB (100,000,000,000 Shannons) through the adjudication transactions.

After Alice's withdrawal the retained Factory Vault output is
780,000,000,000 Shannons (7,800 CKB): 70,000,000,000 reserve and
710,000,000,000 business CKB. The new sparse rights root preserves Bob's
4,000 CKB and Charlie's 3,000 CKB entries; Alice remains in the three-member
roster with zero remaining claim. The second epoch is opened over this actual
retained State and Vault OutPoint, and its opening fallback succeeds without
participant signatures.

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

[`transaction-fixtures.json`](transaction-fixtures.json) contains 11 complete
packed transaction hex fixtures and raw transaction hashes: root funding,
activation, epoch opening, fallback, sequence-1 publication, sequence-2
correction, maturity, Alice's ReducedRelease, retained activation, successor
opening and successor fallback. They are deterministic research artifacts
using fixed test-only keys and Context cells; they are not production-wallet
signatures or broadcastable transactions.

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

The test currently stops after Alice's reduced withdrawal, retained Factory
activation, and successor opening fallback. It does not execute Bob's child
materialisation from the selected 4,000 CKB claim. It also does not yet provide
phase-aware adversarial VM transactions for every legacy route, especially
ReducedRights, ReducedDeposit, FullCustody and terminal MORPHFM. The retained
MORPHFM path now preserves a phase-versioned selected rights root, but a
terminal materialisation that consumes the Factory still needs a complete
rights-to-payout/child mapping. Relative maturity is not node-tested.
