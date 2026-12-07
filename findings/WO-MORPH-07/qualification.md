# WO-MORPH-07 qualification evidence

**WO-MORPH-07C bounded result: PASS.** Correctly authorized phase transitions,
permissionless fallback/publication/maturity, independent withdrawal, child
materialisation, retained Factory activation and successor-epoch fallback pass
in CKB-VM. Otherwise-valid signed candidates exercise all applicable Factory
witness routes in OPEN and CHALLENGING, with positive controls in RESOLVED.
Terminal MORPHFM remains a separate exact-transaction N-of-N cooperative
redistribution path; permissionless settlement against selected rights is
unsupported. **WO-MORPH-07 overall remains a prototype checkpoint** pending
real-node timing/reorganization qualification and PM authorization. No
production deployment is authorized.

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
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test wo_morph_06_model -- --nocapture` | PASS, 9/9. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-script-common --lib -- --nocapture` | PASS, 13/13. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts -- --ignored --nocapture` | Historical WO-MORPH-07B result: PASS, 115/115. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts -- --ignored` | Final WO-MORPH-07C result: PASS, 116/116, including both adjudication VM tests. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts factory_adjudication_vm_ -- --ignored --nocapture --test-threads=1` | PASS, 2/2: lifecycle and phase-gated terminal MORPHFM. |
| `cargo +1.95.0 fmt --all --check` | PASS after final source changes. |
| `WO_MORPH_07_FIXTURES=/mnt/c/Users/timot/.codex-plus/worktrees/wo-morph-07/Morph/findings/WO-MORPH-07/transaction-fixtures-07b.json CARGO_TARGET_DIR=/home/timot/wo-morph-07-target-tests cargo +1.95.0 test --locked -p morph-core --test contract_scripts factory_adjudication_vm_accepts_open_fallback_certificate_correction_and_maturity -- --ignored --nocapture` | PASS, 1/1; generated 13 packed CKB transactions. |

Exact captured stdout/stderr for the historical 07B run remains in [`test-output-07b`](test-output-07b/). Final 07C test output and focused VM metrics are in [`test-output-07c`](test-output-07c/); trailing whitespace and blank EOF lines are normalized for review.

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
withdrawal/child and terminal MORPHFM fixtures authenticate their fee wallet;
the terminal transaction separately funds its child carrier and leaves the
Factory carrier refunded. Unauthorized fee signature, change amount/lock
diversion, zero-fee adjudication, State-carrier diversion, and Vault input
attempts are rejected. This qualifies test-wallet lock execution and
conservation, not production-node fee policy or relay.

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

## WO-MORPH-07C final bounded qualification

### Phase-gate results

| Witness path | OPEN | CHALLENGING | RESOLVED control |
| --- | --- | --- | --- |
| MORPHFS metadata UPDATE | Fresh N-of-N signatures, exact transaction | Fresh N-of-N signatures, exact transaction | Unchanged-root update passes |
| MORPHFS ACTIVATE | Bound-State attempt rejected | Bound-State attempt rejected | Initial and retained-Vault activation pass |
| MORPHFR ReducedRelease | Alice signature, compact proofs and fee; rejected | Alice signature, compact proofs and fee; rejected | Alice withdraws 2,000 CKB |
| MORPHFR ReducedRights | Signed valid proof and fee; rejected | Signed valid proof and fee; rejected | Positive rights-only control passes |
| MORPHFR ReducedDeposit | Backed external deposit and signature; rejected | Backed external deposit and signature; rejected | Positive deposit control passes |
| MORPHFR FullCustody | Full N-of-N candidate rejected | Full N-of-N candidate rejected | Full N-of-N cooperative control passes |
| MORPHFR ReducedChild | Bob proof, child package, recovery auth and fee; rejected | Same valid child candidate rejected | Bob creates a 500 CKB child; private recovery passes |
| MORPHFM terminal materialisation | Fresh N-of-N exact-body candidate rejected | Fresh N-of-N exact-body candidate rejected | Full terminal candidate passes; incomplete Charlie signature rejected |

The reduced child candidates contain the actual Factory Vault inputs and child
State/Vault outputs. The passing RESOLVED controls execute the Factory Type,
Vault lock and child-origin validation paths. OPEN/CHALLENGING attempts reject
at the phase gate; this report does not claim independent per-script error
ordering beyond the observed transaction-level CKB-VM rejection.

The terminal test also verifies that a prior RESOLVED exact-transaction witness
fails when replayed against OPEN, and that a valid signed off-chain certificate
cannot parse as a MORPHFM witness. All three Factory participants must sign the
terminal intent. A transaction with Charlie's signature absent/zero is rejected
by the VM. Thus no member can be forced into terminal cooperative
redistribution through another member's signatures. Cooperative N-of-N payout
choices are not checked against selected rights; **permissionless terminal
settlement against those rights is unsupported and not implemented**. No
counterexample to the requested cooperative authorization guarantee was
observed.

### Test and resource results

- Pinned Rust `1.95.0`; formatting check passes.
- Host-model tests: 9/9; shared script-library tests: 13/13.
- Complete ignored contract regression suite: 116/116; the two adjudication VM
  tests are `factory_adjudication_vm_accepts_open_fallback_certificate_correction_and_maturity`
  and `factory_adjudication_vm_phase_gates_cooperative_terminal_materialisation`.
- Focused adjudication VM filter `factory_adjudication_vm_`: 2/2.
- A passing resolved terminal MORPHFM measured 9,854,439 cycles, 3,578 packed
  transaction bytes, 2,172 witness bytes, 2,152 MORPHFM frame bytes and a
  5,000,000-Shannon fee. The output-0 carrier refund remains 100,000,000,000
  Shannons; child State carrier is externally funded. Exact run metrics are in
  `test-output-07c/adjudication-vm.txt`.
- Existing State capacity measurements remain 456 CKB for the 306-byte State
  and 529 CKB for the 379-byte versioned State. This checkpoint changes test
  coverage and documentation only; no contract ELF or production source was
  changed.

### Remaining limitations

- No permissionless terminal settlement against the selected rights root is
  implemented. Terminal MORPHFM remains unanimous cooperative redistribution.
- Relative-block timing, mempool races, reorganization and canonical node
  behavior require WO-MORPH-08 and PM authorization.
- A higher certificate can be withheld after signers exchange signatures.
  Durable signer reservations are a host-model property; no fair-exchange or
  unconditional latest-state guarantee is claimed.
- Membership remains fixed at three and the asset is native CKB. Threshold
  signing, membership changes and virtual channels remain out of scope.
- No push, PR update or upstream publication occurred.
