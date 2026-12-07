# WO-MORPH-06 — Non-terminal Factory adjudication

**Bounded model qualification: PASS (9/9 tests). WO-MORPH-06 remains PARTIAL.** The model passed on the pinned Rust 1.95.0 toolchain using a fresh target directory on Ubuntu ext4. The architecture remains a draft: no CKB-VM integration or production contract change is included.

## Contents

- `architecture-decision.md` — architecture decision draft, phases, authorization table, immutable fields, complete Factory witness dispatch inventory, updated resource estimate, model mapping, limitations, and outstanding CKB-VM work.
- `crates/morph-core/tests/wo_morph_06_model.rs` — test module entry point.
- `crates/morph-core/tests/support/wo_morph_06_model.rs` — bounded executable model using Morph's canonical sparse rights, compact proof verifier, Factory signature witness, root-funding signature verifier, custody commitments, and 306-byte header codec.
- `crates/morph-core/tests/wo_morph_06_model/` — focused lifecycle, authorization, fallback, proof, backing, custody-context, and recovery tests.

## Model scope

Three fixed members, one native CKB Vault, one exact `ReserveClaim` identity per member, complete ordered N-of-N certificates, independent external adjudication fee availability, and a retained occupied-capacity floor and State carrier. The initial allocation is 3,000 CKB per member; the signed sequence ends at 2,000 / 4,000 / 3,000 CKB. Alice's localized withdrawal and Bob's child materialisation update the Factory rights root and synthetic Vault OutPoint. A second epoch opens from this retained, reduced custody with the same fixed roster. Charlie's entitlement remains unchanged.

Canonical Factory revision, epoch identity, and epoch-local certificate sequence are separate. Canonical revision never resets. Epoch identity binds the consumed canonical State OutPoint and opening terms, including rights root and complete custody context, without a commitment to the transaction being built. The initial fallback epoch reuses the existing N-of-N root-funding authorization and opens with a fresh external fee; no second member signature is requested for adjudication. Every later `OPEN` phase has a permissionless fallback for its exact opening allocation after all members authorize that epoch.

The model checks complete rights data against Morph's sparse root, exact owner/asset/kind/namespace/order, checked backing arithmetic, compact proof contents and root membership, certificate signatures, touched-member authorization, child recovery signatures and delivery receipts, and atomic no-change behavior on rejected operations. Its deterministic OutPoint hashes model lineage and are not hashes of constructed CKB transactions. Fee availability is a model precondition, not transaction-level fee-cell authentication.

## Focused adversarial tests

There are nine test cases across seven modules:

- Lifecycle: sequence 1 from `OPEN` zero, premature withdrawal rejection, higher-state correction, older-certificate rejection, challenge restart, fresh fees, maturity and atomic height/revision overflow.
- Authorization: opening N-of-N witness verification, invalid signatures, wrong deployment/membership, durable signer reservation and same-sequence conflict in a reachable `CHALLENGING` state.
- Fallback: authenticated initial root funding, permissionless first-epoch fallback, and a later epoch fallback when no sequence-1 certificate was completed.
- Proofs: actual compact proof verification, tampered sibling, stale root, refreshed zero claim and replay rejection with new touched-member authority. After Alice exits, Bob's proof verifies against the current source root for child creation; the consumed proof fails against the reduced successor root, where a refreshed proof verifies Bob's remaining 3,000 CKB claim.
- Backing: authenticated excessive allocation rejected specifically by backing, wrong owner/kind/asset/namespace, missing right, noncanonical order, root mismatch and overflow.
- Custody context: updated Vault commitment/OutPoint after Alice's withdrawal and Bob's child creation; successor epoch binds actual reduced custody; old context, old certificate and old exact-State approval fail; revision remains monotonic; deposit rotates custody.
- Recovery: withheld final certificate and incomplete receipt delivery, controlled rollback with a fresh fee, and atomic overflow failures.

All nine cases below were observed passing. They validate the bounded host model only.

## Verification record

| Command / observation | Result |
|---|---|
| Post-restart WSL diagnostics | PASS: Ubuntu responsive; `/home` is ext4 on `/dev/sdd`, 896 GiB available and 1% inode use; about 14 GiB memory available. Previous Morph linker PIDs and Docker unregister process were absent. Active Twillby/Fiber/CKB services were inventoried and preserved. `docker-desktop` remains registered but stopped. |
| `rustc` compile/link probe in `/home/timot/wo-morph-06c-link-probe` | PASS on pinned `rustc 1.95.0`; native ELF linked and executed. |
| `CARGO_TARGET_DIR=/home/timot/wo-morph-06c-target-final CARGO_BUILD_JOBS=4 cargo test --locked -p morph-core --test wo_morph_06_model -- --nocapture` from a clean Linux-native archive of the locally corrected research commit (based on `204b4dcfb59ad0ec5b6fe9946977a740a859155f`) | **PASS: 9 passed, 0 failed.** Existing Cargo registry/Git caches were reused; the target directory was fresh. `Cargo.lock` and pinned dependencies were unchanged. |

Individual test results:

- PASS `authorization::opening_requires_ordered_n_of_n_and_signer_reservations_survive_restart`
- PASS `backing::fully_signed_excessive_allocation_is_rejected_by_backing_and_failures_are_atomic`
- PASS `custody_context::successor_epoch_inherits_post_withdrawal_child_custody_and_deposit_updates_outpoints`
- PASS `fallback::funding_and_every_open_epoch_have_permissionless_authenticated_fallback`
- PASS `lifecycle::lifecycle_accepts_sequence_one_and_restarts_maturity_on_higher_correction`
- PASS `lifecycle::correction_height_and_maturity_revision_overflows_are_atomic`
- PASS `proofs::compact_proofs_prove_exact_leaf_membership_and_stale_or_tampered_proofs_fail`
- PASS `recovery::withheld_certificates_incomplete_child_receipts_and_controlled_rollback_are_explicit`
- PASS `recovery::rejected_overflow_transitions_leave_canonical_state_unchanged`

The first compile exposed model-only defects: Morph's one-parameter `Result<T>` alias shadowed `std::result::Result`; several multipart transcripts were passed to Morph's byte-slice `blake2b256` as if it accepted a slice of parts; child signature output types were underconstrained; and the custody-context test called an undefined `canonical_revision` helper. After those were corrected, the first execution exposed a bad proof assertion: it checked a child transition's consumed source proof against the successor root. The corrected test proves source membership, rejects that proof against the successor root, and verifies a fresh proof for Bob's reduced entitlement. Security authorization conditions were not weakened.

## Resource estimate and checkpoint limits

The existing Factory State header remains **306 data bytes**. It already stores the canonical revision (`update_number`). The minimum lifecycle extension adds `phase:u8`, `epoch_id:[u8;32]`, and `certificate_sequence:u64`: **+41 bytes**, for **347 data bytes** before version/alignment fields. Storing an explicit epoch serial adds 8 bytes (**+49 / 355 bytes total**); deriving uniqueness from consumed State OutPoint and opening terms avoids storing that ordinal. This is an estimate only. No CKB occupied-capacity or CKB-VM cycle measurement exists.

Certificate withholding means the model does not guarantee the latest off-chain state reaches chain. Signer reservations model non-equivocation but not fair exchange or crash-durable storage. Relative-block challenge semantics, real transaction construction, authenticated external fee inputs, complete Type/Vault phase-gate parity, and CKB-VM tests remain unresolved. See the ADR for the full limitations and every existing witness dispatch path.

No push, PR update, upstream publication, or production deployment change is part of this checkpoint.
