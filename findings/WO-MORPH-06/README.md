# WO-MORPH-06 — Non-terminal Factory adjudication

**Checkpoint: PARTIAL.** The architecture and bounded model have been corrected per WO-MORPH-06B. Nine focused deterministic adversarial tests are authored. The pinned `biscuit-auth` dependency resolved from the locked Git revision in a Linux-native checkout, and compilation started; the model test binary has not yet been observed because the native linker is blocked in an uninterruptible `D` state. No production contract directory was changed and no CKB-VM implementation was started.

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
- Proofs: actual compact proof verification, tampered sibling, stale root, refreshed zero claim and replay rejection with new touched-member authority. Bob's proof is rebuilt and verified against the retained rights root after Alice exits before child creation.
- Backing: authenticated excessive allocation rejected specifically by backing, wrong owner/kind/asset/namespace, missing right, noncanonical order, root mismatch and overflow.
- Custody context: updated Vault commitment/OutPoint after Alice's withdrawal and Bob's child creation; successor epoch binds actual reduced custody; old context, old certificate and old exact-State approval fail; revision remains monotonic; deposit rotates custody.
- Recovery: withheld final certificate and incomplete receipt delivery, controlled rollback with a fresh fee, and atomic overflow failures.

These are test assertions in source. None is reported as passing until a successful execution is observed.

## Verification record

| Command / observation | Result |
|---|---|
| `rustup run 1.95.0-x86_64-pc-windows-msvc rustfmt --edition 2024 --check` on the test entry, support model and seven modules | PASS |
| `wsl.exe --cd /home/timot/wo-morph-06b-build -e /usr/bin/env CARGO_TARGET_DIR=/home/timot/wo-morph-05/host-target RUSTC=/home/timot/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc RUSTDOC=/home/timot/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustdoc /home/timot/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo test --locked -p morph-core --test wo_morph_06_model` | **BLOCKED before test execution.** Cargo fetched the exact locked `biscuit-auth` revision `21e650f31a8521af575f968925acbb56486172f9` and began compilation on `/home` (ext4) with the pinned Rust 1.95 toolchain and the WO-MORPH-05 `host-target` cache. The `collect2` linkers for Morph build scripts entered uninterruptible `D` state (`d_alloc_parallel`) while resolving paths under that cache. The Cargo client was interrupted; linker tasks remained in `D` state. No test binary or test result was observed, and no second build was started. |
| Prior WO-MORPH-06A Windows and `/mnt/c` attempts | Historical blockers: Windows build-script launch failed with `0xc0000135`; Linux attempts inherited `/mnt/c` as the working directory and entered `D` state. They were left untouched. |

The corrected Linux attempt used a fresh source copy rooted at `/home/timot/wo-morph-06b-build`. Existing stalled Cargo/Git/copy processes and active WSL runtimes were inspected and preserved. The previous `host-target` cache had no active users before this run. The exact dependency and lockfile were not changed.

## Resource estimate and checkpoint limits

The existing Factory State header remains **306 data bytes**. It already stores the canonical revision (`update_number`). The minimum lifecycle extension adds `phase:u8`, `epoch_id:[u8;32]`, and `certificate_sequence:u64`: **+41 bytes**, for **347 data bytes** before version/alignment fields. Storing an explicit epoch serial adds 8 bytes (**+49 / 355 bytes total**); deriving uniqueness from consumed State OutPoint and opening terms avoids storing that ordinal. This is an estimate only. No CKB occupied-capacity or CKB-VM cycle measurement exists.

Certificate withholding means the model does not guarantee the latest off-chain state reaches chain. Signer reservations model non-equivocation but not fair exchange or crash-durable storage. Relative-block challenge semantics, real transaction construction, authenticated external fee inputs, complete Type/Vault phase-gate parity, and CKB-VM tests remain unresolved. See the ADR for the full limitations and every existing witness dispatch path.

No push, PR update, upstream publication, or production deployment change is part of this checkpoint.
