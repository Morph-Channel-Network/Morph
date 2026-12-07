# WO-MORPH-06 — Non-terminal Factory adjudication

**Checkpoint: PARTIAL.** An isolated phase-aware architecture draft and a bounded deterministic host model have been prepared against Morph baseline `312439a90d0f6f3460d304d5b6d835d03a082ce5`. The model reuses Morph's Factory sparse rights, rights snapshot/proof, Factory root-funding signature verifier, multi-asset custody commitments, and 306-byte State codec. The test source formats successfully. The Rust test binary could not be built in this execution environment, so no adversarial test result is claimed as passing.

## Contents

- `architecture-decision.md` — architecture choice, transition and authorization table, immutable fields, all existing Factory witness dispatch paths, resource estimate, mapping, risks, and CKB-VM requirements.
- `crates/morph-core/tests/wo_morph_06_model.rs` — executable bounded adjudication model and adversarial matrix. No production contract directory was modified.

## Model scope

Three fixed members, one native CKB Vault, one `ReserveClaim` per member, complete ordered N-of-N certificates, independent publication fees, and retained occupied-capacity floor and State carrier. The scenario starts from 3,000 CKB each and tests valid signed allocations ending at 2,000 / 4,000 / 3,000 CKB. A local claim refreshes Alice's proof, leaves Bob's proof reconstructable, and leaves Charlie's quantity unchanged.

The test uses actual Morph host APIs for canonical right ordering/root/proof, `FactoryRightsSnapshot`, complete Factory membership signatures, root-funding authorization, full custody commitment, and Factory State header parse/encode. Phase and epoch policy are model-only. The model does not claim CKB-VM execution, transaction construction, or measured contract resource usage.

## Verification record

| Command | Result |
|---|---|
| `rustup run 1.95.0-x86_64-pc-windows-msvc rustfmt --edition 2024 crates/morph-core/tests/wo_morph_06_model.rs` | PASS |
| `rustup run 1.95.0-x86_64-pc-windows-msvc rustfmt --edition 2024 --check crates/morph-core/tests/wo_morph_06_model.rs` | PASS |
| `cargo test -p morph-core --test wo_morph_06_model --offline` | BLOCKED before build: offline Cargo cache lacked pinned `biscuit-auth` Git revision `21e650f31a8521af575f968925acbb56486172f9`. |
| `cargo test -p morph-core --test wo_morph_06_model` (Windows Rust 1.96) | BLOCKED while launching dependency build scripts: exit `0xc0000135`, `STATUS_DLL_NOT_FOUND`. |
| `rustup run 1.95.0-x86_64-pc-windows-msvc cargo test -p morph-core --test wo_morph_06_model` | BLOCKED by the same Windows build-script loader error. |
| WSL Cargo invocation against the isolated `/mnt/c/.../worktree` and a temporary same-baseline Linux checkout | BLOCKED: spawned Cargo/Git/copy processes remained in uninterruptible `D` state (`d_alloc_parallel` / `p9_client_rpc`) for more than 7 minutes. They were not killed by terminating the client wait. |

The test source currently contains one deterministic adversarial test covering: initial allocation and fallback recovery; three signed off-chain allocations; older-state publication; premature withdrawal; higher-state correction and maturity restart; fresh external fees; State/Vault preservation at maturity; Alice's 2,000 CKB localized claim and duplicate rejection; Bob proof reconstruction/child delivery prerequisites; Charlie unchanged; epoch replay and consumed-State approval invalidation; wrong deployment/membership; equal-state conflict; excessive allocations; missing rights data; invalid signatures; noncanonical rights order; and rollback/replay with withheld receipt limitations. These are **assertions in source, not observed passing results**.

## Resource estimate and checkpoint limits

The existing Factory State header remains 306 bytes. A new explicit phase byte and epoch `u64` add a minimum of 9 State data bytes before reserved/version fields. A three-party certificate with the model context, 3 × 114-byte canonical rights records, and 3 × 129-byte participant/signature entries is roughly 1.1 KiB before outer transaction framing. These are wire-size estimates only. No CKB occupied-capacity, CKB-VM cycle, or fee measurement exists for this architecture.

No upstream production contract files, push, pull request, or upstream publication are part of this checkpoint. See `architecture-decision.md` for the runtime dispatch inventory and remaining integration gates.
