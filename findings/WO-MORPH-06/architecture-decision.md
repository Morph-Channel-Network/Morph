# WO-MORPH-06 — Architecture decision draft

**Status: PARTIAL — research model passes only after the model is executed.** This is a bounded host-side policy model, not an upstream contract change or a production approval.

## Decision

Keep rights adjudication separate from Factory custody execution. Carry an explicit Factory lifecycle phase and epoch authority in a new State format. Keep the current Vault set, its content/outpoint commitments, State lock, occupied-capacity floor, and State carrier intact through opening, certificate publication, correction, and maturity. These transitions consume and recreate the State cell but do not consume Vaults or pay participants.

Use three phases:

| Phase | Authority and allowed transitions |
|---|---|
| `RESOLVED` | The State root is the currently executable rights snapshot. Existing reduced release, reduced deposit, and reduced child operations may execute under their current proofs. Full-custody redistribution remains N-of-N. An explicit N-of-N `OpenEpoch` consumes this State and creates a new unique epoch. |
| `OPEN` | Custody and rights remain unchanged while members exchange complete ordered N-of-N certificates off chain. Permissionless `Publish` accepts a valid signed certificate or the root-funding-authenticated fallback allocation. Publication requires external fees and creates a `CHALLENGING` State. No other metadata or custody operation executes. |
| `CHALLENGING` | The selected complete allocation is published. A strictly higher complete certificate for this epoch can replace it without new signatures because it already contains the three valid signatures. Each confirmed replacement consumes the current State, preserves custody, and starts a fresh relative-block challenge period. At maturity, a deterministic permissionless `Mature` transition creates a `RESOLVED` State. No other metadata or custody operation executes. |

After maturity, a same-epoch certificate cannot reopen adjudication. A new off-chain update period requires an explicit `OpenEpoch` authorization from the current `RESOLVED` State. This prevents an old signed certificate from racing localized exits after maturity. Epoch and State number are both signed; State number is monotonic within an epoch. Epoch itself increases monotonically and is included in every certificate transcript.

`OpenEpoch` consumes the previous canonical State. An exact-transaction approval or pending transition tied to that source can therefore win only before opening is canonically included. Once the open transaction consumes that State, its approvals cannot consume the successor State. The candidate does not promise that a mempool approval or an unconfirmed open transaction is revoked before canonical inclusion.

## Certificate and immutable fields

Certificate digest (domain separated with Morph's CKB Blake2b helper) binds: network/chain identity; deployed Factory code identity; Factory Type identity; the complete ordered three-member identity/key set; epoch; complete ordered Vault custody commitment (asset types, values, Vault locks, and OutPoints); challenge-policy commitment; complete canonical rights root; and monotonic State number. The complete canonical rights vector accompanies every certificate and is checked against the root with Morph's sparse-rights primitive. A root hash without rights data is insufficient to establish per-asset backing, restore a claim proof, or create a child transition.

Immutable during one epoch: network, deployment, Factory identity, membership and ordering, Vault count and complete Vault commitment/outpoint set, challenge policy, and epoch. Rights root and State number may increase only through publication/correction. Physical Vault values and the State carrier cannot change in adjudication transitions. Every CKB/xUDT entitlement is checked independently against its backing lane; retained reserve, occupied floor, and carrier are not claim balances.

The initial fallback is the complete rights allocation authenticated by existing Factory root funding. Anyone may publish it in `OPEN` with an external fee and without obtaining another participant signature. Its complete rights data must still accompany publication and pass the same root, ordering, and backing checks.

## Phase and authorization transition table

| From | To | Authorization | Custody effect | Fee / timing |
|---|---|---|---|---|
| authenticated root funding | `RESOLVED` or recoverable initial `OPEN` | Existing root-funding N-of-N signatures; fallback allocation committed there | Create State/Vault set once | External funding; no new adjudication signatures for fallback publication |
| `RESOLVED` | `OPEN` | Explicit ordered N-of-N authorization over consumed State, next epoch, immutable context and exact transition | State only; Vault set unchanged | Fresh external fee |
| `OPEN` | `CHALLENGING` | Permissionless valid complete certificate, or authenticated fallback | State only; Vault set unchanged | Fresh external fee; starts relative-block period |
| `CHALLENGING(n)` | `CHALLENGING(m)` where `m > n` | Permissionless complete higher certificate already signed by N-of-N | State only; Vault set unchanged | Fresh external fee; restarts relative-block period on canonical correction |
| `CHALLENGING` | `RESOLVED` | Deterministic maturity proof plus relative-block `since`; no participant signature | State only; Vault set unchanged | Fresh external fee; only after full period from latest confirmed publication |
| `RESOLVED` | `RESOLVED` | Existing `ReducedRelease`, `ReducedDeposit`, `ReducedChild`, `ReducedRights`, or N-of-N `FullCustody` authorization, subject to each operation's current rules | Existing localized custody semantics | Existing external fee, claim, recovery and child delivery requirements |
| Any non-`RESOLVED` phase | Any existing metadata/custody transition | Rejected, except the explicit phase transitions above | None | N/A |

## Existing Factory dispatch paths and required gates

The runtime's Factory Type dispatches the global witness-zero `output_type` frame in this order: `MORPHFR!` reduced-release witness; `MORPHFM!` full materialisation witness; otherwise `MORPHFS!` State/root/activation/update witness. The current witness formats do not encode the proposed phase, so a new format/version and explicit phase check are required before any of these current branches can run.

| Existing dispatch / operation | Current behavior | Required candidate constraint |
|---|---|---|
| `MORPHFS!` root | Creates an unbound State from authenticated root funding and verifies N-of-N signatures | Keep root funding as the sole initial fallback authority; bind the complete allocation and deployment identity. Root creation is not a way to replace an existing epoch. |
| `MORPHFS!` activation | Binds the State to the complete initial Vault set | Permit only the defined initial path. Never let activation recreate or bypass an adjudicating State. |
| `MORPHFS!` metadata update | Same custody, increasing update number, exact transaction hash, N-of-N signatures | Reject in `OPEN` and `CHALLENGING`; otherwise it can replace metadata during adjudication. In `RESOLVED`, retain current role and exact-body checks where compatible. |
| `MORPHFR!` tag 0 `ReducedRelease` | One member consumes State and all source Vaults, pays localized claims, recreates retained Vaults | `RESOLVED` only. Require proof against the selected root, exact custody, localized decrement, occupied floor and carrier. |
| `MORPHFR!` tag 1 `ReducedRights` | One member changes rights without moving custody | `RESOLVED` only; otherwise it bypasses the certificate-selected allocation. |
| `MORPHFR!` tag 2 `ReducedDeposit` | One member adds externally funded custody and updates rights | `RESOLVED` only; external funding and per-asset conservation remain enforced. |
| `MORPHFR!` tag 4 `FullCustody` | N-of-N physical redistribution; it does not bypass conservation | `RESOLVED` only; it must conserve every asset and preserve occupied capacity/carrier constraints. |
| `MORPHFR!` tag 5 `ReducedChild` | One parent member authorizes custody partition and embeds complete child materialisation intent | `RESOLVED` only; retain two-party child recovery signatures, exact private-exit possession/delivery attestations, and parent/child lineage checks. |
| `MORPHFM!` full materialisation | N-of-N parent authority; can create children, optionally retain Factory State/Vaults, or fully retire/refund the parent carrier | `RESOLVED` only. Must be checked against the selected rights and physical allocation. Never allow full materialisation to settle around a challenge. |
| Factory Vault-lock fast gate | Requires witness zero, matching Type verification, source commitment and raw transaction hash | Apply the same phase allowlist as the Type verifier; fast gate cannot create a second authorization path. |
| Child State creation with Factory origin | Calls `verify_child_creation` against parent input zero, materialisation intent, child funding anchor and exact output | Reachable only through an allowed `RESOLVED` parent transition; retain the complete child State and bilateral recovery evidence. |
| Initial root recovery/fallback | Root-funding State carries the initial N-of-N authentication | Permissionless adjudication may publish only that exact authenticated allocation; no new participant signature is needed, but publication still needs complete rights data and an external fee. |

There is no silent exclusion for full materialisation or `FullCustody`: both are terminal or global custody paths and must be phase-gated. The Factory Type's priority dispatch and the Vault lock's mirrored global frame must agree on the exact accepted phase transition and frame version.

## Mapping model transitions to Morph primitives

The deterministic model uses `FactoryRight`, canonical `Ord` ordering, `factory_right_sparse_root`, `factory_right_sparse_proof_compact`, `FactoryRightsSnapshot` concepts, `blake2b256`, `FactoryMultiAssetHeaderFields::encode`, and `FactoryMultiAssetStateHeader::parse`. Root-funding fallback authentication uses `factory_membership_commitment`, `FactorySignatureWitness`, and `verify_root_signatures`. The model never treats a standalone hash as a proof of executable rights.

`OpenEpoch`, `Publish`, `Correct`, and `Mature` are phase-policy transitions only. They are not existing Morph wire operations. They should become explicit new versioned Factory State witness frames with shared Type/Vault verification, exact source-State binding, complete rights data, and output State equality checks. `Mature` must be a narrowly defined permissionless State-only operation; it must not call the normal `MORPHFS!` signed metadata update or consume the Vault manifest.

The Alice withdrawal test models the post-maturity entitlement reduction with Morph's canonical sparse proof and retention invariants. Production integration must build a real `FactoryMultiAssetReducedRelease` and run the existing host validator and CKB-VM Factory Type/Vault scripts. Bob's retained proof is rebuilt from complete rights data; child creation remains dependent on existing `FactoryMultiAssetMaterialisation` recovery authorization and delivery receipts.

## Bounded resource estimate

Baseline Factory State header: **306 data bytes**. The existing header contains no lifecycle phase or epoch. A minimal explicit `phase:u8 + epoch:u64` extension is **+9 bytes**, producing a 315-byte header before alignment/reserved fields. Relative block maturity can use the CKB input `since` rule and does not need an absolute timestamp stored in the State. The challenge policy commitment already exists in the 306-byte header.

For this fixed three-member / three-claim profile, the model transcript is roughly 1.1 KiB before outer transaction framing: about 336 bytes of signed context, 3 × 114-byte canonical rights records, and 3 × 129-byte current participant/signature entries plus the domain and length fields. This is a protocol-size estimate, not a measured serialized candidate certificate. The certificate may remain an off-chain recovery receipt plus transaction witness; it need not be stored in the State cell after confirmation. Publication/correction must still carry complete rights data. Expected retained capital remains the existing Vault reserve/occupied-capacity floor and State carrier; none is released during adjudication. No CKB occupied-capacity or cycle figure is claimed for the proposed extension.

## Security limitations and unresolved choices

- Latest-state safety depends on certificate delivery. A withheld higher certificate cannot be published by a participant or watcher who never received it. Incomplete receipt delivery must be observable; unconditional latest-state guarantees are not claimed.
- A transaction in a mempool is not a confirmed correction. Only a correction included on the canonical chain resets the challenge maturity. A reorganization can orphan that correction and restore an older State; an observer needs the complete receipt and a fresh external fee to replay it.
- The selected relative-block delay, publication inclusion margin, fee strategy, confirmation policy, and maximum reorganization monitoring policy need maintainers' decisions. Relative block maturity restarts from the newly created State on confirmed correction; verify exact `since` semantics in CKB-VM before integration.
- The 306-byte State header cannot represent the proposed lifecycle phase or epoch. Reusing `non_interference_digest`, `access_manifest_root`, `update_number`, or Type args as an implicit phase would violate their existing domains/invariants. A new explicit layout/version is required.
- Runtime-wide gating has not been implemented or exercised in CKB-VM. In particular, Factory Type dispatch, Vault fast gate, `MORPHFM!`, and tag 4 `FullCustody` need parity tests.
- The model uses a fixed three-member, one-native-CKB-asset, one-claim-per-member fixture. It does not establish token/Vault scaling, membership changes, threshold signing, parallel claims, virtual channels, production key policy, or deployment governance.
- Before CKB-VM work, prove backing and retained occupied capacity for every allowed allocation and child/release geometry. A signed root alone cannot reconstruct the complete rights set or prove a payout is executable.

## Decision checkpoint

Continue only with a separately versioned phase-aware Factory State format and CKB-VM prototype. Do not graft lifecycle bits onto the existing 306-byte layout or enable existing reduced/full-custody witnesses during adjudication. Do not treat this model as upstream production approval.
