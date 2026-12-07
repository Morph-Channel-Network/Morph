# WO-MORPH-07 — Phase-aware Factory adjudication

**Status:** Prototype decision; WO-MORPH-07B checkpoint **PARTIAL**. The local
CKB-VM lifecycle now includes post-adjudication Alice withdrawal, Bob child
creation/recovery, retained Factory activation and a successor epoch. This ADR
records remaining terminal-rights and full phase-bypass gaps. It does not
authorize a production deployment.

## Decision

Keep rights adjudication separate from custody execution. A phase-versioned
Factory State stores the adjudication phase and epoch metadata while the
existing Factory Type, State lock, Vault locks, sparse rights commitments,
reduced release verifier, and materialisation verifier continue to enforce
custody operations.

The existing 306-byte State remains its existing layout. The prototype uses a
distinct 379-byte encoding identified by layout marker `3`; it does not reuse
or reinterpret any old commitment field.

| Field | Encoding | Rule |
| --- | --- | --- |
| Canonical revision | Existing `update_number`, bytes 68–75 | Increases by one on every accepted phase or custody transition; never resets. |
| Phase | Byte 306 | `1=RESOLVED`, `2=OPEN`, `3=CHALLENGING`. |
| Epoch identity | Bytes 307–338 | Unique to one opening; derived from the consumed State OutPoint and opening context. |
| Certificate sequence | Bytes 339–346 | Monotonic only within the epoch; starts at zero and is not the canonical revision. |
| Opening rights root | Bytes 347–378 | Immutable fallback allocation for this epoch. |

The epoch identity commits to the consumed State OutPoint; chain/network and
Factory/deployment identity; State lock; fixed membership and authorization
context; opening rights root; custody manifest, Vault OutPoints and carrier;
challenge policy and duration. It does not include the transaction being
constructed. The N-of-N opening authorization separately binds the transaction
hash and the derived epoch identity, avoiding a circular transaction hash.

Certificates bind deployment, Factory, membership, epoch, opening terms,
challenge policy, complete custody context, rights root, and epoch-local
sequence. The complete bounded rights records travel with the certificate;
the signed root alone is not treated as executable allocation evidence.

## Phase and authorization transitions

| From → To | Authorization | Rights rule | Custody / timing |
| --- | --- | --- | --- |
| Root funding → RESOLVED | Authenticated N-of-N bootstrap under the existing root funding domain. | Initial complete allocation and backing validated. | Creates the existing Factory State and Vault set. |
| RESOLVED → OPEN | Explicit N-of-N authorization over consumed State OutPoint, opening terms, and transaction. | Opening allocation is the consumed canonical root. | No Vault input; immutable custody context; canonical revision +1; new epoch; sequence 0. |
| OPEN → CHALLENGING, fallback | Permissionless. | Must reproduce the authenticated opening allocation exactly. | No Vault input; fresh independent fee; canonical revision +1. |
| OPEN → CHALLENGING, publication | Complete N-of-N certificate. | Complete records must hash to the proposed root and fit the committed Vault backing. | No Vault input; fresh independent fee; canonical revision +1. |
| CHALLENGING → CHALLENGING, correction | A higher complete N-of-N certificate; signatures may have been reserved before the older certificate was confirmed. | Sequence must be strictly greater; complete allocation and backing revalidated. | No Vault input; fresh independent fee; canonical revision +1. A confirmed correction restarts relative-block maturity. |
| CHALLENGING → RESOLVED, maturity | Permissionless. | Selected root, epoch and sequence are preserved. | Relative-block `since` is checked by the script; no Vault input; fresh independent fee; canonical revision +1. |
| RESOLVED → RESOLVED, custody action | Existing operation-specific authorization and proofs. | Reduced operations must prove against the selected root. | Existing custody semantics; canonical revision +1; retained Factory reactivation remains explicit. |
| RESOLVED → OPEN, next epoch | New explicit N-of-N authorization. | New opening root is the successor State's selected root. | Uses current retained Vault manifest and OutPoints, not the original funding fixture. New epoch identity; sequence resets only for this new epoch. |

All fields except canonical revision, rights root, certificate sequence and
the custody commitments specifically changed by an authorized custody action
remain fixed during one epoch. In particular, phase, epoch identity, opening
root, membership, policy, deployment, Factory identity, manifest, Vault
OutPoints, Vault count, State lock and State carrier cannot be supplied by the
certificate caller.

Opening explicitly requires N-of-N authorization even when an arbitrary
RESOLVED State is supplied. Initial root funding also requires authenticated
bootstrap authority. The fallback is permissionless because it uses the
already-authenticated opening allocation; it does not request signatures from
members who disappear after opening.

## Rights, custody and fees

The bounded verifier accepts exactly one sorted native-CKB `ReserveClaim`
record for each of the three fixed Factory participants, with the expected
owner, zero namespace/subchannel, asset and right kind. It recomputes Morph's
canonical sparse root from full records, checks exact proof membership, and
uses checked totals against the committed Vault backing. Aggregate backing
alone does not prove every allocation is withdrawable; the existing reduced
proof, payout geometry and retained-floor checks remain necessary. The host
model checks tampered siblings and stale proofs; compact-proof execution is
also reused by the phase-aware reduced-release path.

Adjudication requires a State-only transition: the consumed and produced State
have the same lock and carrier, the complete manifest and Vault OutPoint
commitment are unchanged, and a Vault input is rejected. Plain external CKB
inputs must cover outputs and leave a nonzero fee; the State carrier and Vault
set cannot contribute. The CKB-VM fixture measures this arithmetic from actual
transaction inputs and outputs. Its fee cells use the test harness's
AlwaysSuccess lock, so it does not qualify wallet signature authentication.
On chain, normal input-lock execution must authenticate the fee owner.

The challenge duration is committed by the policy preimage and compared with
the witness duration. The script checks the relative-block `since` encoding;
CKB-VM alone does not establish that a real node will accept the transaction
at a particular chain height.

## Factory dispatch and phase gates

No existing Factory path is excluded from the inventory:

| Dispatch / path | Existing operation | Prototype gate or remaining constraint |
| --- | --- | --- |
| Factory Type `MORPHFS!` | Root funding, activation, metadata update | Root bootstrap signatures remain required. Versioned non-adjudication updates require RESOLVED, preserve the selected rights root, and retain the existing exact State/Type/lock identity, custody and N-of-N checks. Activation preserves the retained-Vault reactivation route and advances the versioned canonical revision. |
| Factory Type `MORPHFR!` | ReducedRelease | `authenticate_reduced_source` requires RESOLVED, the exact consumed State OutPoint, Type and State lock, and matching versioned phase context; Morph compact proofs validate the touched claim. Alice's selected 2,000 CKB withdrawal executes after maturity. A correctly signed OPEN-phase release is rejected. |
| Factory Type `MORPHFR!` | ReducedRights | Same resolved-source and versioned-context gate; existing proof and authorization verifier remains responsible for the rights-only transition. Runtime gate is present, but no otherwise-valid signed OPEN/CHALLENGING VM negative is yet recorded. |
| Factory Type `MORPHFR!` | ReducedDeposit | Same resolved-source gate; existing deposit conservation and authorization verifier remains responsible for the added custody. Runtime gate is present, but no otherwise-valid signed OPEN/CHALLENGING VM negative is yet recorded. |
| Factory Type `MORPHFR!` | FullCustody (operation tag 4) | Same resolved-source gate. It requires all participant signatures and is a distinct cooperative redistribution authorization. It does not prove that terminal payouts equal the selected rights root; selected-right terminal settlement remains unimplemented. |
| Factory Type `MORPHFR!` | ReducedChild (operation tag 5) | Same resolved-source gate; the reduced Bob proof feeds Morph's materialisation, child funding, recovery-authorization, child-origin and private-exit delivery verifiers. Bob's 500 CKB child is created from his selected 4,000 CKB rights; his remaining claim and Charlie's unchanged claim are checked. |
| Factory Type `MORPHFR!` | Reserved/unknown operation tag 3 | Rejected by the existing operation parser. |
| Factory Type `MORPHFM!` | Full materialisation | `authenticate_source` requires RESOLVED and authenticates source State OutPoint, State Type/lock, complete manifest and Vault OutPoints. For a retained, phase-versioned Factory, the selected rights root must remain unchanged. A no-retained terminal materialisation requires N-of-N signatures on the exact transaction and consumed State OutPoint, so it is cooperative redistribution. It is not a selected-rights settlement verifier: terminal payouts and child allocations are not mapped to selected rights. |
| Factory Vault lock | Global `MORPHFR!` / `MORPHFM!` witness gate | Consumes the same global witness frame and authenticates the actual Factory State source. The Factory Type still performs the full proof, signature, allocation and transaction checks. Vault cells are forbidden as adjudication inputs. |
| Child State Type / origin | Child creation from Factory | `verify_child_creation` requires a bound RESOLVED Factory parent and verifies the parent outpoint, transaction hash, derived funding anchor, child State and Factory origin. A child output alone cannot bypass the parent Factory Type verifier. |

The retained materialisation guard is compiled into the local Factory Type ELF.
The selected-rights terminal materialisation mapping is not complete. The
separate N-of-N FullCustody/MORPHFM path must be described as cooperative
redistribution and cannot be presented as enforcing adjudicated allocations.
Phase-gating runtime paths are inventoried above, but signed VM negatives are
not yet present for every route. The checkpoint is therefore PARTIAL.

## Limits and unresolved decisions

- Bob's actual selected-rights ReducedChild transaction, child funding,
  recovery authorization, private-exit delivery checks and post-child retained
  Vault activation now pass in the composed lifecycle. The child package takes
  500 CKB from Bob's 4,000 CKB claim; Bob retains 3,500 CKB and Charlie's
  3,000 CKB is unchanged.
- A full materialisation that retires the Factory has no selected-rights
  mapping from each payout/child to the resolved root. The existing N-of-N
  signature is explicit cooperative redistribution authorization, not a
  proof-of-entitlement payout. Terminal selected-right settlement must remain
  unavailable until destination ownership is bound to the rights data.
- VM adversaries cover a fully signed OPEN metadata update and ReducedRelease,
  deployment and membership replay, invalid signatures, backing overflow,
  policy mismatch, equal sequence, old-epoch certificate replay, premature
  maturity, authenticated fee failures, Vault consumption, and a conflicting
  opening context. Dedicated otherwise-valid signed forbidden-phase VM
  transactions for ReducedRights, ReducedDeposit, FullCustody, stand-alone
  MORPHFM, retained activation, and child-origin/Vault-lock paths remain.
- Relative-block checks are script-level only; node-level maturity and block
  admission are not tested.
- A higher certificate can be withheld after signers exchange signatures.
  Durable signer non-equivocation reservations are a host-model property here,
  not an on-chain fair-exchange guarantee. No unconditional latest-state
  guarantee is claimed.
- Opening consumes the exact prior State OutPoint. It cannot revoke a competing
  exact-transaction approval before either spend is confirmed: the first
  canonical source spend wins, and the loser conflicts at the node. The host
  model checks that a confirmed opening makes old approvals unusable; a live
  node race is not tested.
- The prototype fixes membership at three participants and one native CKB
  asset. It adds no threshold signing, membership changes, virtual channels or
  production deployment changes.

## Local implementation surface

The implementation is in the isolated `research/wo-morph-07` worktree. The
phase encoding, adjudication wire parser, runtime transition verifier, reduced
release phase context, Factory Type dispatch, Factory Vault gate, and CKB-VM
fixtures are included in the changed-file inventory accompanying this ADR.
No upstream checkout, PR, release artifact or deployed contract was changed.
