# WO-MORPH-07 — Phase-aware Factory adjudication

**Status:** Prototype decision; WO-MORPH-07C bounded contract security
checkpoint **PASS**. The CKB-VM qualification now covers the adjudication
lifecycle and signed phase-gate adversaries for every applicable Factory
witness route. Terminal MORPHFM remains a distinct N-of-N cooperative
operation; permissionless terminal settlement against selected rights is
unsupported. This ADR does not authorize production deployment or node
qualification.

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
set cannot contribute. The CKB-VM fixtures use actual standard
secp256k1-blake160 SighashAll wallet locks, sign the fee inputs, and return
change to the same wallet. Terminal MORPHFM separately funds child State
carriers and the transaction fee; it does not borrow Factory Vault value or the
Factory State carrier. These are VM execution and conservation results, not
node fee-policy or relay claims.

The challenge duration is committed by the policy preimage and compared with
the witness duration. The script checks the relative-block `since` encoding;
CKB-VM alone does not establish that a real node will accept the transaction
at a particular chain height.

## Factory dispatch and phase gates

No existing Factory path is excluded from the inventory:

| Dispatch / path | Existing operation | Prototype gate or remaining constraint |
| --- | --- | --- |
| Factory Type `MORPHFS!` | Root funding, activation, metadata update | Root bootstrap signatures remain required. Versioned updates require RESOLVED, preserve the selected rights root, and retain exact State/Type/lock identity, custody and N-of-N checks. Fully signed metadata updates are rejected in OPEN and CHALLENGING; an unchanged-root update passes in RESOLVED. ACTIVATE attempts against bound OPEN/CHALLENGING States are rejected; those States are not unbound activation pre-states. Initial and retained-Vault activation positive controls pass. |
| Factory Type `MORPHFR!` | ReducedRelease | `authenticate_reduced_source` requires RESOLVED, the exact consumed State OutPoint, Type and State lock, and matching versioned phase context; Morph compact proofs validate the touched claim. Alice's selected 2,000 CKB withdrawal executes after maturity. Otherwise-valid Alice releases with valid signatures and external fees are rejected in both OPEN and CHALLENGING. |
| Factory Type `MORPHFR!` | ReducedRights | Same resolved-source and versioned-context gate; existing proof and authorization verifier remains responsible for the rights-only transition. Correctly signed OPEN and CHALLENGING transactions are rejected; a RESOLVED positive control passes. |
| Factory Type `MORPHFR!` | ReducedDeposit | Same resolved-source gate; existing deposit conservation and authorization verifier remains responsible for the added custody. Correctly signed and backed OPEN and CHALLENGING transactions are rejected; a RESOLVED positive control passes. |
| Factory Type `MORPHFR!` | FullCustody (operation tag 4) | Same resolved-source gate. It requires all participant signatures and is a distinct cooperative redistribution authorization. Correctly N-of-N-signed OPEN and CHALLENGING candidates are rejected; a RESOLVED cooperative positive control passes. This does not prove payouts equal selected rights; terminal selected-right settlement remains unsupported. |
| Factory Type `MORPHFR!` | ReducedChild (operation tag 5) | Same resolved-source gate; the reduced Bob proof feeds Morph's materialisation, child funding, recovery-authorization, child-origin and private-exit delivery verifiers. Correct child candidates are rejected in OPEN and CHALLENGING; Bob's 500 CKB child succeeds in RESOLVED, leaving his 3,500 CKB claim and Charlie's unchanged 3,000 CKB claim. |
| Factory Type `MORPHFR!` | Reserved/unknown operation tag 3 | Rejected by the existing operation parser. |
| Factory Type `MORPHFM!` | Full materialisation | `authenticate_source` requires RESOLVED and authenticates source State OutPoint, State Type/lock, complete manifest and Vault OutPoints. For retained phase-versioned materialisation the selected rights root remains unchanged. A no-retained terminal transaction passes in RESOLVED with fresh N-of-N signatures bound to the actual consumed State OutPoint and transaction; a two-of-three witness with Charlie's signature absent is rejected in the VM. The same otherwise-valid terminal transaction is rejected in OPEN and CHALLENGING. A prior exact-transaction witness and a valid off-chain certificate cannot substitute. Physical conservation and State-carrier refund checks remain enforced by the existing regression suite. This authorizes cooperative redistribution only; terminal payouts are not mapped to selected rights, so permissionless selected-right settlement remains unsupported. |
| Factory Vault lock | Global `MORPHFR!` / `MORPHFM!` witness gate | Consumes the same global witness frame and authenticates the actual Factory State source through the same phase-aware source verifier. The passing RESOLVED ReducedChild and terminal MORPHFM controls execute the actual Factory Vault lock; their OPEN/CHALLENGING counterparts reject. The Factory Type still performs the full proof, signature, allocation and transaction checks. Vault cells are forbidden as adjudication inputs. |
| Child State Type / origin | Child creation from Factory | `verify_child_creation` requires a bound RESOLVED Factory parent and verifies the parent outpoint, transaction hash, derived funding anchor, child State and Factory origin. The actual ReducedChild controls exercise child-origin validation in RESOLVED and reject same-form child candidates in OPEN/CHALLENGING. A child output alone cannot bypass the parent Factory Type verifier. |

The existing retained materialisation guard remains intact. The bounded VM
checks establish that each applicable Factory witness route is phase-gated and
that existing custody operations resume from RESOLVED. Terminal MORPHFM stays
an exact-transaction, N-of-N cooperative redistribution operation; it does not
enforce the selected rights root. No counterexample to the required unanimous
authorization was observed. Permissionless terminal settlement against
selected rights is unsupported and is not claimed.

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
- VM adversaries cover correctly signed OPEN and CHALLENGING attempts through
  MORPHFS metadata update and ACTIVATE; ReducedRelease, ReducedRights,
  ReducedDeposit, FullCustody and ReducedChild; and terminal MORPHFM. RESOLVED
  positive controls execute metadata update, the reduced rights/deposit/full
  custody lanes, child creation and terminal materialisation. The Factory Vault
  lock and child-origin scripts are exercised by those actual transaction
  paths. The terminal adversaries include a fresh N-of-N candidate, missing
  Charlie authorization, replay of the prior RESOLVED approval, and substitution
  of a correctly signed off-chain certificate.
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
