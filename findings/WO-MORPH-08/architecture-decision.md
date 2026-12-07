# WO-MORPH-08 ADR addendum — keep adjudication research-only

This addendum records the decision criteria in [issue #65](https://github.com/Morph-Channel-Network/Morph/issues/65) and Arthur's review of partial exits and child materialisation. The offline WO-MORPH-08C producer qualifies transaction reconstruction and VM replay only. It does not change the native qualification status below.

## Decision

Retain the WO-MORPH-07 three-phase architecture as a research candidate:

- RESOLVED carries canonical rights with existing custody operations.
- OPEN holds the prior custody while complete, ordered N-of-N allocation certificates may be published.
- CHALLENGING selects a published allocation subject to higher-state correction and authenticated relative-block maturity.
- Maturity returns a RESOLVED State without spending Vaults.
- Later rights epochs require an explicit N-of-N opening. Each opening epoch has a permissionless fallback against its authenticated opening allocation.
- MORPHFM remains a separately authorized cooperative N-of-N operation. Permissionless terminal settlement against selected rights remains unsupported.

WO-MORPH-08 does not qualify this architecture at the native consensus layer. The actual node evidence covers isolated chain setup, coinbase funding consolidation and canonical deployment of the eight contract code cells. It contains no Factory State or rights transaction. Keep the architecture at PARTIAL and research-only; do not infer a production, testnet or protocol release decision from the VM results or code deployment.

## Context

WO-MORPH-07C qualified the bounded model and CKB-VM paths: 9 host-model tests, 13 shared-library tests and 116 contract-script tests. The 379-byte phase-versioned State occupies 52,900,000,000 Shannons, which is 529 CKB. The previous 52.9 CKB label was a conversion error; the 306-byte baseline occupies 456 CKB.

WO-MORPH-08 built the exact checkpoint RISC-V ELFs, deployed the eight code cells to a private CKB v0.210.0 dev chain and verified their canonical transactions and live cells. It did not execute the required three-member Factory lifecycle or controlled branch replacement.

The existing native smoke control rejected before creating funding because release/factory-preproduction/envelope.json has review_by 2026-12-04. Its validation correctly requires a release-owner review after expiry. The envelope was preserved and not refreshed or bypassed. In addition, morph-cli has no native producer for the adjudication wire transitions; the existing TestTool fixtures cannot be broadcast.

## Security and authorization record

The CKB-VM tests continue to support the following candidate properties:

- Canonical revision, unique epoch identity and certificate sequence remain separate.
- Epoch identity binds the consumed canonical State OutPoint, opening rights root and custody context.
- Every authorized epoch admits permissionless fallback against its opening allocation.
- Certificates bind network/deployment identity, participants, epoch, immutable custody and challenge policy, rights root and monotonic sequence.
- Higher certificates may correct the selected allocation while preserving durable signer non-equivocation reservations.
- Complete bounded rights data is checked against backing; a signed root alone is insufficient.
- External fee inputs are modeled and authenticated in the contract tests, but WO-08 did not verify a Factory fee transaction on a node.
- Fixed membership, native CKB scope and certificate withholding remain limitations. No fair exchange or unconditional latest-state guarantee is claimed.
- Terminal MORPHFM remains exact-transaction N-of-N cooperative redistribution. Payouts are not forced to match adjudicated entitlements, so selected-right terminal settlement is not implemented.

## Existing path gate map

| Boundary | Existing gate | Evidence status |
| --- | --- | --- |
| Factory State Type | The Factory Type dispatches MORPHFS, MORPHFR, MORPHFM and adjudication witnesses through the phase-aware runtime. | CKB-VM tests contain valid signed OPEN/CHALLENGING candidates and RESOLVED positive controls. |
| Factory Vault lock | The Factory Vault lock validates the global MORPHFR/MORPHFM witness and authenticates the resolved Factory source. | The actual child and terminal controls execute this lock. Failed phase candidates are transaction-level CKB-VM rejections; the suite does not independently isolate per-script error ordering. |
| Child-origin / child State Type | Child creation requires a bound RESOLVED parent and validates the parent OutPoint, transaction hash, funding anchor and Factory origin. | Positive child controls exercise the verifier. The phase-gate failures are not claimed as independent child-origin-only rejections. |

No witness route was silently omitted: MORPHFS UPDATE/ACTIVATE; MORPHFR ReducedRights, ReducedRelease, ReducedDeposit, ReducedChild and FullCustody; MORPHFM; Factory Vault lock; child-origin validation. Native node coverage for every route remains zero.

## Workflow tradeoff

Existing MORPHFS rights changes bind N-of-N signatures to an exact transaction and State context. Each change consumes a State and creates an on-chain transaction with an external fee. Off-chain certificates retain N-of-N signing coordination but can avoid a chain transaction for each routine update. Opening, fallback, certificate publication, higher-state correction and maturity still require State-only transactions with independent fees.

No native fee comparison was possible in this checkpoint. Certificate withholding and reorganization therefore remain unresolved operational risks, not measured cost savings. The next comparison must use the same three-member funding, rights and custody shape on one isolated node and count signatures, committed transactions, actual fees, cell bytes and canonical recovery operations.

## Issue #65 and partial custody exits

**Decision: accept the fixed-membership adjudication candidate for continued research, defer production acceptance.** It provides a complete N-of-N rights allocation certificate for unchanged custody, permits an older certificate to be published, and lets a higher certificate replace it during the challenge window without new participant signatures. A participant or watcher retaining the full signed certificate and rights data can initiate settlement after the selected allocation matures. A withheld final certificate, coordinator loss, or reorganization still delays or blocks the intended latest allocation. Members must durably retain every complete signed certificate, the bounded rights data, and their recovery material before treating an update as recoverable.

Arthur's partial-exit concern is addressed by keeping allocation selection separate from custody movement. Alice's ReducedRelease is checked against the selected rights and reduces the canonical Factory rights root and Vault set. It does not create an independently recoverable child. Bob's ReducedChild consumes his remaining selected entitlement and materialises a child alongside retained Factory custody. The parent transition must conserve every asset across the retained and child partitions, bind the child to the consumed parent State and transaction, and keep the child recovery package and delivery evidence available. The produced offline lifecycle exercises Alice's partial release, Bob's child materialisation, private child recovery, retained activation, and a successor epoch in that order.

Partial releases leave a reduced Factory responsible for the remaining members and retained floor. Child materialisation moves the selected portion into independently recoverable custody, but adds child carrier and fee costs and a separate recovery lifecycle. Neither path gives a member an unconditional unilateral payout of the complete selected claim; the Factory authorization and available recovery data remain necessary. The native runner and live chain evidence are not qualified in WO-MORPH-08C, so this behavior remains a VM result rather than a node acceptance claim.

## Required next evidence before reconsidering

1. Obtain a current release-owner review for the expired devnet envelope without changing its security meaning.
2. Build and review a native adjudication transaction producer that uses the existing Morph codecs, proof validation, exact live OutPoints and authenticated external wallet inputs.
3. Execute all 12 required lifecycle steps and independently query rights roots, State/Vault/child cells, payouts and conservation.
4. Demonstrate node rejection before the relative-block maturity boundary and acceptance at the boundary; show that higher correction restarts maturity and invalidates the prior State-bound maturity transaction.
5. Use isolated competing CKB branches to orphan and replay a correction, then roll back a custody-changing transaction. Reconcile canonical chain state while preserving signer reservations.
6. Add independent script-boundary evidence where needed; transaction-level rejection alone must not be described as isolated Factory Type, Vault lock or child-origin coverage.

Until this evidence exists, the recommendation is PARTIAL, research-only and no deployment.
