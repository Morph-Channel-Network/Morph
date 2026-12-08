# WO-MORPH-08B — Offline producer checkpoint

**Result: PARTIAL.** The read-only native preflight and lifecycle/reorg plan
were prepared and qualified. The requested native transaction producer was not
implemented in this checkpoint. No native Factory transaction was assembled,
signed, submitted, mined, or broadcast.

## Scope and preservation

- Starting checkpoint: `e5e48254a6c2210b6b323ae26826b58c2e7266dd` on
  `research/wo-morph-08`.
- Contract source and release admission files were not changed.
- No public network or active development runtime was used.
- The native CKB node was stopped; no process was started. The deployment and
  wallet observations below are from the preserved canonical WO-08 evidence.
- The read-only RPC option is limited to the local WO-08 ports and the methods
  `get_blockchain_info`, `get_tip_header`, and `get_live_cell`. No RPC live
  recheck was run because the node was stopped.

## Verified offline context

`deployment-live-verification.json` records eight committed deployments and
eight live code cells at height 145. The final deployment record independently
observes the owner plain funding cell at
`0x93432e778bea65fd18cf2f45b3ebdee13a7cdf1f2ac15c764ff827eeed4c5fc4/1`,
with `1,089,152,802,806,446` Shannons. The preflight checks deployment
transaction identities, cell data hashes, live output status, and that owner
cell's empty data/plain-type shape.

The 13 packed transactions in `transaction-fixtures-07b.json` are CKB-VM
TestTool transactions. The new preflight refuses to reinterpret their synthetic
OutPoints or signatures as native context. It does not mutate them or produce
replacement packed transactions.

## Lifecycle and reorganization preparation

`offline-preflight.json` contains the ordered lifecycle from root funding and
activation through Alice's 2,000 CKB withdrawal, Bob's 500 CKB child, child
activation/recovery, retained Factory activation, and successor opening
fallback. Each step records its dependency and authorization class. The
controlled-reorg plan records correction orphaning, canonical state
reconciliation, replay with a fresh external fee input, maturity restart, and
custody-transaction rollback. It is a plan, not an executable node runner.

The durable signer-reservation rule remains: a branch change reconciles chain
state but never rewinds signing authority. Every changed raw transaction,
State OutPoint, epoch, rights, custody, fee input context, or child recovery
package requires rebuilding the transaction and re-signing all signatures
bound to that context. Certificate withholding and incomplete receipt delivery
remain possible; there is no fair-exchange or unconditional latest-state
guarantee.

## Existing builder/reuse boundary

The existing native sources were inspected but could not be composed into the
requested offline producer without adding new code:

- `factory_acceptance.rs` hardcodes two members and sends/mines the participant
  funding transaction before it prepares the Factory root.
- `factory_transitions_acceptance.rs` delegates to operator prepare/session/
  submit paths, which bind to the live chain and admission ledger; it submits
  and mines transitions.
- `factory_child_acceptance.rs` is an actual-node child workflow, not an
  offline transaction composer for the three-member parent scenario.
- `factory_multi_asset_adjudication.rs` builds and verifies against TestTool
  Context cells. Its exported bytes must not be rebound by substituting
  outpoints, dependencies, State identity, or signatures.
- `factory_operator::submit` admission-checks even a dry run and verifies its
  request against canonical live context. There is no current native
  adjudication transaction builder for the opening/certificate/maturity wire
  frames.

The WO-05 harness contains native RPC and controlled-branch utilities for a
different standalone atomic Factory. Its protocol transactions were not reused.
Only the need for isolated RPC/branch observation is carried into the plan;
the branch controller has not yet been adapted to multi-Vault Factory
transactions.

## Admission required before broadcasting

The checked-in envelope was left unchanged. As of 2026-12-07:

- `review_by` was 2026-12-04;
- `factory.participant_count` was exactly 2;
- `factory.max_capacity_shannons` was `1,000,000,000,000` (10,000 CKB).

The WO-07C three-member VM scenario's maximum Factory custody is a 1,000 CKB
State carrier plus an 800 CKB Vault reserve plus 9,000 CKB business value:
`1,080,000,000,000` Shannons (10,800 CKB). Thus even an otherwise valid
three-member approval would not cover this modeled root under the present
capacity limit. Confirm this floor against the actual native packed root before
seeking approval; the number is a VM-scenario bound, not an observed native
Factory output.

Before the three-member Factory experiment can broadcast, the release owner
must issue a new reviewed local-only envelope/approval with a future review
date, exactly three members, native CKB only/no real assets, one Factory, one
Vault, one 500 CKB child for this scenario, and a capacity limit at least the
actual packed State-plus-Vault custody. Recompute the envelope identity from
the exact deployed ELFs/manifest and use a new stable admission-ledger identity.
Keep all unrelated membership limits, enforcement, signer requirements and
release-authorization rules intact. Nothing in this checkpoint bypasses
`verify_admission_identity`, `validate_shape`, or the durable admission ledger.

## Offline test evidence

Command:

```powershell
python -m unittest findings/WO-MORPH-08B/test_producer_preflight.py -v
```

Result: **7/7 passed**. These assertions cover evidence shape and identities,
TestTool fixture non-reuse, lifecycle dependency ordering, current admission
blockers, the local read-only RPC allowlist, and refusal of public/unapproved
RPC endpoints. They do not qualify packed CKB transaction construction,
cryptographic participant or wallet signatures, node acceptance, consensus
maturity, or reorganization behavior.

Plan artifact command:

```powershell
python findings/WO-MORPH-08B/producer_preflight.py --as-of 2026-12-07 --output findings/WO-MORPH-08B/offline-preflight.json
```

Result: exit 0; eight deployment cells and the owner cell found in the captured
evidence; 13 TestTool fixtures marked non-reusable; three admission blockers;
`safe_to_broadcast=false`; zero transactions constructed or broadcast.

## Remaining work

The central task remains open: build the research-only native transaction
producer that replaces every fixture dependency/OutPoint with exact canonical
deployment, funding, and prior-transition outputs; constructs and signs all
transactions in dependency order; uses existing Morph codecs, authorization,
proof, reduced-release and child-materialisation verifiers; and emits a
complete sanitized signed bundle. Then add a real node runner and adapt the
WO-05 branch-control infrastructure without reusing its atomic Factory
transactions. This work can continue offline before any Factory broadcast;
the expired two-member envelope is a separate broadcast gate, not a reason to
skip transaction construction.

No WO-08 consensus or reorganization claims are advanced by this checkpoint.
