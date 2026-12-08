# WO-MORPH-08B — Native transaction producer preparation

**Checkpoint status: PARTIAL.** This folder currently contains a read-only
native deployment preflight and an explicit lifecycle/reorganization plan. It
does not yet contain a packed native Factory transaction producer. No Factory
transactions were created or broadcast in this checkpoint.

## Why this stops at preflight

The eight code cells and the owner funding cell in the WO-08 evidence are from
actual canonical devnet transactions. The 13 WO-07B packed transactions,
however, were built against CKB TestTool cells and fixed test keys. Their raw
OutPoints, code dependencies, Factory identity, signatures and child contexts
are not valid on the native chain. The offline preflight preserves that
boundary and never rewrites the packed fixture bytes.

The native node is stopped. The preflight can consume the captured canonical
evidence, or optionally recheck the eight deployed code cells and owner wallet
cell through `get_blockchain_info`, `get_tip_header` and `get_live_cell` on an
isolated devnet. Its RPC allowlist contains no submission, mining, truncation,
or peer-control methods. The exact transaction construction and sequential
signing work remains outstanding, including activation, adjudication,
reduced withdrawal, child materialisation, child recovery, and successor
fallback.

## Run the offline preflight

From the Morph repository root:

```powershell
python findings/WO-MORPH-08B/producer_preflight.py --as-of 2026-12-07 --output findings/WO-MORPH-08B/offline-preflight.json
```

Optional live read-only check against the isolated WO-08 node:

```bash
python3 findings/WO-MORPH-08B/producer_preflight.py \
  --as-of 2026-12-07 \
  --rpc-url http://127.0.0.1:28414 \
  --output findings/WO-MORPH-08B/offline-preflight.json
```

The RPC form fails closed if the endpoint is not a devnet or if any captured
deployment/funding cell is spent or missing. It does not start a node.

## Prepared lifecycle and signing discipline

`producer_preflight.py` records the complete intended native ordering and the
controlled reorganization sequence. Every operation that consumes a State
must be rebuilt against its exact currently canonical OutPoint. A changed raw
transaction, State, epoch, challenge context, rights root, custody commitment,
or child recovery package invalidates signatures scoped to that context. Fee
inputs are independent wallet cells. Certificate withholding and incomplete
receipt delivery remain explicit liveness limits; this plan does not claim a
latest-state guarantee or fair exchange.

The eventual runner must derive each successor OutPoint from the exact
finalized raw transaction, query and compare the canonical input cells, and
sign only after the complete raw body and authenticated witness context are
fixed. It must stop before any Factory funding transaction unless the approved
admission envelope and exact code identity admit three members.

## Admission required before the three-member experiment

Do not modify the current envelope. It is expired (`review_by` 2026-12-04) and
sets `factory.participant_count` to 2. Before any Factory broadcast, the release
owner must review a **new** envelope/approval with:

- a future review date and the exact local-only devnet chain/deployment;
- exactly three Factory participants;
- native CKB only, no real assets, one Vault, and the existing child limits;
- a Factory capacity ceiling of at least **1,080,000,000,000 Shannons** for
  the currently qualified model (1,000 CKB State carrier + 800 CKB Vault
  reserve + 9,000 CKB business value), then recomputed from actual packed
  native outputs before approval;
- the exact deployed ELF and manifest identity, current admission policy, and
  a new stable admission ledger identity;
- an explicit no-production/no-public-network scope.

All other membership, expiry, enforcement, and release-authorization fields in
the existing envelope remain as written. No approval or broadcast is implied
by this research artifact.

The current one-trillion-Shannon ceiling is 10,000 CKB and is 80 CKB below
that model's 10,800 CKB State-plus-Vault custody floor. The 1.08-trillion
Shannon figure is derived from the retained-WO-07C test scenario; it still
needs confirmation against the exact native packed root outputs. Do not change
the current envelope or raise its ceiling by guesswork.

## Tests and evidence

Run the deterministic preflight tests with:

```powershell
python -m unittest findings/WO-MORPH-08B/test_producer_preflight.py -v
```

These tests qualify the artifact checks, lifecycle dependency ordering,
fixture non-reuse, and the no-broadcast boundary. They do **not** qualify CKB
transaction construction, participant signing, node acceptance, consensus
maturity, or reorganization behavior.
