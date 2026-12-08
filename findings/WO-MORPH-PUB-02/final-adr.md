# Final ADR — off-chain Factory rights adjudication with partial exits

**Decision: accept as a research candidate; defer protocol and native-devnet acceptance.**

This candidate demonstrates, in the host model and CKB-VM, how complete off-chain Factory rights certificates can be adjudicated before the existing custody-changing operations run. Alice can partially withdraw from the selected allocation. Bob can materialise a child from his remaining selected entitlement while the reduced Factory and its carrier remain live, then the Factory can open a later epoch. This is a bounded three-member, one-native-CKB-Vault candidate. It does not establish real-node timing, native Factory transaction acceptance, or reorganization safety.

## Decision criteria from issue #65

| Issue #65 criterion | Status | Evidence and boundary |
| --- | --- | --- |
| Define the transition table from initial funded State through publication, challenge, maturity, claims and the next custody context. | **Demonstrated** | The WO-MORPH-07 ADR gives the `RESOLVED → OPEN → CHALLENGING → RESOLVED` table, with fallback, publication, higher correction, maturity and explicit next-epoch opening. The table is a candidate state machine; native consensus acceptance is still unverified. |
| Publish an older off-chain state, then confirm a higher correction with fresh external fees and no new member signatures. | **Bounded** | The deterministic host model and CKB-VM lifecycle exercise multiple certificates, old-state publication, higher correction and separately funded State-only fees. This is TestTool evidence. There is no native transaction, confirmation-boundary or actual fee-wallet result for this Factory lifecycle. |
| Ensure every custody-changing path, including reduced release and child creation, respects the selected allocation; account for outstanding exact approvals and cooperative signing freezes. | **Bounded** | CKB-VM phase gates reject reduced operations in `OPEN`/`CHALLENGING`; Alice's ReducedRelease and Bob's ReducedChild pass in `RESOLVED`, preserving backing and retained custody. Exact transaction approvals remain bound to a source State and transaction. There is no implemented global cancellation or authenticated freeze/clear protocol for already signed but unconfirmed competing approvals; a source-State spend can still race until one transaction is canonical. |
| Define completion, durable evidence, and recovery after withheld receipts, coordinator loss or reorganization. | **Bounded** | Members must durably hold complete signed certificates, full bounded rights data and recovery material before treating an update as recoverable. The host model demonstrates withheld final-certificate and incomplete child-receipt cases. It also models rollback/replay with fresh fees. It does not prove real backup availability, fair exchange, or canonical recovery across node reorganizations. A certificate holder can publish only the complete certificate and data actually received. |
| Preserve backing, executable claims, retained floor/carrier; compare update frequency and signing cost; bound proof size, validation cost, correction time and fees. | **Bounded** | The one-asset three-member VM fixture checks sorted full rights against backing, exact compact proofs, external fee inputs, payout geometry, retained floor and child recovery. State data measures 379 bytes; occupied State floor is 529 CKB; the fixture uses a 1,000 CKB State carrier. VM cycles, packed sizes and 0.05 CKB fee fixtures are reported below. Native confirmation time and fee cost are unmeasured; avoided routine transactions are a workflow estimate, not a measured economic result. |
| Record accept/defer/reject and track implementation separately from devnet acceptance. | **Demonstrated** | This ADR accepts continued research and defers native/protocol acceptance. Contract/VM implementation exists. The native lifecycle runner exists, but the three-member Factory lifecycle and controlled reorganization have not been executed on a node. |

## Candidate transition and authorization model

The candidate fixes membership at three, uses one native CKB Vault and commits a complete ordered `ReserveClaim` record for every member. `RESOLVED` is the only phase that permits custody changes. An explicit N-of-N opening consumes the current State and fixes the epoch identity, opening rights root, Vault manifest/OutPoints, deployment, network, membership and challenge policy. It enters `OPEN` without consuming the Vault.

During `OPEN`, a permissionless fallback can select only the authenticated opening allocation. A complete N-of-N certificate can publish a later allocation and enter `CHALLENGING`. A higher complete certificate may correct the selection during that window without collecting new participant signatures, provided its signatures and complete records were previously delivered. Each confirmed correction restarts relative-block maturity. Permissionless maturity returns the State to `RESOLVED` without spending Vault cells. The fixed roster must explicitly authorize each next epoch.

Only after maturity may existing `ReducedRights`, `ReducedRelease`, `ReducedDeposit`, `ReducedChild` and cooperative full-custody paths act. Proofs are checked against the selected root; full records must recompute that root and fit the Vault backing. ReducedRelease updates the rights root and retained Vault set. ReducedChild consumes the selected member's chosen amount and binds the child to the parent State OutPoint and transaction, child funding anchor, recovery authorization and delivery receipts. It leaves the remaining Factory State/Vault live. Terminal MORPHFM remains exact-transaction N-of-N cooperative redistribution. It does not force terminal payouts to equal adjudicated rights and is not permissionless selected-right settlement.

Off-chain certificates are separate from existing transaction approvals. In the deterministic host model, a modeled signer journal reserves monotonically increasing certificate sequence values and does not roll those reservations back after a modeled reorganization. This is model behavior, not production signer integration: the candidate does not implement or qualify a production journal service, durable storage, key management, or signer deployment. Existing exact-body approvals remain bound to their source State and transaction, so they cannot consume a successor after the source is canonically spent. Before that spend confirms, an already signed competing transaction can still race. The candidate has no network-wide revocation or freeze acknowledgement for outstanding signatures; this remains an operational and security limitation.

An update is recoverable only when each required participant or recovery operator has the complete N-of-N signed certificate, all bounded rights records/proofs needed to reproduce it, the source State/custody context, and durable non-equivocation reservation state. For child creation, both child recovery authorizations and required delivery receipts must exist before the parent custody transaction is signed/submitted. A receipt proves a delivery statement, not ongoing backup availability. Withheld signatures, withheld final receipts, coordinator loss before complete delivery, or an unavailable fee input can delay the intended latest state indefinitely. No fair exchange or unconditional latest-state guarantee is claimed.

## Measured VM resources and custody geometry

These figures are the WO-MORPH-08 CKB-VM regression record for the candidate source; they are not actual node transaction measurements. State occupancy is based on the packed State output scripts and data. The 379-byte phase State has a 529 CKB occupied floor (52,900,000,000 shannons). The lifecycle fixture carries 1,000 CKB in the State cell, 471 CKB above that floor. The earlier 306-byte State floor is 456 CKB.

| Operation | VM cycles | Packed transaction bytes | State data bytes | Fee fixture |
| --- | ---: | ---: | ---: | ---: |
| Epoch opening | 14,618,192 | 2,065 | 379 | 0.05 CKB |
| Opening-allocation fallback | 7,514,806 | 1,674 | 379 | 0.05 CKB |
| Certificate publication | 20,126,668 | 2,065 | 379 | 0.05 CKB |
| Higher-state correction | 20,089,550 | 2,065 | 379 | 0.05 CKB |
| Maturity | 7,508,583 | 1,674 | 379 | 0.05 CKB |
| Alice ReducedRelease (2,000 CKB) | 9,136,353 | 3,296 | 379 | 0.05 CKB |
| Retained Factory activation | 1,937,357 | 1,329 | 379 | 0.05 CKB |
| Bob ReducedChild (500 CKB) | 9,959,278 | 5,797 | 379 | 0.05 CKB |
| Successor epoch opening | 14,618,192 | 2,065 | 379 | 0.05 CKB |
| Successor fallback | 7,507,341 | 1,674 | 379 | 0.05 CKB |

Fee fixtures authenticate a standard CKB SighashAll wallet and return change to it inside CKB-VM. They are not measured node fees or relay-policy observations. The sample begins with 9,000 CKB member entitlements, an 800 CKB Vault reserve and a 1,000 CKB State carrier (10,800 CKB total custody). After Alice withdraws 2,000 CKB, retained Vault capacity is 7,800 CKB (700 reserve + 7,100 business), plus the 1,000 CKB carrier. Bob's 500 CKB child leaves 7,300 CKB in the retained Vault (300 reserve + 7,000 business), plus the same 1,000 CKB carrier. Child carrier and external fees are separately funded. These are VM fixture amounts, not native output observations.

The expected workflow benefit is fewer chain transactions for repeated rights updates while all participants can still coordinate N-of-N signatures. Opening, fallback, publication, correction and maturity remain on-chain State-only operations with independent external fees. No update-frequency, native fee, or end-to-end correction-time benchmark was recorded.

## Publication and native-execution boundary

The native lifecycle runner was added at checkpoint `7ed86fce71d9eff406d0d0844b8753f0eb02fc23`, but the actual three-member Factory lifecycle has not been executed. Existing WO-MORPH-08 node evidence covers isolated-node setup, disposable coinbase consolidation and canonical deployment of eight code cells only. It has no Factory State, rights, withdrawal, child or Factory-reorg transactions. The later WO-MORPH-08C producer qualifies deterministic offline reconstruction and CKB-VM replay; it is not node acceptance evidence.

The current checked-in preproduction envelope expired on 2026-12-04 and requires exactly two Factory members. The candidate native runner requires three. Its source also compares the maximum gross transaction input capacity against `factory.max_capacity_shannons`; for the 08C three-member request that gross input peak is 13,000.0001 CKB, while the intended admission metric is Factory custody and the current cap is 10,000 CKB. The admission implementation defines custody as the State carrier plus Vault capacities. Gross input capacity is funding exposure, not Factory custody. Do not raise the custody cap to make this runner comparison pass.

The 7ed candidate ELFs also differ from the checked-in release manifest for `morph-state-type`, `morph-factory-type` and `morph-factory-vault-lock`. The request can only be admitted after the release owner reviews the candidate manifest, exact policy, setup transactions and exact constructed request. The current runner's authorization file is plain JSON: it checks `authorized`, request hash, policy identity, nonempty reviewer text and expiry but does not cryptographically authenticate the reviewer or release-owner approval. Treat it as an operator-supplied gate, not machine-verifiable authority. Do not broadcast under this candidate without an authenticated approval process and release-owner disposition of the listed blockers.

The W08 experiment's 10,800 CKB modeled root custody and the later 08C producer's 10,000 CKB root scenario are different fixtures. The 13,000.0001 CKB gross-input observation applies to the 08C admission request, not the 08 CKB-VM lifecycle. They must not be combined into one capacity result.

## Additional implementation scope

The candidate also tightens Factory metadata-only `update_number` validation: the previous strictly increasing check (`new > old`) is now exactly one-step progression (`new == old + 1`, with overflow checked). This is a source-level behavior change outside the certificate journal model and should be reviewed as part of the patch.

## Final disposition

The research evidence supports continued review of the design and the CKB-VM composition of adjudication, partial release, retained custody and child materialisation. It does not support production acceptance or a claim of native lifecycle qualification. Before any native run, resolve authenticated release-owner authorization, update the research admission policy through its existing review process, reconcile the gross-input/custody guard without weakening the custody policy, approve disposable funding/deployment transactions, execute the exact native lifecycle, verify canonical outputs and fees, and test maturity boundaries and controlled reorganization while retaining signer reservations.
