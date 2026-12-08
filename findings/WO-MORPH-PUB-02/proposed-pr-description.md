# Research: Nonterminal Factory rights adjudication with partial exits and child materialisation

## Summary

This research candidate adds a phase-aware Factory rights adjudication flow for a fixed three-member, one-native-CKB-Vault Factory. Complete N-of-N allocation certificates can be created off chain, published on chain, challenged by a higher previously signed certificate, and matured before existing rights-controlled custody operations run. CKB-VM evidence composes adjudication with Alice's partial release, retained Factory custody, Bob's child-channel materialisation, child recovery checks and a later Factory epoch.

Related: issue #65. The open experiment PR #66 remains unchanged and is not replaced by this candidate.

## Evidence

- The host model exercises monotonic signer reservations, full rights/proof checks, certificate withholding, reduced custody transitions and controlled rollback/replay.
- The CKB-VM suite exercises phase gates for Factory Type/Vault and child-origin paths, plus RESOLVED positive controls. Exact checkpoint evidence and resource figures are included in `findings/WO-MORPH-PUB-02/` and the earlier WO-MORPH-07/08 records.
- The offline WO-MORPH-08C producer reconstructs and replays 14 transactions, including partial exit, child materialisation and recovery. It rejects synthetic cell mismatches and is not native-chain execution.
- The native lifecycle runner exists, but actual Factory lifecycle execution has not been completed.

## Limits and blockers

- Research only; no protocol or production acceptance is requested.
- The checked-in devnet envelope expired on 2026-12-04 and admits two members. This scenario requires three.
- The current candidate ELFs differ from the upstream release manifest for three scripts. The upstream manifest is not changed by the candidate.
- The runner compares 13,000.0001 CKB gross transaction inputs to the 10,000 CKB Factory custody cap. The admission implementation defines custody as State carrier plus Vault capacities; gross funding inputs are a separate measure. This comparison prevents execution and must be resolved through policy review without raising or bypassing the custody cap.
- The current runner's JSON authorization file is not cryptographically authenticated; a nonempty reviewer string is not proof of release-owner approval.
- Native maturity-boundary, actual Factory fee, canonical lifecycle and controlled Factory reorganization evidence remains absent. Certificate withholding, incomplete delivery, coordinator loss, outstanding exact approvals and preconfirmation races remain bounded or unresolved as described in the final ADR.

## Review request

Please review the candidate state machine, exact CKB-VM evidence, measured resource bounds, the final ADR's criterion-by-criterion disposition, and the explicit native/admission/authentication blockers. Do not infer production readiness or node acceptance from these fixtures.
