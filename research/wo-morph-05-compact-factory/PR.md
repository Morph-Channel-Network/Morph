# Proposed pull request

## Title

Explore compact atomic settlement for off-chain Factory allocations

## Description

### Motivation

Morph issue #65 raises the question of how successive off-chain Factory allocations can be safely challenged, finalized, and recovered. This package records an additive research candidate for a fixed-membership Factory lifecycle. It does not claim to completely solve the issue.

### Candidate

The experimental profile binds a fixed two-participant Factory to one native-CKB Vault and a complete N-of-N allocation certificate. It supports initial recovery, publication of an older valid allocation, correction by a higher state, a relative-block challenge delay, and permissionless atomic settlement of every participant's allocation. Settlement returns the State carrier and uses separately authenticated fee inputs.

The compact State retains the complete signed certificate and both full payout Scripts. It reduces State data from 911 to 628 bytes and the qualified carrier from 1,200 to 766 CKB. The more aggressive hash-only payout representation was not selected because it would require separately available payout Scripts for recovery.

### Verification

The package includes the targeted CKB-VM workload, isolated CKB v0.210.0 runner, controlled two-node fork runner, selected machine-readable measurements, artifact hashes, and an architecture decision record. The recorded qualification passed 7 VM tests and demonstrated the funded lifecycle, premature and duplicate-spend rejection, correction reorganization recovery, and settlement reorganization replay in the tested local setup.

The experimental candidate passed the original WO-MORPH-05 CKB-VM and controlled local real-node qualifications represented by the included evidence. The adapted publication harness has not been independently compiled or rerun; its reproduction commands have not been verified end to end. A focused compile attempt did not produce a completed build result. The included qualification evidence is from the original candidate runs, not a fresh run of this packaged harness.

The package contains no contract changes under Morph's production directories. Reproduction uses fresh local test assets and OS-generated ephemeral research keys.

### Limitations

This is a fixed two-participant, single native-CKB experiment with atomic settlement rather than independent incremental claims. Research payout-lock fixtures use AlwaysSuccess. Latest-state enforcement depends on complete certificate availability, monitoring, fees, submission, and confirmation before a conflicting settlement. Fork qualification is controlled and does not prove universal reorganization safety. There is no legacy migration, child-channel integration, production readiness, or independent security audit.
