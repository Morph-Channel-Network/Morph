# Architecture decision: bounded atomic Factory settlement

**Status:** retain as an experimental research candidate; do not treat as a production design or a complete answer to Morph issue #65.

## Problem

Morph issue #65 asks how a Factory might support successive off-chain allocation updates while preserving safe challenge, finalization, and participant recovery. Existing immediate withdrawal paths do not by themselves supply the desired latest-state atomic settlement semantics.

## Alternatives considered

1. **Independent participant claims.** Each participant claims from a shared allocation commitment. This requires separate proof and fee paths, more state transitions, and a recovery-data story for each claimant.
2. **Permissionless atomic settlement.** One transaction pays all fixed members and returns the carrier. It requires all payout outputs to be executable at once, but each member receives its entire allocation in one terminal transition.
3. **Full live payout Scripts or hash-only payout identities.** A hash is smaller but cannot reconstruct the payout Script. The qualified candidate retains both full Scripts rather than depending on participants, a coordinator, or a hosted script registry to supply missing payout data.
4. **Compact versus original State.** The candidate drops context that the executing Type Script and immutable arguments can authenticate, but retains complete certificate and payout recovery material. The more aggressive 482-byte layout was not qualified.

## Decision

Keep the bounded two-participant, single native-CKB atomic model as the next research candidate. State authenticates a fixed Factory and Vault context, membership, payout identities, allocation, state number, and complete N-of-N certificate. Initial recovery evidence is present before funding. Successive certificates can be published and corrected without changing Vault custody. A higher confirmed State renews the relative-block challenge delay. After maturity, any party can settle all entitlements and recover the full State carrier, using independent fee funding.

The compact candidate uses 628 bytes of State data and 766 CKB of occupied carrier. The qualified fixture funds that carrier at 766 CKB, versus 1,200 CKB for the original State carrier. State plus a fixed 400 CKB Vault therefore commits 434 CKB less.

## Evidence

- Seven linked CKB-VM tests passed using Morph hashing, signature, participant commitment, capacity, and relative-block helpers.
- A local CKB v0.210.0 node committed deployment, funding, activation, older certificate publication, higher correction, initial recovery, and mature atomic settlement.
- Two isolated local CKB nodes qualified the tested correction reorganization and settlement reorganization paths, including restoration of custody and replay on the adopted branch.
- Baseline and compact transaction byte, cycle, and fixture fee measurements are in evidence/measurements.json.

## Consequences and limits

- Settlement is atomic across both members; this is not independent or incremental claiming.
- Complete payout Scripts remain in State. A participant or coordinator is not needed to reconstruct them, but the contract code dependencies must remain available.
- A higher signed certificate is not enforceable until it is complete, available to a watcher or participant, submitted, and confirmed before a conflicting terminal transition. Signature withholding and data withholding remain counterexamples.
- External authenticated fee inputs are required. The research does not guarantee fee availability.
- A settlement that becomes canonical before a newer correction is included can consume the source State. The controlled reorganization evidence covers tested two-node branches, not all network and rollback conditions.
- Payout locks, participant expansion, migration, child channels, tokens, production integration, independent claims, and security audit remain future work.

## Recommendation

**REVISE** before any production consideration. Maintainers should first review the immutable experimental authority boundary, availability assumptions, real-node results, payout-lock requirements, and an expanded independent reorganization plan. The package is suitable as an additive, falsifiable research contribution only.
