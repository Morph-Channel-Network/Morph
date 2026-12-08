# WO-MORPH-PUB-02 publication audit

Audit date: 2026-12-08. Candidate base: qualified checkpoint `7ed86fce71d9eff406d0d0844b8753f0eb02fc23`. Verified upstream `origin/main` resolves to `312439a90d0f6f3460d304d5b6d835d03a082ce5`, the supplied baseline.

## Scope and completeness

The final source diff from the verified main baseline includes the Factory adjudication witness/state implementation in `contracts/morph-script-common`, shared host/runtime integration in `crates/morph-core`, the test-only host model and CKB-VM fixtures, the offline producer example, the local native runner/RPC confirmation support, and the WO-MORPH-06/07/08/08B/08C research records. These implementation layers are dependencies of the reported scenario: phase-state parsing and signing; transitions; existing reduced release and child-materialisation validation; complete replay fixtures; and reproduction/evidence.

The publication candidate does not include files from the ignored `target/` output trees. No deployed ELF binaries, target build products, generated native bundles, operator key files, recovery packages, credentials, or user wallet data are included. The complete candidate diff and per-file inventory are generated into the review ZIP after the final commit.

## Changed-file review

The source change groups are:

- `contracts/morph-script-common/src/factory_multi_asset*`: phase-aware adjudication transitions and existing Factory reduced-operation source gates.
- `crates/morph-core/src/factory_multi_asset_reduced.rs` and test wiring: host-side phase-aware validation and script/VM integration.
- `crates/morph-cli/src/devnet*`, `preproduction.rs`, `rpc.rs`: test funding helper, exact native bundle preparation/verification/admission request and sequential runner, canonical confirmation-height RPC support, and a review-only policy identity helper.
- `crates/morph-core/examples/wo_morph_08c_produce.rs` and `crates/morph-core/Cargo.toml`: deterministic offline producer entry point and its example dependencies.
- `crates/morph-core/tests/**`: contract/VM tests, deterministic test-only host model and adversarial/replay fixtures.
- `findings/WO-MORPH-06` through `findings/WO-MORPH-08C`: architecture, qualification, captured reports, fixture data and reproduction scripts.
- `findings/WO-MORPH-PUB-02`: this final ADR, publication description, audit, evidence and reproduction record.

The exact path list is in `changed-files.tsv` inside the ZIP. All paths were inspected against the full diff. No unrelated product features or broad dependency upgrades were found.

The mature-cell consolidation helper in `devnet.rs` is gated by `#[cfg(all(test, feature = "devnet"))]` and its test is ignored by default. It was used only to prepare disposable local deployment funding in the earlier code-deployment experiment. It is absent from normal CLI builds and does not participate in the adjudication contract or lifecycle runner. The other CLI additions are research-runner entry points or their supporting functions; no existing command behavior or global admission policy changes.

One additional source behavior change is included and must be reviewed: the Factory metadata-only `update_number` check changes from strictly increasing (`new > old`) to exactly +1 (`new == old.checked_add(1)`). This is distinct from off-chain adjudication and is called out in the ADR and proposed PR description.

## Duplicated, temporary, and checkpoint-specific artifacts

- The WO-MORPH-06 host model deliberately re-expresses one bounded scenario for deterministic adversarial testing. It is `#[cfg(test)]` support, not a second production transition engine. It must not be presented as contract execution.
- CKB-VM TestTool transactions in `transaction-fixtures*.json` are synthetic and remain labeled by checkpoint. They are not converted to native transactions. The 07B fixture is retained because the 08B preflight reads it; the 07C fixture and 08C producer bundle describe later shapes.
- The two historical `source-diff` patch files were removed from the publication branch because the final diff is already the canonical complete source diff and those files duplicated implementation changes.
- Historical 07B logs remain attributed as 115-test results; final 07C/08 regression logs are separately identified. No counts from distinct checkpoints are added together.
- The `WO-MORPH-08` node deployment evidence is a different scope from the Factory lifecycle. It records eight contract-code deployments and a funding control, not any Factory State, rights, withdrawal, child or reorganization transaction.
- No temporary build tree, candidate ELF, local target output or generated native bundle is tracked.

## Machine-specific and sensitive material

Personal checkout, Cargo target, temporary-key-file and test-store paths were normalized to placeholders or `$CARGO_TARGET_DIR`; the WSL service inventory and device-capacity diagnostic in the WO-MORPH-06 report were removed as irrelevant to the protocol result. Captured transaction hashes, cycle counts, output capacities, and cell data remain unchanged. The evidence and test logs retain their output values, but path-only strings were normalized for publication; see the reproduction commands for executable paths.

No private recovery package, wallet private key, mnemonic, or real authorization secret is included. The host model uses deterministically generated test keys (`SigningKey::from_bytes` over repeated test bytes); packed test fixtures contain public research signatures and synthetic cells. These fixtures are not safe as production keys or live funds. Historical command output uses placeholders such as `<external-owner-key-file>` instead of local private-key paths.

## Manifest, policy, and admission audit

- No `release/factory-preproduction/contracts.json`, `envelope.json`, Cargo lockfile, global participant limit or checked-in admission file changes are in the candidate diff.
- `preproduction.rs` adds `review_admission_identity` to let an operator compute a request identity for review without accepting an expired envelope as execution authorization. The execution path still uses `verify_admission_identity` and validates current envelope expiry.
- The proposed candidate manifest differs from the upstream pinned release manifest in `morph-state-type`, `morph-factory-type` and `morph-factory-vault-lock`. These identities are disclosed in `findings/WO-MORPH-08/qualification.md` and the publication evidence. This is an admission blocker, not a policy change.
- The current envelope expired 2026-12-04, requires two participants, and caps Factory custody at 1,000,000,000,000 shannons (10,000 CKB). The adjudication lifecycle in WO-08 models 10,800 CKB initial custody; the distinct WO-08C runner scenario models 10,000 CKB custody.
- In `wo_morph_08c.rs`, `execute` compares the maximum gross input of any transaction with `factory.max_capacity_shannons`. The 08C request's 13,000.0001 CKB gross input is not 13,000.0001 CKB Factory custody. Existing admission code defines custody as State carrier plus Vault capacity. This guard/policy metric conflict blocks execution. The 10,000 CKB custody cap must not be changed to fit funding inputs.
- `research_authorization.v1` is a plain JSON gate. The runner checks the request digest, policy identity, `authorized == true`, a nonempty reviewer string and expiry. It does not authenticate the release owner or cryptographically bind approval to the reviewer. Treat this as an operator-controlled check, not an authorization boundary. This is a security blocker before any broadcast.

## Remaining security and qualification findings

1. **Authorization authenticity (blocking):** a local operator can construct the JSON authorization value the runner accepts. Approval authority is external to the code and cannot be verified by the runner.
2. **Transaction identity and execution boundary (bounded):** the native admission request binds each transaction's raw transaction hash plus capacity and deployment fields; the raw hash excludes the signed witness bytes. Runner verification parses the packed bundle and applies predicted transactions through its lifecycle cell ledger, then rechecks native live inputs/dependencies. It does not independently execute the candidate scripts in a VM. Witness mutation and script execution are therefore not independently qualified by `verify`.
3. **Signer integration (unresolved):** monotonic certificate-sequence reservations are exercised only by a deterministic host model. No production signer journal service, durable storage, key management or deployment is implemented or qualified.
4. **Exact-approval race (unresolved):** exact-body signatures are source-State-bound, but already signed unconfirmed competing spends can race before one consumes the source. There is no signed freeze/clear protocol or acknowledgement for outstanding approvals.
5. **Certificate availability (bounded):** the newest fully signed certificate can be withheld. No fair exchange or latest-state guarantee exists. Update completion requires durable certificate, rights-data and recovery evidence at the required participants.
6. **Reorganization recovery (unresolved on chain):** model rollback/replay exists; no competing native branch was used for the Factory lifecycle. Durable signer sequence reservations must remain monotonic across any canonical rollback.
7. **Native lifecycle (unqualified):** the runner exists but has not executed Factory funding, activation, certificate publication/correction, maturity, reduced exit, child materialisation/recovery or a Factory reorganization on an actual node.
8. **Node fee and timing (unqualified):** CKB-VM fees are fixtures; no native Factory fee debit, relay, confirmation delay or relative-block boundary was observed.
9. **Resource interpretation:** the 529 CKB State occupied floor and 1,000 CKB carrier are direct CKB-VM/packed-output measurements; 0.05 CKB transition fees are fixture inputs, not production fee estimates.

## Public issue and prior experiment

Issue #65's criteria and current issue body were reviewed from GitHub. PR #66 was confirmed open before this publication and remains a separate prior experiment; this publication does not close, replace, or modify it. The audit was prepared for PM review before publication; the approved publication is a separate draft PR from `research/wo-morph-pub-02`.
