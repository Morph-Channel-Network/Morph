# Remaining review and approval actions

This is a research publication candidate based on qualified source checkpoint `7ed86fce71d9eff406d0d0844b8753f0eb02fc23`. It is not an execution authorization. The candidate has not been pushed or opened as a PR. PM review of the publication package is the next publication decision.

## Required release-owner disposition before any native setup transaction

The designated release owner must review and explicitly approve the exact checkpoint, isolated local `ckb_dev` genesis `0xb46fdbbf9330e6b14b9e8fe9c929169834ad6c731bf2f8b49f4d6da7ff23250d`, and the separately prepared candidate contract manifest. The candidate differs from the checked-in upstream release manifest for `morph-state-type`, `morph-factory-type`, and `morph-factory-vault-lock`; full hashes are in [verification and resource evidence](verification-and-resource-evidence.md).

The release owner must review each proposed funding and deployment transaction, its exact inputs, outputs, change, fee and deployment identity before it is submitted. The current producer template requires 15 wallet-locked funding cells totaling 27,000.0502 CKB and five candidate deployment cells totaling 684,133 CKB, plus two canonical immutable code dependencies. The sum of these output capacities and 14 lifecycle template fees is 711,133.7003 CKB before separate setup fees. These are capacity requirements; they do not state a net loss. No setup transaction has been submitted for the Factory lifecycle.

## Policy decisions before admission

The release owner must resolve both existing-policy conflicts through the normal policy review process:

1. The current checked-in envelope expired on 2026-12-04 and `PreproductionEnvelope::validate` requires exactly two Factory participants. The proposed research case has exactly three. The current validator must not be bypassed.
2. The Factory custody cap is 10,000 CKB, measured by the State carrier plus complete Vault capacity. The constructed lifecycle's maximum gross input capacity is 13,000.0001 CKB. The runner compares these different metrics. Preserve the 10,000 CKB custody limit; obtain an approved disposition and regenerated request before execution.

The release owner must also approve the exact admission scope and activation window after setup outputs are canonical, the runner has produced a native bundle/request, and the request's genesis, deployment identities, transaction capacities and fee schedule have been reviewed. The present candidate has no native request hash because required native OutPoints do not yet exist.

## Approval authenticity and execution evidence

The runner's current `research_authorization.v1` file is plain JSON. It checks a request digest, policy identity, `authorized: true`, a nonempty reviewer string and expiry, but does not authenticate the release owner. This is not machine-verifiable approval. Do not treat a hand-written file as release-owner authorization. The organization must establish approval outside this weak local field check before any broadcast is considered.

After those approval gates, an operator would still need to collect canonical Factory lifecycle execution evidence: input/dependency liveness, each submitted transaction and fee, canonical commitment before advancing, relative-maturity boundary behavior, the partial exit, retained custody, child materialisation and recovery, and a controlled reorganization exercise. Durable signer sequence reservations must remain monotonic through reorganization. The runner exists, but none of this actual-node Factory lifecycle evidence has been collected.

## Scope boundary

No request is made here to alter upstream policy, create an authorization file, submit setup transactions, execute the lifecycle, push a branch, or open/modify a PR. PR #66 remains the separate open experiment and was left intact.
