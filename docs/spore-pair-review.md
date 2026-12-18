# Spore v3 and RNA pair review

See [independent RNA policies](rna-core.md) for the separate `MORPHRN2` experiment.

The host modules `morph_script_common::spore_rna` and `spore_custody` provide an experimental offline review of two cells. An unclustered Spore carries an immutable policy commitment. An optional second 32-byte commitment binds the application’s portable birth descriptor. The RNA Type arguments bind the original Spore Type script hash and the policy. Keep the exact descriptor preimage with both participants.

Use `SporePairTag::encode` and `parse` for native Molecule data and
`SporeCustodyPair::verify_geometry` with the actual data and scripts. The
extra digest costs 32 bytes of occupied capacity. Validate the owner, the
Vault, both possible wallet outputs and both individual capacities.
Use `verify_admission` to compare the wallet and frozen checkpoints.

`SporeCandidate::build` constructs one beneficiary and at most sixteen
positive wear actions. Verify from the frozen opening and require extension
of the previous trace. Allocation-only updates preserve game counters.
`settle` derives the unique successor relative to a supplied authenticated
settlement context. `verify_exit` checks the resolved pair and recipient.
The complete transaction must also enforce input selection, output
uniqueness, signatures, live funding, challenge rules and fees.

This is an offline format and verification library. These host modules do
not enable Spore custody in the released State or Vault contracts, Hub,
signers or wallet. Never send an asset to a Vault based on this review.
The application owns progression rules beyond the bounded wear counters.

```sh
cargo test --locked -p morph-core --test spore_custody_trace --test spore_rna_pairing
make build-contracts verify-contract-manifest
```

## Isolated asset channel on a development chain

The separate experimental `MORPHSP1` profile exercises a single Spore and
its RNA Cell. Use disposable local test assets only. Build with
`scripts/build-spore-contracts.sh`. It compiles four dedicated RISC-V
binaries, embeds the actual RNA ELF digest into the returning native Mutant,
and writes under `target/spore`. The eight ordinary release binaries retain
their existing manifest. A host installation alone cannot enable custody.

The profile uses the 64-byte content variant. The policy binds the native
Spore v3 and Mutant lifecycle Type IDs and ELF digests, the rule ID and ELF,
the standard Type ID code hash and both dedicated lock binaries. Code and
policy dependencies must have the immutable deployment lock. A standard
secp256k1-blake160 wallet holds both member Cells. The Mutant requires the
exact companion Type, including the policy and original Spore script hash.
The RNA Type enforces mint, wallet transfer, wear, admission and retirement.

Admission consumes a funding input followed by the pair. Outputs 0, 1 and 2
are a new standard Type ID State with an 800 CKB carrier, the original Spore
and the frozen RNA. The vault arguments bind the Type ID anchor, a relative
24-block delay and the State Type and Lock script hashes. Reserve occupied
capacity before admission, including the 32-byte identity and both possible
wallet destinations. Participant zero owns the opening pair and receives the
carrier on exit. Additional wallet inputs pay fees.

The 450-byte configuration encodes the eight-byte magic, network genesis
commitment, State Type hash, two compressed participant keys in custody
order, 216-byte pair and 96-byte frozen checkpoint. Verify the actual chain,
participants, deployments, funding body and initial signed exit before
funding. A candidate body contains a little-endian u64 sequence, a 32-byte
application commitment and the complete bounded candidate. Both participants
sign the domain-separated digest using compact secp256k1 signatures in
configuration order. Store the opening, latest complete body, signatures,
dependencies and application journal independently on both sides.

| Witness at input 0 | Effect |
| --- | --- |
| 1 and two 64-byte signatures | Publish or supersede at output 0. Its data is the original configuration followed by the signed body. Require a higher number and the prior wear prefix. The pair stays frozen. |
| 2, two signatures and a body | Retire by mutual consent. Close signatures also commit to the exact spent State OutPoint. |
| 3 alone | Finalise the published body after 24 relative blocks from the latest correction. |

Retirement consumes State and pair in that order and destroys the State.
Output 0 refunds the carrier. The next two outputs preserve the original
Spore, capacities and RNA identity with the derived successor at the selected
beneficiary. A separate wallet transaction can transfer the intact pair.

This development profile has no fungible allocation, payment routing, Hub
or production signer workflow. Paid sales in the channel, official issuance,
application evidence semantics, persistent watcher operation and real-asset
deployment remain outside this experiment. The scripts enforce the bounded
trace, signed commitments and physical disposition. A game verifier must
also validate the actual lessons, skills and provenance.
