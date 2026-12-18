# Spore v3 and RNA pair review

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
