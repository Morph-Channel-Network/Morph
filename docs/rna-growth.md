# Application updates during a paid RNA sale

`MORPHMX2` is an experimental, opt-in deployment. Build it with `scripts/build-rna-contracts.sh --growth`. Its market uses Data2 for spawning. Its Data1 RNA Core and native rule have separate code identities. The [original market](rna-market.md), `MORPHSP1` and the eight release contracts keep their existing binaries. No deployed pair changes profile.

## Funding and consent

Choose one to four [RNA pairs](rna-core.md). Check each pinned executable, its manifest and the capacity needed for the longest recipient lock. Use the original funding layout with `live::Head::opening`. The extra 32-byte history commitment brings the occupied State capacity with 32-byte Type args and 40-byte lock args to 408, 449 or 531 CKB for one, two or four lots. This is part of the locked balance. Pay fees separately.

Keep both assets of each pair unchanged in the Vault. Exchange a complete `live::Journal`, the funding transaction, manifests, opening application preimages and both signatures. Store independent copies before relying on a transfer. Apply `Journal::extend` to the published prefix, run `Batch::review` per lot, check the allocation and verify the signatures against the market Type hash. A private update has no on-chain backup. Retain the highest signed version and watch for a stale publication throughout the agreed dispute period.

Each turn records a new beneficiary mask (`0x80 | mask`) or an event for a zero-based lot. The ordered hash commits to the exact event bytes including evidence. A sale reprices the final allocation at the agreed prices. A resale back to the seller reverses that payment. There are at most 32 turns and eight events total. A position can settle and fund a new channel with its existing revision. The market verifies financial consent from both parties. Applications are responsible for any extra actor or delegation rules.

## Publication and settlement

1. Use `Journal::control` at witness zero. Publish signatures bind the Type, ordered history, terms and allocation. Cooperative signatures also bind the live State outpoint. The prefix must reproduce the published head exactly. Only a newer signed publication restarts the block delay.
2. For each changed lot `i` put `RNALOG01`, the event count byte and length-prefixed events (u16 little endian) in `WitnessArgs.input_type` at `2 + 2*i`. Each batch fits in 8192 bytes. Include any extra witnesses when signing external fee inputs.
3. For publication with events put all frozen Spore and RNA pairs first in raw cell deps as direct Code entries in funding order. The market checks each commitment, verifies issuer receipts against the frozen RNA outpoint and spawns the pinned application. The State can advance only on success. Publication exposes the private event data.
4. For cooperative close or mature finalization consume State and pairs in order. Pay both CKB balances followed by pairs in order. The market reconstructs every successor. Each changed RNA Type separately validates lineage, its actual input, issuer evidence and the policy by exec. A finalized head requires no new wallet approval from either channel party. A fee payer is still needed.

## Adding an application

Implement `Policy::initial` and `Policy::validate`. Call `rna::runtime::channel::apply::<YourPolicy>()` from the new RISC-V binary with `rna-growth` enabled and pin it through the `MORPHRN2` manifest. Use the same deterministic input-only logic in both execution contexts. The interface handles mint, standalone updates, publication and paired delivery. The core has no application allowlist. A custom binary that branches on execution context, relies on mutable deps or exceeds the delivery budget can strand funds. Test actual exits and check deployment hashes before funding. Issuer signatures attest to external events. Chain execution verifies the signed claims and local transition rules only.

Run `scripts/test-rna.sh --factory` for the existing Factory bridge and the new CKB-VM cases. The latter cover a [blueprint with a certified optimal layout](rna-layout.md), a metered asset serviced and resold, issuer scoping, refunds, two lots with distinct histories, and invalid steps even with joint signatures. Both market versions consume an actual reduced Factory release output in a subsequent funding transaction. The growth case uses the buyer's 500 CKB release, four active lots at 100 CKB each, eight events and 32 turns. It checks identical cooperative and disputed delivery of all four updated pairs and payouts of 1000 and 100 CKB. The test runs the Factory and market separately in CKB-VM with test wallet locks. The Factory itself does not hold a Spore. No proof verifier or production deployment is included.
