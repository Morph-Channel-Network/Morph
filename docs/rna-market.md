# Bilateral CKB exchange for RNA pairs

`MORPHMX1` is an experimental CKB-VM profile for one to four [MORPHRN2](rna-core.md) assets. It has no production deployment. Each asset consists of one Spore and its RNA. A sale changes the recipient of both cells and the CKB paid to each party. An asset's own capacity remains in its cells. The application state stays frozen during custody. The buyer can resume application updates after settlement.

The separate [growth profile](rna-growth.md) supports application events and CKB sales in one channel. It uses different binaries.

## Signed agreement

Both funders approve the opening transaction with their wallet locks. Each contributes one empty, untyped CKB cell. They choose two compressed channel signing keys, their payout lock hashes, a positive relative block delay, a fixed lot order and a positive price per lot in shannons. Wallet lock hashes and channel signing keys are separate fields. Both parties should verify their key, payout lock, dispute delay and the full ordered manifest before funding.

The first funding input and output index zero derive the unique market Type anchor. The Type, State lock and shared Vault lock use the same Data1 executable with disjoint args. The two locks require the exact market Type at input zero. The Type enforces the following transitions.

| Operation | Required transaction |
| --- | --- |
| Fund | Spend both contributions and all pairs owned by the declared sellers. Emit State zero and the frozen pairs. Every pair commits to both Type hashes, both data hashes and both capacities. Match the pinned RNA Core, Spore identity and policy. Reserve enough CKB for the worst purchase and enough capacity for both possible recipients. |
| Start | Either side can publish the opening allocation unchanged once to start the refund clock. It needs no further cooperation. |
| Publish or challenge | Spend only the State from custody. Preserve the funding terms and total capacity. Both signatures must authorize a strictly newer allocation. The successor restarts the delay. |
| Cooperate | Both sign a close digest bound to the live State outpoint. Use the current allocation or a newer one. Consume the State and every pair. |
| Finalize | Consume the same set after the relative block delay with the published allocation, without another signature. The CKB node enforces actual block maturity. |
| Both exits | Pay two exact plain CKB outputs followed by every pair, in order, to its selected owner. Only external untyped cells may supply fees and receive change. |

A signed allocation contains a u64 sequence, a beneficiary bitmap and two u64 balances. Bit i is the receiving party for lot i. Derive every balance from the opening contributions. For each lot moving away from its original seller, subtract the agreed price from the buyer and add it to that seller. Moving a lot back restores its original allocation. Repeating a proposal cannot accumulate an extra payment. The transaction cannot pay one allocation and deliver a different set of assets.

The [shared encoding](../contracts/morph-script-common/src/rna/market.rs) separates publication and close digests and binds both to the market Type, complete terms and allocation. The [VM implementation](../contracts/morph-rna-market/src/runtime.rs) checks the physical outputs. Keep the newest jointly signed state and monitor the chain throughout the challenge window. A stale state can win if nobody challenges it in time.

## Capacity and verification

The State data takes 189 bytes plus 41 bytes per lot. Including the capacity field and both scripts, the occupied capacity is 335 CKB plus 41 CKB per lot. The following values use CKB's occupied-capacity calculation on the constructed outputs.

| Pairs | One shared State | Separate States | State capacity saved |
| --- | ---: | ---: | ---: |
| 1 | 376 CKB | 376 CKB | 0 CKB |
| 2 | 417 CKB | 752 CKB | 335 CKB |
| 4 | 499 CKB | 1,504 CKB | 1,005 CKB |

These are minimum occupied capacities for the State alone. Its actual capacity is the sum of both contributions. The fixtures use 2,200 CKB for the single-lot sale and 5,200 CKB for four lots. Each frozen Spore and RNA remains a separate cell. Contract deployment, storage of the event log, wallet reserves and transaction fees are separate costs.

Run the following from the repository root with the same pinned Spore source as the [RNA tests](rna-core.md).

```sh
SPORE_REPO=/path/to/spore-contract scripts/test-rna.sh --factory
```

The VM tests use native Spore, RNA, market and Factory binaries with fixture wallet locks. The channel and issuer signatures are real signatures under disposable test keys. The tests compare alternative spends in an isolated VM. They check relative since encoding without mining blocks or checking live-cell availability on a running chain.

- One meter with 120 hours of history changes hands for 1,000 CKB. Alice receives 1,600 CKB and Bob receives 600 CKB plus the pair. A stale publication, a newer challenge and a timed exit deliver byte-identical output cells and data to a cooperative exit. Bob then records a service.
- Four pairs share one State. Two sell and two return to the seller. Swapped cells and unmatched currency or recipient changes fail. An unsigned refund can begin once. A replay cannot restart the clock.
- In the Factory case a verified reduced release pays a member 500 CKB. The next transaction spends that exact outpoint as the buyer contribution for two lots priced at 100 CKB each. The buyer receives both pairs and 300 CKB back. The Factory and market have separate transactions and dispute domains. Direct Factory child materialization, pooled NFT rights and partial lot withdrawal remain outside this profile.

The experimental market leaves the eight release contracts and the original `MORPHSP1` application channel unchanged. The latter continues to exercise signed wear evolution during custody. Dynamic changes to a frozen market snapshot, negotiated price changes, live wallet UX and node-based settlement need further work.
