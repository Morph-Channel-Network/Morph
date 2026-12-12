# Factory allocation updates and voluntary departure

The dispute profile implements the fixed-roster allocation updates in [issue #65](https://github.com/Morph-Channel-Network/Morph/issues/65). The lifecycle follows the nonterminal selection explored in [PR #67](https://github.com/Morph-Channel-Network/Morph/pull/67). An independent retirement transaction adapts the [voluntary departure experiment](https://github.com/Ticoworld/Morph/blob/d7a44b7ecb3fa53b86e310e15ddddeb66169dd4a/findings/voluntary-factory-departure.md) to the current Factory Type and Vault Lock for [issue #48](https://github.com/Morph-Channel-Network/Morph/issues/48).

## Allocation updates

A Factory opts in at funding with a positive challenge delay in relative blocks. Use `devnet factory dispute policy --blocks N` to derive the commitment for root terms. Funding and activation keep the existing exact-body and exact-OutPoint ceremonies.

Each vote authorizes a higher-numbered rights snapshot for the same Factory Type, membership and exact Vault set. All members sign. Each signing journal reserves its vote before signing and checks the complete allocation, backing and conservation. The vote can be published with a separate plain wallet fee Cell chosen at publication time.

With bound Open custody, anyone holding the public context can begin a challenge from the initial allocation or publish a complete newer vote. A higher-numbered vote replaces the currently challenged allocation and restarts the block delay. Selection is permissionless at maturity. The selected State retains its identity and Vaults and allows existing reduced release and child materialisation. A full-consent custody replacement can open another round with freshly bound Vaults.

Use `factory-session dispute` to propose, accept, sign, import a receipt and export a complete certificate. Use `devnet factory dispute` to begin, publish and select. Before broadcasting, the native operator persists exact signed bytes and the before/after snapshots. The recover command can reestablish the canonical context or explicitly rebroadcast the exact saved bytes if the predecessor is live. Participants should retain their complete certificates and monitor the challenge window.

Use `export-receipt` to recover a previously persisted receipt after a lost response. `import` accepts a complete certificate for a locally reserved allocation. `import-published` restores receipts from a canonical publication when the journal already retains the complete proposal. When a different publisher opens the dispute, submit the complete higher certificate using `publish --live-state-out-point` and a saved context for the same custody.

For a unanimous operation on Open custody, every signer reviews the allocation reported by `factory-session dispute cooperative-base`. Set `cooperative_base_hex` in the preparation terms for full custody or all-member child materialisation. Exact signing reserves this source and prevents later votes on it. Normal child exit delivery, wallet signing, native preflight and activation apply. The unilateral path continues through challenge and selection.

## Voluntary departure

The retirement bridge consumes the selected State and its Vault, pays the departing member, and creates a fresh Factory for the survivors. The business capacity covers the departing claim. The fee wallet covers the payout's occupied capacity and the transaction fee. The shared reserve and carrier pass to the new Factory. Existing children have independent custody and exit authority.

The old roster authorizes exact retirement. The surviving roster signs an independent recovery digest for the same body and complete successor plan. Anyone can activate the successor using the Vault created in that transaction. Its next allocation uses the survivor roster only. No membership change is authorized by a zero balance alone.

The implemented succession profile admits a single CKB Vault and one CKB ReserveClaim per member. Each survivor uses `factory-session succession recover` to persist its exact successor before releasing the recovery receipt. Old members use `retire` after collecting all recovery receipts. The operator assembles the complete bundle, uses `devnet factory succession wallet-sign` and `submit` for retirement, and then activates the successor. Each survivor uses `adopt` on its original journal after canonical activation. Use `restore-predecessor` when the bridge is orphaned. Recovery retains both signing histories.

The three-to-two lifecycle passes CKB-VM and loopback CKB devnet verification, including rollback after both survivors complete a later vote. Run the native case with `factory smoke --succession-charlie-key-file` and an isolated, explicitly configured no-real-assets envelope with `factory.local_three_member_departure`. The regular controlled envelope admits two members.

The native desktop Inspector reviews Factory contexts, allocation proposals, detached receipts, complete certificates, exact cooperative requests, and departure bundles. Load the Factory preparation context as the base for an allocation document. The Inspector validates package contents and signatures offline.
