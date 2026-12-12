# Factory allocations, cooperative spends and voluntary succession

Adopt fixed-custody allocation certificates and bounded voluntary succession as separate Factory capabilities. Keep source, asset and output accounting on the current Vault-set paths. This decision addresses [#65](https://github.com/Morph-Channel-Network/Morph/issues/65) and the voluntary departure case of [#48](https://github.com/Morph-Channel-Network/Morph/issues/48).

## Allocation and execution

| Source | Authority | Target |
| --- | --- | --- |
| Bound Open | Anyone starts with the funded allocation | Challenging, same allocation and Vaults |
| Bound Open or Challenging | All-member portable vote, increasing number in the same custody context | Challenging, new allocation and fresh relative delay |
| Challenging | Anyone after relative maturity | Selected, same allocation and Vaults |
| Selected | Existing reduced or full authority | Exact release, materialisation or custody replacement |
| Bound Open | All-member exact cooperative digest, with the latest complete local allocation | Immediate full custody or materialisation, with new Vaults if retained |
| Selected | Exact retirement of old roster and independent recovery authorization of survivors | Unbound successor with new Factory identity |
| Unbound successor | Anyone with the matching Vault dependency | Bound Open successor |

The portable vote binds the current authority Type, complete rights root and exact Vault set. It carries no fee input. Each higher publication restarts the correction window, so members or their watchers have the committed delay to react. Selection and restricted operations share the current asset-conservation and retained-floor checks.

The cooperative input witness identifies the allocation. The separate all-member digest also commits the existing exact operation digest. The Type checks the context and executes the existing custody verification. Replacement Vaults prevent replay of votes for the consumed set. The journal refuses a cooperative approval while a vote is pending and durably reserves the exact source before key use. That reservation blocks newer votes on the same Open source even after restart or an orphaned spend. Existing exact replacement semantics retain every previously issued approval.

## Recovery and scope

Each signer retains the proposal before releasing a receipt. A participant recovers saved receipts without a key, imports a complete certificate matching a reserved vote, or extracts the missing receipts from a canonical publication of a saved proposal. A watcher with the latest certificate and a previously saved custody context can correct a live challenged State without obtaining the older allocation's preimage. The recipient should treat a vote as complete only after persisting the complete certificate and allocation. Timely publication and receipt availability remain liveness assumptions during isolation.

The local qualification profile admits three members with one plain CKB Vault and one CKB claim per member for succession. The bridge pays the departing business claim, preserves the reserve and carrier for the survivors, and gives them an independently signed, permissionlessly activatable successor. Survivors persist the complete plan before authorizing recovery. Both signers adopt the result at their existing journal paths after canonical activation, preserving the predecessor in each journal. An orphan restores that predecessor and its existing reservations. Replaying the exact bridge and activation reuses the retained successor journal. Existing children retain their own authority. Additional assets, joins, involuntary removal and threshold authorization require their own protocol decisions.

The native harness qualifies both-member certificate exchange, cooperative execution and isolated three-to-two departure with rollback and replay. The release envelope's regular admission is two members and no real assets. See the [operation guide](../factory-disputes.md) for the CLI steps and the [mainnet readiness gates](../mainnet-readiness.md) for deployment evidence.
