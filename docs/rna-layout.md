# Certifying a manufacturing blueprint

A manufacturer wants to sell a layout for a fixed production problem. There are as many parts as slots. Each part must use a different slot. The seller publishes the cost of putting each part in each slot, then submits a proposed layout. Anyone can verify optimality for that exact cost table before paying.

The [policy](../contracts/morph-rna-policies/src/layout.rs) runs in an independent RISC-V program. It uses [RNA Core](rna-core.md) with deterministic verification and the ordinary 72-byte checkpoint. The application proof travels in the action so that the history root commits to the proof. The issuer evidence field stays empty. The example needs no trusted solver, solver key or change to the manifest encoding.

## State and action bytes

All integers are little endian. Each row and column number starts at zero. The dimension `n` is one byte from 2 through 31.

| Step | Previous state | Action | New state |
| --- | --- | --- | --- |
| Mint | None | None | One byte `00` |
| Publish a problem | Empty or certified | One byte `01` | `01`, `n`, then n² unsigned one-byte costs in row order |
| Certify | Published problem | `02`, then n signed 16-bit column prices | `02`, `n`, the 32-byte RNA state root of the problem, a u16 total cost and n one-byte slot indices in part order |

A published problem cannot change until it is solved. After certification a new version must use a different problem root from the one just certified. Keep the matrix and all event preimages with the history. The certified state alone identifies the original table by hash.

## Checking the certificate

The untrusted [host solver](../contracts/morph-rna-policies/src/layout/solver.rs) uses the Hungarian algorithm. Another optimizer may return any optimal assignment and matching dual prices. Subtract the first price from all prices to set the first one to zero.

For each part `i` assigned to slot `k`, the verifier computes `u[i] = cost[i,k] - price[k]`. It checks that every slot is used exactly once and that every cell satisfies `u[i] + price[j] <= cost[i,j]`. Summing these inequalities along any permutation gives the same lower bound, the sum of all row and column prices. The submitted permutation reaches the bound by construction. The verifier also recomputes the total cost. It uses signed 32-bit intermediates and visits at most 961 cells.

| Part | Slot 0 | Slot 1 | Slot 2 | Chosen slot |
| --- | ---: | ---: | ---: | ---: |
| A | 4 | 1 | 3 | 1 |
| B | 2 | 0 | 5 | 0 |
| C | 3 | 2 | 2 | 2 |

For this problem, prices `[0, -2, 0]` give row values `[3, 2, 2]`. The lower bound and selected cost both equal 5. The identity assignment costs 6. Both owners signing that inferior result still cannot authorize it. The proof covers only the mathematics of the published table. The accuracy of the inputs and the physical production process remain outside its scope. All entries are public. This is a specialized certificate with no zero-knowledge guarantee.

## Run the example

Run `SPORE_REPO=/path/to/spore-contract scripts/test-rna.sh`. The existing build selects the same Core, native rule and market as the other policies within each profile. Only the layout program and its manifest are specific to this application. The standalone and growth profiles retain their distinct deployments.

* The [host tests](../contracts/morph-rna-policies/tests/layout.rs) enumerate all six permutations for every 3 by 3 matrix over costs 0 and 255. They also check malformed and extreme witnesses.
* The [standalone VM test](../contracts/morph-rna-policies/tests/native/layout.rs) publishes the table, transfers the pair, verifies the new owner's solution and repeats with a 31 by 31 table.
* The [paid channel test](../contracts/morph-rna-policies/tests/native/evolution.rs) rejects signed invalid certificates at publication and cooperative close. It compares the complete outputs and data of cooperative close and mature unilateral settlement. Wallet locks are test fixtures. Both participant signatures and the application checks run in CKB-VM.
