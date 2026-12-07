# WO-MORPH-08C native lifecycle producer

Research-only, fixed three-member native CKB profile. The runner accepts only
local devnet RPC endpoints. Public research signing keys and AlwaysSuccess
synthetic channel locks are test geometry, not production wallet authorization.

## Architecture

The existing lifecycle and operation builders use BuildContext. Existing tests
keep their TestTool context. OfflineContext derives the required funding and
deployment inventory, completes immutable direct code dependencies in stable
order, and constructs every dependent transaction and signature from the
supplied cell context.

The producer builds and independently replays 14 serialized transactions. Its
seed catalog includes scaffold-only cells used by construction templates.
Every seed records whether the final lifecycle requires it. Native preparation
resolves required cells from canonical RPC. Funding cells must match required
capacity, wallet lock, type and data. Deployment cells must contain the expected
executable ELF data hash. Their actual CellOutput and data are recorded, and the
script identity is derived from the actual code data hash.

The producer keeps predicted lifecycle outputs in its replay ledger. Native RPC
observations remain a separate source of confirmed cells and inclusion heights.
Before each transaction is submitted, the runner rechecks live inputs and
dependencies and checks relative block maturity against canonical confirmation
heights. It advances only after the node reports canonical commitment.

The old 16-item VM fixture includes opening_fallback, which competes with
sequence-one publication. The canonical sequential lifecycle contains 14
operations through successor opening. Fallback and adversarial branches remain
in existing contract VM regressions.

## Native execution

Run these commands from the repository root in Ubuntu WSL with the local CKB
devnet running at `127.0.0.1:18114`.

Create a deterministic template context with the existing producer.

    CARGO=/home/timot/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo RUSTC=/home/timot/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc make build-contracts
    cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --offline -p morph-core --example wo-morph-08c-produce -- --seed 1 --context-out target/wo08c-template-context.json --out target/wo08c-template.json

Copy target/wo08c-template-context.json to
target/wo08c-native-outpoints.json. Keep its cell order and kind fields. Replace
outpoint_hex for entries where required_by_lifecycle is true with explicit
native OutPoints. Scaffold-only entries may keep their template OutPoints.
Output and data fields in this file are ignored by preparation and replaced
with canonical RPC results for required entries.

Prepare, verify and generate the exact admission request against the local
devnet RPC.

    cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- devnet --devnet-only --rpc-url http://127.0.0.1:18114 wo-morph-08c prepare --template-context target/wo08c-template-context.json --outpoints target/wo08c-native-outpoints.json --context-out target/wo08c-native-context.json --bundle-out target/wo08c-native-bundle.json --repo-root . --toolchain 1.95.0-x86_64-unknown-linux-gnu
    cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- devnet --devnet-only --rpc-url http://127.0.0.1:18114 wo-morph-08c verify --bundle target/wo08c-native-bundle.json
    cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- devnet --devnet-only --rpc-url http://127.0.0.1:18114 wo-morph-08c admission-request --bundle target/wo08c-native-bundle.json --output target/wo08c-admission-request.json

The request file contains every transaction's input and output capacities,
fee, transaction hash, required deployment OutPoints, ELF hashes and
constructed script identities, plus the exact admission policy identity and a
request SHA-256. The research authorization file must use schema
morph.wo_morph_08c.research_authorization.v1 and contain
authorized=true, the exact request_sha256 and policy_identity, a nonempty
reviewer, and future expires_at_unix. The release owner supplies this reviewed
file after approving the exact request.

The current local envelope is expired, admits two Factory members, and has a
capacity cap below this three-member scenario. Execution therefore fails closed
until the release owner reviews and updates the research admission and approves
the exact request. After the envelope or contract manifest changes, regenerate
the admission request and obtain approval for its new request hash and policy
identity. With an authorized file, sequential execution is:

    cargo +1.95.0-x86_64-unknown-linux-gnu run --locked --features devnet -p morph-cli -- devnet --devnet-only --rpc-url http://127.0.0.1:18114 wo-morph-08c execute --bundle target/wo08c-native-bundle.json --admission target/wo08c-research-authorization.json

## Qualification

The producer qualification script checks deterministic reconstruction,
rebuilding descendants when explicit OutPoints change, 14 VM-qualified
transactions with exact fees, required versus scaffold-only seed cells, and
rejection of duplicate, missing, mismatched funding and mismatched deployment
cells. Run it with a fresh output directory.

    python findings/WO-MORPH-08C/qualify_producer.py --toolchain 1.95.0-x86_64-unknown-linux-gnu --out-dir target/wo08c-producer-gate

The native runner admission tests cover exact request binding, denied
authorization, expiration and policy identity mismatch. Preparation,
verification and request generation do not require broadcast authorization.
