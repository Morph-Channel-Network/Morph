//! Native signing-grade checks and exact replay for voluntary Factory departure.
use super::*;
use morph_core::FactorySuccessionPlan;
use morph_packages::factory_succession::{FactorySuccessionBundle, FactorySuccessionDraft};

#[derive(Debug, clap::Args)]
pub(crate) struct Evidence {
    #[arg(long)]
    pub bundle: PathBuf,
    #[arg(long)]
    pub admission_config: PathBuf,
    #[arg(long, default_value = "target/riscv64imac-unknown-none-elf/release")]
    pub contracts_dir: PathBuf,
}

#[derive(Debug, clap::Subcommand)]
pub(crate) enum SuccessionCommand {
    WalletSign {
        #[command(flatten)]
        evidence: Evidence,
        #[arg(long = "private-key-file", env = "MORPH_DEVNET_PRIVATE_KEY_FILE", hide_env_values = true, value_name = "PATH", value_parser = morph_key_input::secp256k1_file)]
        private_key: morph_key_input::SecretString,
        #[arg(long)]
        output: PathBuf,
    },
    Submit {
        #[command(flatten)]
        evidence: Evidence,
        #[arg(long)]
        transaction: PathBuf,
        #[arg(long, default_value_t = 4)]
        mine_blocks: u64,
    },
    Activate {
        #[command(flatten)]
        evidence: Evidence,
        #[arg(long)]
        fee_out_point: String,
        #[arg(long)]
        fee: u64,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 4)]
        mine_blocks: u64,
        #[arg(long = "private-key-file", env = "MORPH_DEVNET_PRIVATE_KEY_FILE", hide_env_values = true, value_name = "PATH", value_parser = morph_key_input::secp256k1_file)]
        private_key: morph_key_input::SecretString,
    },
}

fn read_bundle(rpc: &CkbRpcClient, evidence: &Evidence) -> Result<FactorySuccessionBundle> {
    crate::admission::require_succession_profile(
        rpc,
        &evidence.admission_config,
        &evidence.contracts_dir,
    )?;
    read_bounded_json(&evidence.bundle, 4 * 1024 * 1024)
}

pub(super) fn run(rpc: &CkbRpcClient, command: SuccessionCommand) -> Result<Value> {
    match command {
        SuccessionCommand::WalletSign {
            evidence,
            private_key,
            output,
        } => {
            let bundle = read_bundle(rpc, &evidence)?;
            let (plan, transaction) = bundle.authorize()?;
            let fee: u64 = bundle.draft.fee.parse()?;
            crate::admission::validate_fee(
                &evidence.admission_config,
                &evidence.contracts_dir,
                fee,
            )?;
            let checkpoint = rpc.tip_header()?;
            verify_live_draft(rpc, &bundle.draft, &plan, &evidence.contracts_dir, fee)?;
            let key =
                parse_privkey(&private_key).map_err(|_| anyhow!("invalid succession fee key"))?;
            ensure!(
                canonical_hex(secp256k1_lock(&key)?.as_slice()) == bundle.draft.fee_lock_hex,
                "succession fee key does not own the committed fee Cell"
            );
            let signed =
                super::super::multi_asset::sign_group(transaction.into_view(), &key, &[2])?;
            transaction_metrics(rpc, &signed)?;
            verify_checkpoint(rpc, &checkpoint)?;
            write_private_immutable(&output, signed.data().as_slice())?;
            Ok(json!({"transaction":output,"tx_hash":canonical_hex(signed.hash().as_slice())}))
        }
        SuccessionCommand::Submit {
            evidence,
            transaction,
            mine_blocks,
        } => {
            let bundle = read_bundle(rpc, &evidence)?;
            let tx = read_transaction(&transaction)?;
            let plan = bundle.verify_transaction(&tx)?;
            let hash = tx.calc_tx_hash();
            match rpc.transaction(hash.clone().into())?.tx_status.status {
                Status::Committed => {}
                Status::Pending | Status::Proposed if mine_blocks > 0 => {
                    mine_blocks_until_committed(rpc, hash.clone().into(), mine_blocks)?;
                }
                Status::Pending | Status::Proposed => {}
                _ => {
                    let fee: u64 = bundle.draft.fee.parse()?;
                    crate::admission::validate_fee(
                        &evidence.admission_config,
                        &evidence.contracts_dir,
                        fee,
                    )?;
                    let checkpoint = rpc.tip_header()?;
                    verify_live_draft(rpc, &bundle.draft, &plan, &evidence.contracts_dir, fee)?;
                    let tx = tx.into_view();
                    let metrics = transaction_metrics(rpc, &tx)?;
                    verify_checkpoint(rpc, &checkpoint)?;
                    let report = send_preflighted_and_mine(rpc, tx, mine_blocks, metrics)?;
                    return Ok(json!({"report":report_json(&report),"transaction":transaction}));
                }
            }
            let (_, inclusion) = confirm_bridge(rpc, &bundle, 1)?;
            Ok(json!({"inclusion":inclusion,"transaction":transaction}))
        }
        SuccessionCommand::Activate {
            evidence,
            fee_out_point,
            fee,
            output,
            mine_blocks,
            private_key,
        } => {
            let bundle = read_bundle(rpc, &evidence)?;
            crate::admission::validate_fee(
                &evidence.admission_config,
                &evidence.contracts_dir,
                fee,
            )?;
            let checkpoint = rpc.tip_header()?;
            let (plan, _) = confirm_bridge(rpc, &bundle, 1)?;
            let key = parse_privkey(&private_key)
                .map_err(|_| anyhow!("invalid successor activation fee key"))?;
            let fee_point = parse_out_point(&fee_out_point)?;
            let tx = activation_transaction(rpc, &plan, fee_point, fee, &key)?;
            let metrics = transaction_metrics(rpc, &tx)?;
            verify_checkpoint(rpc, &checkpoint)?;
            write_private_immutable(&output, tx.data().as_slice())?;
            let report = send_preflighted_and_mine(rpc, tx, mine_blocks, metrics)?;
            Ok(json!({"report":report_json(&report),"transaction":output,
                "state_out_point":format!("{}:0",report.tx_hash)}))
        }
    }
}

fn activation_transaction(
    rpc: &CkbRpcClient,
    plan: &FactorySuccessionPlan,
    fee_point: packed::OutPoint,
    fee: u64,
    key: &Privkey,
) -> Result<ckb_types::core::TransactionView> {
    let (header, proof) = plan.activation()?;
    let bridge = plan.transaction();
    let state_point = packed::OutPoint::new(bridge.hash(), 0);
    let vault = packed::OutPoint::new(bridge.hash(), 1);
    let fee_cell = load_canonical_live_cell(rpc, fee_point.clone())?;
    let lock = secp256k1_lock(key)?;
    ensure!(
        fee_point != state_point
            && fee_point != vault
            && fee_cell.output.lock() == lock
            && fee_cell.output.type_().to_opt().is_none()
            && fee_cell.data.is_empty(),
        "successor activation fee requires a separate plain wallet Cell"
    );
    let mut deps = vec![
        CellDep::new_builder()
            .out_point(vault)
            .dep_type(DepType::Code)
            .build(),
    ];
    deps.extend(bridge.cell_deps());
    let resolved = operator::live_dependencies(rpc, &deps)?;
    ensure!(
        !resolved.out_points.contains(fee_point.as_slice()),
        "activation fee consumes a dependency"
    );
    let state = load_canonical_live_cell(rpc, state_point.clone())?;
    check_code(&state.output, &resolved.cells)?;
    check_code(&fee_cell.output, &resolved.cells)?;
    let witness = WitnessArgs::new_builder()
        .input_type(Some(Bytes::from(proof)).pack())
        .build();
    let tx = TransactionBuilder::default()
        .set_cell_deps(deps)
        .input(CellInput::new(state_point, 0))
        .input(CellInput::new(fee_point, 0))
        .output(state.output)
        .output_data(Bytes::from(header).pack())
        .output(super::super::multi_asset::wallet_change(
            fee_cell.capacity,
            0,
            fee,
            &lock,
        )?)
        .output_data(Bytes::new().pack())
        .witness(witness.as_bytes())
        .witness(Bytes::new())
        .build();
    super::super::multi_asset::sign_group(tx, key, &[1])
}

pub(crate) fn confirm_activation(
    rpc: &CkbRpcClient,
    bundle: &FactorySuccessionBundle,
    activation: &MultiAssetOutPoint,
    contracts: &Path,
    depth: u64,
) -> Result<(FactorySuccessionPlan, FactoryCustody)> {
    let (plan, _) = confirm_bridge(rpc, bundle, depth)?;
    let (tx, _) = canonical_transaction(rpc, activation.tx_hash.into(), depth)?;
    let (header, proof) = plan.activation()?;
    let witness = tx
        .witnesses()
        .get(0)
        .context("successor activation has no control witness")?;
    let witness = WitnessArgs::from_slice(&witness.raw_data())?;
    ensure!(
        activation.index == 0
            && tx.raw().inputs().get(0).is_some_and(|input| {
                input.previous_output() == packed::OutPoint::new(plan.transaction().hash(), 0)
            })
            && tx
                .raw()
                .outputs_data()
                .get(0)
                .is_some_and(|data| data.raw_data().as_ref() == header)
            && witness
                .input_type()
                .to_opt()
                .is_some_and(|input| input.raw_data().as_ref() == proof),
        "transaction is not the exact successor activation"
    );
    let custody = plan.activated_custody(activation.clone())?;
    validate_live_custody(rpc, &custody, contracts)?;
    Ok((plan, custody))
}

pub(crate) fn verify_live_draft(
    rpc: &CkbRpcClient,
    draft: &FactorySuccessionDraft,
    plan: &FactorySuccessionPlan,
    contracts: &Path,
    max_fee: u64,
) -> Result<()> {
    let (source, _, _) = draft.source.decode()?;
    validate_live_custody(rpc, &source, contracts)?;
    let tx = plan.transaction();
    let deps = tx.cell_deps().into_iter().collect::<Vec<_>>();
    let resolved = operator::live_dependencies(rpc, &deps)?;
    let mut capacity_in = 0u64;
    for input in tx.inputs() {
        let point = input.previous_output();
        ensure!(
            !resolved.out_points.contains(point.as_slice()),
            "Factory succession consumes a code dependency"
        );
        let cell = load_canonical_live_cell(rpc, point)?;
        check_code(&cell.output, &resolved.cells)?;
        capacity_in = capacity_in
            .checked_add(cell.capacity)
            .context("succession inputs overflow")?;
    }
    let fee = load_canonical_live_cell(rpc, point(&draft.fee_out_point.decode()?))?;
    let expected_fee_lock = crate::multi_asset_packages::decode_hex(&draft.fee_lock_hex, 512)?;
    ensure!(
        fee.data.is_empty()
            && fee.output.type_().to_opt().is_none()
            && fee.output.lock().as_slice() == expected_fee_lock
            && fee.capacity.to_string() == draft.fee_input_capacity
            && crate::admission::is_standard_wallet(&fee.output.lock())?,
        "Factory succession fee input differs from its reviewed plain wallet Cell"
    );
    if let Some(lock) = &draft.payout_lock_hex {
        let lock =
            packed::Script::from_slice(&crate::multi_asset_packages::decode_hex(lock, 512)?)?;
        ensure!(
            crate::admission::is_standard_wallet(&lock)?,
            "succession payout uses an unadmitted lock"
        );
    }
    let mut capacity_out = 0u64;
    for output in tx.outputs() {
        check_code(&output, &resolved.cells)?;
        capacity_out = capacity_out
            .checked_add(output.capacity().unpack())
            .context("succession outputs overflow")?;
    }
    let actual_fee = capacity_in
        .checked_sub(capacity_out)
        .context("succession creates capacity")?;
    ensure!(
        actual_fee > 0 && actual_fee <= max_fee && actual_fee.to_string() == draft.fee,
        "Factory succession exceeds its exact admitted fee"
    );
    Ok(())
}

pub(crate) fn confirm_bridge(
    rpc: &CkbRpcClient,
    bundle: &FactorySuccessionBundle,
    min_confirmations: u64,
) -> Result<(
    FactorySuccessionPlan,
    crate::multi_asset_session_chain::CanonicalInclusion,
)> {
    let (plan, _) = bundle.authorize()?;
    let (body, inclusion) =
        canonical_transaction(rpc, plan.transaction().hash().into(), min_confirmations)?;
    let plan = bundle.verify_transaction(&body)?;
    Ok((plan, inclusion))
}
