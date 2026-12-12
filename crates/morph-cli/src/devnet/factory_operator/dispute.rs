use super::*;
use crate::factory_context::FactoryPreparationContext;
use crate::factory_packets::{FactoryRightTerms, StoredFactoryDisputeCertificate};
use ckb_types::core::TransactionView;
use morph_core::encode_factory_multi_asset_state_witness;
use serde::{Deserialize, Serialize};

#[derive(Debug, clap::Subcommand)]
pub(crate) enum DisputeCommand {
    /// Derive a root policy commitment for an explicit nonzero block delay.
    Policy {
        #[arg(long)]
        blocks: u64,
    },
    /// Put the exact initial allocation into the challenge window.
    Begin(TxOptions),
    /// Publish a complete co-signed allocation with a fresh external fee.
    Publish {
        #[command(flatten)]
        options: TxOptions,
        #[arg(long)]
        certificate: PathBuf,
    },
    /// After on-chain maturity, enable exact claims from the chosen allocation.
    Select(TxOptions),
    /// Recover canonical context from a saved attempt, or replay exact bytes after a reorg.
    Recover(RecoverOptions),
}

#[derive(Debug, clap::Args)]
pub(crate) struct TxOptions {
    #[arg(long)]
    pub context: PathBuf,
    /// Read the current State at this OutPoint against the saved custody.
    /// Used for correction when another publisher withheld the older snapshot.
    #[arg(long)]
    pub live_state_out_point: Option<String>,
    #[arg(long)]
    pub fee_out_point: String,
    #[arg(long)]
    pub fee: u64,
    #[arg(long)]
    pub max_fee: u64,
    #[arg(long)]
    pub admission_config: PathBuf,
    #[arg(long, default_value = "target/riscv64imac-unknown-none-elf/release")]
    pub contracts_dir: PathBuf,
    #[arg(long)]
    pub store_dir: PathBuf,
    #[arg(long, default_value_t = 4)]
    pub mine_blocks: u64,
    #[arg(long = "private-key-file", env = "MORPH_DEVNET_PRIVATE_KEY_FILE", hide_env_values = true, value_name = "PATH", value_parser = morph_key_input::secp256k1_file)]
    pub private_key: morph_key_input::SecretString,
}

#[derive(Debug, clap::Args)]
pub(crate) struct RecoverOptions {
    #[arg(long)]
    pub(crate) attempt: PathBuf,
    #[arg(long)]
    pub(crate) transaction: PathBuf,
    #[arg(long)]
    pub(crate) admission_config: PathBuf,
    #[arg(long, default_value = "target/riscv64imac-unknown-none-elf/release")]
    pub(crate) contracts_dir: PathBuf,
    #[arg(long)]
    pub(crate) rebroadcast: bool,
    #[arg(long, default_value_t = 4)]
    pub(crate) mine_blocks: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    before: StoredFactoryCustody,
    after: FactoryPreparationContext,
}

pub(super) fn run(rpc: &CkbRpcClient, command: DisputeCommand) -> Result<Value> {
    use wire::FactoryPhase;
    let (options, kind, certificate) = match command {
        DisputeCommand::Policy { blocks } => {
            ensure!(blocks > 0, "Factory challenge delay must be positive");
            let since = morph_script_common::relative_block_since(blocks)
                .map_err(morph_core::MultiAssetError::from)?;
            return Ok(json!({"dispute_blocks":blocks.to_string(),
                "challenge_policy_commitment":canonical_hex(&wire::factory_dispute_policy_commitment(since))}));
        }
        DisputeCommand::Begin(options) => {
            (options, wire::FACTORY_STATE_WITNESS_BEGIN_DISPUTE, None)
        }
        DisputeCommand::Publish {
            options,
            certificate,
        } => (
            options,
            wire::FACTORY_STATE_WITNESS_PUBLISH_VOTE,
            Some(certificate),
        ),
        DisputeCommand::Select(options) => (options, wire::FACTORY_STATE_WITNESS_SELECT, None),
        DisputeCommand::Recover(options) => return recover(rpc, options),
    };
    crate::admission::validate_fee(
        &options.admission_config,
        &options.contracts_dir,
        options.fee,
    )?;
    ensure!(
        options.fee <= options.max_fee,
        "Factory dispute fee exceeds the requested maximum"
    );
    let context: FactoryPreparationContext = read_bounded_json(&options.context, 4 * 1024 * 1024)?;
    let (saved, members, mut rights) = context.decode()?;
    let mut source = saved.clone();
    let checkpoint = rpc.tip_header()?;
    if let Some(point) = &options.live_state_out_point {
        ensure!(
            certificate.is_some(),
            "live State override requires a complete Factory vote"
        );
        let point = parse_out_point(point)?;
        let cell = load_canonical_live_cell(rpc, point.clone())?;
        source.state_out_point = MultiAssetOutPoint {
            tx_hash: point.tx_hash().unpack(),
            index: point.index().unpack(),
        };
        source.header = cell.data.to_vec();
        validate_live_custody(rpc, &source, &options.contracts_dir)?;
        verify_checkpoint(rpc, &checkpoint)?;
        crate::admission::observe_dispute_custody(
            &options.admission_config,
            &options.contracts_dir,
            &saved,
            &source,
        )?;
    }
    let delay = source
        .challenge_since()?
        .ok_or_else(|| anyhow!("Factory has no dispute mode"))?;
    validate_live_custody(rpc, &source, &options.contracts_dir)?;
    crate::admission::observe_custody(&options.admission_config, &options.contracts_dir, &source)?;
    let mut target = source.clone();
    let before = source.state()?;
    let mut since = 0;
    let frame = if let Some(certificate) = certificate {
        let package: StoredFactoryDisputeCertificate =
            read_bounded_json(&certificate, 1024 * 1024)?;
        let vote = package.decode(&source, &members)?;
        let frame = vote.publish_witness(&source, &members)?;
        target.header = vote.proposal.header;
        rights = vote.proposal.rights;
        frame
    } else {
        let mut after = before.fields();
        if kind == wire::FACTORY_STATE_WITNESS_BEGIN_DISPUTE {
            ensure!(
                before.phase() == FactoryPhase::Open,
                "Factory dispute already started"
            );
            after.phase = FactoryPhase::Challenging;
        } else {
            ensure!(
                before.phase() == FactoryPhase::Challenging,
                "Factory has no challenged allocation"
            );
            after.phase = FactoryPhase::Selected;
            since = delay;
        }
        target.header = after
            .encode()
            .map_err(morph_core::MultiAssetError::from)?
            .to_vec();
        encode_factory_multi_asset_state_witness(
            kind,
            &source.manifest,
            &source.vault_outpoints,
            &[],
        )?
    };
    let transaction = build(rpc, &source, &target, since, frame, &options, &checkpoint)?;
    let metrics = transaction_metrics(rpc, &transaction)?;
    verify_checkpoint(rpc, &checkpoint)?;
    let hash = transaction.hash();
    target.state_out_point = MultiAssetOutPoint {
        tx_hash: hash.unpack(),
        index: 0,
    };
    let mut after = context.clone();
    after.custody = StoredFactoryCustody::from_core(&target)?;
    after.rights = rights.iter().map(FactoryRightTerms::from_core).collect();
    after.decode()?;
    let attempt = Attempt {
        before: StoredFactoryCustody::from_core(&source)?,
        after,
    };
    let path = options.store_dir.join(format!(
        "factory-dispute-{}.tx",
        hex::encode(hash.as_slice())
    ));
    let attempt_path = path.with_extension("attempt.json");
    write_private_immutable(&path, transaction.data().as_slice())?;
    write_private_immutable(&attempt_path, &serde_json::to_vec_pretty(&attempt)?)?;
    let report = send_preflighted_and_mine(rpc, transaction, options.mine_blocks, metrics)?;
    let mut context_path = None;
    if report.status == "Committed" {
        validate_live_custody(rpc, &target, &options.contracts_dir)?;
        crate::admission::observe_dispute_custody(
            &options.admission_config,
            &options.contracts_dir,
            &source,
            &target,
        )?;
        context_path = Some(write_context(&options.store_dir, &target, &attempt.after)?);
    }
    Ok(
        json!({"report":report_json(&report),"transaction":path,"attempt":attempt_path,"context":context_path}),
    )
}

fn write_context(
    store: &Path,
    target: &FactoryCustody,
    context: &FactoryPreparationContext,
) -> Result<PathBuf> {
    let path = store.join(format!(
        "factory-dispute-{}.json",
        hex::encode(target.state_out_point.tx_hash)
    ));
    write_private_immutable(&path, &serde_json::to_vec_pretty(context)?)?;
    Ok(path)
}

fn recover(rpc: &CkbRpcClient, options: RecoverOptions) -> Result<Value> {
    let attempt: Attempt = read_bounded_json(&options.attempt, 8 * 1024 * 1024)?;
    let source = attempt.before.decode()?;
    let (target, target_members, _) = attempt.after.decode()?;
    let tx = read_transaction(&options.transaction)?;
    let hash = tx.calc_tx_hash();
    ensure!(
        target.state_out_point.tx_hash.as_slice() == hash.as_slice()
            && target.state_out_point.index == 0
            && source.identity_matches(&target)?
            && morph_core::factory_membership_commitment(&target_members)?
                == source.state()?.participants_commitment()
            && tx
                .raw()
                .inputs()
                .get(0)
                .is_some_and(|input| input.previous_output() == point(&source.state_out_point))
            && tx
                .raw()
                .outputs_data()
                .get(0)
                .is_some_and(|data| data.raw_data().as_ref() == target.header),
        "Factory dispute attempt does not match its exact transaction"
    );
    let witness = tx
        .witnesses()
        .get(0)
        .ok_or_else(|| anyhow!("missing Factory dispute witness"))?;
    let witness = WitnessArgs::from_slice(&witness.raw_data())?;
    let frame = witness
        .input_type()
        .to_opt()
        .ok_or_else(|| anyhow!("missing Factory dispute frame"))?;
    let raw = frame.raw_data();
    let frame = wire::FactoryMultiAssetStateWitness::parse(&raw)
        .map_err(morph_core::MultiAssetError::from)?;
    ensure!(
        matches!(
            frame.kind(),
            wire::FACTORY_STATE_WITNESS_BEGIN_DISPUTE
                | wire::FACTORY_STATE_WITNESS_PUBLISH_VOTE
                | wire::FACTORY_STATE_WITNESS_SELECT
        ),
        "transaction is not a Factory dispute phase transition"
    );
    use ckb_jsonrpc_types::Status;
    let status = rpc.transaction(hash.clone().into())?.tx_status.status;
    let mut report = None;
    if matches!(status, Status::Pending | Status::Proposed) {
        ensure!(
            options.rebroadcast && options.mine_blocks > 0,
            "saved Factory dispute transaction is already awaiting canonical inclusion"
        );
        mine_blocks_until_committed(rpc, hash.clone().into(), options.mine_blocks)?;
    } else if status != Status::Committed {
        ensure!(
            options.rebroadcast,
            "saved Factory dispute transaction is awaiting canonical inclusion"
        );
        let checkpoint = rpc.tip_header()?;
        validate_live_custody(rpc, &source, &options.contracts_dir)?;
        crate::admission::observe_custody(
            &options.admission_config,
            &options.contracts_dir,
            &source,
        )?;
        let view = tx.clone().into_view();
        let fee_point = tx
            .raw()
            .inputs()
            .get(1)
            .ok_or_else(|| anyhow!("missing Factory dispute fee input"))?
            .previous_output();
        let funding = load_canonical_live_cell(rpc, fee_point)?.capacity;
        let change: u64 = tx
            .raw()
            .outputs()
            .get(1)
            .ok_or_else(|| anyhow!("missing Factory dispute fee change"))?
            .capacity()
            .unpack();
        let fee = funding
            .checked_sub(change)
            .ok_or_else(|| anyhow!("Factory dispute fee change exceeds funding"))?;
        crate::admission::validate_fee(&options.admission_config, &options.contracts_dir, fee)?;
        let metrics = transaction_metrics(rpc, &view)?;
        verify_checkpoint(rpc, &checkpoint)?;
        report = Some(send_preflighted_and_mine(
            rpc,
            view,
            options.mine_blocks,
            metrics,
        )?);
    }
    let (canonical, inclusion) = canonical_transaction(rpc, hash.clone().into(), 1)?;
    ensure!(
        canonical.as_slice() == tx.as_slice(),
        "canonical witness differs from the saved Factory dispute attempt"
    );
    validate_live_custody(rpc, &target, &options.contracts_dir)?;
    crate::admission::observe_dispute_custody(
        &options.admission_config,
        &options.contracts_dir,
        &source,
        &target,
    )?;
    let store = options
        .attempt
        .parent()
        .ok_or_else(|| anyhow!("missing Factory dispute attempt directory"))?;
    let context = write_context(store, &target, &attempt.after)?;
    Ok(json!({
        "tx_hash": canonical_hex(hash.as_slice()),
        "inclusion": inclusion,
        "report": report.as_ref().map(report_json),
        "context": context,
    }))
}

fn build(
    rpc: &CkbRpcClient,
    source: &FactoryCustody,
    target: &FactoryCustody,
    since: u64,
    frame: Vec<u8>,
    options: &TxOptions,
    checkpoint: &crate::rpc::HeaderView,
) -> Result<TransactionView> {
    let state_point = point(&source.state_out_point);
    let state = load_canonical_live_cell(rpc, state_point.clone())?;
    let key =
        parse_privkey(&options.private_key).map_err(|_| anyhow!("invalid dispute fee key"))?;
    let lock = secp256k1_lock(&key)?;
    let fee_point = parse_out_point(&options.fee_out_point)?;
    let fee = load_canonical_live_cell(rpc, fee_point.clone())?;
    ensure!(
        fee.output.lock() == lock
            && fee.output.type_().to_opt().is_none()
            && fee.data.is_empty()
            && fee_point != state_point,
        "Factory dispute fee must be a separate plain wallet Cell"
    );
    let (origin, _) = canonical_transaction(rpc, source.state_out_point.tx_hash.into(), 1)?;
    let mut deps = source
        .vault_outpoints
        .iter()
        .map(|value| {
            CellDep::new_builder()
                .out_point(point(value))
                .dep_type(DepType::Code)
                .build()
        })
        .collect::<Vec<_>>();
    deps.extend(origin.raw().cell_deps().into_iter().filter(|dep| {
        !source
            .vault_outpoints
            .iter()
            .any(|value| point(value) == dep.out_point())
    }));
    let resolved = operator::live_dependencies(rpc, &deps)?;
    ensure!(
        !resolved.out_points.contains(fee_point.as_slice())
            && !deps.iter().any(|dep| dep.out_point() == fee_point),
        "Factory dispute fee consumes a code or custody dependency"
    );
    check_code(&state.output, &resolved.cells)?;
    check_code(&fee.output, &resolved.cells)?;
    let change_capacity = fee
        .capacity
        .checked_sub(options.fee)
        .ok_or_else(|| anyhow!("insufficient dispute fee capacity"))?;
    let change = CellOutput::new_builder()
        .capacity(change_capacity)
        .lock(lock)
        .build();
    ensure!(
        change_capacity >= change.occupied_capacity(Capacity::bytes(0)?)?.as_u64(),
        "dispute fee change is dust"
    );
    let witness = WitnessArgs::new_builder()
        .input_type(Some(Bytes::from(frame)).pack())
        .build();
    let tx = TransactionBuilder::default()
        .set_cell_deps(deps)
        .input(
            CellInput::new_builder()
                .previous_output(state_point)
                .since(since)
                .build(),
        )
        .input(CellInput::new_builder().previous_output(fee_point).build())
        .output(state.output)
        .output_data(Bytes::from(target.header.clone()).pack())
        .output(change)
        .output_data(Bytes::new().pack())
        .witness(witness.as_bytes())
        .witness(Bytes::new())
        .build();
    verify_checkpoint(rpc, checkpoint)?;
    super::super::multi_asset::sign_group(tx, &key, &[1])
}
