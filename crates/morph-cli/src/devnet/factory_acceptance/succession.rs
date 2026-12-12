//! Independent survivor journals, native retirement, activation and reorg replay.
use super::*;
use crate::devnet::factory_operator::{
    FactoryCommand,
    dispute::{DisputeCommand, TxOptions},
    succession::{Evidence, SuccessionCommand},
};
use crate::devnet::factory_transitions_acceptance::{fee_wallet, public_context, save_json};
use crate::factory_packets::{FactoryDisputeReceipt, StoredFactoryPoint};
use crate::factory_session::{
    dispute::DisputeSessionCommand, succession::SuccessionSessionCommand,
};
use ckb_types::packed;
use morph_core::MultiAssetOutPoint;
use morph_packages::factory_succession::{
    FactorySuccessionBundle, FactorySuccessionDraft, SUCCESSION_BUNDLE_SCHEMA,
    SUCCESSION_DRAFT_SCHEMA,
};

pub(super) struct Context<'a> {
    pub options: &'a Options,
    pub admission: &'a Path,
    pub sessions: &'a [PathBuf],
    pub dependencies: &'a [StoredMultiAssetCellDep],
    pub delay: u64,
}

fn fee_point(rpc: &CkbRpcClient, env: &Context<'_>) -> Result<String> {
    let wallet = fee_wallet(rpc, env.options, 0)?;
    let input = wallet
        .inputs
        .first()
        .context("missing native departure fee Cell")?;
    Ok(format!("{}:{}", input.tx_hash, input.index))
}

fn reconcile(rpc: &CkbRpcClient, sessions: &[PathBuf], context: &Path) -> Result<()> {
    for path in sessions {
        session(
            path,
            FactorySessionCommand::Reconcile {
                rpc_url: rpc.endpoint().to_string(),
                context: context.to_path_buf(),
                min_confirmations: 1,
            },
        )?;
    }
    Ok(())
}

pub(super) fn run(rpc: &CkbRpcClient, env: Context<'_>) -> Result<Value> {
    let options = env.options;
    let store = options.store_dir.join("succession");
    let opening = store.join("opening.json");
    public_context(&env.sessions[0], &opening)?;
    let phase = |context, begin| {
        let args = TxOptions {
            context,
            live_state_out_point: None,
            fee_out_point: fee_point(rpc, &env)?,
            fee: options.fee,
            max_fee: options.fee,
            admission_config: env.admission.to_path_buf(),
            contracts_dir: options.contracts_dir.clone(),
            store_dir: store.clone(),
            mine_blocks: options.mine_blocks,
            private_key: options.private_key.clone(),
        };
        operator::run(
            rpc,
            FactoryCommand::Dispute {
                command: if begin {
                    DisputeCommand::Begin(args)
                } else {
                    DisputeCommand::Select(args)
                },
            },
        )
    };
    let challenged = phase(opening, true)?;
    for _ in 0..env.delay {
        rpc.generate_block()?;
    }
    let selected = phase(path_field(&challenged, "context")?, false)?;
    let selected_context = path_field(&selected, "context")?;
    reconcile(rpc, env.sessions, &selected_context)?;

    let alice =
        parse_privkey(&options.alice_private_key).map_err(|_| anyhow!("invalid departure key"))?;
    let fee_input = parse_out_point(&fee_point(rpc, &env)?)?;
    let fee_cell = load_canonical_live_cell(rpc, fee_input.clone())?;
    let context: crate::factory_context::FactoryPreparationContext =
        crate::multi_asset_packages::read_bounded_json(&selected_context, 4 * 1024 * 1024)?;
    let draft = FactorySuccessionDraft {
        schema: SUCCESSION_DRAFT_SCHEMA.into(),
        departing: context.members[0].participant.clone(),
        source: context,
        payout_lock_hex: Some(canonical_hex(secp256k1_lock(&alice)?.as_slice())),
        fee_out_point: StoredFactoryPoint::from_core(&MultiAssetOutPoint {
            tx_hash: fee_input.tx_hash().unpack(),
            index: fee_input.index().unpack(),
        }),
        fee_input_capacity: fee_cell.capacity.to_string(),
        fee_lock_hex: canonical_hex(fee_cell.output.lock().as_slice()),
        fee: options.fee.to_string(),
        cell_deps: env.dependencies.to_vec(),
    };
    let draft_path = store.join("draft.json");
    save_json(&draft_path, &draft)?;
    let charlie = options
        .succession_charlie_key
        .as_ref()
        .context("missing Charlie key")?;
    let keys = [
        &options.alice_private_key,
        &options.bob_private_key,
        charlie,
    ];
    let rpc_url = rpc.endpoint().to_string();
    let recovery_path = store.join("recovery.json");
    let retire = |index: usize, recovery: PathBuf| {
        session(
            &env.sessions[index],
            FactorySessionCommand::Succession {
                command: SuccessionSessionCommand::Retire {
                    draft: draft_path.clone(),
                    rpc_url: rpc_url.clone(),
                    recovery,
                    private_key: keys[index].clone(),
                },
            },
        )
    };
    let incomplete = store.join("incomplete-recovery.json");
    save_json(&incomplete, &Vec::<FactoryDisputeReceipt>::new())?;
    ensure!(
        retire(0, incomplete).is_err(),
        "departure authorized before successor recovery"
    );
    let mut recovery = Vec::new();
    for (index, private_key) in keys.iter().enumerate().skip(1) {
        let signed = session(
            &env.sessions[index],
            FactorySessionCommand::Succession {
                command: SuccessionSessionCommand::Recover {
                    draft: draft_path.clone(),
                    rpc_url: rpc_url.clone(),
                    private_key: (*private_key).clone(),
                },
            },
        )?;
        let receipt: FactoryDisputeReceipt = serde_json::from_value(signed["receipt"].clone())?;
        let saved = store.join(format!("recovery-{index}.json"));
        session(
            &env.sessions[index],
            FactorySessionCommand::Succession {
                command: SuccessionSessionCommand::ExportReceipt {
                    digest: receipt.signing_digest.clone(),
                    output: saved.clone(),
                },
            },
        )?;
        recovery.push(crate::multi_asset_packages::read_bounded_json(
            &saved, 4096,
        )?);
    }
    save_json(&recovery_path, &recovery)?;
    let mut retirement = Vec::new();
    for index in 0..keys.len() {
        let signed = retire(index, recovery_path.clone())?;
        retirement.push(serde_json::from_value(signed["receipt"].clone())?);
    }
    let bundle_path = store.join("succession-bundle.json");
    let bundle = FactorySuccessionBundle {
        schema: SUCCESSION_BUNDLE_SCHEMA.into(),
        draft,
        retirement,
        recovery,
    };
    save_json(&bundle_path, &bundle)?;
    let evidence = || Evidence {
        bundle: bundle_path.clone(),
        admission_config: env.admission.to_path_buf(),
        contracts_dir: options.contracts_dir.clone(),
    };
    let bridge_path = store.join("bridge.tx");
    operator::run(
        rpc,
        FactoryCommand::Succession {
            command: SuccessionCommand::WalletSign {
                evidence: evidence(),
                private_key: options.private_key.clone(),
                output: bridge_path.clone(),
            },
        },
    )?;
    let checkpoint = rpc.tip_header()?;
    let submit = || {
        operator::run(
            rpc,
            FactoryCommand::Succession {
                command: SuccessionCommand::Submit {
                    evidence: evidence(),
                    transaction: bridge_path.clone(),
                    mine_blocks: options.mine_blocks,
                },
            },
        )
    };
    let original = submit()?;
    let activation_path = store.join("activation.tx");
    let activated = operator::run(
        rpc,
        FactoryCommand::Succession {
            command: SuccessionCommand::Activate {
                evidence: evidence(),
                fee_out_point: fee_point(rpc, &env)?,
                fee: options.fee,
                output: activation_path.clone(),
                mine_blocks: options.mine_blocks,
                private_key: options.private_key.clone(),
            },
        },
    )?;
    let activation = activated["report"]["tx_hash"]
        .as_str()
        .context("missing successor activation")?;
    let adopt = |index: usize| {
        session(
            &env.sessions[index],
            FactorySessionCommand::Succession {
                command: SuccessionSessionCommand::Adopt {
                    bundle: bundle_path.clone(),
                    activation_transaction: activation.to_owned(),
                    rpc_url: rpc_url.clone(),
                    min_confirmations: 1,
                },
            },
        )
    };
    ensure!(
        adopt(0).is_err(),
        "departed member installed successor authority"
    );
    adopt(1)?;
    adopt(2)?;
    let active_context = store.join("successor.json");
    let successor = public_context(&env.sessions[1], &active_context)?;
    ensure!(
        successor.members.len() == 2 && successor.members[0].participant != bundle.draft.departing,
        "departing member remains in the successor roster"
    );
    let certificate = successor_vote(rpc, &env, &store, &successor, &keys[1..])?;

    let bridge_bytes = fs::read(&bridge_path)?;
    rpc.truncate(parse_h256(&checkpoint.hash)?)?;
    ensure!(
        rpc.tip_header()?.hash == checkpoint.hash,
        "succession rollback did not restore the predecessor tip"
    );
    for path in env.sessions.iter().skip(1) {
        session(
            path,
            FactorySessionCommand::Succession {
                command: SuccessionSessionCommand::RestorePredecessor {
                    rpc_url: rpc_url.clone(),
                },
            },
        )?;
    }
    let restored = public_context(&env.sessions[1], &store.join("restored.json"))?;
    ensure!(
        restored.custody.state_out_point == bundle.draft.source.custody.state_out_point,
        "orphaned bridge did not restore the exact old signing source"
    );
    let replayed = submit()?;
    ensure!(
        bridge_bytes == fs::read(&bridge_path)?,
        "replay changed the authorized retirement bytes"
    );
    let activation_saved = packed::Transaction::from_slice(&fs::read(&activation_path)?)?;
    send_and_mine(rpc, activation_saved.into_view(), options.mine_blocks)?;
    adopt(1)?;
    adopt(2)?;
    let retained = store.join("recovered-successor-certificate.json");
    session(
        &env.sessions[2],
        FactorySessionCommand::Dispute {
            command: DisputeSessionCommand::Export {
                output: retained.clone(),
            },
        },
    )?;
    ensure!(
        fs::read(retained)? == fs::read(&certificate)?,
        "successor vote regressed after actual orphan/replay"
    );
    Ok(
        json!({"selected":selected,"bridge":original,"successor_activation":activated,
        "bridge_replay":replayed,"successor_certificate":certificate,"same_journals":env.sessions,
        "restored_predecessor":true,"retained_successor_vote":true}),
    )
}

fn successor_vote(
    rpc: &CkbRpcClient,
    env: &Context<'_>,
    store: &Path,
    successor: &crate::factory_context::FactoryPreparationContext,
    keys: &[&morph_key_input::SecretString],
) -> Result<PathBuf> {
    let rights_path = store.join("successor-rights.json");
    let mut rights = successor.rights.clone();
    rights[0].quantity = "7500000000".into();
    rights[1].quantity = "8500000000".into();
    save_json(&rights_path, &rights)?;
    let proposed = session(
        &env.sessions[1],
        FactorySessionCommand::Dispute {
            command: DisputeSessionCommand::Propose {
                rights: rights_path,
            },
        },
    )?;
    let proposal = store.join("successor-proposal.json");
    save_json(&proposal, &proposed)?;
    session(
        &env.sessions[2],
        FactorySessionCommand::Dispute {
            command: DisputeSessionCommand::Accept { proposal },
        },
    )?;
    let mut receipts = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let signed = session(
            &env.sessions[index + 1],
            FactorySessionCommand::Dispute {
                command: DisputeSessionCommand::Sign {
                    rpc_url: rpc.endpoint().to_string(),
                    private_key: (*key).clone(),
                },
            },
        )?;
        let path = store.join(format!("successor-receipt-{index}.json"));
        save_json(&path, &signed["receipt"])?;
        receipts.push(path);
    }
    for (index, path) in env.sessions.iter().skip(1).enumerate() {
        let accepted = session(
            path,
            FactorySessionCommand::Dispute {
                command: DisputeSessionCommand::AddSignature {
                    signature: receipts[1 - index].clone(),
                },
            },
        )?;
        ensure!(
            accepted["complete"] == true,
            "survivor roster did not complete its next allocation"
        );
    }
    let package = store.join("successor-certificate.json");
    session(
        &env.sessions[1],
        FactorySessionCommand::Dispute {
            command: DisputeSessionCommand::Export {
                output: package.clone(),
            },
        },
    )?;
    Ok(package)
}
