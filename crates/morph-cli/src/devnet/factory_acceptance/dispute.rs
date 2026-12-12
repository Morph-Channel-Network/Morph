use super::*;
use crate::devnet::factory_operator::{
    FactoryCommand,
    dispute::{DisputeCommand, RecoverOptions, TxOptions},
};
use crate::devnet::factory_transitions_acceptance as transitions;
use crate::factory_session::dispute::DisputeSessionCommand;
use crate::factory_transaction::{
    FactoryPayoutTerms, FactoryPreparationOperation, FactoryPreparationTerms,
};

pub(super) fn run(rpc: &CkbRpcClient, env: transitions::Context<'_>, delay: u64) -> Result<Value> {
    let options = env.options;
    let store = options.store_dir.join("dispute");
    let opening = store.join("opening.json");
    let context = transitions::public_context(&env.sessions[0], &opening)?;
    let mut vote_paths = Vec::new();
    for (number, quantities) in [(1, [90u64, 130]), (2, [61, 159])] {
        let mut rights = context.rights.clone();
        for (right, quantity) in rights.iter_mut().zip(quantities) {
            right.quantity = (quantity * 100_000_000).to_string();
        }
        let rights_path = store.join(format!("vote-{number}-rights.json"));
        transitions::save_json(&rights_path, &rights)?;
        let proposal = session(
            &env.sessions[0],
            FactorySessionCommand::Dispute {
                command: DisputeSessionCommand::Propose {
                    rights: rights_path,
                },
            },
        )?;
        let proposal_path = store.join(format!("vote-{number}-proposal.json"));
        transitions::save_json(&proposal_path, &proposal)?;
        let accepted = session(
            &env.sessions[1],
            FactorySessionCommand::Dispute {
                command: DisputeSessionCommand::Accept {
                    proposal: proposal_path,
                },
            },
        )?;
        let digest = accepted["signing_digest"]
            .as_str()
            .ok_or_else(|| anyhow!("missing dispute signing digest"))?
            .to_owned();
        let mut receipts = Vec::new();
        for (participant, key) in [&options.alice_private_key, &options.bob_private_key]
            .iter()
            .enumerate()
        {
            let signed = session(
                &env.sessions[participant],
                FactorySessionCommand::Dispute {
                    command: DisputeSessionCommand::Sign {
                        rpc_url: rpc.endpoint().to_string(),
                        private_key: (*key).clone(),
                    },
                },
            )?;
            ensure!(
                signed["complete"] == false,
                "one member completed a Factory vote"
            );
            let receipt_path = store.join(format!("vote-{number}-receipt-{participant}.json"));
            session(
                &env.sessions[participant],
                FactorySessionCommand::Dispute {
                    command: DisputeSessionCommand::ExportReceipt {
                        signing_digest: digest.clone(),
                        output: receipt_path.clone(),
                    },
                },
            )?;
            receipts.push(receipt_path);
        }
        let collected = session(
            &env.sessions[0],
            FactorySessionCommand::Dispute {
                command: DisputeSessionCommand::AddSignature {
                    signature: receipts[1].clone(),
                },
            },
        )?;
        ensure!(
            collected["complete"] == true,
            "complete Factory vote did not commit"
        );
        let package = store.join(format!("certificate-{number}.json"));
        session(
            &env.sessions[0],
            FactorySessionCommand::Dispute {
                command: DisputeSessionCommand::Export {
                    output: package.clone(),
                },
            },
        )?;
        ensure!(
            session(
                &env.sessions[1],
                FactorySessionCommand::Dispute {
                    command: DisputeSessionCommand::CooperativeBase
                },
            )
            .is_err(),
            "a journal with a missing receipt exposed a cooperative signing base"
        );
        if number == 1 {
            session(
                &env.sessions[1],
                FactorySessionCommand::Dispute {
                    command: DisputeSessionCommand::Import {
                        certificate: package.clone(),
                    },
                },
            )?;
        }
        vote_paths.push(package);
    }
    let transact = |context: PathBuf,
                    certificate: Option<PathBuf>,
                    live_state_out_point: Option<String>|
     -> Result<Value> {
        let fee_input = transitions::fee_wallet(rpc, options, 0)?
            .inputs
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("Factory dispute fee wallet has no input"))?;
        let options = TxOptions {
            context,
            live_state_out_point,
            fee_out_point: format!("{}:{}", fee_input.tx_hash, fee_input.index),
            fee: options.fee,
            max_fee: options.fee,
            admission_config: env.admission_config.to_path_buf(),
            contracts_dir: options.contracts_dir.clone(),
            store_dir: store.clone(),
            mine_blocks: options.mine_blocks,
            private_key: options.private_key.clone(),
        };
        let command = if let Some(certificate) = certificate {
            DisputeCommand::Publish {
                options,
                certificate,
            }
        } else {
            DisputeCommand::Select(options)
        };
        operator::run(rpc, FactoryCommand::Dispute { command })
    };
    let stale = transact(opening.clone(), Some(vote_paths[0].clone()), None)?;
    let stale_hash = stale["report"]["tx_hash"]
        .as_str()
        .ok_or_else(|| anyhow!("missing challenged State"))?;
    let latest = transact(
        opening,
        Some(vote_paths[1].clone()),
        Some(format!("{stale_hash}:0")),
    )?;
    let latest_context = path_field(&latest, "context")?;
    session(
        &env.sessions[1],
        FactorySessionCommand::Reconcile {
            rpc_url: rpc.endpoint().to_string(),
            context: latest_context.clone(),
            min_confirmations: 1,
        },
    )?;
    let imported = session(
        &env.sessions[1],
        FactorySessionCommand::Dispute {
            command: DisputeSessionCommand::ImportPublished {
                transaction_hash: latest["report"]["tx_hash"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing corrected State transaction"))?
                    .to_owned(),
                rpc_url: rpc.endpoint().to_string(),
                min_confirmations: 1,
            },
        },
    )?;
    ensure!(
        imported["update_number"] == "2",
        "late Factory certificate was not restored"
    );
    ensure!(
        transact(latest_context.clone(), Some(vote_paths[0].clone()), None).is_err(),
        "stale allocation was replayed"
    );
    ensure!(
        transact(latest_context.clone(), None, None).is_err(),
        "allocation selected before maturity"
    );
    for _ in 0..delay {
        rpc.generate_block()?;
    }
    let chosen = transact(latest_context, None, None)?;
    let choice = path_field(&chosen, "context")?;
    let recovered = operator::run(
        rpc,
        FactoryCommand::Dispute {
            command: DisputeCommand::Recover(RecoverOptions {
                attempt: path_field(&chosen, "attempt")?,
                transaction: path_field(&chosen, "transaction")?,
                admission_config: env.admission_config.to_path_buf(),
                contracts_dir: options.contracts_dir.clone(),
                rebroadcast: false,
                mine_blocks: 0,
            }),
        },
    )?;
    ensure!(
        path_field(&recovered, "context")? == choice,
        "saved selection recovered a different context"
    );
    for journal in env.sessions {
        session(
            journal,
            FactorySessionCommand::Reconcile {
                rpc_url: rpc.endpoint().to_string(),
                context: choice.clone(),
                min_confirmations: 1,
            },
        )?;
    }
    let selected: crate::factory_context::FactoryPreparationContext =
        crate::multi_asset_packages::read_bounded_json(&choice, 4 * 1024 * 1024)?;
    let alice = parse_privkey(&options.alice_private_key)
        .map_err(|_| anyhow!("invalid acceptance Alice key"))?;
    ensure!(
        selected.rights[0].quantity == "6100000000" && selected.rights[1].quantity == "15900000000",
        "selected Factory allocation does not match the latest vote"
    );
    let mut target_rights = selected.rights.clone();
    target_rights[0].quantity = "0".to_owned();
    let payout_lock = secp256k1_lock(&alice)?;
    let payout_floor = CellOutput::new_builder()
        .lock(payout_lock.clone())
        .build()
        .occupied_capacity(ckb_types::core::Capacity::bytes(0)?)?
        .as_u64();
    let claim = FactoryPreparationTerms {
        cooperative_base_hex: None,
        schema: "morph.factory_preparation_terms.v1".to_owned(),
        context: selected.clone(),
        intent: FactoryPreparationOperation::ReducedRelease {
            participant: selected.members[0].participant.clone(),
            retained: vec![FactoryReserveTerms {
                type_hash: None,
                reserve: "27000000000".to_owned(),
                business_ckb: "15900000000".to_owned(),
                amount: "0".to_owned(),
            }],
            payouts: vec![FactoryPayoutTerms {
                type_hash: None,
                reserve: payout_floor.to_string(),
                business_ckb: "6100000000".to_owned(),
                amount: "0".to_owned(),
                lock_script_hex: canonical_hex(payout_lock.as_slice()),
            }],
        },
        target_rights,
        cell_deps: env.cell_deps.to_vec(),
        funders: vec![transitions::fee_wallet(rpc, options, payout_floor)?],
    };
    let claim_dir = store.join("release");
    let request = transitions::prepare(rpc, &env, &claim_dir, &claim)?;
    let released = transitions::execute(rpc, &env, &claim_dir, &request, None)?;
    transitions::refresh_peer(rpc, &env, &released)?;
    let after = transitions::public_context(&env.sessions[1], &claim_dir.join("peer-after.json"))?;
    ensure!(
        after.rights == claim.target_rights,
        "the claim did not protect the unpaid peer's rights"
    );
    let (child, _, carrier) = super::super::factory_child_acceptance::plain_child(
        &env,
        &after,
        morph_core::MultiAssetValue {
            reserve: 7_850_000_000,
            business_ckb: 100_000_000,
            amount: 0,
        },
    )?;
    let mut target_rights = after.rights.clone();
    target_rights[1].quantity = "0".to_owned();
    let terms = FactoryPreparationTerms {
        cooperative_base_hex: None,
        schema: "morph.factory_preparation_terms.v1".to_owned(),
        intent: FactoryPreparationOperation::ReducedChild {
            participant: after.members[1].participant.clone(),
            retained: vec![FactoryReserveTerms {
                type_hash: None,
                reserve: "11300000000".to_owned(),
                business_ckb: "15700000000".to_owned(),
                amount: "0".to_owned(),
            }],
            children: vec![child],
        },
        context: after,
        target_rights,
        cell_deps: env.cell_deps.to_vec(),
        funders: vec![transitions::fee_wallet(rpc, options, carrier)?],
    };
    let child = super::super::factory_child_acceptance::run_case(
        rpc,
        &env,
        &store.join("child"),
        &terms,
        false,
    )?;
    let retained = transitions::public_context(&env.sessions[0], &store.join("retained.json"))?;
    ensure!(
        retained.rights == terms.target_rights,
        "retained child did not preserve remaining rights"
    );
    let mut rights = retained.rights.clone();
    rights[0].quantity = "6200000000".into();
    rights[1].quantity = "9300000000".into();
    let next_round = FactoryPreparationTerms {
        cooperative_base_hex: None,
        schema: terms.schema,
        context: retained,
        intent: FactoryPreparationOperation::FullCustody {
            retained: vec![FactoryReserveTerms {
                type_hash: None,
                reserve: "11400000000".into(),
                business_ckb: "15700000000".into(),
                amount: "0".into(),
            }],
            payouts: vec![],
            type_scripts_hex: vec![],
            access_manifest_root: canonical_hex(&[71; 32]),
            reopen_dispute: true,
        },
        target_rights: rights,
        cell_deps: env.cell_deps.to_vec(),
        funders: vec![transitions::fee_wallet(rpc, options, 100_000_000)?],
    };
    let rollover_dir = store.join("next-round");
    let request = transitions::prepare(rpc, &env, &rollover_dir, &next_round)?;
    let rollover = transitions::execute(rpc, &env, &rollover_dir, &request, None)?;
    let reopened = transitions::public_context(&env.sessions[1], &rollover_dir.join("open.json"))?;
    let (custody, _, _) = reopened.decode()?;
    ensure!(
        custody.state()?.phase() == morph_script_common::factory_multi_asset::FactoryPhase::Open
            && reopened.rights == next_round.target_rights,
        "consented custody rollover did not reopen the selected Factory"
    );
    let base = session(
        &env.sessions[1],
        FactorySessionCommand::Dispute {
            command: DisputeSessionCommand::CooperativeBase,
        },
    )?;
    let cooperative_terms = FactoryPreparationTerms {
        context: reopened,
        cooperative_base_hex: base["cooperative_base_hex"].as_str().map(str::to_owned),
        funders: vec![transitions::fee_wallet(rpc, options, 100_000_000)?],
        intent: FactoryPreparationOperation::FullCustody {
            retained: vec![FactoryReserveTerms {
                type_hash: None,
                reserve: "11500000000".into(),
                business_ckb: "15700000000".into(),
                amount: "0".into(),
            }],
            payouts: vec![],
            type_scripts_hex: vec![],
            access_manifest_root: canonical_hex(&[71; 32]),
            reopen_dispute: false,
        },
        ..next_round
    };
    let cooperative_dir = store.join("cooperative");
    let request = transitions::prepare(rpc, &env, &cooperative_dir, &cooperative_terms)?;
    let cooperative = transitions::execute(rpc, &env, &cooperative_dir, &request, None)?;
    let after = transitions::public_context(&env.sessions[1], &cooperative_dir.join("open.json"))?;
    let (custody, _, _) = after.decode()?;
    ensure!(
        custody.state()?.phase() == morph_script_common::factory_multi_asset::FactoryPhase::Open
            && after.rights == cooperative_terms.target_rights,
        "cooperative Factory operation did not establish fresh Open custody"
    );
    Ok(
        json!({"stale":stale, "corrected":latest, "selection":chosen, "recovered_selection":recovered,
        "release":released, "child":child, "next_round":rollover, "cooperative":cooperative,
        "delay_blocks":delay.to_string(), "payout_ckb":"61", "peer_retained_ckb":"159",
        "external_occupied_capacity_shannons":payout_floor.to_string()}),
    )
}
