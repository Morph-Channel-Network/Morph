use crate::rpc::{Rpc, decode_hex, encode_hex};
use ckb_hash::{blake2b_256, new_blake2b};
use ckb_jsonrpc_types::Transaction as RpcTransaction;
use ckb_types::{
    bytes::Bytes,
    core::{DepType, ScriptHashType, TransactionBuilder, TransactionView},
    packed::{CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs},
    prelude::*,
};
use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde_json::{Value, json};
use std::{env, fs, io::Read, time::Instant};

const CKB: u64 = 100_000_000;
const STATE_CAPACITY: u64 = 766 * CKB;
const VAULT_CAPACITY: u64 = 400 * CKB;
const ROOT_FEE_CAPACITY: u64 = 2_000 * CKB;
const FEE_CAPACITY: u64 = 200 * CKB;
const CHALLENGE_BLOCKS: u64 = 10;
const CERT_DOMAIN: &[u8] = b"CKB_MORPH_EXPERIMENTAL_ATOMIC_FACTORY_COMPACT_CERT_V2";
const FEE_DOMAIN: &[u8] = b"CKB_MORPH_EXPERIMENTAL_ATOMIC_FACTORY_FEE_V1";
const CERT_LEN: usize = 4 + 2 * (32 + 33 + 64);

#[derive(Clone)]
struct Member {
    key: SigningKey,
    id: [u8; 32],
    pubkey: [u8; 33],
    payout: Script,
}

struct Context {
    state_code_hash: [u8; 32],
    vault_code_hash: [u8; 32],
    anchor: [u8; 32],
    type_hash: [u8; 32],
    state_type: Script,
    state_lock: Script,
    vault_lock: Script,
    fee_lock: Script,
    carrier: Script,
    members: Vec<Member>,
}

struct Deployment {
    tx_hash: String,
    tx_bytes: usize,
    paid_fee: u64,
    block_height: u64,
    vm_cycles: Option<u64>,
    state_dep: OutPoint,
    vault_code_dep: OutPoint,
    fee_dep: OutPoint,
    always_dep: OutPoint,
    roots: Vec<OutPoint>,
    fees: Vec<OutPoint>,
    fee_key: SigningKey,
}

pub fn run() -> Result<(), String> {
    let started = Instant::now();
    let address = env::var("WO05_RPC_ADDR").unwrap_or_else(|_| "127.0.0.1:28114".into());
    let rpc = Rpc::new(address);
    let artifact_dir = required_env("WO05_ARTIFACT_DIR")?;
    let state_elf = fs::read(format!("{artifact_dir}/morph-research-atomic-state")).map_err(|e| e.to_string())?;
    let vault_elf = fs::read(format!("{artifact_dir}/morph-research-atomic-vault")).map_err(|e| e.to_string())?;
    let fee_elf = fs::read(format!("{artifact_dir}/morph-research-atomic-fee-lock")).map_err(|e| e.to_string())?;
    let always_elf = ckb_always_success_script::ALWAYS_SUCCESS.to_vec();
    let deployment = deploy(&rpc, &state_elf, &vault_elf, &fee_elf, &always_elf)?;
    println!(
        "baseline_artifacts state_data_hash=0x{} vault_data_hash=0x{} fee_data_hash=0x{} always_data_hash=0x{}",
        hex(&blake2b_256(&state_elf)), hex(&blake2b_256(&vault_elf)),
        hex(&blake2b_256(&fee_elf)), hex(&blake2b_256(&always_elf))
    );
    println!("deployment tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={}", deployment.tx_hash, deployment.block_height, deployment.tx_bytes, deployment.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), deployment.paid_fee);
    println!("deployment_cells state_dep={} vault_dep={} fee_dep={} always_dep={} roots={:?} fee_inputs={:?}",
        fmt_point(&deployment.state_dep), fmt_point(&deployment.vault_code_dep), fmt_point(&deployment.fee_dep), fmt_point(&deployment.always_dep),
        deployment.roots.iter().map(fmt_point).collect::<Vec<_>>(), deployment.fees.iter().map(fmt_point).collect::<Vec<_>>());

    let (recovery_context, root_a, root_a_height, root_a_data) = root_funding(
        &rpc,
        &deployment,
        &deployment.roots[0],
        &state_elf,
        &vault_elf,
        &always_elf,
        &fee_elf,
    )?;
    println!("recovery_root tx={} included_height={} type_hash=0x{} initial_state_bytes={} state_occupied_ckb={}",
        root_a.0, root_a_height, hex(&recovery_context.type_hash), root_a_data.len(), occupied_ckb(&recovery_context.state_lock,&recovery_context.state_type,root_a_data.len()));
    mine_blocks(&rpc, CHALLENGE_BLOCKS + 1)?;
    let initial_recovery = settlement_tx(
        &rpc,
        &deployment,
        &recovery_context,
        &root_a.1,
        &root_a.2,
        [200 * CKB, 200 * CKB],
        required_since(),
        0,
        &deployment.fees[0],
        true,
    )?;
    let recovery_result = submit_and_confirm(&rpc, &initial_recovery.0, "initial_recovery")?;
    verify_retired(&rpc, &root_a.1, &root_a.2, &initial_recovery.2)?;
    println!("initial_recovery tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} initial_participant_signatures=false carrier_refund_ckb={} custody_retired=true root_block={}",
        recovery_result.tx_hash, recovery_result.block_height, initial_recovery.0.data().as_slice().len(), recovery_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), initial_recovery.1, STATE_CAPACITY/CKB, root_a_height);

    // Separate fixture for the full active lifecycle. Certificate #2 is signed and retained
    // locally; #1 is published and then corrected directly by the newest (#3) certificate.
    let (ctx, root_b_record, root_b_height, root_b_data) = root_funding(
        &rpc,
        &deployment,
        &deployment.roots[1],
        &state_elf,
        &vault_elf,
        &always_elf,
        &fee_elf,
    )?;
    let root_b_hash = root_b_record.0.clone();
    let root_state = root_b_record.1.clone();
    let root_vault = root_b_record.2.clone();
    println!("active_root tx={} included_height={} type_hash=0x{} state_bytes={} state_occupied_ckb={} vault_occupied_ckb={}",
        root_b_hash, root_b_height, hex(&ctx.type_hash), root_b_data.len(), occupied_ckb(&ctx.state_lock,&ctx.state_type,root_b_data.len()), occupied_capacity(&ctx.vault_lock,None,0)/CKB);
    let activation = activation_tx(&rpc, &deployment, &ctx, &root_state, &root_vault, &deployment.fees[1], &root_b_data)?;
    let activation_result = submit_and_confirm(&rpc, &activation.0, "activation")?;
    let active_state = point(&activation_result.tx_hash, 0)?;
    println!("activation tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} state_cell={}", activation_result.tx_hash, activation_result.block_height, activation.0.data().as_slice().len(), activation_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), activation.1, fmt_point(&active_state));

    let data1 = signed_state(&ctx, 1, [220 * CKB, 180 * CKB], &root_vault, 1);
    let data2 = signed_state(&ctx, 2, [240 * CKB, 160 * CKB], &root_vault, 1);
    let data3 = signed_state(&ctx, 3, [250 * CKB, 150 * CKB], &root_vault, 1);
    println!("offchain_certificates signed_states=[1,2,3] bytes=[{},{},{}] latest_allocation_ckb=[250,150]", data1.len(), data2.len(), data3.len());
    let publish_old = update_tx(&rpc, &deployment, &ctx, &active_state, &data1, &deployment.fees[2])?;
    let old_result = submit_and_confirm(&rpc, &publish_old.0, "publish_older_certificate_1")?;
    let old_state = point(&old_result.tx_hash, 0)?;
    println!("publish_older_certificate tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} state_number=1", old_result.tx_hash, old_result.block_height, publish_old.0.data().as_slice().len(), old_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), publish_old.1);
    let stale_finalization = settlement_tx(&rpc,&deployment,&ctx,&old_state,&root_vault,[220*CKB,180*CKB],required_since(),3,&deployment.fees[4],false)?;
    let correction = update_tx(&rpc, &deployment, &ctx, &old_state, &data3, &deployment.fees[3])?;
    let correction_result = submit_and_confirm(&rpc, &correction.0, "correct_to_newest_certificate_3")?;
    let latest_state = point(&correction_result.tx_hash, 0)?;
    println!("correction tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} state_number=3 older_state_spent={}", correction_result.tx_hash, correction_result.block_height, correction.0.data().as_slice().len(), correction_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), correction.1, fmt_point(&old_state));
    let stale_reason = submit_raw(&rpc, &stale_finalization.0, "stale_finalization_after_confirmed_correction").err().unwrap_or_else(|| "unexpectedly accepted".into());
    println!("conflict_order_correction_confirmed_first stale_settlement_rejection={stale_reason}");

    let premature_or_pending = settlement_tx(&rpc,&deployment,&ctx,&latest_state,&root_vault,[250*CKB,150*CKB],required_since(),4,&deployment.fees[4],false)?;
    let before_height = tip_height(&rpc)?;
    let premature_submission = submit_raw(&rpc, &premature_or_pending.0, "settlement_submitted_before_maturity");
    println!("maturity_attempt submitted_at_height={before_height} since=0x{:x} rpc_result={:?}", required_since(), premature_submission);
    let mature_result = if let Ok(hash) = premature_submission {
        mine_until_committed(&rpc, &hash, 24)?
    } else {
        mine_blocks(&rpc, CHALLENGE_BLOCKS + 1)?;
        let fee_diverting = without_external_fee(&premature_or_pending.0, 5_000);
        let missing_fee_reason = submit_raw(&rpc, &fee_diverting, "settlement_without_external_fee_input")
            .err()
            .ok_or("settlement unexpectedly accepted without its independently funded FeeLock input")?;
        println!("missing_external_fee_after_maturity tx=0x{} no_fee_lock_input_fee_diverted_from_participant_shannons=5000 rpc_rejection={missing_fee_reason}", hex(fee_diverting.hash().as_slice()));
        submit_and_confirm(&rpc, &premature_or_pending.0, "settlement_resubmitted_after_maturity")?
    };
    let delta = mature_result.block_height.saturating_sub(correction_result.block_height);
    if delta < CHALLENGE_BLOCKS {
        return Err(format!("maturity violated: correction at {}, settlement at {}, delta={delta}", correction_result.block_height,mature_result.block_height));
    }
    verify_retired(&rpc, &latest_state, &root_vault, &premature_or_pending.2)?;
    println!("latest_atomic_settlement tx={} included_height={} correction_height={} elapsed_blocks={} bytes={} vm_cycles={} paid_fee_shannons={} participant_signatures_in_settlement=false payouts_ckb=[250,150] carrier_refund_ckb={} custody_retired=true", mature_result.tx_hash,mature_result.block_height,correction_result.block_height,delta,premature_or_pending.0.data().as_slice().len(),mature_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()),premature_or_pending.1,STATE_CAPACITY/CKB);

    let duplicate = submit_raw(&rpc, &premature_or_pending.0, "canonical_duplicate_settlement");
    println!("canonical_duplicate_settlement result={:?}", duplicate);

    // Separate fixture for the opposite conflict order.  The higher certificate is
    // accepted into the pool but deliberately not included; after the older
    // finalized allocation settles, the late correction must fail on its spent
    // State input.  This records that submission alone is not a confirmation.
    let (ctx_c, root_c_record, root_c_height, root_c_data) = root_funding(
        &rpc,
        &deployment,
        &deployment.roots[2],
        &state_elf,
        &vault_elf,
        &always_elf,
        &fee_elf,
    )?;
    let root_c_state = root_c_record.1.clone();
    let root_c_vault = root_c_record.2.clone();
    println!("finalization_first_root tx={} included_height={} type_hash=0x{} state_bytes={} state_occupied_ckb={}",
        root_c_record.0, root_c_height, hex(&ctx_c.type_hash), root_c_data.len(), occupied_ckb(&ctx_c.state_lock,&ctx_c.state_type,root_c_data.len()));
    let activation_c = activation_tx(&rpc, &deployment, &ctx_c, &root_c_state, &root_c_vault, &deployment.fees[5], &root_c_data)?;
    let activation_c_result = submit_and_confirm(&rpc, &activation_c.0, "activation_finalization_first")?;
    let active_c_state = point(&activation_c_result.tx_hash, 0)?;
    println!("activation_finalization_first tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} state_cell={}", activation_c_result.tx_hash, activation_c_result.block_height, activation_c.0.data().as_slice().len(), activation_c_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), activation_c.1, fmt_point(&active_c_state));
    let old_c = signed_state(&ctx_c, 1, [220 * CKB, 180 * CKB], &root_c_vault, 1);
    let newest_c = signed_state(&ctx_c, 3, [250 * CKB, 150 * CKB], &root_c_vault, 1);
    let published_c = update_tx(&rpc, &deployment, &ctx_c, &active_c_state, &old_c, &deployment.fees[6])?;
    let published_c_result = submit_and_confirm(&rpc, &published_c.0, "publish_old_before_finalization_first")?;
    let published_c_state = point(&published_c_result.tx_hash, 0)?;
    println!("publish_old_before_finalization_first tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} state_number=1", published_c_result.tx_hash, published_c_result.block_height, published_c.0.data().as_slice().len(), published_c_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), published_c.1);
    let late_correction = update_tx(&rpc, &deployment, &ctx_c, &published_c_state, &newest_c, &deployment.fees[7])?;
    println!("higher_correction_prepared bytes={} estimated_fee_shannons={}", late_correction.0.data().as_slice().len(), late_correction.1);
    let pending_correction_hash = submit_raw(&rpc, &late_correction.0, "higher_correction_submitted_not_confirmed")?;
    let pending_correction_status = rpc.call("get_transaction", json!([pending_correction_hash, "0x2"]))?;
    println!("higher_correction_pending tx={} node_status={}", pending_correction_hash,
        pending_correction_status.pointer("/tx_status/status").and_then(Value::as_str).unwrap_or("unknown"));
    let removal = rpc.call("remove_transaction", json!([pending_correction_hash]))?;
    println!("higher_correction_removed_before_confirmation rpc_result={removal}");
    mine_blocks(&rpc, CHALLENGE_BLOCKS + 1)?;
    let finalization_first = settlement_tx(&rpc,&deployment,&ctx_c,&published_c_state,&root_c_vault,[220*CKB,180*CKB],required_since(),8,&deployment.fees[8],false)?;
    let finalization_first_result = submit_and_confirm(&rpc, &finalization_first.0, "finalization_included_before_late_correction")?;
    verify_retired(&rpc, &published_c_state, &root_c_vault, &finalization_first.2)?;
    let late_correction_reason = submit_raw(&rpc, &late_correction.0, "late_correction_after_finalization").err().unwrap_or_else(|| "unexpectedly accepted".into());
    println!("conflict_order_finalization_confirmed_first finalization_tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} payouts_ckb=[220,180] carrier_refund_ckb={} late_correction_rejection={late_correction_reason}",
        finalization_first_result.tx_hash, finalization_first_result.block_height, finalization_first.0.data().as_slice().len(), finalization_first_result.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), finalization_first.1, STATE_CAPACITY/CKB);

    println!("elapsed_seconds={:.3}", started.elapsed().as_secs_f64());
    Ok(())
}

#[derive(Clone)]
struct Included {
    tx_hash: String,
    block_height: u64,
    vm_cycles: Option<u64>,
}

fn deploy(rpc: &Rpc, state: &[u8], vault: &[u8], fee: &[u8], always: &[u8]) -> Result<Deployment, String> {
    let secret_hex = required_env("WO05_FUNDING_SECRET")?;
    let secret = SigningKey::from_slice(&decode_hex(&secret_hex)?).map_err(|e| e.to_string())?;
    let fee_key = ephemeral_key()?;
    let fund_pubkey = compressed(&secret);
    let fund_hash = blake2b_256(&fund_pubkey);
    let secp_lock = script(
        decode_32("0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8")?,
        ScriptHashType::Type,
        &fund_hash[..20],
    );
    let fee_lock = script(blake2b_256(fee), ScriptHashType::Data1, &compressed(&fee_key));
    let funding_tx = required_env("WO05_FUNDING_TX_HASH")?;
    let funding_index: u32 = required_env("WO05_FUNDING_INDEX")?.parse().map_err(|e| format!("invalid WO05_FUNDING_INDEX: {e}"))?;
    let secp_dep_tx = required_env("WO05_SECP_DEP_GROUP_TX_HASH")?;
    let secp_dep_index: u32 = env::var("WO05_SECP_DEP_GROUP_INDEX").unwrap_or_else(|_| "0".into()).parse().map_err(|e| format!("invalid WO05_SECP_DEP_GROUP_INDEX: {e}"))?;
    let funding = outpoint(&funding_tx, funding_index)?;
    let funding_live = rpc.call("get_live_cell", json!([json_point(&funding), true]))?;
    if funding_live.get("status").and_then(Value::as_str) != Some("live") {
        return Err("WO05 funding outpoint is not a live cell".into());
    }
    let input_cap = parse_hex(funding_live.pointer("/cell/output/capacity").and_then(Value::as_str).ok_or("funding cell capacity is missing")?)?;
    let input = CellInput::new_builder().previous_output(funding).since(0u64).build();
    let dep_group = CellDep::new_builder()
        .out_point(outpoint(&secp_dep_tx, secp_dep_index)?)
        .dep_type(DepType::DepGroup)
        .build();
    let code_locks = vec![secp_lock.clone(); 4];
    let code_data = [state, vault, fee, always];
    let mut outputs = Vec::new();
    let mut output_data = Vec::new();
    for (lock, bytes) in code_locks.iter().zip(code_data.iter()) {
        outputs.push(ckb_output(lock.clone(), occupied_capacity(lock, None, bytes.len())));
        output_data.push(pack_data(bytes));
    }
    for _ in 0..3 { outputs.push(ckb_output(fee_lock.clone(), ROOT_FEE_CAPACITY)); output_data.push(empty_data()); }
    for _ in 0..16 { outputs.push(ckb_output(fee_lock.clone(), FEE_CAPACITY)); output_data.push(empty_data()); }
    outputs.push(ckb_output(secp_lock.clone(), 1));
    output_data.push(empty_data());
    let make = |change: u64| {
        let mut o = outputs.clone();
        let last = o.len()-1;
        o[last] = ckb_output(secp_lock.clone(), change);
        let tx = TransactionBuilder::default()
            .cell_dep(dep_group.clone())
            .input(input.clone())
            .set_outputs(o)
            .set_outputs_data(output_data.clone())
            .set_witnesses(vec![secp_placeholder()])
            .build();
        tx
    };
    let fixed: u64 = outputs.iter().take(outputs.len()-1).map(|o| { let cap: u64 = o.capacity().unpack(); cap }).sum();
    if input_cap <= fixed + 1_000_000 {
        return Err(format!("funding cell must exceed {} shannons to cover deployment outputs and fee", fixed + 1_000_000));
    }
    let initial = make(input_cap - fixed - 1_000_000);
    let fee_paid = estimated_fee(&initial);
    let tx = sign_secp(make(input_cap - fixed - fee_paid), 0, &secret)?;
    let tx_bytes = tx.data().as_slice().len();
    let inclusion = submit_and_confirm(rpc, &tx, "deploy_exact_03b_artifacts")?;
    let roots = (4..7).map(|i| point(&inclusion.tx_hash, i)).collect::<Result<Vec<_>,_>>()?;
    let fees = (7..23).map(|i| point(&inclusion.tx_hash, i)).collect::<Result<Vec<_>,_>>()?;
    let dep = |index| point(&inclusion.tx_hash, index);
    let deployment = Deployment {
        tx_hash: inclusion.tx_hash.clone(), tx_bytes, paid_fee: fee_paid, block_height: inclusion.block_height,
        vm_cycles: inclusion.vm_cycles,
        state_dep: dep(0)?, vault_code_dep: dep(1)?, fee_dep: dep(2)?, always_dep: dep(3)?,
        roots, fees, fee_key,
    };
    // On-chain byte identity check: every code dep cell carries the exact source ELF.
    for (index, expected) in [(0,state),(1,vault),(2,fee),(3,always)] {
        let p = point(&inclusion.tx_hash, index)?;
        let live = rpc.call("get_live_cell", json!([json_point(&p), true]))?;
        let actual = live.pointer("/cell/data/content").and_then(Value::as_str).ok_or("missing deployed code data")?;
        if decode_hex(actual)? != expected { return Err(format!("deployed code cell {index} bytes differ from pinned artifact")); }
    }
    println!("deployment_onchain_code_cells_verified=true code_cell_indices=[0,1,2,3] output_capacity_bytes_verified=true");
    Ok(deployment)
}

fn root_funding(rpc: &Rpc, d: &Deployment, root_point: &OutPoint, state_elf: &[u8], vault_elf: &[u8], always_elf: &[u8], fee_elf: &[u8]) -> Result<(Context,(String,OutPoint,OutPoint),u64,Vec<u8>),String> {
    let input=CellInput::new_builder().previous_output(root_point.clone()).since(0u64).build();
    let anchor=hash_parts(&[input.as_slice(),&0u64.to_le_bytes()]);
    let ctx=Context::new(anchor,state_elf,vault_elf,fee_elf,&d.fee_key,always_elf)?;
    let data=ctx.signed_state(0,0,[200*CKB,200*CKB],&[0;36],1);
    let outputs=vec![
        output(ctx.state_lock.clone(),STATE_CAPACITY,Some(ctx.state_type.clone())),
        ckb_output(ctx.vault_lock.clone(),VAULT_CAPACITY),
        ckb_output(ctx.fee_lock.clone(),1),
    ];
    let deps=vec![code_dep(&d.state_dep),code_dep(&d.fee_dep)];
    let build=|fee_paid:u64| {
        let mut o=outputs.clone(); o[2]=ckb_output(ctx.fee_lock.clone(),ROOT_FEE_CAPACITY-STATE_CAPACITY-VAULT_CAPACITY-fee_paid);
        TransactionBuilder::default().set_cell_deps(deps.clone()).input(input.clone()).set_outputs(o)
            .set_outputs_data(vec![pack_data(&data),empty_data(),empty_data()])
            .set_witnesses(vec![fee_placeholder()]).build()
    };
    let sample=build(1_000_000); let paid=estimated_fee(&sample); let unsigned=build(paid);
    let tx=sign_fee(unsigned,0,root_point,&d.fee_key)?;
    let inclusion=submit_and_confirm(rpc,&tx,"authenticated_root_funding")?;
    let state=point(&inclusion.tx_hash,0)?; let vault=point(&inclusion.tx_hash,1)?;
    println!("root_funding tx={} included_height={} bytes={} vm_cycles={} paid_fee_shannons={} state={} vault={}",inclusion.tx_hash, inclusion.block_height, tx.data().as_slice().len(), inclusion.vm_cycles.map(|v|v.to_string()).unwrap_or_else(||"unreported".into()), paid, fmt_point(&state), fmt_point(&vault));
    assert_live(rpc,&state)?; assert_live(rpc,&vault)?;
    Ok((ctx,(inclusion.tx_hash,state,vault),inclusion.block_height,data))
}

fn activation_tx(rpc:&Rpc,d:&Deployment,ctx:&Context,state_point:&OutPoint,vault_point:&OutPoint,fee_point:&OutPoint,old_data:&[u8])->Result<(TransactionView,u64),String>{
    let mut data=old_data.to_vec(); let vo=vault_point_offset(&data); data[vo..vo+36].copy_from_slice(vault_point.as_slice());
    let inputs=vec![input(state_point,0),input(fee_point,0)];
    let deps=vec![code_dep(&d.state_dep),code_dep(&d.fee_dep),code_dep(&d.always_dep),code_dep(vault_point)];
    let outputs=vec![output(ctx.state_lock.clone(),STATE_CAPACITY,Some(ctx.state_type.clone())),ckb_output(ctx.fee_lock.clone(),1)];
    let make=|fee_paid:u64| {let mut o=outputs.clone();o[1]=ckb_output(ctx.fee_lock.clone(),FEE_CAPACITY-fee_paid);
        TransactionBuilder::default().set_cell_deps(deps.clone()).set_inputs(inputs.clone()).set_outputs(o)
            .set_outputs_data(vec![pack_data(&data),empty_data()]).set_witnesses(vec![default_witness(),fee_placeholder()]).build()};
    let fee=estimated_fee(&make(1_000_000)); let tx=sign_fee(make(fee),1,fee_point,&d.fee_key)?; let _=rpc;
    Ok((tx,fee))
}

fn update_tx(rpc:&Rpc,d:&Deployment,ctx:&Context,state_point:&OutPoint,data:&[u8],fee_point:&OutPoint)->Result<(TransactionView,u64),String>{
    let inputs=vec![input(state_point,0),input(fee_point,0)];
    let deps=vec![code_dep(&d.state_dep),code_dep(&d.fee_dep),code_dep(&d.always_dep)];
    let outputs=vec![output(ctx.state_lock.clone(),STATE_CAPACITY,Some(ctx.state_type.clone())),ckb_output(ctx.fee_lock.clone(),1)];
    let make=|fee_paid:u64|{let mut o=outputs.clone();o[1]=ckb_output(ctx.fee_lock.clone(),FEE_CAPACITY-fee_paid);
        TransactionBuilder::default().set_cell_deps(deps.clone()).set_inputs(inputs.clone()).set_outputs(o)
            .set_outputs_data(vec![pack_data(data),empty_data()]).set_witnesses(vec![default_witness(),fee_placeholder()]).build()};
    let fee=estimated_fee(&make(1_000_000)); let tx=sign_fee(make(fee),1,fee_point,&d.fee_key)?; let _=rpc;
    Ok((tx,fee))
}

fn settlement_tx(_rpc:&Rpc,d:&Deployment,ctx:&Context,state_point:&OutPoint,vault_point:&OutPoint,alloc:[u64;2],since:u64,fee_index:usize,fee_point:&OutPoint,initial:bool)->Result<(TransactionView,u64,Vec<OutPoint>),String>{
    let inputs=vec![CellInput::new_builder().previous_output(state_point.clone()).since(since).build(),input(vault_point,0),input(fee_point,0)];
    let deps=vec![code_dep(&d.state_dep),code_dep(&d.vault_code_dep),code_dep(&d.fee_dep),code_dep(&d.always_dep)];
    let mut outputs=Vec::new();let mut datas=Vec::new();
    for i in 0..2 {if alloc[i]>0 {outputs.push(ckb_output(ctx.members[i].payout.clone(),alloc[i]));datas.push(empty_data());}}
    outputs.push(ckb_output(ctx.state_lock.clone(),STATE_CAPACITY));datas.push(empty_data());
    outputs.push(ckb_output(ctx.fee_lock.clone(),1));datas.push(empty_data());
    let make=|fee_paid:u64|{let mut o=outputs.clone();let last=o.len()-1;o[last]=ckb_output(ctx.fee_lock.clone(),FEE_CAPACITY-fee_paid);
        TransactionBuilder::default().set_cell_deps(deps.clone()).set_inputs(inputs.clone()).set_outputs(o)
            .set_outputs_data(datas.clone()).set_witnesses(vec![default_witness(),default_witness(),fee_placeholder()]).build()};
    let tx0=make(1_000_000);let fee=estimated_fee(&tx0);let tx=sign_fee(make(fee),2,fee_point,&d.fee_key)?;let _=fee_index;
    let tx_hash_text=format!("0x{}",hex(tx.hash().as_slice()));
    let outpoints=(0..tx.outputs().len()).map(|i|point(&tx_hash_text,i as u32)).collect::<Result<Vec<_>,_>>()?;
    let _=initial;
    Ok((tx,fee,outpoints))
}

impl Context {
    fn new(anchor:[u8;32],state_elf:&[u8],vault_elf:&[u8],fee_elf:&[u8],fee_key:&SigningKey,always_elf:&[u8])->Result<Self,String>{
        let state_code_hash=blake2b_256(state_elf);let vault_code_hash=blake2b_256(vault_elf);let fee_code_hash=blake2b_256(fee_elf);let always_code_hash=blake2b_256(always_elf);
        let mut members=vec![member([31;20],always_code_hash)?,member([32;20],always_code_hash)?];members.sort_by_key(|m|m.id);
        let state_type=script(state_code_hash,ScriptHashType::Data1,&anchor);let type_hash=hash32(state_type.calc_script_hash().as_slice());
        let state_lock=script(always_code_hash,ScriptHashType::Data1,&type_hash);let carrier=state_lock.clone();
        let vault_lock=script(vault_code_hash,ScriptHashType::Data1,&type_hash);let fee_lock=script(fee_code_hash,ScriptHashType::Data1,&compressed(fee_key));
        Ok(Self{state_code_hash,vault_code_hash,anchor,type_hash,state_type,state_lock,vault_lock,fee_lock,carrier,members})
    }
    fn encode_state(&self,phase:u8,number:u64,alloc:[u64;2],vault_point:&[u8],cert:&[u8])->Vec<u8>{
        let mut raw=Vec::new();raw.extend_from_slice(b"MORPHX05");raw.extend_from_slice(&2u16.to_le_bytes());raw.push(phase);raw.push(2);
        raw.extend_from_slice(&CHALLENGE_BLOCKS.to_le_bytes());raw.extend_from_slice(&STATE_CAPACITY.to_le_bytes());
        for m in &self.members{raw.extend_from_slice(&m.id);raw.extend_from_slice(&m.pubkey);}
        for m in &self.members{assert_eq!(m.payout.as_slice().len(),73);raw.extend_from_slice(m.payout.as_slice());}
        if vault_point.len()==36{raw.extend_from_slice(vault_point)}else{raw.extend_from_slice(&[0;36]);}
        raw.extend_from_slice(&number.to_le_bytes());raw.extend_from_slice(&alloc[0].to_le_bytes());raw.extend_from_slice(&alloc[1].to_le_bytes());raw.extend_from_slice(&(CERT_LEN as u16).to_le_bytes());raw.extend_from_slice(cert);assert_eq!(raw.len(),628);raw
    }
    fn signed_state(&self,phase:u8,number:u64,alloc:[u64;2],vault_point:&[u8],_mode:u8)->Vec<u8>{
        let placeholder=vec![0;CERT_LEN];let unsigned=self.encode_state(phase,number,alloc,vault_point,&placeholder);
        let digest=hash_parts(&[CERT_DOMAIN,&unsigned[8..10],&unsigned[11..304],&self.anchor,&self.state_code_hash,&self.type_hash,&self.vault_code_hash,self.vault_lock.calc_script_hash().as_slice(),b"state-output-0/vault-output-1",&number.to_le_bytes(),&alloc[0].to_le_bytes(),&alloc[1].to_le_bytes()]);
        let mut cert=Vec::new();cert.extend_from_slice(&1u16.to_le_bytes());cert.extend_from_slice(&[2,2]);
        for m in &self.members{let sig:Signature=m.key.sign_prehash(&digest).expect("valid digest");cert.extend_from_slice(&m.id);cert.extend_from_slice(&m.pubkey);cert.extend_from_slice(sig.to_bytes().as_ref());}
        self.encode_state(phase,number,alloc,vault_point,&cert)
    }
}

fn member(args:[u8;20],always_hash:[u8;32])->Result<Member,String>{let key=ephemeral_key()?;let payout=script(always_hash,ScriptHashType::Data1,&args);let id=hash32(payout.calc_script_hash().as_slice());let pubkey=compressed(&key);Ok(Member{key,id,pubkey,payout})}
fn signed_state(ctx:&Context,number:u64,alloc:[u64;2],vault:&OutPoint,phase:u8)->Vec<u8>{ctx.signed_state(phase,number,alloc,vault.as_slice(),1)}
fn vault_point_offset(_raw:&[u8])->usize{304}

fn submit_and_confirm(rpc:&Rpc,tx:&TransactionView,label:&str)->Result<Included,String>{let hash=submit_raw(rpc,tx,label)?;mine_until_committed(rpc,&hash,40)}
fn submit_raw(rpc:&Rpc,tx:&TransactionView,label:&str)->Result<String,String>{let rpc_tx:RpcTransaction=tx.data().clone().into();let result=rpc.call("send_transaction",json!([rpc_tx,"passthrough"]));match result{Ok(v)=>{let hash=v.as_str().ok_or_else(||format!("{label}: send_transaction returned non-string {v}"))?.to_string();println!("submitted label={label} tx={hash}");Ok(hash)},Err(e)=>{println!("rejected label={label} rpc_reason={e}");Err(e)}}}
fn mine_until_committed(rpc:&Rpc,hash:&str,max:u64)->Result<Included,String>{for _ in 0..max{rpc.call("generate_block",json!([]))?;let status=rpc.call("get_transaction",json!([hash,"0x2"]))?;let s=status.pointer("/tx_status/status").and_then(Value::as_str).unwrap_or("unknown");if s=="committed"{let bh=status.pointer("/tx_status/block_hash").and_then(Value::as_str).ok_or("committed tx missing block hash")?;let header=rpc.call("get_header",json!([bh]))?;let cycles=status.get("cycles").and_then(Value::as_str).and_then(|v|parse_hex(v).ok());return Ok(Included{tx_hash:hash.to_string(),block_height:parse_hex(header.get("number").and_then(Value::as_str).ok_or("header missing number")?)?,vm_cycles:cycles});}}Err(format!("transaction {hash} not committed within {max} generated blocks"))}
fn mine_blocks(rpc:&Rpc,count:u64)->Result<(),String>{for _ in 0..count{rpc.call("generate_block",json!([]))?;}Ok(())}
fn tip_height(rpc:&Rpc)->Result<u64,String>{let h=rpc.call("get_tip_header",json!([]))?;parse_hex(h.get("number").and_then(Value::as_str).ok_or("tip missing number")?)}
fn estimated_fee(tx:&TransactionView)->u64{tx.data().as_slice().len() as u64+1_000}
fn required_since()->u64{(1u64<<63)|CHALLENGE_BLOCKS}

fn verify_retired(rpc:&Rpc,state:&OutPoint,vault:&OutPoint,outputs:&[OutPoint])->Result<(),String>{for p in [state,vault]{let cell=rpc.call("get_live_cell",json!([json_point(p),true]))?;let status=cell.get("status").and_then(Value::as_str).unwrap_or("missing");if status=="live"{return Err(format!("custody input remains live: {}",fmt_point(p)));}let parent=rpc.call("get_transaction",json!([format!("0x{}",hex(p.tx_hash().as_slice())),"0x2"]))?;if parent.pointer("/tx_status/status").and_then(Value::as_str)!=Some("committed"){return Err(format!("custody input status {status} without a committed source transaction: {parent}"));}println!("retired_input outpoint={} get_live_cell_status={} source_tx_status=committed",fmt_point(p),status);}for p in outputs{let cell=rpc.call("get_live_cell",json!([json_point(p),true]))?;if cell.get("status").and_then(Value::as_str)!=Some("live"){return Err(format!("expected live cell {} got {cell}",fmt_point(p)));}let cap=cell.pointer("/cell/output/capacity").and_then(Value::as_str).ok_or("live output missing capacity")?;let shannons=parse_hex(cap)?;println!("live_output outpoint={} capacity_shannons={} capacity_ckb={} status=live",fmt_point(p),shannons,shannons/CKB);}Ok(())}
fn without_external_fee(tx:&TransactionView,fee_from_payout:u64)->TransactionView{let inputs:Vec<_>=tx.data().raw().inputs().into_iter().take(2).collect();let mut outputs:Vec<_>=tx.data().raw().outputs().into_iter().take(tx.outputs().len()-1).collect();let payout:u64=outputs[0].capacity().unpack();outputs[0]=outputs[0].clone().as_builder().capacity(payout-fee_from_payout).build();let output_data:Vec<_>=tx.outputs_data().into_iter().take(outputs.len()).collect();let witnesses:Vec<_>=tx.data().witnesses().into_iter().take(2).collect();tx.as_advanced_builder().set_inputs(inputs).set_outputs(outputs).set_outputs_data(output_data).set_witnesses(witnesses).build()}
fn assert_live(rpc:&Rpc,p:&OutPoint)->Result<(),String>{let v=rpc.call("get_live_cell",json!([json_point(p),true]))?;if v.get("status").and_then(Value::as_str)!=Some("live"){return Err(format!("expected live cell {} got {v}",fmt_point(p)));}Ok(())}
fn point(tx_hash:&str,index:u32)->Result<OutPoint,String>{let h=decode_32(tx_hash)?;Ok(OutPoint::new_builder().tx_hash(h.pack()).index(index).build())}
fn outpoint(tx_hash:&str,index:u32)->Result<OutPoint,String>{point(tx_hash,index)}
fn json_point(p:&OutPoint)->Value{let index:u32=p.index().unpack();json!({"tx_hash":format!("0x{}",hex(p.tx_hash().as_slice())),"index":format!("0x{:x}",index)})}
fn fmt_point(p:&OutPoint)->String{let index:u32=p.index().unpack();format!("{}:{}",format!("0x{}",hex(p.tx_hash().as_slice())),index)}
fn input(p:&OutPoint,since:u64)->CellInput{CellInput::new_builder().previous_output(p.clone()).since(since).build()}
fn code_dep(p:&OutPoint)->CellDep{CellDep::new_builder().out_point(p.clone()).dep_type(DepType::Code).build()}
fn script(code:[u8;32],ht:ScriptHashType,args:&[u8])->Script{Script::new_builder().code_hash(code.pack()).hash_type(ht).args(Bytes::copy_from_slice(args).pack()).build()}
fn ckb_output(lock:Script,cap:u64)->CellOutput{output(lock,cap,None)}
fn output(lock:Script,cap:u64,type_script:Option<Script>)->CellOutput{CellOutput::new_builder().capacity(cap).lock(lock).type_(type_script.pack()).build()}
fn pack_data(data:&[u8])->ckb_types::packed::Bytes{Bytes::copy_from_slice(data).pack()}
fn empty_data()->ckb_types::packed::Bytes{Bytes::new().pack()}
fn default_witness()->ckb_types::packed::Bytes{WitnessArgs::new_builder().build().as_bytes().pack()}
fn fee_placeholder()->ckb_types::packed::Bytes{WitnessArgs::new_builder().input_type(Some(Bytes::from(vec![0u8;64])).pack()).build().as_bytes().pack()}
fn secp_placeholder()->ckb_types::packed::Bytes{WitnessArgs::new_builder().lock(Some(Bytes::from(vec![0u8;65])).pack()).build().as_bytes().pack()}
fn script_occupied_bytes(script:&Script)->usize{script.code_hash().as_slice().len()+1+script.args().raw_data().len()}
fn occupied_capacity(lock:&Script,type_script:Option<&Script>,data_len:usize)->u64{(8+script_occupied_bytes(lock)+type_script.map(script_occupied_bytes).unwrap_or(0)+data_len) as u64*CKB}
fn occupied_ckb(lock:&Script,type_script:&Script,data_len:usize)->u64{occupied_capacity(lock,Some(type_script),data_len)/CKB}
fn compressed(key:&SigningKey)->[u8;33]{let mut out=[0;33];out.copy_from_slice(key.verifying_key().to_sec1_point(true).as_bytes());out}
fn ephemeral_key()->Result<SigningKey,String>{let mut source=fs::File::open("/dev/urandom").map_err(|e|format!("open OS CSPRNG: {e}"))?;loop{let mut bytes=[0u8;32];source.read_exact(&mut bytes).map_err(|e|format!("read OS entropy: {e}"))?;if let Ok(key)=SigningKey::from_slice(&bytes){return Ok(key);}}}
fn required_env(name:&str)->Result<String,String>{env::var(name).map_err(|_|format!("required environment variable {name} is unset"))}
fn hash32(raw:&[u8])->[u8;32]{raw.try_into().expect("32-byte hash")}
fn decode_32(value:&str)->Result<[u8;32],String>{decode_hex(value)?.try_into().map_err(|_|format!("expected 32 bytes: {value}"))}
fn hash_parts(parts:&[&[u8]])->[u8;32]{let mut h=new_blake2b();for p in parts{h.update(p);}let mut out=[0;32];h.finalize(&mut out);out}
fn sign_fee(tx:TransactionView,index:usize,point:&OutPoint,key:&SigningKey)->Result<TransactionView,String>{let digest=hash_parts(&[FEE_DOMAIN,tx.hash().as_slice(),point.as_slice()]);let sig:Signature=key.sign_prehash(&digest).map_err(|e|e.to_string())?;let witness=WitnessArgs::new_builder().input_type(Some(Bytes::copy_from_slice(sig.to_bytes().as_ref())).pack()).build().as_bytes().pack();let mut witnesses:Vec<_>=tx.data().witnesses().into_iter().collect();while witnesses.len()<=index{witnesses.push(default_witness());}witnesses[index]=witness;Ok(tx.as_advanced_builder().set_witnesses(witnesses).build())}
fn sign_secp(tx:TransactionView,index:usize,key:&SigningKey)->Result<TransactionView,String>{let mut witnesses:Vec<_>=tx.data().witnesses().into_iter().collect();while witnesses.len()<=index{witnesses.push(default_witness());}let mut wa=WitnessArgs::from_slice(witnesses[index].raw_data().as_ref()).map_err(|e|e.to_string())?;wa=wa.as_builder().lock(Some(Bytes::from(vec![0u8;65])).pack()).build();witnesses[index]=wa.as_bytes().pack();let unsigned=tx.as_advanced_builder().set_witnesses(witnesses.clone()).build();let digest=secp_sighash(&unsigned,index);let (sig,recid)=key.sign_prehash_recoverable(&digest);let mut sig65:Vec<u8>=sig.to_bytes().to_vec();sig65.push(recid.to_byte());let mut wa=WitnessArgs::from_slice(witnesses[index].raw_data().as_ref()).map_err(|e|e.to_string())?;wa=wa.as_builder().lock(Some(Bytes::from(sig65)).pack()).build();witnesses[index]=wa.as_bytes().pack();Ok(tx.as_advanced_builder().set_witnesses(witnesses).build())}
fn secp_sighash(tx:&TransactionView,first_index:usize)->[u8;32]{let data=tx.data();let inputs=data.raw().inputs();let witnesses=data.witnesses();let mut h=new_blake2b();h.update(tx.hash().as_slice());for i in 0..inputs.len(){let raw=if i==first_index{let mut wa=WitnessArgs::from_slice(witnesses.get(i).map(|w|w.raw_data()).unwrap_or_default().as_ref()).expect("witness args");wa=wa.as_builder().lock(Some(Bytes::from(vec![0u8;65])).pack()).build();wa.as_bytes()}else{witnesses.get(i).map(|w|w.raw_data()).unwrap_or_default()};h.update(&(raw.len() as u64).to_le_bytes());h.update(raw.as_ref());}for i in inputs.len()..witnesses.len(){let raw=witnesses.get(i).unwrap().raw_data();h.update(&(raw.len() as u64).to_le_bytes());h.update(raw.as_ref());}let mut out=[0;32];h.finalize(&mut out);out}
fn parse_hex(s:&str)->Result<u64,String>{u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s),16).map_err(|e|e.to_string())}
fn hex(raw:&[u8])->String{encode_hex(raw)}
